#!/usr/bin/env node
/**
 * farm/bin/farm.mjs —— 批量注册 CLI
 *
 *   node farm/bin/farm.mjs list                      列出全部目标
 *   node farm/bin/farm.mjs list --sku exchange       按 SKU 过滤
 *   node farm/bin/farm.mjs plan --targets mexc --count 3
 *   node farm/bin/farm.mjs validate                  校验全部目标（或 --targets mexc,gate）
 *   node farm/bin/farm.mjs check-proxies --proxy socks5h://...,socks5h://...
 *   node farm/bin/farm.mjs pool-status               查看邮箱池余量与复用状态
 *   node farm/bin/farm.mjs pool-import --file accounts/netd-gmail.jsonl
 *   node farm/bin/farm.mjs pool-seed --count 2 --countries US,GB
 *   node farm/bin/farm.mjs run --targets mexc --count 2 --dry-run
 *   node farm/bin/farm.mjs run --targets mexc --count 2 --countries US,GB --concurrency 2 \
 *     --email-domain catchall.example \
 *     --imap-host imap.example.com --imap-user catchall@example.com --imap-pass '***'
 */

import fs from 'node:fs';
import { listTargets, listSkus } from '../core/registry.js';
import { runFarm, buildPlan, validateTargets } from '../core/runner.js';
import { createMailboxFromConfig } from '../core/mailbox.js';
import { createSmsFromConfig } from '../core/sms.js';
import { createCaptchaFromConfig } from '../core/captcha.js';
import { ProxyPool } from '../core/proxy-pool.js';
import { EmailPool } from '../core/email-pool.js';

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

function cmdList(args) {
    const sku = args.sku;
    const rows = listTargets({ sku, tier: args.tier });
    console.log(`\n目标总数: ${rows.length}${sku ? `  (sku=${sku})` : ''}\n`);
    console.log('ID'.padEnd(14), 'SKU'.padEnd(10), 'TIER'.padEnd(9), '手机介入'.padEnd(11), 'OTP步骤'.padEnd(14), '验证码'.padEnd(20), '状态');
    console.log('-'.repeat(104));
    for (const t of rows) {
        const hasEmailOtp = t.flow.some((s) => s.kind === 'emailOtp');
        const hasSms = t.flow.some((s) => s.kind === 'sms');
        const otpLabel = [hasEmailOtp && 'emailOtp', hasSms && 'sms'].filter(Boolean).join('+') || (t.flow.some((s) => s.kind === 'delegate') ? 'delegate' : 'none');
        console.log(
            t.id.padEnd(14),
            String(t.sku).padEnd(10),
            String(t.tier).padEnd(9),
            String(t.phoneStage).padEnd(11),
            otpLabel.padEnd(14),
            String(t.captcha).padEnd(20),
            String(t.probeStatus || 'unverified')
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
    const targets = list(args.targets) || listTargets().map((t) => t.id);
    const problems = validateTargets(targets);
    if (problems.length === 0) { console.log(`✅ 校验通过 (${targets.length} 个目标): ${targets.join(', ')}`); return 0; }
    console.error('❌ 校验失败:');
    for (const p of problems) console.error('  - ' + p);
    return 1;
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

async function cmdRun(args, { defaultTargets = ['mexc'] } = {}) {
    const targets = list(args.targets) || defaultTargets;
    const proxyPool = loadProxyList(args);

    const mailbox = createMailboxFromConfig({
        mailboxUrl: args['mailbox-url'],
        mailboxToken: args['mailbox-token'],
        mailboxDir: args['mailbox-dir'],
        imapHost: args['imap-host'],
        imapPort: args['imap-port'],
        imapUser: args['imap-user'],
        imapPass: args['imap-pass'],
        imapFolder: args['imap-folder'],
        log: (m) => console.log(m)
    });

    const sms = (args.sms === 'netd' || process.env.FARM_SMS === 'netd')
        ? (await import('../core/adapters/netd-sms.mjs')).createNetdSmsAdapter()
        : createSmsFromConfig({
            smsProvider: args['sms-provider'] || args.sms
        });

    const captchaPolicy = args['captcha-policy'] || process.env.FARM_CAPTCHA_POLICY || 'wait';
    const captcha = createCaptchaFromConfig({
        captcha: args.captcha,
        captchaPolicy
    });

    const useEmailPool = !Boolean(args['no-email-pool']);
    const emailPoolPath = args['email-pool'] || process.env.FARM_EMAIL_POOL_PATH || undefined;

    if (!args['dry-run']) {
        const mailboxLabel = mailbox ? mailbox.kind : (useEmailPool ? 'webmail-pool' : 'none');
        console.log(`[farm] 适配器: emailPool=${useEmailPool ? (emailPoolPath || 'farm/state/email-pool.jsonl') : 'off'}  mailbox=${mailboxLabel}  sms=${sms ? (sms.kind || sms.name) : 'none'}  captcha=${captcha ? captcha.kind : captchaPolicy}  proxies=${proxyPool ? proxyPool.length : 0}`);
    }

    const res = await runFarm({
        targets,
        count: Number(args.count || 1),
        concurrency: Number(args.concurrency || 1),
        countries: list(args.countries) || ['US'],
        emailDomain: args['email-domain'] || process.env.FARM_EMAIL_DOMAIN,
        useEmailPool,
        emailPoolPath,
        emailPoolProviders: list(args['email-pool-providers']),
        proxyPool,
        minHealthyProxies: Number(args['min-healthy'] || 3),
        maxProxySwitches: Number(args['max-proxy-switches'] || 3),
        gotoTimeoutMs: Number(args['goto-timeout'] || process.env.FARM_GOTO_TIMEOUT_MS || 120_000),
        geoip: args.geoip !== undefined ? String(args.geoip) !== 'false' : undefined,
        mailbox,
        sms,
        captcha,
        captchaPolicy,
        noThrottle: Boolean(args['no-throttle']),
        skipWarmup: Boolean(args['skip-warmup']),
        dryRun: Boolean(args['dry-run']),
        resume: Boolean(args.resume),
        ledgerPath: args.ledger,
        log: (m) => console.log(m)
    });
    if (res.dryRun) {
        console.log('\n=== DRY RUN ===');
        console.log(`计划 ${res.plan.length} 单，账本: ${res.ledgerPath}`);
        if (res.emailPoolStats) {
            console.log(`邮箱池: 总计 ${res.emailPoolStats.total}  可用 ${res.emailPoolStats.active}  分布 ${JSON.stringify(res.emailPoolStats.byProvider)}`);
        }
        for (const j of res.plan) {
            console.log(`  #${String(j.seq).padStart(2)} ${j.targetId.padEnd(12)} ${j.country}  ${j.steps} 步  手机:${j.phoneStage}  验证码:${j.captcha}`);
        }
        return;
    }
    const c = res.counters;
    console.log('\n=== 结果 ===');
    console.log(`执行 ${res.executed}/${res.planned}  成功 ${c.success}  失败 ${c.failed}  成功率 ${(c.rate * 100).toFixed(1)}%`);
    if (res.emailPoolStats) {
        console.log(`邮箱池: 总计 ${res.emailPoolStats.total}  可用 ${res.emailPoolStats.active}  分布 ${JSON.stringify(res.emailPoolStats.byProvider)}`);
    }
    if (res.proxyStats) {
        console.log(`出口健康: ${res.proxyStats.healthy}/${res.proxyStats.total}（冷却 ${res.proxyStats.cooldown}）`);
    }
    if (Object.keys(c.byFailure).length) {
        console.log('失败分类:');
        for (const [k, v] of Object.entries(c.byFailure)) console.log(`  ${k.padEnd(22)} ${v}`);
    }
}

const args = parseArgs(process.argv.slice(2));
const cmd = args._[0] || 'list';
try {
    if (cmd === 'list') cmdList(args);
    else if (cmd === 'plan') cmdPlan(args);
    else if (cmd === 'validate') process.exitCode = cmdValidate(args);
    else if (cmd === 'check-proxies') process.exitCode = await cmdCheckProxies(args);
    else if (cmd === 'pool-status') cmdPoolStatus(args);
    else if (cmd === 'pool-import') process.exitCode = cmdPoolImport(args);
    else if (cmd === 'pool-seed') await cmdRun(args, { defaultTargets: ['google', 'outlook', 'proton', 'zoho'] });
    else if (cmd === 'run') await cmdRun(args);
    else { console.error(`未知命令: ${cmd}`); console.error('可用: list | plan | validate | check-proxies | pool-status | pool-import | pool-seed | run'); process.exitCode = 1; }
} catch (err) {
    console.error(`❌ ${err?.code || 'ERROR'}: ${err?.message || err}`);
    process.exitCode = 1;
}
