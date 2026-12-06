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

import { listTargets, listSkus } from '../core/registry.js';
import { runFarm, buildPlan, validateTargets } from '../core/runner.js';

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

async function cmdRun(args) {
    const targets = list(args.targets) || ['mexc'];
    const res = await runFarm({
        targets,
        count: Number(args.count || 1),
        concurrency: Number(args.concurrency || 1),
        countries: list(args.countries) || ['US'],
        emailDomain: args['email-domain'] || process.env.FARM_EMAIL_DOMAIN,
        proxyPool: list(args.proxy),
        // --sms netd：把 netd-edge（deb CLI 同一套 HTTP 接口）接成 farm 的号码池
        sms: (args.sms === 'netd' || process.env.FARM_SMS === 'netd')
            ? (await import('../core/adapters/netd-sms.mjs')).createNetdSmsAdapter()
            : undefined,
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

const args = parseArgs(process.argv.slice(2));
const cmd = args._[0] || 'list';
try {
    if (cmd === 'list') cmdList(args);
    else if (cmd === 'plan') cmdPlan(args);
    else if (cmd === 'validate') process.exitCode = cmdValidate(args);
    else if (cmd === 'run') await cmdRun(args);
    else { console.error(`未知命令: ${cmd}`); console.error('可用: list | plan | validate | run'); process.exitCode = 1; }
} catch (err) {
    console.error(`❌ ${err?.code || 'ERROR'}: ${err?.message || err}`);
    process.exitCode = 1;
}
