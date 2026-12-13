#!/usr/bin/env node
// card-freshness.mjs —— 按「最近 N 分钟」的真实送达表现给卡池打分，产出 /tmp/card_freshness.json。
//
// 为什么需要：历史最优不代表此刻可用。实测 DX3WN9YEHFY7 历史最快 8 秒、成功率 100%，
// 但 2026-12-11 07:35 这一单 300 秒仍未 delivered。用旧数据选卡等于拿旧地图找新路。
//
// 逻辑（每张卡只看窗口内的任务）：
//   attempts  窗口内建过几个任务
//   fast      其中多少条在 FAST_S 秒内 delivered
//   median    这些送达的中位耗时
// 分档：A 窗口内有 fast 记录 > B 窗口内无记录但历史有 fast > C 窗口内有失败
// 只要 A 档存在就只用 A 档；整池没有 A 档说明该时段整体不行，应停手换时段。
//
// 用法：node ops/scripts/card-freshness.mjs [--window 30] [--fast 90] [--limit 300]
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export function evaluateCardFreshness(items, { nowMs = Date.now(), windowMin = 30, fastS = 90 } = {}) {
  const list = Array.isArray(items) ? items : [];
  const since = nowMs - windowMin * 60 * 1000;
  const stat = new Map();
  const allTime = new Map();

  for (const t of list) {
    if (!t || typeof t !== 'object') continue;
    const dev = t.device_number || t.sys_device_uid;
    if (!dev) continue;
    const createdRaw = t.created_at ? Date.parse(t.created_at) : 0;
    const executedRaw = t.executed_at ? Date.parse(t.executed_at) : 0;
    const created = Number.isFinite(createdRaw) ? createdRaw : 0;
    const executed = Number.isFinite(executedRaw) ? executedRaw : 0;
    const rm = String(t.result_message || '');
    const delivered = t.status === 'delivered' || /sent_sms/.test(rm);
    const failed = t.status === 'failed' || /smc_unreachable|not_transmitted|fail_sms/.test(rm);
    const latency = created > 0 && executed > 0 ? Math.round((executed - created) / 1000) : null;
    const isFast = delivered && latency !== null && latency >= 0 && latency <= fastS;

    const a = allTime.get(dev) || { attempts: 0, fast: 0, lat: [] };
    a.attempts += 1;
    if (isFast) { a.fast += 1; a.lat.push(latency); }
    allTime.set(dev, a);

    if (!created || created < since) continue;
    const w = stat.get(dev) || { attempts: 0, fast: 0, failed: 0, lat: [] };
    w.attempts += 1;
    if (isFast) { w.fast += 1; w.lat.push(latency); }
    if (failed) w.failed += 1;
    stat.set(dev, w);
  }

  const median = (arr) => {
    if (!arr.length) return null;
    const s = [...arr].sort((x, y) => x - y);
    return s[Math.floor(s.length / 2)];
  };
  const rows = [];
  for (const [dev, hist] of allTime) {
    const w = stat.get(dev) || { attempts: 0, fast: 0, failed: 0, lat: [] };
    const tier = w.fast > 0 ? 'A' : (w.failed > 0 ? 'C' : (hist.fast > 0 ? 'B' : 'C'));
    rows.push({ dev, tier, attempts: w.attempts, fast: w.fast, failed: w.failed, median: median(w.lat), histFast: hist.fast });
  }
  rows.sort((a, b) => (a.tier === b.tier ? (a.median ?? 9e9) - (b.median ?? 9e9) : a.tier.localeCompare(b.tier)));

  const tierA = rows.filter((r) => r.tier === 'A');
  return {
    windowMin,
    fastS,
    generatedAt: new Date(nowMs).toISOString(),
    tierA: tierA.map((r) => r.dev),
    rows
  };
}

const isMainModule = Boolean(
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
);

if (isMainModule) {
  const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
  const argv = process.argv.slice(2);
  const num = (flag, dflt) => { const i = argv.indexOf(flag); return i >= 0 ? Number(argv[i + 1]) : dflt; };
  const WINDOW_MIN = num('--window', 30);
  const FAST_S = num('--fast', 90);
  const LIMIT = num('--limit', 300);

  const curl = (args) => new Promise((res) => { const p = spawn('curl', args); let s = ''; p.stdout.on('data', (d) => { s += d; }); p.on('exit', () => res(s)); p.on('error', () => res('')); });

  const raw = await curl(['-s', '--max-time', '30', EDGE + '/api/v1/sms/tasks?limit=' + LIMIT]);
  let items = [];
  try {
    const parsed = JSON.parse(raw);
    items = parsed.items || parsed.tasks || [];
  } catch {
    console.error('任务列表解析失败');
    process.exit(2);
  }

  const report = evaluateCardFreshness(items, { windowMin: WINDOW_MIN, fastS: FAST_S });
  fs.writeFileSync('/tmp/card_freshness.json', JSON.stringify(report, null, 2));

  console.log('窗口 ' + WINDOW_MIN + ' 分钟 | 快卡阈值 ' + FAST_S + ' 秒 | 任务样本 ' + items.length);
  console.log('档位\t设备\t窗口内任务\t窗口内快达\t窗口内失败\t中位秒');
  for (const r of report.rows.slice(0, 15)) console.log(r.tier + '\t' + r.dev + '\t' + r.attempts + '\t' + r.fast + '\t' + r.failed + '\t' + (r.median ?? '-'));
  console.log('\nA 档（窗口内确认可快达）: ' + report.tierA.length + ' 张' + (report.tierA.length ? ' → ' + report.tierA.slice(0, 8).join(', ') : ''));
  if (!report.tierA.length) console.log('⚠ 整池在窗口内都没有快达记录 —— 该时段整体不行，应停手换时段而不是硬发');
}
