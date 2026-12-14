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
import { randomBytes } from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const MAX_VALID_DATE_MS = 8.64e15;
const MAX_FUTURE_CLOCK_SKEW_MS = 60 * 1000;

function toSafeNum(val) {
  if (val === null || val === undefined || typeof val === 'boolean' || typeof val === 'symbol') {
    return Number.NaN;
  }
  if (typeof val === 'string' && val.trim() === '') {
    return Number.NaN;
  }
  try {
    return Number(val);
  } catch {
    return Number.NaN;
  }
}

function toSafeStr(val) {
  if (val === null || val === undefined || typeof val === 'symbol') return '';
  try {
    return String(val);
  } catch {
    return '';
  }
}

export function parsePositiveCliNum(argv, flag, dflt) {
  const arr = Array.isArray(argv) ? argv : [];
  const i = arr.indexOf(flag);
  if (i < 0) return dflt;
  const raw = arr[i + 1];
  const rawStr = toSafeStr(raw).trim();
  if (!rawStr || rawStr.startsWith('--')) {
    return dflt;
  }
  const n = toSafeNum(raw);
  return Number.isFinite(n) && n > 0 ? n : dflt;
}

export function atomicWriteJsonReportSync(targetPath, data, mode = 0o600) {
  const dir = path.dirname(targetPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(
    dir,
    `.${path.basename(targetPath)}.tmp-${process.pid}-${Date.now()}-${randomBytes(4).toString('hex')}`
  );
  try {
    fs.writeFileSync(tmpPath, JSON.stringify(data, null, 2), { mode });
    try { fs.chmodSync(tmpPath, mode); } catch { /* ignore */ }
    fs.renameSync(tmpPath, targetPath);
  } catch (err) {
    try { fs.rmSync(tmpPath, { force: true }); } catch { /* ignore */ }
    throw err;
  }
}

export function evaluateCardFreshness(items, opts = {}) {
  const { nowMs = Date.now(), windowMin = 30, fastS = 90 } =
    opts && typeof opts === 'object' ? opts : {};
  const list = Array.isArray(items) ? items : [];
  const parsedNow = toSafeNum(nowMs);
  const safeNowMs =
    Number.isFinite(parsedNow) && parsedNow > 0 && parsedNow <= MAX_VALID_DATE_MS
      ? Math.trunc(parsedNow)
      : Date.now();
  const parsedWin = toSafeNum(windowMin);
  const safeWindowMin = Number.isFinite(parsedWin) && parsedWin > 0 ? parsedWin : 30;
  const parsedFast = toSafeNum(fastS);
  const safeFastS = Number.isFinite(parsedFast) && parsedFast > 0 ? parsedFast : 90;
  const since = safeNowMs - safeWindowMin * 60 * 1000;
  const maxCreatedMs = safeNowMs + MAX_FUTURE_CLOCK_SKEW_MS;
  const stat = new Map();
  const allTime = new Map();

  for (const t of list) {
    if (!t || typeof t !== 'object') continue;
    const dev = toSafeStr(t.device_number || t.sys_device_uid).trim();
    if (!dev) continue;
    const createdStr = toSafeStr(t.created_at);
    const executedStr = toSafeStr(t.executed_at);
    const createdRaw = createdStr ? Date.parse(createdStr) : 0;
    const executedRaw = executedStr ? Date.parse(executedStr) : 0;
    const created = Number.isFinite(createdRaw) && createdRaw > 0 ? createdRaw : 0;
    const executed = Number.isFinite(executedRaw) && executedRaw > 0 ? executedRaw : 0;
    const hasFutureClockSkew = created > maxCreatedMs;
    const rm = toSafeStr(t.result_message);
    const delivered = t.status === 'delivered' || /sent_sms/.test(rm);
    const failed = t.status === 'failed' || /smc_unreachable|not_transmitted|fail_sms/.test(rm);
    const latency =
      !hasFutureClockSkew && created > 0 && executed >= created
        ? Math.max(0, Math.round((executed - created) / 1000))
        : null;
    const isFast = delivered && latency !== null && latency >= 0 && latency <= safeFastS;

    const a = allTime.get(dev) || { attempts: 0, fast: 0, lat: [] };
    a.attempts += 1;
    if (isFast) { a.fast += 1; a.lat.push(latency); }
    allTime.set(dev, a);

    if (created <= 0 || created < since || hasFutureClockSkew) continue;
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
    windowMin: safeWindowMin,
    fastS: safeFastS,
    generatedAt: new Date(safeNowMs).toISOString(),
    tierA: tierA.map((r) => r.dev),
    rows
  };
}

const isMainModule = Boolean(
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url))
);

if (isMainModule) {
  const EDGE = process.env.PHONE_EDGE_BASE || 'http://127.0.0.1:18083';
  const REPORT_PATH = process.env.CARD_FRESHNESS_OUT || '/tmp/card_freshness.json';
  const argv = process.argv.slice(2);
  const WINDOW_MIN = parsePositiveCliNum(argv, '--window', 30);
  const FAST_S = parsePositiveCliNum(argv, '--fast', 90);
  const LIMIT = Math.floor(parsePositiveCliNum(argv, '--limit', 300));

  const curl = (args) => new Promise((res) => {
    let settled = false;
    const done = (val) => { if (!settled) { settled = true; res(val); } };
    const p = spawn('curl', args);
    let s = '';
    p.stdout.on('data', (d) => { s += d; });
    p.on('close', () => done(s));
    p.on('error', () => done(''));
  });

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
  atomicWriteJsonReportSync(REPORT_PATH, report, 0o600);

  console.log('窗口 ' + WINDOW_MIN + ' 分钟 | 快卡阈值 ' + FAST_S + ' 秒 | 任务样本 ' + items.length);
  console.log('档位\t设备\t窗口内任务\t窗口内快达\t窗口内失败\t中位秒');
  for (const r of report.rows.slice(0, 15)) console.log(r.tier + '\t' + r.dev + '\t' + r.attempts + '\t' + r.fast + '\t' + r.failed + '\t' + (r.median ?? '-'));
  console.log('\nA 档（窗口内确认可快达）: ' + report.tierA.length + ' 张' + (report.tierA.length ? ' → ' + report.tierA.slice(0, 8).join(', ') : ''));
  if (!report.tierA.length) console.log('⚠ 整池在窗口内都没有快达记录 —— 该时段整体不行，应停手换时段而不是硬发');
}
