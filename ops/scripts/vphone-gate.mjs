#!/usr/bin/env node
// vphone-gate.mjs --- drive the vphone (iOS VM) as a device: open a URL, tap, capture.
//
// Verified 2026-12-11:
//   POST /v1/apps/launch {"bundle_id":"com.apple.mobilesafari","url":"https://example.com"}
//        -> Safari actually opens that URL (screenshot verified). This removes the need to type.
//   POST /v1/input/touch {"phase":"down|move|up", ...} -> real touch events on the guest.
//   GET  /v1/device/screen -> {width:393,height:852,scale:3}
//   Auth: Authorization: Bearer <VPHONE_API_TOKEN from the vphone process env>.
import { execFileSync, spawnSync } from 'node:child_process';

export const API = process.env.VPHONE_API || 'http://127.0.0.1:8765';
export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function syncSleep(ms) {
  const waitMs = Number.isFinite(Number(ms)) && Number(ms) > 0 ? Math.round(Number(ms)) : 0;
  if (waitMs <= 0) return;
  try {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, waitMs);
  } catch {
    spawnSync('sleep', [String((waitMs / 1000).toFixed(3))]);
  }
}

export function resolveNormalizedVisionTap(hit) {
  if (!hit || typeof hit !== 'object' || !hit.found) return null;
  const { x, y } = hit;
  if (typeof x !== 'number' || typeof y !== 'number' || !Number.isFinite(x) || !Number.isFinite(y)) {
    throw new RangeError(`vphone: vision tap coordinates must be finite numbers in [0, 1], got (${String(x)}, ${String(y)})`);
  }
  if (x < 0 || x > 1 || y < 0 || y > 1) {
    throw new RangeError(`vphone: vision tap coordinates out of normalized [0, 1] range (refusing pixel-clamping to (1,1)): (${x}, ${y})`);
  }
  return {
    devX: Math.round(x * 393),
    devY: Math.round(y * 852),
  };
}

export function token() {
  if (process.env.VPHONE_API_TOKEN) return process.env.VPHONE_API_TOKEN;
  const out = execFileSync('bash', ['-lc', "ps eww -Ao pid,command | grep -E 'vphone-(cli|vm) ' | grep -v grep | head -1"], { encoding: 'utf8' });
  const pid = (out.trim().split(/\s+/)[0] || '').trim();
  if (!pid) throw new Error('找不到 vphone 进程');
  const env = execFileSync('bash', ['-lc', 'ps eww -p ' + pid], { encoding: 'utf8' });
  const m = /VPHONE_API_TOKEN=(\S+)/.exec(env);
  if (!m) throw new Error('进程环境里没有 VPHONE_API_TOKEN');
  return m[1];
}

async function api(method, path, body) {
  const res = await fetch(API + path, {
    method,
    headers: { authorization: 'Bearer ' + token(), 'content-type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null;
  try { json = JSON.parse(text); } catch { /* 非 JSON */ }
  return { status: res.status, json, text };
}

export async function health() { return (await api('GET', '/v1/health')).json; }
export async function screenInfo() { return (await api('GET', '/v1/device/screen')).json; }

/** 用 Safari 打开一个 URL（无需键盘输入） */
export async function openUrl(url, { log = () => {} } = {}) {
  const r = await api('POST', '/v1/apps/launch', { bundle_id: 'com.apple.mobilesafari', url });
  log('vphone: launch ' + url.slice(0, 60) + ' -> ' + (r.json?.result ? JSON.stringify(r.json.result) : r.text.slice(0, 80)));
  return r.json;
}

/** 取 vphone 窗口的屏幕位置与尺寸（宿主机坐标系） */
export function windowGeometry() {
  try {
    const out = execFileSync('osascript', ['-e', 'tell application "System Events" to tell process "vphone-vm" to get {position, size} of window 1'], { encoding: 'utf8' });
    const n = out.split(',').map((s) => Number(s.trim()));
    if (n.length === 4 && n.every((x) => Number.isFinite(x))) return { x: n[0], y: n[1], w: n[2], h: n[3] };
  } catch { /* 回退 */ }
  return { x: 1232, y: 53, w: 399, h: 917 };
}

export function focusWindow() {
  try { execFileSync('osascript', ['-e', 'tell application "System Events" to set frontmost of process "vphone-vm" to true']); } catch { /* ignore */ }
}

/** 截取 vphone 窗口，返回 png 路径 */
export function capture(out = '/tmp/vphone.png', { settleMs = 600, execFn = execFileSync } = {}) {
  focusWindow();
  syncSleep(settleMs);
  const g = windowGeometry();
  execFn('screencapture', ['-x', '-R' + [g.x, g.y, g.w, g.h].join(','), out]);
  return out;
}

/** 设备坐标（393x852）→ 窗口坐标；窗口含标题栏，按实测比例换算 */
export function toWindowPoint(devX, devY) {
  const g = windowGeometry();
  const info = { width: 393, height: 852 };
  const titleH = Math.max(0, g.h - g.w * (info.height / info.width));
  const sx = g.w / info.width;
  const sy = (g.h - titleH) / info.height;
  return { x: Math.round(g.x + devX * sx), y: Math.round(g.y + titleH + devY * sy) };
}

/** 设备坐标点击（走 /v1/input/touch 真实触控） */
export async function tapDevice(devX, devY, { log = () => {} } = {}) {
  // ★ API 的 /v1/input/touch 收的是归一化坐标（0..1），不是设备像素；
  //   传像素或越界值会返回 {code:failed, message:'normalized coordinates ...'}。
  if (typeof devX !== 'number' || typeof devY !== 'number' || !Number.isFinite(devX) || !Number.isFinite(devY)) {
    log('vphone: invalid tap (' + String(devX) + ',' + String(devY) + ')');
    return false;
  }
  const clamp01 = (v) => Math.min(1, Math.max(0, v));
  const nx = +clamp01(devX / 393).toFixed(4);
  const ny = +clamp01(devY / 852).toFixed(4);
  const body = { phase: 'down', x: nx, y: ny };
  const a = await api('POST', '/v1/input/touch', body);
  await sleep(80);
  const b = await api('POST', '/v1/input/touch', { phase: 'up', x: nx, y: ny });
  const ok = a.status === 200 && b.status === 200;
  log('vphone: tap (' + devX + ',' + devY + ') -> ' + (ok ? 'ok' : a.text.slice(0, 60) + ' / ' + b.text.slice(0, 60)));
  return ok;
}

export { api };

/** 用视觉模型读截图 */
async function visionAsk(pngPath, prompt) {
  const { createDeepseekVision } = await import('../../farm/core/adapters/deepseek-vision.mjs');
  const fs = await import('node:fs');
  const vision = createDeepseekVision({});
  const imageBase64 = fs.readFileSync(pngPath).toString('base64');
  return await vision.askJson({ imageBase64, prompt, maxTokens: 2000, effort: 'low' });
}

/** vphone 版出码闸：推 URL -> OCR 找 Send SMS -> 真实触控 -> OCR 读号码与正文 */
export async function openAndReadViaVphone(url, { log = () => {} } = {}) {
  const fs = await import('node:fs');
  await openUrl(url, { log });
  await sleep(6000);
  // 轮询到「Send SMS 按钮真的出现」为止：只看非空白不够（Google 的 logo 会先渲染出来）
  const PROMPT_FIND = [
    'This is an iPhone Safari screenshot. Decide whether a button labelled Send SMS is visible. ',
    'Output JSON only: {"found":true/false,"x":<0..1>,"y":<0..1>} with coordinates of the button centre.',
  ].join('');
  let tapped = false;
  for (let i = 1; i <= 8; i += 1) {
    const shot = capture('/tmp/vphone_gate1.png');
    if (await isMostlyBlank(shot)) { log('vphone: 第 ' + i + ' 次仍空白'); await sleep(3000); continue; }
    const b = await visionAsk(shot, PROMPT_FIND);
    const hit = (b && b.data) || {};
    log('vphone: 第 ' + i + ' 次检测 -> ' + JSON.stringify(hit).slice(0, 90));
    if (hit.found) {
      const targetPt = resolveNormalizedVisionTap(hit);
      await tapDevice(targetPt.devX, targetPt.devY, { log });
      tapped = true;
      await sleep(7000);
      break;
    }
    await sleep(3000);
  }
  if (!tapped) log('vphone: 8 次都没等到 Send SMS 按钮');
  // 短信编辑器打开后，To: 字段可能滞后解析：分两个时间点各读一次
  const PROMPT_READ = [
    'This is the iOS Messages composer opened by a Google verification link. ',
    'Read the recipient in the To: field (a phone number like +32xxxxxxxxx) and the message body. ',
    'Output JSON only: {"to":"...","number":"...","body":"..."}. Use empty string when not visible.'
  ].join('');
  let data = {};
  for (const [i, waitMs] of [[1, 2000], [2, 5000], [3, 8000]]) {
    await sleep(waitMs);
    const shot = capture('/tmp/vphone_gate2.png');
    const t = await visionAsk(shot, PROMPT_READ);
    data = (t && t.data) || data || {};
    log('vphone: 第 ' + i + ' 次读编辑器 -> ' + JSON.stringify(data).slice(0, 140));
    const guess = String(data.number || data.to || '').replace(/[^+0-9]/g, '');
    if (guess.length >= 8) break;
  }
  const number = String(data.number || data.to || '').replace(/[^+0-9]/g, '');
  const body = String(data.body || '').trim();
  if (!number) { fs.writeFileSync('/tmp/vphone_gate_dump.txt', JSON.stringify({ data }, null, 2)); log('vphone: number not found'); return null; }
  fs.writeFileSync('/tmp/vphone_gate.json', JSON.stringify({ number, body, at: new Date().toISOString() }, null, 2));
  return { number, body };
}

/** 判断截图是否接近纯色（页面还没渲染出来） */
export async function isMostlyBlank(pngPath) {
  const fs = await import('node:fs');
  const { createRequire } = await import('node:module');
  const require2 = createRequire(import.meta.url);
  const { PNG } = require2('../../node_modules/pngjs');
  const png = PNG.sync.read(fs.readFileSync(pngPath));
  const step = Math.max(1, Math.floor(png.width / 40));
  let min = 255, max = 0;
  // 只看内容区：跳过顶部 12%（窗口标题栏 + 状态栏）与底部 10%（Safari 工具栏），
  // 否则空白页也会因为标题栏的颜色被判成「有内容」。
  const y0 = Math.floor(png.height * 0.12);
  const y1 = Math.floor(png.height * 0.90);
  for (let y = y0; y < y1; y += step) {
    for (let x = 0; x < png.width; x += step) {
      const i = (png.width * y + x) << 2;
      const v = (png.data[i] + png.data[i + 1] + png.data[i + 2]) / 3;
      if (v < min) min = v;
      if (v > max) max = v;
    }
  }
  return (max - min) < 40;
}
