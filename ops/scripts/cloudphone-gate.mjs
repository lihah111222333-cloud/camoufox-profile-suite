#!/usr/bin/env node
// cloudphone-gate.mjs --- use the cloud phone to open a one-time verification URL and read {number, body}
// Pitfalls fixed (2026-12-11):
//  1) execute-script taskResult is only a few hundred chars: cat of a 10KB XML comes back EMPTY.
//     Must grep on the device side and return only matched lines.
//  2) Chrome first-run dialog blocks rendering. Do NOT am force-stop (it re-appears); reuse the instance.
//  3) Page body renders 10-20s after the address bar: poll dumps until body keywords appear.
//  4) Quoting hell when building grep inside JS: write the tap helper to the device and run it.
import fs from 'node:fs';
import { createCloudphone } from '../../farm/core/cloudphone.mjs';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const b64 = (s) => Buffer.from(s, 'utf8').toString('base64');
const NL = String.fromCharCode(10);
const BODY_HINT = /(Send SMS|Verify your phone|phone number|verification code)/i;

function parseTarget(texts) {
  const joined = texts.join(NL);
  const num = /\+\d[\d\s()\-]{7,}\d/.exec(joined);
  if (!num) return null;
  const bodyM = /(Send this message[^\n]*(?:\([A-Za-z0-9_-]{6,}\))?)/i.exec(joined);
  const codeM = /\(([A-Za-z0-9_-]{6,})\)/.exec(joined);
  return {
    number: num[0].replace(/[\s()\-]/g, ''),
    body: bodyM ? bodyM[1].trim() : (codeM ? 'Send this message without editing. (' + codeM[1] + ')' : ''),
  };
}

export async function openAndReadTarget(url, { log = () => {} } = {}) {
  const cp = createCloudphone();
  const { padId } = await cp.listDevices();
  if (!padId) { log('cloudphone: no padId'); return null; }

  const dump = async (file) => {
    const cmd = 'uiautomator dump /sdcard/' + file + ' >/dev/null 2>&1; grep -oE ' +
      "'(text|content-desc)=\"[^\"]+\"'" + ' /sdcard/' + file + ' | head -40';
    const r = await cp.runScript(padId, cmd, { waitMs: 40000 });
    return [...r.result.matchAll(/(?:text|content-desc)="([^"]+)"/g)].map((m) => m[1]);
  };

  const tapLabel = async (label, tag, reuseFile) => {
    const helper = ['#!/system/bin/sh',
      (reuseFile ? 'true' : 'uiautomator dump /sdcard/' + tag + '.xml >/dev/null 2>&1'),
      'grep -o "<node[^>]*>" /sdcard/' + tag + '.xml | grep -F "' + label + '" | head -1'].join(NL);
    await cp.runScript(padId, 'echo ' + b64(helper) + ' | base64 -d > /data/local/tmp/tap.sh; chmod 755 /data/local/tmp/tap.sh', { waitMs: 20000 });
    const rr = await cp.runScript(padId, 'sh /data/local/tmp/tap.sh', { waitMs: 40000 });
    let b = /bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/.exec(rr.result);
    if (!b) { log('cloudphone: no node for ' + label); return false; }
    // WebView 里未滚入视口的元素 bounds 是 [0,0][0,0]，此时点不了 —— 先把它滚出来
    let tries = 0;
    while (+b[3] === 0 && +b[4] === 0 && tries < 5) {
      tries += 1;
      await cp.runScript(padId, 'input swipe ' + Math.round(W/2) + ' ' + Math.round(H*0.75) + ' ' + Math.round(W/2) + ' ' + Math.round(H*0.25) + ' 400', { waitMs: 15000 });
      await sleep(1500);
      const rr2 = await cp.runScript(padId, 'sh /data/local/tmp/tap.sh', { waitMs: 40000 });
      b = /bounds="\[(\d+),(\d+)\]\[(\d+),(\d+)\]"/.exec(rr2.result) || b;
      log('cloudphone: ' + label + ' 仍在视口外，滚动第 ' + tries + ' 次');
    }
    if (+b[3] === 0 && +b[4] === 0) {
      // WebView 里元素在无障碍树中但未布局（bounds 恒为 0,0），坐标点不到。
      // 退回键盘导航：TAB 逐个聚焦，再 ENTER 触发。
      log('cloudphone: ' + label + ' bounds 为 0，改用键盘导航');
      await cp.runScript(padId, 'input keyevent 111', { waitMs: 10000 });   // ESC 退出地址栏焦点
      for (let k = 0; k < 6; k += 1) {
        await cp.runScript(padId, 'input keyevent 61', { waitMs: 8000 });   // TAB
        await sleep(600);
      }
      await cp.runScript(padId, 'input keyevent 66', { waitMs: 10000 });    // ENTER
      log('cloudphone: 已发送 TAB×6 + ENTER');
      await sleep(6000);
      return true;
    }
    const x = Math.round((+b[1] + +b[3]) / 2);
    const y = Math.round((+b[2] + +b[4]) / 2);
    await cp.runScript(padId, 'input tap ' + x + ' ' + y, { waitMs: 15000 });
    log('cloudphone: tapped ' + label + ' at ' + x + ',' + y);
    return true;
  };

  await cp.runScript(padId, 'am start -a android.intent.action.VIEW -d "about:blank" -p com.android.chrome >/dev/null 2>&1', { waitMs: 30000 });
  await sleep(4000);
  // 屏幕尺寸：swipe 坐标必须按真实分辨率算，否则点到屏幕外（720x1280 实测）
  let W = 720, H = 1280;
  try {
    const sz = await cp.runScript(padId, 'wm size', { waitMs: 20000 });
    const m = /(\d+)x(\d+)/.exec(sz.result);
    if (m) { W = +m[1]; H = +m[2]; }
    log('cloudphone: 屏幕 ' + W + 'x' + H);
  } catch (e) { /* 用默认值 */ }
  const KILL = ['More', 'Got it', 'Continue', 'Accept', 'OK', 'No thanks', 'Skip', 'Next'];
  for (let round = 1; round <= 5; round += 1) {
    const texts0 = await dump('onb' + round + '.xml');
    const hit = texts0.map((t) => t.trim()).find((t) => KILL.includes(t));
    if (!hit) break;
    if (!(await tapLabel(hit, 'onbtap' + round))) break;
    await sleep(2500);
  }

  await cp.runScript(padId, [
    'echo ' + b64(url) + ' | base64 -d > /data/local/tmp/gate_url.txt',
    'am start -a android.intent.action.VIEW -d "$(cat /data/local/tmp/gate_url.txt)" -p com.android.chrome >/dev/null 2>&1',
  ].join('; '), { waitMs: 45000 });
  log('cloudphone: opened verification URL');

  let texts = [];
  let hitFile = '';
  for (let i = 1; i <= 12; i += 1) {
    await sleep(4000);
    const file = 'g' + i + '.xml';
    texts = await dump(file);
    if (texts.some((t) => /Send SMS/i.test(t))) hitFile = file;
    const real = texts.filter((t) => t.length > 2);
    const hasBody = real.some((t) => BODY_HINT.test(t));
    const hasButton = real.some((t) => /Send SMS/i.test(t));
    log('cloudphone: dump#' + i + ' ' + real.length + (hasButton ? ' with-button' : (hasBody ? ' with-body' : ' url-bar-only')));
    if (hasButton) { hitFile = file; break; }
    if (hasBody) hitFile = file;
  }

  if (texts.some((t) => /Send SMS/i.test(t))) {
    // 用命中的那份 XML 直接取 bounds：重新 dump 时按钮可能已消失
    await tapLabel('Send SMS', 'tapsms', hitFile || 'tapsms.xml');
    await sleep(8000);
    texts = await dump('after.xml');
  }

  let target = parseTarget(texts);
  if (!target) {
    await cp.runScript(padId, 'am start -a android.intent.action.MAIN -c android.intent.category.APP_MESSAGING', { waitMs: 20000 });
    await sleep(4000);
    texts = await dump('msg.xml');
    target = parseTarget(texts);
  }

  if (target) {
    fs.writeFileSync('/tmp/cloudphone_gate.json', JSON.stringify({ ...target, at: new Date().toISOString() }, null, 2));
    log('cloudphone: number=' + target.number + ' body=' + target.body.slice(0, 60));
    return target;
  }
  fs.writeFileSync('/tmp/cloudphone_gate_dump.txt', texts.join(NL));
  log('cloudphone: target not found, dump saved to /tmp/cloudphone_gate_dump.txt');
  return null;
}
