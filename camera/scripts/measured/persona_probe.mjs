#!/usr/bin/env node
/**
 * Persona 流程探针：用真实浏览器打开一个 hosted-flow 链接，记录 SDK 到底向页面要什么。
 *
 * 目的（对应 KYC 路线里唯一还没标定的黑箱）：
 *   1. 通道：桌面浏览器能否继续，还是被强制跳手机
 *   2. 采集：SDK 传给 getUserMedia 的 constraints、拿到的 track settings（分辨率/帧率/deviceId）
 *   3. 设备面：enumerateDevices 的完整列表、applyConstraints 的调用
 *   4. 挑战：页面文案/按钮序列（配合截图）
 *   5. 网络：所有发往 persona 域的请求体（设备指纹、事件）
 *
 * 用法：
 *   node camera/scripts/measured/persona_probe.mjs \
 *     --url "https://withpersona.com/verify?inquiry-id=inq_xxx" \
 *     --out .tmp/persona-probe/run-01 --seconds 180
 *
 * 说明：不修改任何生产代码；不注入任何伪造；只做观测。
 */
import { chromium, firefox } from 'playwright-core';
import fs from 'node:fs';
import path from 'node:path';

const arg = (name, dflt) => {
  const i = process.argv.indexOf(`--${name}`);
  return i > 0 ? process.argv[i + 1] : dflt;
};

const url = arg('url');
const outDir = path.resolve(arg('out', '.tmp/persona-probe/run'));
const seconds = Number(arg('seconds', '180'));
const browserName = arg('browser', 'chrome');
const headless = arg('headless', '0') === '1';
const cdp = arg('cdp', '');
const bodyCap = Number(arg('body-cap', '262144'));
const videoDir = arg('video-dir', '');

if (!url) {
  console.error('missing --url');
  process.exit(2);
}
fs.mkdirSync(path.join(outDir, 'shots'), { recursive: true });

const INIT_HOOK = `
(() => {
  const state = { gum: [], tracks: [], devices: [], constraints: [], errors: [] };
  window.__PERSONA_PROBE__ = state;
  const md = navigator.mediaDevices;
  if (md) {
    const origGUM = md.getUserMedia?.bind(md);
    if (origGUM) {
      md.getUserMedia = async function (c) {
        state.gum.push({ t: Date.now(), constraints: JSON.parse(JSON.stringify(c || {})) });
        try {
          const s = await origGUM(c);
          const tracks = s.getVideoTracks().concat(s.getAudioTracks()).map((t) => {
            let caps = null;
            try { caps = t.getCapabilities ? t.getCapabilities() : null; } catch (e) { caps = String(e); }
            return { kind: t.kind, label: t.label, readyState: t.readyState,
                     settings: t.getSettings ? t.getSettings() : null, capabilities: caps };
          });
          state.tracks.push({ t: Date.now(), tracks });
          return s;
        } catch (e) {
          state.errors.push({ t: Date.now(), where: 'getUserMedia', msg: String(e) });
          throw e;
        }
      };
    }
    const origEnum = md.enumerateDevices?.bind(md);
    if (origEnum) {
      md.enumerateDevices = async function () {
        const d = await origEnum();
        state.devices.push({ t: Date.now(), devices: d.map((x) => ({ kind: x.kind, label: x.label, deviceId: x.deviceId, groupId: x.groupId })) });
        return d;
      };
    }
    const origApply = MediaStreamTrack.prototype.applyConstraints;
    if (origApply) {
      MediaStreamTrack.prototype.applyConstraints = function (c) {
        state.constraints.push({ t: Date.now(), constraints: JSON.parse(JSON.stringify(c || {})) });
        return origApply.call(this, c);
      };
    }
  }
  window.addEventListener('error', (e) => state.errors.push({ t: Date.now(), where: 'window', msg: String(e.message) }));
})();
`;

const REASON_RE = /"(reason|reasons|status|checks|breakdown|decision|declined|failed|failure_reason|verification_status)"/i;
const PII_KEYS = /(selfie|image|face|video|document|front|back|base64|blob|photo)/i;
const redact = (obj, depth = 0) => {
  if (depth > 6 || obj == null) return obj;
  if (Array.isArray(obj)) return obj.slice(0, 20).map((v) => redact(v, depth + 1));
  if (typeof obj === 'object') {
    const o = {};
    for (const [k, v] of Object.entries(obj)) {
      o[k] = PII_KEYS.test(k) && typeof v === 'string' && v.length > 80 ? `<redacted ${v.length}B>` : redact(v, depth + 1);
    }
    return o;
  }
  if (typeof obj === 'string' && obj.length > 2000) return `<${obj.length}B>`;
  return obj;
};

const main = async () => {
  const launcher = browserName === 'firefox' ? firefox : chromium;

  // --cdp ws://127.0.0.1:9222/... 接管一个已经在跑的浏览器（手机/桌面皆可）
  if (cdp) {
    const browser0 = await chromium.connectOverCDP(cdp);
    const contexts = browser0.contexts();
    const context0 = contexts[0] || (await browser0.newContext());
    return await instrument(context0, browser0, true);
  }
  const opts = {
    headless,
    args: ['--enable-logging=stderr', '--v=0'],
    ...(browserName === 'chrome' ? { channel: 'chrome' } : {}),
  };
  if (videoDir) opts.args.push(`--use-file-for-fake-video-capture=${path.resolve(videoDir)}`);

  const browser = await launcher.launch(opts);
  const context = await browser.newContext({
    permissions: ['camera', 'microphone'],
    viewport: { width: 1280, height: 900 },
    locale: 'en-US',
  });
  await context.addInitScript(INIT_HOOK);
  return await instrument(context, browser, false);
};

async function instrument(context, browser, reuse) {
  const page = reuse ? context.pages()[0] || (await context.newPage()) : await context.newPage();
  const reqLog = fs.createWriteStream(path.join(outDir, 'requests.ndjson'));
  const conLog = fs.createWriteStream(path.join(outDir, 'console.log'));

  page.on('request', (r) => {
    const rec = { t: Date.now(), type: 'request', method: r.method(), url: r.url(), resourceType: r.resourceType() };
    const pd = r.postData();
    if (pd) {
      try { rec.body = redact(JSON.parse(pd)); } catch { rec.body = `<${pd.length}B non-json>`; }
    }
    reqLog.write(JSON.stringify(rec) + '\n');
  });
  const bodies = [];
  page.on('response', async (r) => {
    const u = r.url();
    const isPersona = /withpersona\.com/.test(u);
    reqLog.write(JSON.stringify({ t: Date.now(), type: 'response', status: r.status(), url: u }) + '\n');
    if (!isPersona) return;
    const ct = (r.headers()['content-type'] || '').toLowerCase();
    if (!/json|text/.test(ct)) return;
    try {
      const txt = await r.text();
      if (!txt || txt.length > bodyCap) return;
      let parsed = null;
      try { parsed = JSON.parse(txt); } catch { parsed = null; }
      const rec = { t: Date.now(), url: u, status: r.status(),
                    json: parsed ? redact(parsed) : txt.slice(0, 1500) };
      bodies.push(rec);
      const hits = REASON_RE.exec(txt);
      if (hits) reasonHits.push({ url: u, sample: txt.slice(Math.max(0, hits.index - 300), hits.index + 700) });
    } catch {}
  });
  page.on('console', (m) => conLog.write(`[${m.type()}] ${m.text()}\n`));
  page.on('pageerror', (e) => conLog.write(`[pageerror] ${e.message}\n`));

  const reasonHits = [];
  const shots = [];
  let i = 0;
  const snap = async () => {
    const f = path.join(outDir, 'shots', `shot-${String(i++).padStart(3, '0')}.png`);
    try { await page.screenshot({ path: f, fullPage: false }); shots.push(f); } catch {}
  };

  await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 60000 }).catch((e) => conLog.write(`[goto] ${e}\n`));

  const timer = setInterval(snap, 5000);
  await page.waitForTimeout(seconds * 1000);
  clearInterval(timer);
  await snap();

  const state = await page.evaluate(() => window.__PERSONA_PROBE__ || null).catch(() => null);
  const frames = await page.evaluate(() => ({
    url: location.href,
    title: document.title,
    text: (document.body?.innerText || '').slice(0, 4000),
  })).catch(() => null);

  fs.writeFileSync(path.join(outDir, 'probe-state.json'), JSON.stringify({ url, state, frames, shots }, null, 2));
  fs.writeFileSync(path.join(outDir, 'persona-bodies.json'), JSON.stringify(bodies, null, 2));
  fs.writeFileSync(path.join(outDir, 'reason-hits.json'), JSON.stringify(reasonHits.slice(0, 60), null, 2));
  reqLog.end();
  conLog.end();
  if (!reuse) await browser.close();  // CDP 接管的浏览器不关
  console.log(`probe done -> ${outDir}`);
  console.log(`gum calls=${state?.gum?.length ?? 0} tracks=${state?.tracks?.length ?? 0} devices=${state?.devices?.length ?? 0}`);
  console.log(`persona bodies=${bodies.length} reason-hits=${reasonHits.length}`);
}

main().catch((e) => { console.error(e); process.exit(1); });
