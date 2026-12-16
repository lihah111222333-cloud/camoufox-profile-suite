#!/usr/bin/env node
// auto-confirm.mjs —— YouTube 内 Google 设备验证页的静默确认器
//
// 实测依据（2026-12-14 16:23 UTC+8，iPhone 8 / iOS 16.1 / YTVerify pid 540）：
//   投递 QR URL 后验证页是「本进程内的 WKWebView」，容器旁有 GOOWebViewToolbar，
//   没有 SFSafariViewController、没有 ASWebAuthenticationSession。
//   页面路由：devicephoneverification/begin → initiate → modacintro → success
//   modacintro 上就是主 frame 的标准 <button>：Yes, continue / No, don't allow。
//   实测：不点 → 桌面端 60s 不动；注入 JS 点 Yes, continue → 3 秒内桌面端推进，
//   页面自身跳到 success（Return to your other device to continue）。
//
// 本器替代人工点击：只读 URL 判定状态，只在 modacintro 上点确认，不碰其他页面。
//
// 用法：
//   node ops/scripts/auto-confirm.mjs                 # 默认 127.0.0.1:19081
//   YTV_BASE=http://127.0.0.1:19081 POLL_MS=1200 node ops/scripts/auto-confirm.mjs

const BASE = process.env.YTV_BASE || 'http://127.0.0.1:19081';
const POLL_MS = Number(process.env.POLL_MS || 1500);
const MAX_MIN = Number(process.env.MAX_MIN || 20);
const CONFIRM_TEXT = process.env.CONFIRM_TEXT || 'Yes, continue';

const t0 = Date.now();
const log = (...a) => console.log(new Date().toISOString().slice(11, 19), ...a);
const deadline = t0 + MAX_MIN * 60000;

const seen = new Set();
let clicked = 0, lastUrl = '', smsReported = false;

async function get(path) {
    const r = await fetch(BASE + path, { signal: AbortSignal.timeout(6000) });
    return await r.json();
}

function classify(url) {
    if (!url) return 'idle';
    if (url.includes('devicephoneverification/modacintro')) return 'modacintro';
    if (url.includes('devicephoneverification/success')) return 'success';
    if (url.includes('devicephoneverification/')) return 'inprogress';
    return 'other';
}

async function main() {
    log('auto-confirm 启动 base=' + BASE + ' poll=' + POLL_MS + 'ms max=' + MAX_MIN + 'min');
    while (Date.now() < deadline) {
        let url = '';
        try {
            const p = await get('/probe');
            const wvs = (p.probe && p.probe.webviews) || [];
            const live = wvs.filter((w) => w.inWindow).sort((a, b) => (b.alpha || 0) - (a.alpha || 0));
            url = (live[0] && live[0].url) || (wvs[0] && wvs[0].url) || '';
        } catch (e) {
            await new Promise((r) => setTimeout(r, POLL_MS));
            continue;
        }

        const state = classify(url);
        const short = url.split('?')[0];
        if (short !== lastUrl) { log('状态=' + state + ' ' + short); lastUrl = short; }

        if (state === 'success') { log('✅ 设备验证已完成（页面到 success），确认次数=' + clicked); return; }

        if (state === 'modacintro') {
            const key = 'modacintro:' + clicked;
            if (!seen.has(key)) {
                seen.add(key);
                log('命中确认页，注入点击 "' + CONFIRM_TEXT + '"');
                try {
                    await get('/js?text=' + encodeURIComponent(CONFIRM_TEXT));
                    clicked++;
                    await new Promise((r) => setTimeout(r, 1200));
                    const r2 = await get('/js/last');
                    log('点击返回 ' + JSON.stringify(r2.result || {}).slice(0, 200));
                } catch (e) {
                    log('点击异常 ' + String(e && e.message || e));
                }
                continue;
            }
        }

        // 短信分支：页面要求发短信时，把目标号码+正文交给后端（不并发、不自行发）
        if (state === 'inprogress' && !smsReported) {
            try {
                const s = await get('/sms/target');
                if (s && s.number) {
                    smsReported = true;
                    log('⚠️ 落到短信分支 number=' + s.number + ' bodyLen=' + (s.body || '').length);
                    log('SMS_TARGET ' + JSON.stringify(s));
                }
            } catch (e) { /* ignore */ }
        }

        await new Promise((r) => setTimeout(r, POLL_MS));
    }
    log('超时退出：未到 success（clicked=' + clicked + '）');
}

main().catch((e) => { log('异常 ' + String(e && e.stack || e)); process.exit(1); });
