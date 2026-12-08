#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// dump-page.mjs —— 通用页面结构探针（补采选择器用）
//
// 为什么要它：补采 20 个目标时每次都要临时写脚本（开 profile → 等渲染 → evaluate → dump），
// 重复且容易漏掉 aria-hidden / 可见性过滤，得出的选择器结论不可靠。统一成一个工具，
// 输出的字段直接对应 registry 里要填的 selector key。
//
// 用法：
//   node scripts/dump-page.mjs --url https://example.com/signup
//   node scripts/dump-page.mjs --target notion            # 用 registry 里的 signupUrl
//   node scripts/dump-page.mjs --target canva --click 'button:has-text("Continue with email")'
//   --proxy socks5h://...   （不传则直连，并打印告警）
//   --wait 6000             额外等待毫秒
//   --json                  输出原始 JSON

import { createAndStartProfile } from '../../fingerprint/src/camoufox/profile.js';
import { TARGETS } from '../../farm/core/registry.js';

function arg(name, dflt = null) {
    const i = process.argv.indexOf('--' + name);
    return i >= 0 && process.argv[i + 1] ? process.argv[i + 1] : dflt;
}
const has = (name) => process.argv.includes('--' + name);

const targetId = arg('target');
const target = targetId ? TARGETS[String(targetId).toLowerCase()] : null;
const url = arg('url') || target?.signupUrl;
if (!url) { console.error('用法: --url <url> 或 --target <id>'); process.exit(2); }

const rawProxy = arg('proxy') || process.env.FARM_PROXY || '';
const proxy = rawProxy ? String(rawProxy).replace(/^socks5h:\/\//i, 'socks5://') : null;
if (!proxy) console.log('⚠️ 未提供 --proxy：走本机出口，地域相关结论不可用');
const country = arg('countries', 'VN').split(',')[0];
const clickSel = arg('click');
const extraWait = Number(arg('wait', '3000'));

const snapshot = (page, tag) => page.evaluate((t) => {
    const vis = (el) => {
        const r = el.getBoundingClientRect();
        if (!(r.width > 2 && r.height > 2)) return false;
        if (el.getAttribute('aria-hidden') === 'true') return false;
        if (el.getAttribute('tabindex') === '-1') return false;
        return true;
    };
    const at = (el) => ({
        tag: el.tagName,
        type: el.getAttribute('type') || null,
        name: el.getAttribute('name') || null,
        id: el.id || null,
        ac: el.getAttribute('autocomplete') || null,
        ph: el.getAttribute('placeholder') || null,
        aria: el.getAttribute('aria-label') || null,
        tid: el.getAttribute('data-testid') || null,
        text: (el.innerText || el.value || '').trim().replace(/\s+/g, ' ').slice(0, 28) || null,
    });
    const inputs = [...document.querySelectorAll('input,textarea')].filter(vis).map(at);
    const buttons = [...document.querySelectorAll('button,[role="button"],input[type="submit"],a')]
        .filter(vis).map(at).filter((x) => x.text || x.tid || x.aria).slice(0, 14);
    const selects = [...document.querySelectorAll('select')].filter(vis)
        .map((el) => ({ name: el.name, id: el.id, options: el.options.length }));
    const iframes = [...document.querySelectorAll('iframe')].map((f) => String(f.src || '').slice(0, 80)).filter(Boolean);
    const errs = [...document.querySelectorAll('[role="alert"],[aria-invalid="true"],[class*="error" i]')]
        .map((n) => (n.innerText || '').trim()).filter(Boolean).slice(0, 4);
    return { tag: t, url: location.href, title: document.title, inputs, buttons, selects, iframes, errs,
        body: (document.body.innerText || '').replace(/\s+/g, ' ').slice(0, 260) };
}, tag);

let mgr = null;
try {
    mgr = await createAndStartProfile('dump-' + Date.now(), proxy, {
        os: 'windows', geoip: false, locale: 'en-US', timezoneId: 'America/New_York', humanize: false,
        firefox_user_prefs: { 'network.proxy.socks_remote_dns': true },
    });
    const page = await mgr.getPage();
    await page.context().setExtraHTTPHeaders({ 'Accept-Language': 'en-US,en;q=0.9' });
    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 60000 });
    await page.waitForLoadState('networkidle', { timeout: 20000 }).catch(() => {});
    await page.waitForTimeout(extraWait);

    const out = [await snapshot(page, 'initial')];

    if (clickSel) {
        const el = page.locator(clickSel).first();
        if ((await el.count()) === 0) {
            console.error('点击目标不存在: ' + clickSel);
        } else {
            await el.click({ timeout: 12000 }).catch((e) => console.error('点击失败: ' + String(e.message).slice(0, 80)));
            await page.waitForTimeout(4000);
            await page.waitForLoadState('networkidle', { timeout: 15000 }).catch(() => {});
            out.push(await snapshot(page, 'after-click'));
        }
    }

    if (has('json')) console.log(JSON.stringify(out, null, 2));
    else {
        for (const s of out) {
            console.log('\n=== ' + s.tag + ' ===');
            console.log('url  :', s.url);
            console.log('title:', s.title);
            console.log('inputs  :', JSON.stringify(s.inputs));
            console.log('selects :', JSON.stringify(s.selects));
            console.log('buttons :', JSON.stringify(s.buttons));
            if (s.iframes.length) console.log('iframes :', JSON.stringify(s.iframes));
            if (s.errs.length) console.log('errors  :', JSON.stringify(s.errs));
            console.log('body  :', s.body.slice(0, 200));
        }
    }
} catch (e) {
    console.error('ERROR:', String(e?.message || e).slice(0, 200));
    process.exitCode = 1;
} finally {
    try { await mgr?.stop?.(); } catch { /* ignore */ }
}
