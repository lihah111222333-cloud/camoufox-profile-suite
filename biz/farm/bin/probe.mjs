#!/usr/bin/env node
/**
 * farm/bin/probe.mjs —— 逐站探测注册页真实落地 URL、可见表单控件与风控/CF 状态
 *
 * 用法：
 *   node farm/bin/probe.mjs --targets mexc,gate,kucoin,weex --out /tmp/farm-probe.json
 *   node farm/bin/probe.mjs --all --proxy socks5h://... --proxy-file proxies.txt
 *
 * 输出每站的：
 *   - configuredUrl / finalUrl / httpStatus / title
 *   - challenge (cloudflare / captcha / none)
 *   - inputs (tag, type, id, name, placeholder, autocomplete, ariaLabel, dataTestId, visible)
 *   - radios / checkboxes / buttons
 *   - 当前 registry 选择器命中情况（emailInput / passwordInput / submitButton）
 */

import fs from 'node:fs';
import { chromium } from 'playwright-core';
import { listTargets, resolveTarget, SELECTORS } from '../core/registry.js';
import { ProxyPool, isProxyTransportError, redactProxyUrl } from '../core/proxy-pool.js';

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

function findChromeExecutable(explicit) {
    if (explicit && fs.existsSync(explicit)) return explicit;
    const candidates = [
        '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
        '/Applications/Chromium.app/Contents/MacOS/Chromium',
        '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
        '/usr/bin/google-chrome',
        '/usr/bin/chromium',
        '/usr/bin/chromium-browser'
    ];
    for (const c of candidates) {
        if (fs.existsSync(c)) return c;
    }
    return undefined;
}

function toPlaywrightProxy(entry) {
    if (!entry) return undefined;
    const scheme = entry.type === 'socks5h' ? 'socks5' : (entry.type || 'http');
    const host = entry.ip.includes(':') && !entry.ip.startsWith('[') ? `[${entry.ip}]` : entry.ip;
    const out = { server: `${scheme}://${host}:${entry.port}` };
    if (entry.username) out.username = entry.username;
    if (entry.password) out.password = entry.password;
    return out;
}

async function inspectPage(page, target) {
    const dom = await page.evaluate(() => {
        const isVis = (el) => {
            const st = window.getComputedStyle(el);
            if (!st || st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return false;
            const r = el.getBoundingClientRect();
            return r.width > 0 && r.height > 0;
        };
        const clean = (s) => String(s || '').replace(/\s+/g, ' ').trim().slice(0, 120);
        const inputs = [...document.querySelectorAll('input, textarea')].map((el) => ({
            tag: el.tagName.toLowerCase(),
            type: el.getAttribute('type') || 'text',
            id: el.id || '',
            name: el.getAttribute('name') || '',
            placeholder: clean(el.getAttribute('placeholder')),
            autocomplete: el.getAttribute('autocomplete') || '',
            ariaLabel: clean(el.getAttribute('aria-label')),
            testId: el.getAttribute('data-testid') || el.getAttribute('data-test') || '',
            role: el.getAttribute('role') || '',
            visible: isVis(el)
        }));
        const buttons = [...document.querySelectorAll('button, [role="button"], input[type="submit"], a')]
            .filter((el) => isVis(el))
            .map((el) => ({
                tag: el.tagName.toLowerCase(),
                type: el.getAttribute('type') || '',
                text: clean(el.innerText || el.textContent || el.getAttribute('value')),
                id: el.id || '',
                testId: el.getAttribute('data-testid') || '',
                href: el.tagName === 'A' ? (el.getAttribute('href') || '').slice(0, 120) : ''
            }))
            .filter((b) => b.text || b.testId)
            .slice(0, 40);
        const iframes = [...document.querySelectorAll('iframe')].map((f) => (f.getAttribute('src') || '').slice(0, 160));
        const bodyText = clean((document.body?.innerText || '').slice(0, 500));
        const title = document.title || '';
        const cfChallenge = Boolean(
            document.querySelector('#challenge-running, #challenge-stage, .cf-turnstile, iframe[src*="challenges.cloudflare.com"]') ||
            /just a moment|attention required|verify you are human|checking your browser/i.test(`${title} ${bodyText}`)
        );
        return { title, bodyText, cfChallenge, iframes, inputs, buttons };
    });

    // 检查当前 registry 配置的几个核心 key 是否命中可见元素
    const checkKey = async (key) => {
        const custom = (target.selectors || {})[key];
        const cands = custom ? (Array.isArray(custom) ? custom : [custom]) : (SELECTORS[key] || []);
        for (const sel of cands) {
            try {
                const loc = page.locator(sel).first();
                if (await loc.isVisible({ timeout: 300 })) return sel;
            } catch { /* ignore */ }
        }
        return null;
    };

    const hits = {
        emailInput: await checkKey('emailInput'),
        passwordInput: await checkKey('passwordInput'),
        submitButton: await checkKey('submitButton')
    };

    return {
        ...dom,
        visibleInputs: dom.inputs.filter((i) => i.visible),
        hits
    };
}

async function probeTarget(target, { chromePath, proxyPool, timeoutMs, waitMs }) {
    const tried = new Set();
    const maxAttempts = proxyPool ? Math.min(3, Math.max(1, proxyPool.size())) : 1;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
        let lease = null;
        let browser = null;
        if (proxyPool) {
            lease = await proxyPool.acquire({ excludeIds: tried, verify: true });
            if (!lease) {
                return { id: target.id, configuredUrl: target.signupUrl, ok: false, error: 'NO_HEALTHY_PROXY' };
            }
            tried.add(lease.id);
        }

        try {
            browser = await chromium.launch({
                executablePath: chromePath,
                headless: true,
                proxy: lease ? toPlaywrightProxy(lease.entry) : undefined,
                args: ['--disable-blink-features=AutomationControlled', '--no-sandbox']
            });
            const context = await browser.newContext({
                viewport: { width: 1366, height: 860 },
                locale: 'en-US',
                userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36'
            });
            const page = await context.newPage();
            const resp = await page.goto(target.signupUrl, { waitUntil: 'domcontentloaded', timeout: timeoutMs });
            await page.waitForTimeout(waitMs);
            const info = await inspectPage(page, target);
            if (proxyPool && lease) proxyPool.reportSuccess(lease);
            return {
                id: target.id,
                configuredUrl: target.signupUrl,
                finalUrl: page.url(),
                httpStatus: resp ? resp.status() : 0,
                ok: true,
                proxy: lease ? redactProxyUrl(lease.url) : 'direct',
                ...info
            };
        } catch (err) {
            const transport = Boolean(lease && isProxyTransportError(err));
            if (proxyPool && lease) {
                if (transport) proxyPool.reportFailure(lease, err?.message, { immediate: true });
                else proxyPool.release(lease);
            }
            if (transport && attempt < maxAttempts) continue;
            return {
                id: target.id,
                configuredUrl: target.signupUrl,
                ok: false,
                transportError: transport,
                error: String(err?.message || err).split('\n')[0].slice(0, 200)
            };
        } finally {
            if (browser) await browser.close().catch(() => {});
        }
    }
    return { id: target.id, configuredUrl: target.signupUrl, ok: false, error: 'EXHAUSTED' };
}

const args = parseArgs(process.argv.slice(2));
const targets = args.all
    ? listTargets()
    : (args.targets ? String(args.targets).split(',').map((s) => resolveTarget(s.trim())) : listTargets().slice(0, 8));

const proxyRaw = [];
if (args.proxy) proxyRaw.push(...String(args.proxy).split(',').map((s) => s.trim()).filter(Boolean));
if (args['proxy-file']) {
    for (const line of fs.readFileSync(args['proxy-file'], 'utf8').split(/\r?\n/)) {
        const t = line.trim();
        if (t && !t.startsWith('#')) proxyRaw.push(t);
    }
}
const proxyPool = proxyRaw.length
    ? new ProxyPool({ proxies: proxyRaw, log: (m) => console.error(m) })
    : null;
if (proxyPool) await proxyPool.checkAll();

const chromePath = findChromeExecutable(args.chrome);
const timeoutMs = Number(args.timeout || 25_000);
const waitMs = Number(args.wait || 3500);
const concurrency = Math.max(1, Number(args.concurrency || 3));

const queue = [...targets];
const results = [];
const worker = async () => {
    while (queue.length > 0) {
        const t = queue.shift();
        if (!t) return;
        const r = await probeTarget(t, { chromePath, proxyPool, timeoutMs, waitMs });
        results.push(r);
        const visSummary = (r.visibleInputs || []).map((i) => `${i.type}:${i.id || i.name || i.placeholder || i.testId || '?'}`).join(', ');
        console.error(
            `[probe] ${t.id.padEnd(13)} status=${String(r.httpStatus ?? 'ERR').padEnd(4)} cf=${r.cfChallenge ? 'Y' : 'N'} ` +
            `visInputs=${(r.visibleInputs || []).length} (${visSummary.slice(0, 90)}) url=${r.finalUrl || r.error}`
        );
    }
};

await Promise.all(Array.from({ length: Math.min(concurrency, targets.length || 1) }, worker));
results.sort((a, b) => targets.findIndex((t) => t.id === a.id) - targets.findIndex((t) => t.id === b.id));

if (args.out) {
    fs.writeFileSync(args.out, JSON.stringify({ probedAt: new Date().toISOString(), count: results.length, results }, null, 2));
    console.error(`[probe] 已写入 ${args.out}`);
} else {
    console.log(JSON.stringify(results, null, 2));
}
