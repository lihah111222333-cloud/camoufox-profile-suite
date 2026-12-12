// SPDX-License-Identifier: AGPL-3.0-or-later
// Ping0 visitor-session collector.
//
// ping0.cc answers `/ip/<ip>` with a small guide page; the page's own script then
// issues a short-lived visitor session (`token` / `tokentype` cookie) and reloads.
// A browser that simply loads the page like a normal visitor ends up holding that
// session. This module performs exactly that single, serialized page load and
// hands the resulting cookie + rendered HTML back to the curl layer, so batch
// lookups reuse one session instead of opening a browser per IP.
//
// Contract: ops/docs/PING0-GATE-RENDERING.md §2 (do not change the exports).

const SITE = 'https://ping0.cc';
const COOKIE_NAME = 'token';
const COOKIE_TYPE_NAME = 'tokentype';
const DEFAULT_TIMEOUT_MS = 25_000;
const SESSION_TTL_MS = 55_000;          // session lives 60s; keep a 5s safety margin
const POLL_INTERVAL_MS = 250;
const FAILURE_THRESHOLD = 3;
const FAILURE_COOLDOWN_MS = 10 * 60 * 1000;
const IDLE_CLOSE_MS = 5 * 60 * 1000;

function gateEnabled() {
    return String(process.env.PING0_GATE || '').trim().toLowerCase() !== 'off';
}

export const PING0_GATE_ENABLED = gateEnabled();

const stats = { solves: 0, hits: 0, misses: 0, failures: 0, lastReason: null, lastMs: null };

let session = null;                 // { token, tokentype, ua, html, at }
let browserPromise = null;
let browserHandle = null;
let idleTimer = null;
let queueTail = Promise.resolve();
let consecutiveFailures = 0;
let cooldownUntil = 0;

// Test seams: tests inject a fake launcher / clock so no browser is ever spawned.
const testHooks = {
    launch: null,
    now: () => Date.now(),
    ttlMs: SESSION_TTL_MS,
    cooldownMs: FAILURE_COOLDOWN_MS,
    idleCloseMs: IDLE_CLOSE_MS
};
export const __ping0GateTestHooks = testHooks;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function now() {
    return testHooks.now();
}

// Wall clock for timeouts/elapsed time; TTL and cooldown use the injectable clock.
const wallNow = () => Date.now();

function enqueue(task) {
    const run = queueTail.then(task, task);
    queueTail = run.then(() => undefined, () => undefined);
    return run;
}

function normalizeProxy(proxy) {
    if (!proxy || !proxy.host || !proxy.port) return null;
    const kind = String(proxy.kind || 'socks5').toLowerCase();
    const scheme = kind === 'http' || kind === 'https' ? 'http' : 'socks5';
    return {
        server: `${scheme}://${proxy.host}:${proxy.port}`,
        ...(proxy.username ? { username: String(proxy.username) } : {}),
        ...(proxy.password ? { password: String(proxy.password) } : {})
    };
}

async function launchBrowser(proxy) {
    if (testHooks.launch) return testHooks.launch({ proxy });
    const mod = await import('camoufox');
    const launchFn = mod.AsyncCamoufox || mod.Camoufox;
    const camoufoxProxy = normalizeProxy(proxy);
    return launchFn({
        // 'virtual' runs a real window on a virtual display: the guide page's
        // widget behaves like it does for a normal visitor there.
        headless: process.env.PING0_GATE_HEADLESS || 'virtual',
        humanize: true,
        ...(camoufoxProxy ? { proxy: camoufoxProxy } : {}),
        os: process.platform === 'darwin' ? 'macos' : process.platform === 'win32' ? 'windows' : 'linux'
    });
}

async function getBrowser(proxy) {
    if (browserHandle?.isConnected?.() === false) {
        browserHandle = null;
        browserPromise = null;
    }
    if (!browserPromise) {
        browserPromise = launchBrowser(proxy).then((browser) => {
            browserHandle = browser;
            return browser;
        }).catch((err) => {
            browserPromise = null;
            browserHandle = null;
            throw err;
        });
    }
    if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = null;
    }
    return browserPromise;
}

function scheduleIdleClose() {
    if (idleTimer) clearTimeout(idleTimer);
    idleTimer = setTimeout(() => {
        idleTimer = null;
        closeBrowser().catch(() => {});
    }, testHooks.idleCloseMs);
    idleTimer.unref?.();
}

async function closeBrowser() {
    const pending = browserPromise;
    browserPromise = null;
    browserHandle = null;
    if (!pending) return;
    try {
        const browser = await pending;
        await browser?.close?.();
    } catch {
        /* already gone */
    }
}

/**
 * The guide widget only exists after the page lays it out (width>0). A normal
 * visitor then moves the pointer onto it and clicks once; without that the page
 * never issues its session cookie in a headless run.
 */
async function widgetBox(page) {
    try {
        const locator = page.locator?.('#captcha-element');
        if (!locator) return null;
        const count = await locator.count?.();
        if (!count) return null;
        const box = await locator.boundingBox?.();
        if (!box || !box.width || !box.height) return null;
        return box;
    } catch {
        return null;
    }
}

async function clickWidget(page, box) {
    try {
        const cx = box.x + box.width / 2;
        const cy = box.y + box.height / 2;
        await page.mouse.move(cx, cy, { steps: 14 });
        await page.mouse.click(cx, cy);
        return true;
    } catch {
        return false;
    }
}

async function readSessionCookie(context, url) {
    const cookies = await context.cookies(url).catch(() => []);
    const hit = cookies.find((c) => c && c.name === COOKIE_NAME && c.value);
    if (!hit) return null;
    const typeHit = cookies.find((c) => c && c.name === COOKIE_TYPE_NAME && c.value);
    return { token: hit.value, tokentype: typeHit?.value || 'cf' };
}

/**
 * Load https://ping0.cc/ip/<ip> once in a headless browser and return the visitor
 * session the site itself issued, plus the rendered HTML.
 */
export async function solvePing0Gate({ ip = null, proxy = null, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (!gateEnabled()) return { ok: false, reason: 'disabled', ms: 0 };
    const started = now();
    const wallStarted = wallNow();
    if (started < cooldownUntil) {
        return { ok: false, reason: 'cooldown', ms: 0, retryAfterMs: cooldownUntil - started };
    }
    const cleanIp = ip && /^\d{1,3}(?:\.\d{1,3}){3}$/.test(String(ip).trim()) ? String(ip).trim() : null;
    const url = cleanIp ? `${SITE}/ip/${encodeURIComponent(cleanIp)}` : `${SITE}/`;

    const result = await enqueue(async () => {
        let page = null;
        let lastHtml = null;
        try {
            const browser = await getBrowser(proxy);
            const context = await (browser.newContext ? browser.newContext() : Promise.resolve(browser));
            page = await context.newPage();
            await page.goto(url, { waitUntil: 'domcontentloaded', timeout: Math.min(timeoutMs, 20_000) });

            // The site only gates some requests (reputation + volume based). When it
            // answers with the real page there is nothing to collect: return the DOM.
            const looksReal = async () => {
                const html = String(await page.content().catch(() => ''));
                return /riskcurrent|riskbar/i.test(html) ? html : null;
            };
            const directHtml = await looksReal();
            if (directHtml) {
                const uaDirect = await page.evaluate(() => navigator.userAgent).catch(() => '');
                return { ok: true, token: null, tokentype: null, ua: uaDirect || null, html: directHtml.slice(0, 512 * 1024), ms: wallNow() - wallStarted };
            }

            const deadline = wallNow() + timeoutMs;
            let found = await readSessionCookie(context, url);
            let clicks = 0;
            let lastClickAt = 0;
            while (!found && wallNow() < deadline) {
                await sleep(POLL_INTERVAL_MS);
                found = await readSessionCookie(context, url);
                if (found) break;
                const real = await looksReal();
                if (real) {
                    const uaReal = await page.evaluate(() => navigator.userAgent).catch(() => '');
                    return { ok: true, token: null, tokentype: null, ua: uaReal || null, html: real.slice(0, 512 * 1024), ms: wallNow() - wallStarted };
                }
                if (clicks < 3 && wallNow() - lastClickAt >= 400) {
                    const box = await widgetBox(page);
                    if (box && await clickWidget(page, box)) {
                        clicks += 1;
                        lastClickAt = wallNow();
                    }
                }
            }
            if (!found) {
                lastHtml = String(await page.content().catch(() => '')).slice(0, 2048);
                stats.lastUrl = String(page.url?.() || '');
                return { ok: false, reason: 'no_cookie', ms: wallNow() - wallStarted, lastHtml };
            }
            await page.waitForLoadState?.('load', { timeout: 10_000 }).catch(() => {});
            // The page reloads itself once the session exists; fetch the detail view
            // with the cookie in place so callers get the real DOM too.
            const guideHtml = String(await page.content().catch(() => ''));
            if (/captcha-element|cf-turnstile/.test(guideHtml) || guideHtml.length < 2048) {
                await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15_000 }).catch(() => {});
                await page.waitForLoadState?.('load', { timeout: 10_000 }).catch(() => {});
            }
            const ua = await page.evaluate(() => navigator.userAgent).catch(() => '');
            const html = String(await page.content().catch(() => '')).slice(0, 512 * 1024);
            return {
                ok: true,
                token: found.token,
                tokentype: found.tokentype,
                ua: ua || null,
                html,
                ms: wallNow() - wallStarted
            };
        } catch (err) {
            const reason = err?.name === 'TimeoutError' || /timeout/i.test(String(err?.message || '')) ? 'timeout' : 'launch_failed';
            return { ok: false, reason, error: err?.message || String(err), ms: wallNow() - wallStarted, lastHtml };
        } finally {
            await page?.close?.().catch(() => {});
            scheduleIdleClose();
        }
    });

    stats.lastReason = result.ok ? null : result.reason;
    stats.lastMs = result.ms ?? null;
    if (result.ok) {
        consecutiveFailures = 0;
    } else if (result.reason !== 'disabled' && result.reason !== 'cooldown') {
        consecutiveFailures += 1;
        if (consecutiveFailures >= FAILURE_THRESHOLD) {
            cooldownUntil = now() + testHooks.cooldownMs;
            consecutiveFailures = 0;
        }
    }
    return result;
}

/**
 * Session accessor used by the reputation probe: cached for SESSION_TTL_MS,
 * otherwise performs one serialized page load.
 */
export async function ping0Session({ ip = null, proxy = null } = {}) {
    if (!gateEnabled()) return { ok: false, reason: 'disabled', ms: 0 };
    if (session && now() - session.at < testHooks.ttlMs) {
        stats.hits += 1;
        return { ...session, ok: true, cached: true, ms: 0 };
    }
    stats.misses += 1;
    const solved = await solvePing0Gate({ ip, proxy });
    if (!solved.ok) {
        stats.failures += 1;
        return solved;
    }
    stats.solves += 1;
    session = {
        token: solved.token,
        tokentype: solved.tokentype,
        ua: solved.ua,
        html: solved.html,
        at: now()
    };
    return { ...session, ok: true, cached: false, ms: solved.ms };
}

export function ping0GateStats() {
    return { ...stats, cooldownRemainingMs: Math.max(0, cooldownUntil - now()) };
}

export function resetPing0Gate({ clearCooldown = true } = {}) {
    session = null;
    stats.solves = 0;
    stats.hits = 0;
    stats.misses = 0;
    stats.failures = 0;
    stats.lastReason = null;
    stats.lastMs = null;
    consecutiveFailures = 0;
    if (clearCooldown) cooldownUntil = 0;
}

/** Release the browser (used by app shutdown and by tests). */
export async function closePing0Gate() {
    if (idleTimer) {
        clearTimeout(idleTimer);
        idleTimer = null;
    }
    await closeBrowser();
}
