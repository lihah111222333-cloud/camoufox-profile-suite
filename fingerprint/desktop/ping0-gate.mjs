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

import net from 'node:net';

const SITE = 'https://ping0.cc';
const COOKIE_NAME = 'token';
const COOKIE_TYPE_NAME = 'tokentype';
const DEFAULT_TIMEOUT_MS = 25_000;
const SESSION_TTL_MS = 55_000;          // session lives 60s; keep a 5s safety margin
const POLL_INTERVAL_MS = 250;
const FAILURE_THRESHOLD = 3;
const FAILURE_COOLDOWN_MS = 10 * 60 * 1000;
const IDLE_CLOSE_MS = 5 * 60 * 1000;
const DEFAULT_CLOSE_TIMEOUT_MS = 3_000;

function gateEnabled() {
    return String(process.env.PING0_GATE || '').trim().toLowerCase() !== 'off';
}

export const PING0_GATE_ENABLED = gateEnabled();

const stats = { solves: 0, hits: 0, misses: 0, failures: 0, lastReason: null, lastMs: null };

let session = null;                 // { token, tokentype, ua, html, ip, at }
let browserPromise = null;
let browserHandle = null;
let browserProxyKey = null;
let idleTimer = null;
let queueTail = Promise.resolve();
let sessionQueueTail = Promise.resolve();
let consecutiveFailures = 0;
let cooldownUntil = 0;

// Test seams: tests inject a fake launcher / clock so no browser is ever spawned.
const testHooks = {
    launch: null,
    now: () => Date.now(),
    ttlMs: SESSION_TTL_MS,
    cooldownMs: FAILURE_COOLDOWN_MS,
    idleCloseMs: IDLE_CLOSE_MS,
    closeTimeoutMs: DEFAULT_CLOSE_TIMEOUT_MS
};
export const __ping0GateTestHooks = testHooks;

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function now() {
    return testHooks.now();
}

// Monotonic clock for timeouts/elapsed time (immune to NTP wall-clock jumps);
// TTL and cooldown use the injectable `now()` clock.
const wallNow = () => performance.now();
const elapsedMsSince = (wallStarted) => Math.max(0, Math.round(wallNow() - wallStarted));

function getRemainingCooldownMs(current = now()) {
    if (cooldownUntil <= 0) return 0;
    if (current >= cooldownUntil) {
        cooldownUntil = 0;
        return 0;
    }
    if (cooldownUntil - current > testHooks.cooldownMs) {
        cooldownUntil = current + testHooks.cooldownMs;
    }
    return cooldownUntil - current;
}

async function withCloseTimeout(fn, timeoutMs = testHooks.closeTimeoutMs) {
    const budget = Number.isFinite(timeoutMs) && timeoutMs > 0 ? timeoutMs : DEFAULT_CLOSE_TIMEOUT_MS;
    let timer = null;
    let timedOut = false;
    try {
        await Promise.race([
            Promise.resolve().then(fn),
            new Promise((resolve) => {
                timer = setTimeout(() => {
                    timedOut = true;
                    resolve();
                }, budget);
                timer.unref?.();
            })
        ]);
    } catch {
        /* swallow close error */
    } finally {
        if (timer) clearTimeout(timer);
    }
    return !timedOut;
}

function enqueue(task) {
    const run = queueTail.then(task, task);
    queueTail = run.then(() => undefined, () => undefined);
    return run;
}

function enqueueSession(task) {
    const run = sessionQueueTail.then(task, task);
    sessionQueueTail = run.then(() => undefined, () => undefined);
    return run;
}

function normalizeTargetIp(ip) {
    const trimmed = ip === null || ip === undefined ? '' : String(ip).trim();
    return trimmed && net.isIP(trimmed) ? trimmed : null;
}

function isSessionFresh(candidate) {
    if (!candidate || typeof candidate.token !== 'string' || !candidate.token.trim()) return false;
    const elapsed = now() - candidate.at;
    return elapsed >= 0 && elapsed < testHooks.ttlMs;
}

function formatCachedSession(candidate, cleanIp) {
    const sameIp = Boolean(cleanIp && candidate.ip && candidate.ip === cleanIp);
    return {
        token: candidate.token,
        tokentype: candidate.tokentype,
        ua: candidate.ua,
        html: sameIp ? candidate.html : null,
        at: candidate.at,
        ok: true,
        cached: true,
        ms: 0
    };
}

function normalizeProxy(proxy) {
    if (!proxy || !proxy.host || !proxy.port || String(proxy.kind || '').trim().toLowerCase() === 'wireguard') return null;
    const kind = String(proxy.kind || 'socks5').trim().toLowerCase();
    const scheme = kind === 'http' || kind === 'https' ? 'http' : 'socks5';
    return {
        server: `${scheme}://${String(proxy.host).trim()}:${String(proxy.port).trim()}`,
        ...(proxy.username ? { username: String(proxy.username) } : {}),
        ...(proxy.password ? { password: String(proxy.password) } : {})
    };
}

function computeProxyKey(proxy) {
    if (!proxy || !proxy.host || !proxy.port || String(proxy.kind || '').trim().toLowerCase() === 'wireguard') {
        return 'direct';
    }
    const protocol = String(proxy.kind || 'socks5').trim().toLowerCase();
    const host = String(proxy.host).trim().toLowerCase();
    const port = String(proxy.port).trim();
    const username = proxy.username !== undefined && proxy.username !== null ? String(proxy.username) : '';
    const password = proxy.password !== undefined && proxy.password !== null ? String(proxy.password) : '';
    return `${protocol}://${host}:${port}|${username}|${password}`;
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
    const desiredProxyKey = computeProxyKey(proxy);
    if (browserHandle?.isConnected?.() === false) {
        browserHandle = null;
        browserPromise = null;
        browserProxyKey = null;
    }
    if (browserPromise && browserProxyKey !== desiredProxyKey) {
        await closeBrowser();
    }
    if (!browserPromise) {
        const pending = launchBrowser(proxy).then((browser) => {
            if (browserPromise === pending) {
                browserHandle = browser;
            }
            return browser;
        }).catch((err) => {
            if (browserPromise === pending) {
                browserPromise = null;
                browserHandle = null;
                browserProxyKey = null;
            }
            throw err;
        });
        browserPromise = pending;
        browserProxyKey = desiredProxyKey;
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
    browserProxyKey = null;
    if (!pending) return;
    try {
        let browser = null;
        const resolvedCleanly = await withCloseTimeout(async () => {
            browser = await pending;
        });
        if (resolvedCleanly && browser) {
            await withCloseTimeout(() => browser?.close?.());
        }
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
    let cookies = [];
    try {
        const raw = await context?.cookies?.(url);
        if (Array.isArray(raw)) cookies = raw;
    } catch {
        cookies = [];
    }
    const hit = cookies.find((c) => c && c.name === COOKIE_NAME && typeof c.value === 'string' && c.value.trim());
    if (!hit) return null;
    const typeHit = cookies.find((c) => c && c.name === COOKIE_TYPE_NAME && typeof c.value === 'string' && c.value.trim());
    return { token: hit.value, tokentype: typeHit?.value || 'cf' };
}

/**
 * Load https://ping0.cc/ip/<ip> once in a headless browser and return the visitor
 * session the site itself issued, plus the rendered HTML.
 */
export async function solvePing0Gate({ ip = null, proxy = null, timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    if (!gateEnabled()) return { ok: false, reason: 'disabled', ms: 0 };
    const preRemaining = getRemainingCooldownMs(now());
    if (preRemaining > 0) {
        return { ok: false, reason: 'cooldown', ms: 0, retryAfterMs: preRemaining };
    }
    const cleanIp = normalizeTargetIp(ip);
    const url = cleanIp ? `${SITE}/ip/${encodeURIComponent(cleanIp)}` : `${SITE}/`;
    const sanitizeTargetHtml = (rawHtml) => (cleanIp && rawHtml ? rawHtml.slice(0, 512 * 1024) : null);

    return enqueue(async () => {
        if (!gateEnabled()) return { ok: false, reason: 'disabled', ms: 0 };
        const innerRemaining = getRemainingCooldownMs(now());
        if (innerRemaining > 0) {
            return { ok: false, reason: 'cooldown', ms: 0, retryAfterMs: innerRemaining };
        }

        const wallStarted = wallNow();
        let browser = null;
        let context = null;
        let page = null;
        let lastHtml = null;
        let outcome = null;
        try {
            browser = await getBrowser(proxy);
            context = await (browser.newContext ? browser.newContext() : Promise.resolve(browser));
            page = await context.newPage();
            await page.goto(url, { waitUntil: 'domcontentloaded', timeout: Math.min(timeoutMs, 20_000) });

            // The site only gates some requests (reputation + volume based). When it
            // answers with the real page, still harvest any visitor cookie issued alongside it.
            const looksReal = async () => {
                const html = String(await page.content().catch(() => ''));
                const hasActiveRiskBar = /class=["'][^"']*\briskcurrent\b[^"']*["'][^>]*>[\s\S]{0,200}?<span[^>]*class=["'][^"']*\bvalue\b[^"']*["'][^>]*>\s*\d{1,3}\s*%/i.test(html);
                if (hasActiveRiskBar) return html;
                if (/captcha-element|cf-turnstile|aliyuncaptchaconfig|<title>\s*Just a moment\.\.\.\s*<\/title>/i.test(html)) return null;
                return /riskcurrent|riskbar/i.test(html) ? html : null;
            };
            const directHtml = await looksReal();
            if (directHtml) {
                const directCookie = await readSessionCookie(context, url);
                const uaDirect = await page.evaluate(() => navigator.userAgent).catch(() => '');
                outcome = {
                    ok: true,
                    token: directCookie?.token || null,
                    tokentype: directCookie ? directCookie.tokentype : null,
                    ua: uaDirect || null,
                    html: sanitizeTargetHtml(directHtml),
                    ms: elapsedMsSince(wallStarted)
                };
                return outcome;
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
                    const lateCookie = await readSessionCookie(context, url);
                    const uaReal = await page.evaluate(() => navigator.userAgent).catch(() => '');
                    outcome = {
                        ok: true,
                        token: lateCookie?.token || null,
                        tokentype: lateCookie ? lateCookie.tokentype : null,
                        ua: uaReal || null,
                        html: sanitizeTargetHtml(real),
                        ms: elapsedMsSince(wallStarted)
                    };
                    return outcome;
                }
                if (clicks < 3 && (lastClickAt === 0 || wallNow() - lastClickAt >= 400)) {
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
                outcome = { ok: false, reason: 'no_cookie', ms: elapsedMsSince(wallStarted), lastHtml };
                return outcome;
            }
            await page.waitForLoadState?.('load', { timeout: 10_000 }).catch(() => {});
            // The page reloads itself once the session exists; fetch the detail view
            // with the cookie in place so callers get the real DOM too.
            const guideHtml = String(await page.content().catch(() => ''));
            if (/captcha-element|cf-turnstile/i.test(guideHtml) || guideHtml.length < 2048) {
                await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 15_000 }).catch(() => {});
                await page.waitForLoadState?.('load', { timeout: 10_000 }).catch(() => {});
            }
            const ua = await page.evaluate(() => navigator.userAgent).catch(() => '');
            const html = sanitizeTargetHtml(String(await page.content().catch(() => '')));
            outcome = {
                ok: true,
                token: found.token,
                tokentype: found.tokentype,
                ua: ua || null,
                html,
                ms: elapsedMsSince(wallStarted)
            };
            return outcome;
        } catch (err) {
            const reason = err?.name === 'TimeoutError' || /timeout/i.test(String(err?.message || '')) ? 'timeout' : 'launch_failed';
            outcome = { ok: false, reason, error: err?.message || String(err), ms: elapsedMsSince(wallStarted), lastHtml };
            return outcome;
        } finally {
            if (outcome) {
                stats.lastReason = outcome.ok ? null : outcome.reason;
                stats.lastMs = outcome.ms ?? null;
                if (outcome.ok) {
                    consecutiveFailures = 0;
                    cooldownUntil = 0;
                } else if (outcome.reason !== 'disabled' && outcome.reason !== 'cooldown') {
                    consecutiveFailures += 1;
                    if (consecutiveFailures >= FAILURE_THRESHOLD) {
                        cooldownUntil = now() + testHooks.cooldownMs;
                        consecutiveFailures = 0;
                    }
                }
            }
            const pageClosedOk = page ? await withCloseTimeout(() => page?.close?.()) : true;
            const ctxClosedOk = (context && context !== browser)
                ? await withCloseTimeout(() => context.close?.())
                : true;
            if (!pageClosedOk || !ctxClosedOk) {
                closeBrowser().catch(() => {});
            } else {
                scheduleIdleClose();
            }
        }
    });
}

/**
 * Session accessor used by the reputation probe: cached for SESSION_TTL_MS when
 * a reusable visitor token cookie is issued, otherwise performs one serialized page load.
 */
export async function ping0Session({ ip = null, proxy = null } = {}) {
    if (!gateEnabled()) return { ok: false, reason: 'disabled', ms: 0 };
    const cleanIp = normalizeTargetIp(ip);
    if (isSessionFresh(session)) {
        stats.hits += 1;
        return formatCachedSession(session, cleanIp);
    }
    return enqueueSession(async () => {
        if (!gateEnabled()) return { ok: false, reason: 'disabled', ms: 0 };
        if (isSessionFresh(session)) {
            stats.hits += 1;
            return formatCachedSession(session, cleanIp);
        }
        session = null;
        stats.misses += 1;
        const solved = await solvePing0Gate({ ip, proxy });
        if (!solved.ok) {
            stats.failures += 1;
            return solved;
        }
        stats.solves += 1;
        const solvedAt = now();
        const hasReusableToken = typeof solved.token === 'string' && solved.token.trim().length > 0;
        if (!hasReusableToken) {
            // Single-IP rendered HTML without a reusable visitor cookie must NEVER
            // be stored in the cross-IP global session cache.
            return {
                token: null,
                tokentype: null,
                ua: solved.ua,
                html: cleanIp ? solved.html : null,
                at: solvedAt,
                ok: true,
                cached: false,
                ms: solved.ms
            };
        }
        session = {
            token: solved.token,
            tokentype: solved.tokentype,
            ua: solved.ua,
            html: cleanIp ? solved.html : null,
            ip: cleanIp,
            at: solvedAt
        };
        return {
            token: session.token,
            tokentype: session.tokentype,
            ua: session.ua,
            html: session.html,
            at: session.at,
            ok: true,
            cached: false,
            ms: solved.ms
        };
    });
}

export function ping0GateStats() {
    const remaining = getRemainingCooldownMs(now());
    return { ...stats, cooldownRemainingMs: remaining };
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
