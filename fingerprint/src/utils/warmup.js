/**
 * Browser Warmup Module
 * محاكاة جلسة تصفح بشرية قبل التسجيل
 *
 * Runs a complete, multi-phase human warmup before the signup flow so the
 * browser's first meaningful interaction does not look like a scripted bot.
 * Each phase uses the realistic mouse/scroll/typing primitives from
 * human-behavior.js, and the whole session is abortable via an AbortSignal.
 *
 * تشغيل جلسة إحماء بشرية كاملة متعددة المراحل قبل تدفق التسجيل حتى لا تبدو
 * أول تفاعلات المتصفح وكأنها برنامج نصي آلي.
 */

import logger from './logger.js';
import {
    humanSleep,
    humanMouseMove,
    humanHover,
    humanClick,
    setHumanMouseEnabled,
    idleMouseMovement,
    explorePageRandomly,
    simulateReading,
    simulateTabSwitch,
    humanWait,
    randomDelay
} from './human-behavior.js';

export { setHumanMouseEnabled };

const DEFAULT_WARMUP_SITES = ['https://www.google.com/'];

/**
 * Collect a small set of visible, hittable elements to hover over.
 * يجمع مجموعة صغيرة من العناصر المرئية القابلة للتحويم فوقها.
 */
async function collectHoverTargets(page, limit = 6) {
    try {
        const found = await page.$$('a, button, [role="button"], input, textarea, select');
        const targets = [];
        for (const handle of found) {
            if (targets.length >= limit) {
                await handle.dispose().catch(() => {});
                continue;
            }
            try {
                const box = await handle.boundingBox();
                if (box && box.x >= 0 && box.y >= 0 && box.width > 0 && box.height > 0) {
                    targets.push(handle);
                } else {
                    await handle.dispose().catch(() => {});
                }
            } catch {
                await handle.dispose().catch(() => {});
            }
        }
        return targets;
    } catch (error) {
        logger.debug('Hover target collection failed', { error: error.message });
        return [];
    }
}

/**
 * Run a full human warmup session on the given page.
 * تنفيذ جلسة إحماء بشرية كاملة على الصفحة المعطاة.
 *
 * @param {import('playwright-core').Page|import('puppeteer-core').Page} page
 * @param {object} options
 * @param {number|null} options.durationMs       Exact target duration (overrides min/max).
 * @param {number} options.minDurationMs         Lower bound of randomized duration.
 * @param {number} options.maxDurationMs         Upper bound of randomized duration.
 * @param {boolean} options.visitHomepage        Visit benign homepage(s) to seed history/cookies.
 * @param {string|null} options.homepageUrl      First homepage to visit.
 * @param {string[]} options.exploreSites        Additional benign sites to browse.
 * @param {AbortSignal|null} options.signal      Abort signal to cancel mid-session.
 * @param {boolean} options.returnToBlank        Navigate back to about:blank before returning.
 * @param {number} options.intensity             0.5..2 multiplier on dwell/movement volume.
 * @param {boolean} options.hover                Hover over visible controls like a curious visitor.
 * @param {boolean} options.benignClick          Optionally click a low-risk link then return.
 * @returns {Promise<{completed:boolean, elapsedMs?:number, phases?:string[], reason?:string}>}
 */
export async function warmupPage(page, options = {}) {
    const {
        durationMs = null,
        minDurationMs = 8000,
        maxDurationMs = 18000,
        visitHomepage = true,
        homepageUrl = null,
        exploreSites = [],
        signal = null,
        returnToBlank = true,
        intensity = 1,
        hover = true,
        benignClick = true
    } = options;

    if (!page || typeof page.mouse?.move !== 'function') {
        logger.warn('Warmup skipped: page has no mouse control', {});
        return { completed: false, reason: 'no-mouse' };
    }

    const startedAt = Date.now();
    const safeMin = Number.isFinite(minDurationMs) ? minDurationMs : 8000;
    const safeMax = Number.isFinite(maxDurationMs) && maxDurationMs >= safeMin ? maxDurationMs : safeMin;
    const targetDuration = Number.isFinite(durationMs)
        ? durationMs
        : safeMin + Math.random() * Math.max(0, safeMax - safeMin);
    const intensityClamped = Math.max(0.5, Math.min(2, intensity || 1));
    const budget = Math.max(1000, targetDuration * intensityClamped);
    const deadline = startedAt + budget;
    const timeLeft = () => Math.max(0, deadline - Date.now());
    const hasBudget = (ms = 300) => timeLeft() > ms;

    // Scale phase work to the requested budget so a tiny duration actually
    // finishes quickly instead of running the full fixed-length choreography.
    const settleMs = Math.max(250, Math.min(1500, budget * (0.06 + Math.random() * 0.04)));
    const movements = Math.max(1, Math.min(6, Math.round(budget / 3000)));
    const scrollCount = Math.max(1, Math.min(4, Math.round(budget / 5000)));
    const dwellMs = Math.round(budget * 0.2);
    const finalMs = Math.max(200, Math.min(900, budget * 0.04));

    const phases = [];
    const mark = phase => {
        phases.push(phase);
        logger.debug('Warmup phase', { phase });
    };

    const abort = () => {
        // Let the AbortError propagate to the outer try/catch so an aborted
        // signal actually stops the warmup (previously it was swallowed here).
        signal?.throwIfAborted?.();
    };

    try {
        abort();

        // 1. Settle: let the page reach a stable state before touching anything.
        mark('settle');
        await humanSleep(settleMs);

        // 2. Viewport exploration: look around like a first-time visitor.
        abort();
        mark('mouse-exploration');
        await idleMouseMovement(page, { movements });

        // 3. Scroll and read the current page.
        abort();
        mark('scroll-read');
        await explorePageRandomly(page, { scrollCount });

        // 4. Optional homepage visit: seeds history/cookies and looks organic.
        if (visitHomepage && hasBudget(2000)) {
            abort();
            mark('homepage-visit');
            const sites = [homepageUrl, ...exploreSites].filter(Boolean);
            const chosen = (sites.length ? sites : DEFAULT_WARMUP_SITES).slice(0, 3);
            for (const url of chosen) {
                abort();
                if (!hasBudget(1500)) break;
                try {
                    await page.goto(url, { waitUntil: 'domcontentloaded', timeout: 45000 });
                    await humanSleep(randomDelay(900, 1800));

                    // Hover over visible controls while on the page.
                    if (hover && hasBudget(600)) {
                        const targets = await collectHoverTargets(page, 5);
                        const hoverCount = Math.min(targets.length, 2 + Math.floor(Math.random() * 2));
                        for (const target of targets.slice(0, hoverCount)) {
                            abort();
                            if (!hasBudget(300)) break;
                            try {
                                await humanHover(page, target, { hoverDuration: randomDelay(250, 700) });
                            } catch (e) {
                                logger.debug('Warmup hover skipped', { error: e.message });
                            }
                        }
                        for (const target of targets) {
                            try { await target.dispose(); } catch { /* ignore */ }
                        }
                    }

                    // Occasionally click a benign link and come back.
                    if (benignClick && Math.random() < 0.4 && hasBudget(1500)) {
                        await benignLinkClick(page);
                    }

                    await simulateReading(page, { duration: Math.max(300, timeLeft()) });
                } catch (e) {
                    abort();
                    logger.debug('Warmup site visit skipped', { url, error: e.message });
                }
            }
        }

        // 5. Idle dwell with random micro-actions (thinking / reading).
        abort();
        mark('idle-dwell');
        await humanWait(page, Math.min(dwellMs, Math.max(0, timeLeft())), { doRandomActions: true });

        // 6. Occasional focus drift, as if switching tabs.
        if (Math.random() < 0.5 && hasBudget(1200)) {
            abort();
            mark('tab-drift');
            await simulateTabSwitch(page, { awayDuration: randomDelay(700, 1600) });
        }

        // 7. Final settle and hand back a clean state for the signup flow.
        abort();
        mark('final-settle');
        await humanSleep(finalMs);

        let returnedToBlank = !returnToBlank;
        if (returnToBlank) {
            abort();
            try {
                await page.goto('about:blank', { waitUntil: 'domcontentloaded', timeout: 15000 });
                returnedToBlank = true;
            } catch (e) {
                logger.warn('Warmup return-to-blank failed', { error: e.message });
            }
        }

        const elapsedMs = Date.now() - startedAt;
        logger.info('Warmup session completed', { elapsedMs, phases, budget });

        return { completed: true, elapsedMs, phases, returnedToBlank };
    } catch (error) {
        if (signal?.aborted) {
            logger.debug('Warmup session aborted', { phases });
            return { completed: false, reason: 'aborted', phases };
        }
        logger.warn('Warmup session interrupted', { error: error.message, phases });
        return { completed: false, reason: 'error', phases };
    }
}

/**
 * Click a low-risk link (no download, no javascript:, same-document ok) then
 * navigate back, mimicking a human exploring then returning.
 * ينقر رابطاً منخفض الخطورة ثم يعود، محاكياً إنساناً يستكشف ثم يرجع.
 */
async function benignLinkClick(page) {
    const links = [];
    try {
        const found = await page.$$('a[href]');
        // Fisher-Yates shuffle for a uniform random order (Array.sort with a
        // random comparator is biased).
        for (let i = found.length - 1; i > 0; i--) {
            const j = Math.floor(Math.random() * (i + 1));
            [found[i], found[j]] = [found[j], found[i]];
        }
        links.push(...found);

        for (const link of links) {
            try {
                const info = await link.evaluate(el => ({
                    href: el.getAttribute('href') || '',
                    target: el.target || ''
                })).catch(() => null);
                const box = await link.boundingBox().catch(() => null);
                if (!info?.href || !box || box.width < 8 || box.height < 8) continue;
                if (/^(javascript:|data:|mailto:|tel:|#)/i.test(info.href.trim())) continue;
                // Skip links that open a new tab; goBack only applies in-tab.
                if (info.target && !['', '_self'].includes(info.target)) continue;

                const ok = await humanClick(page, link, { pressDuration: true });
                if (ok) {
                    await humanSleep(randomDelay(600, 1200));
                    await page.goBack({ waitUntil: 'domcontentloaded', timeout: 30000 }).catch(e =>
                        logger.debug('Benign link goBack failed', { error: e.message }));
                    return;
                }
            } catch (e) {
                logger.debug('Benign link candidate skipped', { error: e.message });
            }
        }
    } catch (error) {
        logger.debug('Benign link click skipped', { error: error.message });
    } finally {
        // Dispose every handle exactly once, including on the early-success path.
        for (const link of links) {
            try { await link.dispose(); } catch { /* ignore */ }
        }
    }
}

/**
 * Convenience wrapper that also performs an explicit cursor warm-up: a few
 * full traversals across the viewport to establish a believable motion path.
 * غلاف ملائم ينفّذ أيضاً إحماءً صريحاً للمؤشر: بضع حركات عبر الشاشة.
 */
export async function performWarmup(page, options = {}) {
    const { cursorTraversals = 2, ...warmupOptions } = options;
    if (page && typeof page.mouse?.move === 'function') {
        try {
            const viewport = await page.evaluate(() => ({
                width: window.innerWidth,
                height: window.innerHeight
            })).catch(() => ({ width: 1280, height: 800 }));
            for (let i = 0; i < cursorTraversals; i++) {
                const x = Math.round(viewport.width * (0.15 + Math.random() * 0.7));
                const y = Math.round(viewport.height * (0.15 + Math.random() * 0.7));
                await humanMouseMove(page, x, y, { reactionDelay: false });
            }
        } catch (e) {
            logger.debug('Cursor warm-up traversal skipped', { error: e.message });
        }
    }
    return warmupPage(page, warmupOptions);
}

export default {
    warmupPage,
    performWarmup,
    DEFAULT_WARMUP_SITES
};
