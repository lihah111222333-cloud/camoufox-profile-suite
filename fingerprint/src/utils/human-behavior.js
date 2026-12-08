/**
 * Human Behavior Simulation Module
 * وحدة محاكاة السلوك البشري
 * 
 * This module provides functions to simulate natural human behavior
 * including mouse movements, scrolling, typing, and clicking.
 * توفر هذه الوحدة دوال لمحاكاة السلوك البشري الطبيعي
 * بما في ذلك حركة الماوس، التمرير، الكتابة، والنقر.
 */

import logger from './logger.js';

// Random delay generators
// مولدات التأخير العشوائي

/**
 * Generate random delay between min and max milliseconds
 * توليد تأخير عشوائي بين الحد الأدنى والأقصى بالمللي ثانية
 */
export function randomDelay(min = 100, max = 300) {
    return Math.floor(min + Math.random() * (max - min));
}

/**
 * Generate human-like delay based on action type
 * توليد تأخير بشري بناءً على نوع الإجراء
 */
export function getHumanDelay(actionType = 'default') {
    const delays = {
        'beforeClick': { min: 200, max: 600 },
        'afterClick': { min: 300, max: 800 },
        'beforeType': { min: 150, max: 400 },
        'afterType': { min: 200, max: 500 },
        'betweenActions': { min: 500, max: 1500 },
        'pageLoad': { min: 1000, max: 3000 },
        'thinking': { min: 1500, max: 4000 },
        'reading': { min: 2000, max: 5000 },
        'shortPause': { min: 100, max: 300 },
        'default': { min: 200, max: 500 }
    };
    
    const { min, max } = delays[actionType] || delays.default;
    return randomDelay(min, max);
}

/**
 * Sleep for a specified duration with optional variance
 * النوم لمدة محددة مع تباين اختياري
 */
export async function humanSleep(baseMs, variancePercent = 30) {
    const variance = (baseMs * variancePercent) / 100;
    const actualMs = baseMs + (Math.random() * variance * 2) - variance;
    await new Promise(resolve => setTimeout(resolve, Math.max(50, actualMs)));
}

// Bezier curve for natural mouse movement
// منحنى بيزير لحركة الماوس الطبيعية

/**
 * Calculate point on quadratic bezier curve
 * حساب نقطة على منحنى بيزير التربيعي
 */
function bezierPoint(t, p0, p1, p2) {
    const u = 1 - t;
    return u * u * p0 + 2 * u * t * p1 + t * t * p2;
}

/**
 * Calculate point on cubic bezier curve
 * حساب نقطة على منحنى بيزير المكعب
 */
function cubicBezierPoint(t, p0, p1, p2, p3) {
    const u = 1 - t;
    return u * u * u * p0 + 3 * u * u * t * p1 + 3 * u * t * t * p2 + t * t * t * p3;
}

/**
 * Generate a natural mouse path using a cubic bezier with a Fitts's-law
 * velocity profile, one-sided overshoot, handed curvature, and fading
 * hand-tremor jitter. Each returned point carries a per-step delay (dt)
 * so the movement accelerates, cruises, then decelerates like a human.
 * توليد مسار ماوس طبيعي باستخدام منحنى بيزير مكعب مع ملف سرعة وفق قانون فيتس،
 * وتجاوز للهدف، وانحناء طبيعي، واهتزاز يدوي يتلاشى عند الوصول.
 *
 * @returns {{x:number,y:number,dt:number}[]}
 */
export function generateMousePath(startX, startY, endX, endY, options = {}) {
    const {
        steps = null,
        targetWidth = 24,
        handBias = null,
        overshoot = true,
        jitter = 1.2,
        drift = 3,
        curvature = null,
        landingZone = null
    } = options;

    const dx = endX - startX;
    const dy = endY - startY;
    const distance = Math.hypot(dx, dy);

    // Non-finite or sub-pixel inputs short-circuit to a single finite landing
    // so NaN/Infinity coordinates never propagate into NaN path points.
    if (!Number.isFinite(distance) || !Number.isFinite(startX) || !Number.isFinite(startY) ||
        !Number.isFinite(endX) || !Number.isFinite(endY) || distance < 1) {
        const x = Number.isFinite(endX) ? endX : (Number.isFinite(startX) ? startX : 0);
        const y = Number.isFinite(endY) ? endY : (Number.isFinite(startY) ? startY : 0);
        return [{ x: Math.round(x), y: Math.round(y), dt: 0 }];
    }

    // Fitts's law informs total movement time and point density.
    const width = Math.max(8, targetWidth);
    const fittsMs = 55 + 115 * Math.log2(distance / width + 1);
    const totalMs = Math.max(200, fittsMs * (0.85 + Math.random() * 0.35));
    const safeSteps = Number.isInteger(steps) && steps >= 1 ? steps : null;
    const pointCount = safeSteps ?? Math.max(14, Math.min(120, Math.round(distance / 6)));

    // Unit perpendicular vector gives a consistent handed curvature rather
    // than a symmetric wobble, which reads as artificial.
    const nx = distance > 0.001 ? -dy / distance : 0;
    const ny = distance > 0.001 ? dx / distance : 0;
    const bias = handBias ?? (0.3 + (Math.random() - 0.5) * 0.7);
    const arc = distance * (curvature ?? 0.05 + Math.random() * 0.09);

    // Two-phase model: a fast ballistic sweep ends at a "landing zone" just
    // short of (or, when overshooting, past) the target; a slow corrective
    // phase then homes in on the exact point. Real humans rarely move in one
    // continuous gesture for the whole distance.
    const landFrac = landingZone ?? (0.82 + Math.random() * 0.08);
    let landingX = startX + dx * landFrac + nx * arc * bias * 0.15;
    let landingY = startY + dy * landFrac + ny * arc * bias * 0.15;

    if (overshoot && distance > 90 && Math.random() < 0.5) {
        const magnitude = distance * (0.02 + Math.random() * 0.05);
        landingX = endX + (dx / distance) * magnitude;
        landingY = endY + (dy / distance) * magnitude;
    }

    const ballisticCount = Math.max(5, Math.round(pointCount * landFrac));
    const correctiveCount = Math.max(3, pointCount - ballisticCount);

    const points = [];

    // Low-frequency drift plus high-frequency tremor: the drift is a slow sway
    // across the whole gesture, the tremor is per-sample hand shake.
    const driftPhaseX = Math.random() * Math.PI * 2;
    const driftPhaseY = Math.random() * Math.PI * 2;
    const driftFreq = 1.5 + Math.random() * 2;

    const pushPoint = (u, x, y, speed) => {
        const settle = u < 0.85 ? 1 : Math.max(0, 1 - (u - 0.85) / 0.15);
        const tremorX = (Math.random() - 0.5) * 2 * jitter * settle;
        const tremorY = (Math.random() - 0.5) * 2 * jitter * settle;
        const swayX = Math.sin(u * Math.PI * driftFreq + driftPhaseX) * drift;
        const swayY = Math.cos(u * Math.PI * driftFreq + driftPhaseY) * drift;
        const slowness = 1 / Math.max(0.22, speed);
        points.push({
            x: Math.round(x + tremorX + swayX),
            y: Math.round(y + tremorY + swayY),
            slowness
        });
    };

    // Ballistic phase: accelerate, cruise, decelerate toward the landing zone.
    const bp0 = { x: startX, y: startY };
    const bp3 = { x: landingX, y: landingY };
    const bp1 = {
        x: startX + dx * 0.25 + nx * arc * bias,
        y: startY + dy * 0.25 + ny * arc * bias
    };
    const bp2 = {
        x: startX + dx * 0.55 + nx * arc * bias * 0.6,
        y: startY + dy * 0.55 + ny * arc * bias * 0.6
    };

    for (let i = 0; i <= ballisticCount; i++) {
        const u = i / ballisticCount;
        const eased = 0.5 - 0.5 * Math.cos(Math.PI * u);
        const speed = Math.sin(Math.PI * eased);
        pushPoint(eased, cubicBezierPoint(eased, bp0.x, bp1.x, bp2.x, bp3.x),
            cubicBezierPoint(eased, bp0.y, bp1.y, bp2.y, bp3.y), speed);
    }

    // Corrective phase: slow, near-straight approach onto the target.
    const cp0 = { x: landingX, y: landingY };
    const cp3 = { x: endX, y: endY };
    const corrX = nx * arc * 0.06;
    const corrY = ny * arc * 0.06;
    const cp1 = { x: landingX + (endX - landingX) * 0.4 + corrX, y: landingY + (endY - landingY) * 0.4 + corrY };
    const cp2 = { x: landingX + (endX - landingX) * 0.7 + corrX * 0.5, y: landingY + (endY - landingY) * 0.7 + corrY * 0.5 };

    for (let i = 1; i <= correctiveCount; i++) {
        const u = i / correctiveCount;
        const eased = 0.5 - 0.5 * Math.cos(Math.PI * u);
        const speed = 0.5 + 0.5 * Math.sin(Math.PI * eased);
        pushPoint(eased, cubicBezierPoint(eased, cp0.x, cp1.x, cp2.x, cp3.x),
            cubicBezierPoint(eased, cp0.y, cp1.y, cp2.y, cp3.y), speed);
    }

    // Normalize per-point delays so the whole gesture matches the Fitts total,
    // instead of letting 1/speed blow up the edge delays (which used to make a
    // nominal ~600ms move actually take ~1.7s). The final landing point is
    // reserved (dt 0) and excluded from the divisor so it does not shrink the
    // total below the Fitts estimate.
    let sumSlowness = 0;
    for (const p of points) sumSlowness += p.slowness;
    if (sumSlowness > 0) {
        const lastSlowness = points.length > 1 ? points[points.length - 1].slowness : 0;
        const budgetSlowness = Math.max(sumSlowness - lastSlowness, 1);
        for (const p of points) {
            p.dt = Math.round((totalMs * p.slowness) / budgetSlowness);
            delete p.slowness;
        }
    } else {
        for (const p of points) delete p.slowness;
    }

    // Guarantee the exact target as the final landing point.
    if (points.length) {
        points[points.length - 1] = { x: Math.round(endX), y: Math.round(endY), dt: 0 };
    }

    return points;
}

/**
 * Move mouse naturally to coordinates
 * تحريك الماوس بشكل طبيعي إلى الإحداثيات
 */
const pageMousePositions = new WeakMap();

// Global toggle so the whole session can fall back to direct moves on demand.
let humanMouseEnabled = true;
export function setHumanMouseEnabled(enabled) {
    humanMouseEnabled = enabled === true;
    return humanMouseEnabled;
}
export function isHumanMouseEnabled() {
    return humanMouseEnabled;
}

export async function humanMouseMove(page, targetX, targetY, options = {}) {
    const {
        steps,
        targetWidth,
        reactionDelay = true,
        startFromCurrent = true,
        landingCorrection = true
    } = options;

    try {
        if (!humanMouseEnabled || typeof page?.mouse?.move !== 'function') {
            if (typeof page?.mouse?.move === 'function') {
                await page.mouse.move(targetX, targetY);
                if (page && typeof page === 'object') {
                    pageMousePositions.set(page, { x: targetX, y: targetY });
                }
            }
            return;
        }

        // Get current mouse position from Node-side WeakMap (never pollute target page window.mouseX/mouseY)
        let startX = 100 + Math.random() * 200;
        let startY = 100 + Math.random() * 200;

        if (startFromCurrent && page && typeof page === 'object') {
            const currentPos = pageMousePositions.get(page);
            if (currentPos && (currentPos.x > 0 || currentPos.y > 0)) {
                startX = currentPos.x;
                startY = currentPos.y;
            }
        }

        // Human reaction latency before the hand even starts moving.
        if (reactionDelay) {
            await humanSleep(randomDelay(180, 420));
        }

        const path = generateMousePath(startX, startY, targetX, targetY, { steps, targetWidth });

        for (const point of path) {
            await page.mouse.move(point.x, point.y);
            if (point.dt > 0) {
                await new Promise(resolve => setTimeout(resolve, point.dt));
            }
        }

        // Micro-corrections near the target: humans re-aim before clicking.
        if (landingCorrection) {
            const corrections = 1 + Math.floor(Math.random() * 2);
            for (let i = 0; i < corrections; i++) {
                const offX = (Math.random() - 0.5) * 6;
                const offY = (Math.random() - 0.5) * 6;
                await page.mouse.move(targetX + offX, targetY + offY);
                await humanSleep(randomDelay(25, 70));
            }
            await page.mouse.move(targetX, targetY);
        }

        // Save current position for next move in Node-side WeakMap
        if (page && typeof page === 'object') {
            pageMousePositions.set(page, { x: targetX, y: targetY });
        }

        logger.debug('Human mouse move completed', { targetX, targetY, points: path.length });
    } catch (error) {
        logger.warn('Error in human mouse move, using direct move', { error: error.message });
        try {
            await page.mouse.move(targetX, targetY);
        } catch {
            // Ignore secondary failure.
        }
    }
}

/**
 * Hover over an element and dwell like a human inspecting a control/tooltip.
 * التحويم فوق عنصر والتوقف كإنسان يفحص عنصراً أو تلميحاً.
 */
export async function humanHover(page, element, options = {}) {
    const {
        moveFirst = true,
        hoverDuration = 300 + Math.random() * 700,
        microMove = true
    } = options;

    try {
        const center = await getElementCenter(page, element);
        if (!center) return false;

        if (moveFirst) {
            await humanMouseMove(page, center.x, center.y);
        } else {
            await page.mouse.move(center.x, center.y);
        }

        await humanSleep(hoverDuration);

        // Small re-aim while dwelling, like a person settling on the element.
        if (microMove && typeof page?.mouse?.move === 'function') {
            await page.mouse.move(
                center.x + (Math.random() - 0.5) * 3,
                center.y + (Math.random() - 0.5) * 3
            );
        }

        return true;
    } catch (error) {
        logger.debug('Human hover skipped', { error: error.message });
        return false;
    }
}

/**
 * Get element center coordinates
 * الحصول على إحداثيات مركز العنصر
 */
export async function getElementCenter(page, element) {
    try {
        const box = await element.boundingBox();
        if (!box) return null;
        
        // Add slight randomness to click position (not always center)
        const offsetX = (Math.random() - 0.5) * box.width * 0.3;
        const offsetY = (Math.random() - 0.5) * box.height * 0.3;
        
        return {
            x: box.x + box.width / 2 + offsetX,
            y: box.y + box.height / 2 + offsetY
        };
    } catch (error) {
        logger.warn('Error getting element center', { error: error.message });
        return null;
    }
}

/**
 * Human-like click with mouse movement
 * نقر بشري مع حركة الماوس
 */
export async function humanClick(page, element, options = {}) {
    const {
        moveFirst = true,
        preClickDelay = true,
        postClickDelay = true,
        doubleClick = false,
        pressDuration = true
    } = options;
    
    try {
        const center = await getElementCenter(page, element);
        
        if (center && moveFirst) {
            // Move mouse to element naturally
            await humanMouseMove(page, center.x, center.y);
            
            // Pre-click delay (human hesitation)
            if (preClickDelay) {
                await humanSleep(getHumanDelay('beforeClick'));
            }
        }
        
        // Perform click. A trusted mousedown/up with a brief hold reads more
        // human than an instantaneous programmatic click.
        if (doubleClick) {
            await element.click({ clickCount: 2 });
        } else if (center && typeof page?.mouse?.down === 'function') {
            await page.mouse.move(center.x, center.y);
            await page.mouse.down();
            if (pressDuration) {
                await humanSleep(randomDelay(45, 130));
            }
            await page.mouse.up();
        } else {
            await element.click();
        }
        
        // Post-click delay
        if (postClickDelay) {
            await humanSleep(getHumanDelay('afterClick'));
        }
        
        logger.debug('Human click completed', { doubleClick });
        return true;
    } catch (error) {
        logger.warn('Human click failed, using direct click', { error: error.message });
        try {
            await element.click();
            return true;
        } catch (e) {
            return false;
        }
    }
}

/**
 * Human-like click at coordinates
 * نقر بشري عند الإحداثيات
 */
export async function humanClickAt(page, x, y, options = {}) {
    const {
        moveFirst = true,
        preClickDelay = true,
        postClickDelay = true
    } = options;
    
    try {
        if (moveFirst) {
            await humanMouseMove(page, x, y);
            
            if (preClickDelay) {
                await humanSleep(getHumanDelay('beforeClick'));
            }
        }
        
        await page.mouse.click(x, y);
        if (page && typeof page === 'object') {
            pageMousePositions.set(page, { x, y });
        }
        
        if (postClickDelay) {
            await humanSleep(getHumanDelay('afterClick'));
        }
        
        return true;
    } catch (error) {
        logger.warn('Human click at coordinates failed', { error: error.message, x, y });
        return false;
    }
}

// Scroll behavior
// سلوك التمرير

/**
 * Smooth scroll to position
 * تمرير سلس إلى موضع
 */
export async function humanScroll(page, options = {}) {
    const {
        direction = 'down',
        distance = 300 + Math.random() * 200,
        steps = 10 + Math.floor(Math.random() * 10),
        pauseChance = 0.3
    } = options;
    
    try {
        const safeSteps = Math.max(1, steps);
        const scrollAmount = direction === 'down' ? distance : -distance;
        const stepDistance = scrollAmount / safeSteps;

        // Playwright's mouse.wheel(deltaX, deltaY) is positional; Puppeteer's
        // mouse.wheel({deltaX, deltaY}) takes a single options object. Detect
        // by arity so scrolling works on both drivers (dolphin/gpm = Puppeteer,
        // camoufox = Playwright) instead of silently no-oping on Puppeteer.
        const wheel = page?.mouse?.wheel;
        const wheelKind = typeof wheel === 'function' ? (wheel.length >= 2 ? 'positional' : 'options') : 'none';

        for (let i = 0; i < safeSteps; i++) {
            if (wheelKind === 'positional') {
                await page.mouse.wheel(0, stepDistance);
            } else if (wheelKind === 'options') {
                await page.mouse.wheel({ deltaX: 0, deltaY: stepDistance });
            } else {
                await page.evaluate((dist) => {
                    window.scrollBy({
                        top: dist,
                        behavior: 'auto'
                    });
                }, stepDistance);
            }
            
            // Variable delay between scroll steps
            const delay = 20 + Math.random() * 40;
            await new Promise(resolve => setTimeout(resolve, delay));
            
            // Occasional pause (like human reading)
            if (Math.random() < pauseChance && i > safeSteps / 3 && i < safeSteps * 2 / 3) {
                await humanSleep(500, 50);
            }
        }
        
        logger.debug('Human scroll completed', { direction, distance });
    } catch (error) {
        logger.warn('Human scroll failed', { error: error.message });
    }
}

/**
 * Scroll to element naturally
 * التمرير إلى عنصر بشكل طبيعي
 */
export async function humanScrollToElement(page, element, options = {}) {
    const {
        block = 'center',
        addRandomOffset = true
    } = options;
    
    try {
        // First, get element position
        const box = await element.boundingBox();
        if (!box) {
            // Fallback to JavaScript scrollIntoView via element.evaluate (1 arg, avoids multi-arg new Function CSP violation)
            if (typeof element?.evaluate === 'function') {
                await element.evaluate((el, blk) => {
                    el.scrollIntoView({ behavior: 'smooth', block: blk });
                }, block);
            } else {
                await page.evaluate((el, blk) => {
                    el.scrollIntoView({ behavior: 'smooth', block: blk });
                }, element, block);
            }
            await humanSleep(500);
            return;
        }
        
        // Get viewport info
        const viewport = await page.evaluate(() => ({
            scrollY: window.scrollY,
            innerHeight: window.innerHeight,
            scrollHeight: document.documentElement.scrollHeight
        }));
        
        // Calculate target scroll position
        let targetScrollY = box.y + viewport.scrollY - viewport.innerHeight / 2;
        
        // Add random offset
        if (addRandomOffset) {
            targetScrollY += (Math.random() - 0.5) * 100;
        }
        
        // Clamp to valid range
        targetScrollY = Math.max(0, Math.min(targetScrollY, viewport.scrollHeight - viewport.innerHeight));
        
        // Calculate scroll distance
        const scrollDistance = targetScrollY - viewport.scrollY;
        const direction = scrollDistance > 0 ? 'down' : 'up';
        
        if (Math.abs(scrollDistance) > 50) {
            await humanScroll(page, {
                direction,
                distance: Math.abs(scrollDistance),
                steps: Math.min(30, Math.floor(Math.abs(scrollDistance) / 20))
            });
        }
        
        logger.debug('Human scroll to element completed');
    } catch (error) {
        logger.warn('Human scroll to element failed, using fallback', { error: error.message });
        try {
            await page.evaluate((el) => {
                el.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }, element);
            await humanSleep(500);
        } catch (e) {
            // Ignore
        }
    }
}

/**
 * Random page exploration (scroll up and down to look natural)
 * استكشاف عشوائي للصفحة (التمرير لأعلى ولأسفل ليبدو طبيعياً)
 */
export async function explorePageRandomly(page, options = {}) {
    const {
        scrollCount = 2 + Math.floor(Math.random() * 3),
        minDelay = 500,
        maxDelay = 1500
    } = options;
    
    try {
        logger.debug('Starting random page exploration');
        
        for (let i = 0; i < scrollCount; i++) {
            const direction = Math.random() > 0.5 ? 'down' : 'up';
            const distance = 100 + Math.random() * 300;
            
            await humanScroll(page, { direction, distance });
            await humanSleep(randomDelay(minDelay, maxDelay));
        }
        
        logger.debug('Random page exploration completed');
    } catch (error) {
        logger.warn('Random page exploration failed', { error: error.message });
    }
}

// Enhanced typing with more human characteristics
// كتابة محسّنة بخصائص بشرية أكثر

/**
 * Human-like typing with natural variations
 * كتابة بشرية مع تغييرات طبيعية
 */
export async function humanType(page, element, text, options = {}) {
    const {
        minDelay = 30,
        maxDelay = 120,
        mistakeChance = 0.08,
        pauseChance = 0.12,
        burstTypingChance = 0.15,
        clearFirst = true
    } = options;
    
    try {
        logger.debug('Starting human-like typing', { textLength: text.length });
        
        // Focus and optional clear
        await element.focus();
        await humanSleep(100, 30);
        
        if (clearFirst) {
            try {
                await element.click({ clickCount: 3 });
                await humanSleep(50, 20);
                await page.keyboard.press('Delete');
                await humanSleep(50, 20);
                
                // Only clear via JavaScript if keyboard Delete left residual text
                await element.evaluate(el => {
                    if (el.value) {
                        el.value = '';
                        const Evt = typeof InputEvent === 'function' ? InputEvent : Event;
                        el.dispatchEvent(new Evt('input', { bubbles: true }));
                    }
                });
                await humanSleep(50);
            } catch (e) {
                // Continue anyway
            }
        }
        
        let burstMode = false;
        let burstCount = 0;

        // Iterate Unicode code points (not UTF-16 units) so astral characters
        // (emoji, etc.) are typed intact instead of as lone surrogates.
        const chars = Array.from(text);
        
        for (let i = 0; i < chars.length; i++) {
            const char = chars[i];
            
            // Random burst typing (fast typing for a few characters)
            if (!burstMode && Math.random() < burstTypingChance) {
                burstMode = true;
                burstCount = 3 + Math.floor(Math.random() * 5);
            }
            
            if (burstMode) {
                burstCount--;
                if (burstCount <= 0) burstMode = false;
            }
            
            // Occasional mistake
            if (Math.random() < mistakeChance && i > 0 && i < chars.length - 1 && !burstMode) {
                const wrongChars = 'abcdefghijklmnopqrstuvwxyz0123456789';
                const wrongChar = wrongChars[Math.floor(Math.random() * wrongChars.length)];
                await element.type(wrongChar, { delay: 30 + Math.random() * 30 });
                await humanSleep(80, 30);
                await page.keyboard.press('Backspace');
                await humanSleep(100, 40);
            }
            
            // Type character
            const delay = burstMode 
                ? minDelay * 0.5 + Math.random() * 20 
                : minDelay + Math.random() * (maxDelay - minDelay);
            
            await element.type(char, { delay });
            
            // Occasional pause
            if (Math.random() < pauseChance && !burstMode) {
                await humanSleep(200, 50);
            }
            
            // Longer pause after space or special chars
            if ((char === ' ' || char === '.' || char === '@') && !burstMode) {
                await humanSleep(100, 30);
            }
        }
        
        // Final pause
        await humanSleep(100, 40);
        
        // Verify input
        const enteredValue = await element.evaluate(el => el.value);
        if (enteredValue !== text) {
            logger.warn('Text mismatch, retrying', { expected: text, entered: enteredValue });
            await element.click({ clickCount: 3 });
            await page.keyboard.press('Delete');
            await humanSleep(100);
            await element.type(text, { delay: minDelay });
        }
        
        logger.debug('Human typing completed');
        return true;
    } catch (error) {
        logger.warn('Human typing failed, using fallback', { error: error.message });
        try {
            await element.focus();
            await element.click({ clickCount: 3 });
            await page.keyboard.press('Delete');
            await element.type(text, { delay: 50 });
            return true;
        } catch (e) {
            logger.error('Fallback typing also failed', { error: e.message });
            return false;
        }
    }
}

// Window and viewport interactions
// تفاعلات النافذة وإطار العرض

/**
 * Simulate random mouse movements on page (idle behavior)
 * محاكاة حركات الماوس العشوائية على الصفحة (سلوك الخمول)
 */
export async function idleMouseMovement(page, options = {}) {
    const {
        movements = 3 + Math.floor(Math.random() * 4),
        areaWidth = 400,
        areaHeight = 300
    } = options;
    
    try {
        // Get viewport dimensions
        const viewport = await page.evaluate(() => ({
            width: window.innerWidth,
            height: window.innerHeight
        }));
        
        for (let i = 0; i < movements; i++) {
            // Random position within safe area
            const x = 50 + Math.random() * Math.min(areaWidth, viewport.width - 100);
            const y = 100 + Math.random() * Math.min(areaHeight, viewport.height - 150);
            
            await humanMouseMove(page, x, y, { steps: 10 + Math.floor(Math.random() * 10) });
            await humanSleep(200, 50);
        }
        
        logger.debug('Idle mouse movement completed', { movements });
    } catch (error) {
        logger.warn('Idle mouse movement failed', { error: error.message });
    }
}

/**
 * Simulate reading behavior (scroll slowly, pause to read)
 * محاكاة سلوك القراءة (التمرير ببطء، التوقف للقراءة)
 */
export async function simulateReading(page, options = {}) {
    const {
        duration = 3000 + Math.random() * 3000,
        scrollWhileReading = true
    } = options;
    
    try {
        logger.debug('Starting reading simulation');
        
        const startTime = Date.now();
        
        while (Date.now() - startTime < duration) {
            // Random action: scroll or just wait
            const action = Math.random();
            
            if (action < 0.3 && scrollWhileReading) {
                // Small scroll
                await humanScroll(page, {
                    direction: 'down',
                    distance: 50 + Math.random() * 100,
                    steps: 5
                });
            } else if (action < 0.5) {
                // Idle mouse movement
                await idleMouseMovement(page, { movements: 1 });
            }
            
            // Wait (reading)
            await humanSleep(500, 30);
        }
        
        logger.debug('Reading simulation completed');
    } catch (error) {
        logger.warn('Reading simulation failed', { error: error.message });
    }
}

/**
 * Perform random human-like action
 * تنفيذ إجراء بشري عشوائي
 */
export async function performRandomAction(page) {
    const actions = [
        { weight: 40, action: 'scroll' },
        { weight: 30, action: 'mouseMove' },
        { weight: 20, action: 'pause' },
        { weight: 10, action: 'nothing' }
    ];
    
    // Weighted random selection
    const totalWeight = actions.reduce((sum, a) => sum + a.weight, 0);
    let random = Math.random() * totalWeight;
    let selectedAction = 'nothing';
    
    for (const action of actions) {
        random -= action.weight;
        if (random <= 0) {
            selectedAction = action.action;
            break;
        }
    }
    
    try {
        switch (selectedAction) {
            case 'scroll':
                await humanScroll(page, {
                    direction: Math.random() > 0.5 ? 'down' : 'up',
                    distance: 100 + Math.random() * 200,
                    steps: 5 + Math.floor(Math.random() * 5)
                });
                break;
                
            case 'mouseMove':
                await idleMouseMovement(page, { movements: 1 + Math.floor(Math.random() * 2) });
                break;
                
            case 'pause':
                await humanSleep(500, 50);
                break;
                
            default:
                // Do nothing
                break;
        }
        
        logger.debug('Random action completed', { action: selectedAction });
    } catch (error) {
        logger.warn('Random action failed', { error: error.message, action: selectedAction });
    }
}

/**
 * Wait with human-like behavior (not just sleeping)
 * الانتظار بسلوك بشري (ليس مجرد نوم)
 */
export async function humanWait(page, baseMs, options = {}) {
    const {
        doRandomActions = true,
        actionInterval = 1500
    } = options;

    const base = Number(baseMs);
    // Non-finite (e.g. Infinity) or non-positive waits resolve immediately;
    // an infinite target would otherwise loop forever.
    if (!Number.isFinite(base) || base <= 0) return;
    
    const startTime = Date.now();
    const targetTime = startTime + base + (Math.random() * base * 0.3);
    
    while (Date.now() < targetTime) {
        if (doRandomActions && (Date.now() - startTime) > actionInterval) {
            await performRandomAction(page);
        } else {
            await humanSleep(Math.min(500, targetTime - Date.now()));
        }
    }
}

// Focus and blur simulation
// محاكاة التركيز وفقدان التركيز

/**
 * Simulate tab focus/blur (like user switching tabs)
 * محاكاة التركيز/فقدان التركيز (مثل تبديل المستخدم للتبويبات)
 */
export async function simulateTabSwitch(page, options = {}) {
    const {
        awayDuration = 1000 + Math.random() * 2000
    } = options;
    
    try {
        // Blur page without firing contradictory visibilitychange while document.visibilityState === 'visible'
        await page.evaluate(() => {
            const Evt = typeof FocusEvent === 'function' ? FocusEvent : Event;
            window.dispatchEvent(new Evt('blur'));
        });
        
        await humanSleep(awayDuration);
        
        // Focus page again
        await page.evaluate(() => {
            const Evt = typeof FocusEvent === 'function' ? FocusEvent : Event;
            window.dispatchEvent(new Evt('focus'));
        });
        
        logger.debug('Tab switch simulation completed');
    } catch (error) {
        logger.warn('Tab switch simulation failed', { error: error.message });
    }
}

// Export all functions
export default {
    // Delays
    randomDelay,
    getHumanDelay,
    humanSleep,
    
    // Mouse
    generateMousePath,
    humanMouseMove,
    humanHover,
    setHumanMouseEnabled,
    isHumanMouseEnabled,
    getElementCenter,
    humanClick,
    humanClickAt,
    idleMouseMovement,
    
    // Scroll
    humanScroll,
    humanScrollToElement,
    explorePageRandomly,
    
    // Typing
    humanType,
    
    // Behavior simulation
    simulateReading,
    performRandomAction,
    humanWait,
    simulateTabSwitch
};


