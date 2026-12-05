import test from 'node:test';
import assert from 'node:assert/strict';

// Silence logging and isolate state BEFORE any app module is loaded, so the
// logger/state-paths modules observe these values at import time.
process.env.LOG_LEVEL = 'SILENT';
process.env.GMAIL_CREATOR_STATE_DIR = '/tmp/gmail-creator-adversarial-test';

const hb = await import('../src/utils/human-behavior.js');
const wm = await import('../src/utils/warmup.js');

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/**
 * Assert a path returned by generateMousePath is well-formed:
 * non-empty, finite coordinates/delays, and lands exactly on the target.
 */
function assertValidPath(path, endX, endY) {
    assert.ok(Array.isArray(path), 'path should be an array');
    assert.ok(path.length > 0, 'path should be non-empty');
    for (const p of path) {
        assert.ok(p && typeof p === 'object', 'each point should be an object');
        assert.ok(Number.isFinite(p.x), `point.x should be finite, got ${p.x}`);
        assert.ok(Number.isFinite(p.y), `point.y should be finite, got ${p.y}`);
        assert.ok(Number.isFinite(p.dt), `point.dt should be finite, got ${p.dt}`);
        assert.ok(p.dt >= 0, `point.dt should be >= 0, got ${p.dt}`);
    }
    const last = path[path.length - 1];
    assert.equal(last.x, Math.round(endX), 'last point x should equal target x');
    assert.equal(last.y, Math.round(endY), 'last point y should equal target y');
}

function makeMockPage(opts = {}) {
    const {
        withMouse = true,
        mouseThrows = false,
        withWheel = true,
        evaluateImpl = null,
        $$Impl = null
    } = opts;

    const calls = {
        moves: [], wheels: [], downs: [], ups: [], clicks: [],
        presses: [], gotos: 0, goBacks: 0, evaluates: 0,
        $$: 0, $$Selectors: []
    };

    const page = { calls };

    if (withMouse) {
        page.mouse = {
            move: mouseThrows
                ? async () => { throw new Error('mouse.move simulated failure'); }
                : async (x, y) => { calls.moves.push({ x, y }); },
            down: async () => { calls.downs.push(true); },
            up: async () => { calls.ups.push(true); },
            click: async (x, y) => { calls.clicks.push({ x, y }); }
        };
        if (withWheel) {
            page.mouse.wheel = async (dx, dy) => { calls.wheels.push({ dx, dy }); };
        }
    }

    page.evaluate = async () => {
        calls.evaluates += 1;
        if (evaluateImpl) return evaluateImpl();
        return { width: 1280, height: 800, scrollY: 0, innerHeight: 800, scrollHeight: 2000 };
    };

    page.$$ = async (selector) => {
        calls.$$ += 1;
        calls.$$Selectors.push(selector);
        if ($$Impl) return await $$Impl(selector);
        return [];
    };

    page.$ = async () => null;
    page.goto = async () => { calls.gotos += 1; };
    page.goBack = async () => { calls.goBacks += 1; };
    page.waitForTimeout = async () => {};
    page.keyboard = { press: async (key) => { calls.presses.push(key); } };

    return page;
}

function makeElement(overrides = {}) {
    return {
        focus: async () => {},
        click: async () => {},
        evaluate: async () => '',
        type: async () => {},
        boundingBox: async () => ({ x: 10, y: 10, width: 100, height: 30 }),
        dispose: async () => {},
        ...overrides
    };
}

/** Run fn with Math.random pinned to `value`, restoring it afterwards. */
async function withMathRandom(value, fn) {
    const original = Math.random;
    Math.random = () => value;
    try {
        return await fn();
    } finally {
        Math.random = original;
    }
}

function minimalWarmupOptions(extra = {}) {
    return {
        durationMs: 1,
        visitHomepage: false,
        hover: false,
        benignClick: false,
        returnToBlank: false,
        ...extra
    };
}

// ---------------------------------------------------------------------------
// generateMousePath
// ---------------------------------------------------------------------------

test('generateMousePath: NaN coords', () => {
    const path = hb.generateMousePath(NaN, 0, 100, 100);
    assertValidPath(path, 100, 100);
});

test('generateMousePath: Infinity coords', () => {
    const path = hb.generateMousePath(Infinity, 0, 0, 0);
    assertValidPath(path, 0, 0);
});

test('generateMousePath: -Infinity coords', () => {
    const path = hb.generateMousePath(-Infinity, 0, 0, 0);
    assertValidPath(path, 0, 0);
});

test('generateMousePath: negative coords', () => {
    const path = hb.generateMousePath(-100, -50, -200, -80);
    assertValidPath(path, -200, -80);
});

test('generateMousePath: coords at 1e9', () => {
    const path = hb.generateMousePath(1e9, 1e9, 1e9 + 500, 1e9 + 500);
    assertValidPath(path, 1e9 + 500, 1e9 + 500);
});

test('generateMousePath: steps=0', () => {
    const path = hb.generateMousePath(0, 0, 100, 100, { steps: 0 });
    assertValidPath(path, 100, 100);
});

test('generateMousePath: steps=-5', () => {
    const path = hb.generateMousePath(0, 0, 100, 100, { steps: -5 });
    assertValidPath(path, 100, 100);
});

test('generateMousePath: steps=NaN', () => {
    const path = hb.generateMousePath(0, 0, 100, 100, { steps: NaN });
    assertValidPath(path, 100, 100);
});

// ---------------------------------------------------------------------------
// humanMouseMove
// ---------------------------------------------------------------------------

test('humanMouseMove: page.mouse is undefined (no crash)', async () => {
    const page = makeMockPage({ withMouse: false });
    await assert.doesNotReject(() => hb.humanMouseMove(page, 50, 50, { reactionDelay: false }));
});

test('humanMouseMove: page.mouse.move throws (fallback, no crash)', async () => {
    const page = makeMockPage({ withMouse: true, mouseThrows: true });
    await assert.doesNotReject(() =>
        hb.humanMouseMove(page, 50, 50, { reactionDelay: false, steps: 4 }));
});

test('humanMouseMove: startFromCurrent:false does not crash', async () => {
    const page = makeMockPage();
    await hb.humanMouseMove(page, 120, 90, { reactionDelay: false, steps: 4, startFromCurrent: false });
    assert.ok(page.calls.moves.length > 0, 'expected some mouse moves to be recorded');
});

test('humanMouseMove: two concurrent calls on same page (WeakMap race) both resolve', async () => {
    const page = makeMockPage();
    await Promise.all([
        hb.humanMouseMove(page, 200, 150, { reactionDelay: false, steps: 4 }),
        hb.humanMouseMove(page, 60, 40, { reactionDelay: false, steps: 4 })
    ]);
    assert.ok(page.calls.moves.length > 0, 'expected recorded mouse moves');
});

// ---------------------------------------------------------------------------
// humanScroll
// ---------------------------------------------------------------------------

test('humanScroll: no mouse.wheel falls back to page.evaluate', async () => {
    const page = makeMockPage({ withMouse: true, withWheel: false });
    await assert.doesNotReject(() =>
        hb.humanScroll(page, { steps: 2, pauseChance: 0, distance: 100 }));
    assert.ok(page.calls.evaluates >= 2, 'evaluate fallback should be used per step');
});

// ---------------------------------------------------------------------------
// humanType
// ---------------------------------------------------------------------------

test('humanType: empty string', async () => {
    const page = makeMockPage();
    const element = makeElement();
    const result = await hb.humanType(page, element, '', {
        minDelay: 0, maxDelay: 0, mistakeChance: 0, pauseChance: 0, burstTypingChance: 0
    });
    assert.equal(result, true);
});

test('humanType: element.type rejects -> fallback recovers', async () => {
    const page = makeMockPage();
    const element = makeElement({
        type: async (arg) => {
            // Per-character calls fail; the full-string fallback retry succeeds.
            if (typeof arg === 'string' && arg.length === 1) {
                throw new Error('simulated type failure');
            }
        }
    });
    const result = await hb.humanType(page, element, 'hello', {
        minDelay: 0, maxDelay: 0, mistakeChance: 0, pauseChance: 0, burstTypingChance: 0
    });
    assert.equal(result, true);
});

// ---------------------------------------------------------------------------
// humanWait
// ---------------------------------------------------------------------------

test('humanWait: baseMs=0 terminates promptly', async () => {
    const page = makeMockPage();
    const start = Date.now();
    await hb.humanWait(page, 0, { doRandomActions: true });
    assert.ok(Date.now() - start < 200, `expected immediate return, took ${Date.now() - start}ms`);
});

test('humanWait: baseMs=-100 terminates promptly', async () => {
    const page = makeMockPage();
    const start = Date.now();
    await hb.humanWait(page, -100, { doRandomActions: true });
    assert.ok(Date.now() - start < 200, `expected immediate return, took ${Date.now() - start}ms`);
});

// ---------------------------------------------------------------------------
// warmupPage
// ---------------------------------------------------------------------------

test('warmupPage: already-aborted signal returns {completed:false, reason:"aborted"}', async () => {
    const page = makeMockPage();
    const controller = new AbortController();
    controller.abort();
    const result = await wm.warmupPage(page, minimalWarmupOptions({ signal: controller.signal }));
    assert.equal(result.completed, false);
    assert.equal(result.reason, 'aborted');
});

test('warmupPage: signal aborted mid-run returns {completed:false, reason:"aborted"}', async () => {
    const page = makeMockPage();
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 100);
    const result = await wm.warmupPage(page, minimalWarmupOptions({ signal: controller.signal }));
    clearTimeout(timer);
    assert.equal(result.completed, false);
    assert.equal(result.reason, 'aborted');
});

test('warmupPage: minDurationMs > maxDurationMs does not crash or produce NaN', async () => {
    const page = makeMockPage();
    const result = await wm.warmupPage(page, {
        minDurationMs: 2000,
        maxDurationMs: 500,
        visitHomepage: false,
        hover: false,
        benignClick: false,
        returnToBlank: false
    });
    assert.equal(result.completed, true);
    assert.ok(Number.isFinite(result.elapsedMs), `elapsedMs should be finite, got ${result.elapsedMs}`);
});

test('warmupPage: page.$$ throws -> collectHoverTargets/benignLinkClick swallow safely', async () => {
    const page = makeMockPage({
        $$Impl: async () => { throw new Error('simulated $$ failure'); }
    });
    const result = await withMathRandom(0.35, () => wm.warmupPage(page, {
        durationMs: 7000,
        visitHomepage: true,
        homepageUrl: 'https://example.com/',
        hover: true,
        benignClick: true,
        returnToBlank: false
    }));
    assert.equal(result.completed, true);
    assert.ok(page.calls.$$ > 0, 'expected page.$$ to have been exercised');
});

test('warmupPage: benign links with no href / zero-size do not crash', async () => {
    const badHandles = () => ([
        {
            boundingBox: async () => ({ x: 0, y: 0, width: 50, height: 20 }),
            evaluate: async () => '', // no href
            dispose: async () => {},
            click: async () => {}
        },
        {
            boundingBox: async () => ({ x: 0, y: 0, width: 0, height: 0 }), // zero-size
            evaluate: async () => 'https://example.com/zero-size',
            dispose: async () => {},
            click: async () => {}
        }
    ]);

    const page = makeMockPage({ $$Impl: async () => badHandles() });
    const result = await withMathRandom(0.35, () => wm.warmupPage(page, {
        durationMs: 7000,
        visitHomepage: true,
        homepageUrl: 'https://example.com/',
        hover: true,
        benignClick: true,
        returnToBlank: false
    }));
    assert.equal(result.completed, true);
    assert.ok(page.calls.$$ > 0, 'expected page.$$ to have been exercised');
});
