// Isolated tests for the human-behavior + warmup modules.
// Run: node --test tests/human-behavior.test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';

process.env.LOG_LEVEL = 'SILENT';
process.env.GMAIL_CREATOR_STATE_DIR = '/tmp/gmail-creator-human-test';

const hb = await import('../src/utils/human-behavior.js');
const wm = await import('../src/utils/warmup.js');

// ---- mock factories ----

function makeMockMouse() {
    const calls = [];
    const state = { x: 0, y: 0, down: false };
    const mouse = {
        async move(x, y) { state.x = x; state.y = y; calls.push(['move', x, y]); },
        async wheel(dx, dy) { calls.push(['wheel', dx, dy]); },
        async down() { state.down = true; calls.push(['down']); },
        async up() { state.down = false; calls.push(['up']); },
        async click(x, y) { calls.push(['click', x, y]); }
    };
    return { mouse, calls, state };
}

function makeMockPage({ withMouse = true, viewport = { width: 1280, height: 800 } } = {}) {
    const { mouse, calls, state } = withMouse ? makeMockMouse() : { mouse: undefined, calls: [], state: {} };
    const page = {
        mouse,
        _calls: calls,
        _mouseState: state,
        async evaluate(fn, ...args) {
            if (typeof fn === 'function') {
                // viewport/scroll reads
                return { ...viewport, scrollY: 0, innerHeight: viewport.height, scrollHeight: 2000 };
            }
            return undefined;
        },
        async evaluateHandle() { return { async evaluate() {}, async dispose() {} }; },
        async $$(sel) { return []; },
        async $(sel) { return null; },
        async goto() {},
        async goBack() {},
        async waitForTimeout() {},
        keyboard: { async press() {}, async type() {} }
    };
    return page;
}

function makeMockElement({ box = { x: 100, y: 100, width: 120, height: 30 }, value = '' } = {}) {
    const state = { value, clicked: 0, typed: '' };
    const element = {
        async boundingBox() { return box; },
        async click(opts) { state.clicked++; },
        async focus() {},
        async type(text, opts) { state.typed += text; state.value = text; },
        async evaluate(fn) {
            if (typeof fn === 'function') {
                return fn({ value: state.value, getAttribute: () => null });
            }
            return undefined;
        }
    };
    return { element, state };
}

// ---- generateMousePath ----

test('generateMousePath returns a non-empty path with an exact final landing', () => {
    const path = hb.generateMousePath(50, 60, 900, 500, { steps: 40 });
    assert.ok(Array.isArray(path) && path.length > 1, 'path is a non-empty array');
    for (const p of path) {
        assert.equal(typeof p.x, 'number');
        assert.equal(typeof p.y, 'number');
        assert.equal(typeof p.dt, 'number');
        assert.ok(Number.isFinite(p.x) && Number.isFinite(p.y) && Number.isFinite(p.dt));
        assert.ok(p.dt >= 0, 'delay must be non-negative');
    }
    const last = path[path.length - 1];
    assert.equal(last.x, 900, 'final x is exact');
    assert.equal(last.y, 500, 'final y is exact');
    assert.equal(last.dt, 0, 'final point has no delay');
});

test('generateMousePath handles degenerate and extreme inputs without crashing', () => {
    const cases = [
        [5, 5, 5, 5],          // zero distance
        [-10, -20, -30, -40],  // negative coords
        [0, 0, 1, 1],          // tiny distance
        [100, 100, 100, 101],  // 1px
    ];
    for (const [sx, sy, ex, ey] of cases) {
        const path = hb.generateMousePath(sx, sy, ex, ey);
        assert.ok(Array.isArray(path) && path.length >= 1);
        const last = path[path.length - 1];
        assert.equal(last.x, ex);
        assert.equal(last.y, ey);
        assert.ok(path.every(p => Number.isFinite(p.x) && Number.isFinite(p.y)));
    }
});

test('generateMousePath respects explicit steps (including 0 and 1)', () => {
    for (const steps of [0, 1, 2, 3]) {
        const path = hb.generateMousePath(10, 10, 500, 400, { steps });
        assert.ok(Array.isArray(path) && path.length >= 1, `steps=${steps} yields array`);
        const last = path[path.length - 1];
        assert.equal(last.x, 500);
        assert.equal(last.y, 400);
    }
});

test('generateMousePath total movement time scales with distance (Fitts law)', () => {
    const short = hb.generateMousePath(0, 0, 100, 100, { steps: 30 }).reduce((s, p) => s + p.dt, 0);
    const long = hb.generateMousePath(0, 0, 1000, 800, { steps: 30 }).reduce((s, p) => s + p.dt, 0);
    assert.ok(long > short, `long (${long}ms) should take longer than short (${short}ms)`);
});

// ---- humanMouseMove ----

test('humanMouseMove does not crash when page.mouse is missing (regression guard)', async () => {
    const page = makeMockPage({ withMouse: false });
    hb.setHumanMouseEnabled(true);
    await assert.doesNotReject(hb.humanMouseMove(page, 200, 200));
});

test('humanMouseMove falls back to a single direct move when disabled', async () => {
    const page = makeMockPage();
    hb.setHumanMouseEnabled(false);
    await hb.humanMouseMove(page, 333, 444);
    assert.ok(page._calls.length >= 1);
    assert.deepEqual(page._calls[page._calls.length - 1], ['move', 333, 444]);
    assert.equal(page._mouseState.x, 333);
    assert.equal(page._mouseState.y, 444);
    hb.setHumanMouseEnabled(true);
});

test('humanMouseMove ends exactly on target when enabled', async () => {
    const page = makeMockPage();
    hb.setHumanMouseEnabled(true);
    await hb.humanMouseMove(page, 700, 300, { steps: 20, reactionDelay: false, landingCorrection: false });
    assert.equal(page._mouseState.x, 700);
    assert.equal(page._mouseState.y, 300);
    const lastMove = page._calls[page._calls.length - 1];
    assert.deepEqual(lastMove, ['move', 700, 300]);
});

test('setHumanMouseEnabled toggles the global switch', () => {
    hb.setHumanMouseEnabled(false);
    assert.equal(hb.isHumanMouseEnabled(), false);
    hb.setHumanMouseEnabled(true);
    assert.equal(hb.isHumanMouseEnabled(), true);
});

// ---- humanClick / humanHover ----

test('humanClick performs a trusted down/up with a press hold', async () => {
    const page = makeMockPage();
    const { element } = makeMockElement({ box: { x: 200, y: 200, width: 100, height: 40 } });
    hb.setHumanMouseEnabled(true);
    const ok = await hb.humanClick(page, element, { moveFirst: false, preClickDelay: false, postClickDelay: false });
    assert.equal(ok, true);
    const kinds = page._calls.map(c => c[0]);
    assert.ok(kinds.includes('down'), 'trusted mousedown emitted');
    assert.ok(kinds.includes('up'), 'trusted mouseup emitted');
});

test('humanHover returns false for an element without a box', async () => {
    const page = makeMockPage();
    const { element } = makeMockElement({ box: null });
    const ok = await hb.humanHover(page, element, { hoverDuration: 0 });
    assert.equal(ok, false);
});

// ---- warmup ----

test('warmupPage skips gracefully when page has no mouse control', async () => {
    const page = makeMockPage({ withMouse: false });
    const result = await wm.warmupPage(page, { minDurationMs: 100, maxDurationMs: 150 });
    assert.equal(result.completed, false);
    assert.equal(result.reason, 'no-mouse');
});

test('warmupPage completes with phases when mouse control exists', async () => {
    const page = makeMockPage();
    const result = await wm.warmupPage(page, {
        minDurationMs: 80,
        maxDurationMs: 120,
        visitHomepage: false,
        returnToBlank: false,
        intensity: 0.5
    });
    assert.equal(result.completed, true);
    assert.ok(Array.isArray(result.phases) && result.phases.length > 0);
    assert.ok(typeof result.elapsedMs === 'number');
});

test('warmup budget is respected (regression: no fixed ~20s choreography)', async () => {
    const page = makeMockPage();
    const started = Date.now();
    const result = await wm.warmupPage(page, {
        durationMs: 100,
        visitHomepage: false,
        returnToBlank: false
    });
    const elapsed = Date.now() - started;
    assert.equal(result.completed, true);
    // Generous bound: a 100ms budget must never balloon into the old ~20s run.
    assert.ok(elapsed < 10000, `warmup took ${elapsed}ms, expected < 10000ms`);
});

test('performWarmup re-exports setHumanMouseEnabled for the CLI wiring', () => {
    assert.equal(typeof wm.setHumanMouseEnabled, 'function');
    assert.equal(typeof wm.performWarmup, 'function');
});

console.log('isolated human-behavior/warmup tests done');
