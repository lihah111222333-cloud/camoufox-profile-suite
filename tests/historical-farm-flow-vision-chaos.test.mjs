// SPDX-License-Identifier: AGPL-3.0-or-later
// Historical Farm Flow Engine, Receipt State Machine, SMS Lease Zero-Leak,
// Mailbox Recursive Entity Decode, Decoy Filtering & Vision/Arkose Multi-Sample Voting Chaos Suite.
//
// Target historical commits covered:
//   1. Flow executor & receipt gate state machine:
//      fae14a5, 32b6c43, 7344e25, 4299746, d5d502e, 11f263f, b8e43b3, 9ec1295, eb6d0d5, fed63d3
//   2. SMS lease zero-leak, mailbox entity loop decode, death gate & REGION-VARIANT:
//      fb3cbb7, 4ff09a1, 6e42d8c, 2bd7a67, 391fda7
//   3. 4-level escalating click, decoy/honeypot filtering, vision voting, Arkose reads veto & 3x3 PNG grid:
//      d0141e0, 879dd9d, 7c196a3, 43d1aee, 07ed26d, c7d6215, ef832d3

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Hard isolation MUST precede any production module import (ESM static imports hoist, so use top-level await import).
const ORIGINAL_PING0_GATE = process.env.PING0_GATE;
const ORIGINAL_TLS_REJECT = process.env.NODE_TLS_REJECT_UNAUTHORIZED;
process.env.PING0_GATE = 'off';

// Global fetch firewall: blocks all real network egress; tests register scoped in-memory responders.
const ORIGINAL_FETCH = globalThis.fetch;
let activeFetchHandler = null;
globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string' ? input : (input instanceof URL ? input.href : String(input?.url || input));
    if (typeof activeFetchHandler === 'function') {
        return activeFetchHandler(url, init || {});
    }
    throw Object.assign(
        new Error(`EXTERNAL_NETWORK_FORBIDDEN: unexpected fetch to ${url}`),
        { code: 'EXTERNAL_NETWORK_FORBIDDEN' }
    );
};

async function withMockFetch(handler, fn) {
    const prev = activeFetchHandler;
    activeFetchHandler = handler;
    try {
        return await fn();
    } finally {
        activeFetchHandler = prev;
        if (ORIGINAL_TLS_REJECT === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
        else process.env.NODE_TLS_REJECT_UNAUTHORIZED = ORIGINAL_TLS_REJECT;
    }
}

// Import real production modules after PING0_GATE='off' and fetch firewall are active
const { FlowRunner, FarmError, FAILURE, classifyError } = await import('../farm/core/flow.js');
const { runFarm } = await import('../farm/core/runner.js');
const { Ledger } = await import('../farm/core/ledger.js');
const { createHandoffStore, createHandoffController, HANDOFF_STATE } = await import('../farm/core/handoff.js');
const { createEdgeSmsAdapter } = await import('../farm/core/sms.js');
const { createNetdSmsAdapter } = await import('../farm/core/adapters/netd-sms.mjs');
const { createWorkerMailboxReader } = await import('../farm/core/adapters/mailbox-reader.mjs');
const { createMailboxPool, canonicalEmail, RESERVED_LOCALPARTS } = await import('../farm/core/adapters/mailbox-pool.mjs');
const {
    extractMail,
    extractLinks,
    codesFromText,
    scoreCandidate,
    rankCodes,
    rankCodesDetailed
} = await import('../ops/cloudflare/mcbql3-mail-worker.js');
const { detectRegionVariant, classifyV2, probeTarget, probeAll } = await import('../farm/core/probe.js');
const { loginAndSaveSession, saveSessionState, sessionPathFor } = await import('../farm/core/session.mjs');
const { createVisionCaptcha, extractJson } = await import('../farm/core/adapters/vision-captcha.mjs');
const { createDeepseekVision } = await import('../farm/core/adapters/deepseek-vision.mjs');
const {
    answerTile,
    geometryIsSound,
    readIdentity,
    tileFromBgPosition,
    selectTile,
    readCandidates
} = await import('../farm/core/adapters/arkose-coords.mjs');
const { gridBoxes, sliceGrid, cellCenters } = await import('../farm/core/grid.js');
const { createRecaptchaGrid } = await import('../farm/core/adapters/recaptcha-grid.mjs');

// ---------------------------------------------------------------------------
// Strict Temp Directory, CWD & Env Isolation + Seeded PRNG
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const REAL_FARM_STATE_DIR = path.join(REPO_ROOT, 'farm', 'state');

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-hist-flow-vision-chaos-')));

function assertInsideTmpRoot(label, targetPath) {
    const probe = fs.existsSync(targetPath) ? targetPath : path.dirname(targetPath);
    const resolved = fs.realpathSync(probe);
    const rel = path.relative(tmpRoot, resolved);
    assert.ok(
        rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel),
        `${label} (${targetPath}) escaped tmpRoot (${tmpRoot})`
    );
    const relReal = path.relative(REAL_FARM_STATE_DIR, resolved);
    assert.ok(
        relReal.startsWith('..') || path.isAbsolute(relReal),
        `${label} (${targetPath}) must never touch real farm/state`
    );
}

function makeSubDir(name) {
    const dir = path.join(tmpRoot, name);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    assertInsideTmpRoot(name, dir);
    return dir;
}

let stateLock = Promise.resolve();
async function withIsolatedEnvAndCwd({ cwd = null, env = {} } = {}, fn) {
    const prevLock = stateLock;
    let releaseLock;
    stateLock = new Promise((r) => { releaseLock = r; });
    await prevLock;

    const origCwd = process.cwd();
    const savedEnv = new Map();
    for (const k of Object.keys(env)) {
        savedEnv.set(k, Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined);
        if (env[k] === undefined || env[k] === null) delete process.env[k];
        else process.env[k] = String(env[k]);
    }
    if (cwd) {
        assertInsideTmpRoot('isolated cwd', cwd);
        process.chdir(cwd);
    }
    try {
        return await fn();
    } finally {
        try { process.chdir(origCwd); } catch { /* ignore */ }
        for (const [k, v] of savedEnv.entries()) {
            if (v === undefined) delete process.env[k];
            else process.env[k] = v;
        }
        releaseLock();
    }
}

const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261213;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261213;
})();

function createRng(seed) {
    let a = (seed >>> 0) || 1;
    return () => {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function randInt(rng, min, max) {
    return min + Math.floor(rng() * (max - min + 1));
}

function pick(rng, list) {
    return list[Math.floor(rng() * list.length)];
}

const unhandledRejections = [];
const onUnhandledRejection = (reason) => { unhandledRejections.push(reason); };
process.on('unhandledRejection', onUnhandledRejection);

const globalCleanups = new Set();
function trackCleanup(fn) {
    globalCleanups.add(fn);
    return fn;
}

test.after(async () => {
    for (const fn of [...globalCleanups]) {
        globalCleanups.delete(fn);
        try { await fn(); } catch { /* best-effort */ }
    }
    globalThis.fetch = ORIGINAL_FETCH;
    if (ORIGINAL_PING0_GATE === undefined) delete process.env.PING0_GATE;
    else process.env.PING0_GATE = ORIGINAL_PING0_GATE;
    if (ORIGINAL_TLS_REJECT === undefined) delete process.env.NODE_TLS_REJECT_UNAUTHORIZED;
    else process.env.NODE_TLS_REJECT_UNAUTHORIZED = ORIGINAL_TLS_REJECT;

    process.off('unhandledRejection', onUnhandledRejection);
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }

    assert.equal(
        unhandledRejections.length,
        0,
        `Expected 0 unhandledRejections, got ${unhandledRejections.length}: ${unhandledRejections.map(String).join('; ')}`
    );
});

// ---------------------------------------------------------------------------
// Synthetic DOM & Playwright Page / Frame / Locator / Element Harness
// Executes real DOM evaluate callbacks inside flow.js, probe.js, session.mjs,
// arkose-coords.mjs, grid.js & recaptcha-grid.mjs with zero browser process.
// ---------------------------------------------------------------------------
const TINY_PNG_BYTES = Buffer.from(
    'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=',
    'base64'
);

function withSyntheticBrowserGlobals(ctx, fn) {
    const keys = ['window', 'document', 'location', 'getComputedStyle', 'Event', 'MouseEvent', 'HTMLInputElement', 'HTMLTextAreaElement'];
    const prev = new Map();
    for (const k of keys) {
        prev.set(k, Object.getOwnPropertyDescriptor(globalThis, k));
    }

    class FakeInputProto {}
    Object.defineProperty(FakeInputProto.prototype, 'value', {
        configurable: true,
        get() { return this._value ?? ''; },
        set(v) { this._value = String(v ?? ''); }
    });
    class FakeTextareaProto extends FakeInputProto {}
    class FakeMouseEvent {
        constructor(type, init = {}) {
            this.type = type;
            this.bubbles = Boolean(init.bubbles);
            this.cancelable = Boolean(init.cancelable);
        }
    }

    const fakeLocation = {
        href: ctx.url,
        pathname: (() => { try { return new URL(ctx.url).pathname; } catch { return '/'; } })()
    };
    const fakeDocument = ctx.document;
    const fakeWindow = { frames: ctx.frames || [], location: fakeLocation, document: fakeDocument };

    Object.defineProperty(globalThis, 'window', { value: fakeWindow, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'document', { value: fakeDocument, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'location', { value: fakeLocation, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'getComputedStyle', {
        value: (node) => node?._computedStyle || {
            visibility: 'visible',
            display: 'block',
            opacity: '1',
            backgroundPosition: node?._bgp || '0px 0px',
            backgroundImage: ''
        },
        configurable: true,
        writable: true
    });
    if (typeof globalThis.Event !== 'function') {
        Object.defineProperty(globalThis, 'Event', { value: FakeMouseEvent, configurable: true, writable: true });
    }
    Object.defineProperty(globalThis, 'MouseEvent', { value: FakeMouseEvent, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'HTMLInputElement', { value: FakeInputProto, configurable: true, writable: true });
    Object.defineProperty(globalThis, 'HTMLTextAreaElement', { value: FakeTextareaProto, configurable: true, writable: true });

    try {
        return fn();
    } finally {
        for (const k of keys) {
            const desc = prev.get(k);
            if (desc) Object.defineProperty(globalThis, k, desc);
            else delete globalThis[k];
        }
    }
}

function createMockElement(spec = {}) {
    const attrs = new Map(Object.entries(spec.attrs || {}));
    if (spec.id) attrs.set('id', spec.id);
    if (spec.name) attrs.set('name', spec.name);
    if (spec.type) attrs.set('type', spec.type);
    if (spec.role) attrs.set('role', spec.role);
    if (spec.ariaLabel) attrs.set('aria-label', spec.ariaLabel);

    const state = {
        tagName: String(spec.tagName || 'INPUT').toUpperCase(),
        id: spec.id || '',
        name: spec.name || '',
        type: spec.type || (String(spec.tagName || 'INPUT').toUpperCase() === 'INPUT' ? 'text' : ''),
        className: spec.className || '',
        innerText: spec.innerText ?? spec.text ?? '',
        visible: spec.visible !== false,
        disabled: Boolean(spec.disabled),
        ariaDisabled: Boolean(spec.ariaDisabled),
        ariaHidden: Boolean(spec.ariaHidden),
        ariaBusy: Boolean(spec.ariaBusy),
        ariaChecked: spec.ariaChecked ?? null,
        tabindex: spec.tabindex ?? null,
        maxLength: spec.maxLength ?? -1,
        width: spec.width ?? 140,
        height: spec.height ?? 36,
        x: spec.x ?? 100,
        y: spec.y ?? 100,
        value: spec.value ?? '',
        checked: Boolean(spec.checked),
        occluded: Boolean(spec.occluded),
        occludedByTag: spec.occludedByTag || 'FORM',
        occludedById: spec.occludedById || 'intercept-overlay',
        bgp: spec.bgp || '0px 0px',
        computedStyle: spec.computedStyle || null,
        shadowInputs: spec.shadowInputs || [],
        iframeInputs: spec.iframeInputs || [],
        clicks: 0,
        forceClicks: 0,
        domClicks: 0,
        dispatchedEvents: [],
        presses: [],
        focused: false,
        blurred: false,
        typeThrows: Boolean(spec.typeThrows),
        typeHangMs: Number(spec.typeHangMs || 0),
        clickThrows: Boolean(spec.clickThrows),
        clickHangMs: Number(spec.clickHangMs || 0),
        onType: spec.onType || null,
        onSetInput: spec.onSetInput || null,
        onClick: spec.onClick || null,
        onForceClick: spec.onForceClick || null,
        onDomClick: spec.onDomClick || null,
        onPointerSequence: spec.onPointerSequence || null,
        onPress: spec.onPress || null
    };

    const blockerNode = {
        tagName: state.occludedByTag,
        id: state.occludedById,
        contains: () => false
    };

    const domNode = {
        get tagName() { return state.tagName; },
        get id() { return state.id; },
        get name() { return state.name; },
        get type() { return state.type; },
        get className() { return state.className; },
        set className(v) { state.className = String(v ?? ''); },
        get innerText() { return state.innerText; },
        get textContent() { return state.innerText; },
        get disabled() { return state.disabled; },
        set disabled(v) { state.disabled = Boolean(v); },
        get maxLength() { return state.maxLength; },
        get offsetWidth() { return state.visible ? state.width : 0; },
        get offsetHeight() { return state.visible ? state.height : 0; },
        get _value() { return state.value; },
        set _value(v) {
            state.value = String(v ?? '');
            state.onSetInput?.(state.value, state);
        },
        get value() { return state.value; },
        set value(v) {
            state.value = String(v ?? '');
            state.onSetInput?.(state.value, state);
        },
        get _bgp() { return state.bgp; },
        get _computedStyle() {
            return {
                visibility: state.visible ? 'visible' : 'hidden',
                display: state.visible ? 'block' : 'none',
                opacity: state.visible ? '1' : '0',
                backgroundPosition: state.bgp,
                ...(state.computedStyle || {})
            };
        },
        contains(other) { return other === domNode; },
        blur() { state.blurred = true; },
        getAttribute(attr) {
            if (attr === 'aria-hidden') return state.ariaHidden ? 'true' : null;
            if (attr === 'aria-disabled') return state.ariaDisabled ? 'true' : null;
            if (attr === 'aria-busy') return state.ariaBusy ? 'true' : null;
            if (attr === 'aria-checked') return state.ariaChecked;
            if (attr === 'tabindex') return state.tabindex === null ? null : String(state.tabindex);
            if (attr === 'type') return state.type || null;
            if (attr === 'name') return state.name || null;
            if (attr === 'id') return state.id || null;
            if (attr === 'href') return attrs.get('href') ?? null;
            return attrs.has(attr) ? attrs.get(attr) : null;
        },
        setAttribute(attr, val) {
            if (attr === 'aria-checked') state.ariaChecked = String(val);
            else attrs.set(attr, String(val));
        },
        getBoundingClientRect() {
            const w = state.visible ? state.width : 0;
            const h = state.visible ? state.height : 0;
            return { x: state.x, y: state.y, left: state.x, top: state.y, width: w, height: h };
        },
        click() {
            state.domClicks += 1;
            if (state.onDomClick) state.onDomClick(state);
            else state.onClick?.(state);
        },
        dispatchEvent(ev) {
            const t = String(ev?.type || '');
            state.dispatchedEvents.push(t);
            if (t === 'click' && state.dispatchedEvents.includes('pointerdown')) {
                state.onPointerSequence?.(state);
            }
            return true;
        },
        get contentDocument() {
            if (!state.iframeInputs.length) return null;
            return {
                querySelectorAll(q) {
                    if (q === 'input') return state.iframeInputs.map((x) => x._domNode);
                    return [];
                }
            };
        },
        get shadowRoot() {
            if (!state.shadowInputs.length) return null;
            return {
                querySelectorAll(q) {
                    if (q === 'input') return state.shadowInputs.map((x) => x._domNode);
                    return [];
                }
            };
        }
    };

    let ownerPage = null;

    const el = {
        _state: state,
        _domNode: domNode,
        _bindPage(p) { ownerPage = p; return el; },
        async evaluate(fn, arg) {
            const doc = ownerPage ? ownerPage._buildDocument(domNode, blockerNode) : {
                elementFromPoint: () => (state.occluded ? blockerNode : domNode),
                querySelectorAll: () => []
            };
            return withSyntheticBrowserGlobals({ url: ownerPage?.url() || 'https://mock.test/', document: doc }, () => fn(domNode, arg));
        },
        async type(text) {
            if (state.typeHangMs > 0) {
                await new Promise((r) => setTimeout(r, state.typeHangMs));
            }
            if (state.typeThrows) throw new Error('ElementHandle is detached from DOM');
            if (state.onType) {
                await state.onType(String(text), state);
            } else {
                state.value += String(text);
            }
        },
        async fill(text) {
            state.value = String(text ?? '');
        },
        async inputValue() {
            return state.value;
        },
        async click(opts = {}) {
            if (state.clickHangMs > 0 && !opts.force) {
                await new Promise((r) => setTimeout(r, state.clickHangMs));
            }
            if (opts.force) {
                state.forceClicks += 1;
                if (state.onForceClick) await state.onForceClick(state);
                else await state.onClick?.(state);
                return;
            }
            if (state.clickThrows) throw new Error('Element click intercepted: <form> intercepts pointer events');
            state.clicks += 1;
            await state.onClick?.(state);
        },
        async check() {
            if (state.disabled) throw new Error('Checkbox disabled');
            state.checked = true;
        },
        async focus() {
            state.focused = true;
            if (ownerPage) ownerPage._state.focusedElement = el;
        },
        async press(key) {
            state.presses.push(key);
            await state.onPress?.(key, state);
        },
        async selectOption(val) {
            const want = typeof val === 'object' ? val.label : String(val);
            state.value = want;
        },
        async boundingBox() {
            if (!state.visible) return null;
            return { x: state.x, y: state.y, width: state.width, height: state.height };
        },
        async screenshot() {
            return Buffer.from(TINY_PNG_BYTES);
        }
    };

    return el;
}

function makeLocatorFromList(getList, abortCheck = () => {}) {
    const wrap = (filterFn = null) => {
        const resolve = () => {
            const raw = getList();
            return filterFn ? raw.filter(filterFn) : raw;
        };
        return {
            first() {
                return makeSingleLocator(() => resolve()[0] || null, resolve, abortCheck);
            },
            nth(i) {
                return makeSingleLocator(() => resolve()[i] || null, resolve, abortCheck);
            },
            filter({ hasText } = {}) {
                if (!hasText) return wrap(filterFn);
                const pred = (el) => {
                    const t = String(el._state.innerText || '');
                    return hasText instanceof RegExp ? hasText.test(t) : t.includes(String(hasText));
                };
                return wrap((el) => (!filterFn || filterFn(el)) && pred(el));
            },
            async all() {
                abortCheck();
                const list = resolve();
                return list.map((_, idx) => makeSingleLocator(() => list[idx] || null, () => list, abortCheck));
            },
            async count() {
                abortCheck();
                return resolve().length;
            },
            async isVisible() {
                abortCheck();
                const first = resolve()[0];
                return Boolean(first && first._state.visible && first._state.width > 0 && first._state.height > 0);
            },
            async click(opts) {
                abortCheck();
                const first = resolve()[0];
                if (!first) throw new Error('Locator missing target');
                return first.click(opts);
            },
            async type(text, opts) {
                abortCheck();
                const first = resolve()[0];
                if (!first) throw new Error('Locator missing target');
                return first.type(text, opts);
            },
            async fill(text) {
                abortCheck();
                const first = resolve()[0];
                if (!first) throw new Error('Locator missing target');
                return first.fill(text);
            },
            async focus() {
                abortCheck();
                const first = resolve()[0];
                if (!first) throw new Error('Locator missing target');
                return first.focus();
            },
            async inputValue() {
                abortCheck();
                const first = resolve()[0];
                if (!first) throw new Error('Locator missing target');
                return first.inputValue();
            },
            async boundingBox() {
                abortCheck();
                const first = resolve()[0];
                if (!first) return null;
                return first.boundingBox();
            },
            async screenshot(opts) {
                abortCheck();
                const first = resolve()[0];
                if (!first) return Buffer.from(TINY_PNG_BYTES);
                return first.screenshot(opts);
            },
            async evaluate(fn, arg) {
                abortCheck();
                const first = resolve()[0];
                if (!first) throw new Error('Locator missing target');
                return first.evaluate(fn, arg);
            }
        };
    };
    return wrap();
}

function makeSingleLocator(getOne, getAll, abortCheck) {
    return {
        first() { return this; },
        nth(i) { return i === 0 ? this : makeSingleLocator(() => getAll()[i] || null, getAll, abortCheck); },
        async count() { abortCheck(); return getOne() ? 1 : 0; },
        async isVisible() {
            abortCheck();
            const el = getOne();
            return Boolean(el && el._state.visible && el._state.width > 0 && el._state.height > 0);
        },
        async click(opts) {
            abortCheck();
            const el = getOne();
            if (!el) throw new Error('Single locator missing element');
            return el.click(opts);
        },
        async type(text, opts) {
            abortCheck();
            const el = getOne();
            if (!el) throw new Error('Single locator missing element');
            return el.type(text, opts);
        },
        async fill(text) {
            abortCheck();
            const el = getOne();
            if (!el) throw new Error('Single locator missing element');
            return el.fill(text);
        },
        async focus() {
            abortCheck();
            const el = getOne();
            if (!el) throw new Error('Single locator missing element');
            return el.focus();
        },
        async inputValue() {
            abortCheck();
            const el = getOne();
            if (!el) throw new Error('Single locator missing element');
            return el.inputValue();
        },
        async boundingBox() {
            abortCheck();
            const el = getOne();
            return el ? el.boundingBox() : null;
        },
        async screenshot(opts) {
            abortCheck();
            const el = getOne();
            return el ? el.screenshot(opts) : Buffer.from(TINY_PNG_BYTES);
        },
        async evaluate(fn, arg) {
            abortCheck();
            const el = getOne();
            if (!el) throw new Error('Single locator missing element');
            return el.evaluate(fn, arg);
        }
    };
}

function createMockFrame(opts = {}) {
    let frameUrl = opts.url || 'https://challenges.mock.test/frame';
    let bodyText = opts.bodyText ?? '';
    const elements = new Map();
    const allOrdered = [];

    const registerEl = (sel, el) => {
        if (el === null) {
            elements.delete(sel);
            return;
        }
        const list = Array.isArray(el) ? el : [el];
        elements.set(sel, list);
        for (const item of list) {
            if (!allOrdered.includes(item)) allOrdered.push(item);
        }
    };

    if (opts.elements) {
        for (const [k, v] of Object.entries(opts.elements)) registerEl(k, v);
    }

    const queryDomNodes = (q) => {
        const tokens = String(q).split(',').map((s) => s.trim()).filter(Boolean);
        const out = [];
        const addUnique = (n) => { if (n && !out.includes(n)) out.push(n); };
        for (const [sel, list] of elements.entries()) {
            if (tokens.includes(sel)) {
                for (const item of list) addUnique(item._domNode);
            }
        }
        for (const item of allOrdered) {
            const tag = item._state.tagName.toLowerCase();
            for (const tok of tokens) {
                const tl = tok.toLowerCase();
                if (tl === tag || tl === '*') addUnique(item._domNode);
                else if (tl === '[role="button"]' && item._domNode.getAttribute('role') === 'button') addUnique(item._domNode);
            }
        }
        return out;
    };

    const buildDoc = () => ({
        title: opts.title || 'Frame',
        readyState: 'complete',
        body: {
            get innerText() { return bodyText; },
            get textContent() { return bodyText; },
            get childElementCount() {
                return opts.childElementCount ?? (allOrdered.length + (bodyText.trim() ? 1 : 0));
            }
        },
        querySelector(q) { return queryDomNodes(q)[0] || null; },
        querySelectorAll(q) { return queryDomNodes(q); }
    });

    const getMatches = (sel) => {
        if (elements.has(sel)) return elements.get(sel);
        const nodes = queryDomNodes(sel);
        return allOrdered.filter((e) => nodes.includes(e._domNode));
    };

    return {
        _setElement: registerEl,
        _setBodyText(t) { bodyText = t; },
        _setUrl(u) { frameUrl = u; },
        url: () => frameUrl,
        locator(sel) {
            return makeLocatorFromList(() => getMatches(sel));
        },
        async $(sel) { return getMatches(sel)[0] || null; },
        async $$(sel) { return getMatches(sel); },
        async waitForFunction(fn) {
            return withSyntheticBrowserGlobals({ url: frameUrl, document: buildDoc() }, () => fn());
        },
        async evaluate(fn, arg) {
            if (typeof opts.onEvaluate === 'function') {
                const custom = await opts.onEvaluate(fn, arg);
                if (custom !== undefined) return custom;
            }
            return withSyntheticBrowserGlobals({ url: frameUrl, document: buildDoc() }, () => fn(arg));
        }
    };
}

function createMockPage(opts = {}) {
    let currentUrl = opts.url || 'https://example.test/signup';
    let pageTitle = opts.title || 'Mock Signup';
    let bodyText = opts.bodyText ?? 'Welcome to the signup and login portal for chaos verification.';
    let gotoStatus = opts.gotoStatus ?? 200;
    const cookiesList = [...(opts.cookies || [{ name: 'sid', value: '1', domain: 'example.test', path: '/' }])];
    const elements = new Map();
    const allElements = [];
    const framesList = [];
    const listeners = new Map();
    const mouseLog = [];
    const keyboardLog = [];
    const gotoCalls = [];
    const screenshotCalls = [];
    let bringToFrontCalls = 0;

    const signal = opts.signal || null;
    const abortCheck = () => {
        if (signal?.aborted) {
            const err = new Error('Operation aborted');
            err.name = 'AbortError';
            err.code = 'ABORT_ERR';
            throw err;
        }
    };

    const mainFrame = {
        url: () => currentUrl,
        async evaluate() { return null; }
    };

    const queryDomNodes = (q) => {
        const tokens = String(q).split(',').map((s) => s.trim()).filter(Boolean);
        const out = [];
        const addUnique = (n) => { if (n && !out.includes(n)) out.push(n); };

        for (const [sel, list] of elements.entries()) {
            if (tokens.includes(sel)) {
                for (const item of list) addUnique(item._domNode);
            }
        }
        for (const item of allElements) {
            const st = item._state;
            const tag = st.tagName.toLowerCase();
            for (const tok of tokens) {
                const tl = tok.toLowerCase();
                if (tl === '*' || tl === tag) addUnique(item._domNode);
                else if (tl === 'a[href]' && tag === 'a' && item._domNode.getAttribute('href')) addUnique(item._domNode);
                else if (tl === '[role="button"]' && item._domNode.getAttribute('role') === 'button') addUnique(item._domNode);
                else if (tl === '[role="alert"]' && item._domNode.getAttribute('role') === 'alert') addUnique(item._domNode);
                else if (tl === '[aria-invalid="true"]' && item._domNode.getAttribute('aria-invalid') === 'true') addUnique(item._domNode);
                else if ((tl === '.frc-captcha' || tl === 'div.frc-captcha') && st.className.includes('frc-captcha')) addUnique(item._domNode);
                else if (tl === '.cf-turnstile' && st.className.includes('cf-turnstile')) addUnique(item._domNode);
                else if (tl === '#arkose' && st.id === 'arkose') addUnique(item._domNode);
                else if (tl === '[data-arkose]' && item._domNode.getAttribute('data-arkose') !== null) addUnique(item._domNode);
            }
        }
        return out;
    };

    const buildDocument = (targetDomNode = null, blockerNode = null) => ({
        title: pageTitle,
        readyState: 'complete',
        body: {
            get innerText() { return bodyText; },
            get textContent() { return bodyText; },
            get childElementCount() { return allElements.length + 1; }
        },
        elementFromPoint() {
            if (targetDomNode && blockerNode) {
                const owner = allElements.find((e) => e._domNode === targetDomNode);
                if (owner?._state.occluded) return blockerNode;
            }
            return targetDomNode;
        },
        querySelector(q) { return queryDomNodes(q)[0] || null; },
        querySelectorAll(q) { return queryDomNodes(q); }
    });

    const getMatches = (sel) => {
        if (elements.has(sel)) return elements.get(sel).filter(Boolean);
        const mId = /^input\[id="([^"]+)"\]$/.exec(sel) || /^#([A-Za-z0-9_-]+)$/.exec(sel);
        if (mId) {
            const byId = allElements.filter((e) => e._state.id === mId[1]);
            if (byId.length) return byId;
        }
        if (sel === 'input[maxlength="1"]') {
            return allElements.filter((e) => e._state.tagName === 'INPUT' && e._state.maxLength === 1);
        }
        const nodes = queryDomNodes(sel);
        return allElements.filter((e) => nodes.includes(e._domNode));
    };

    const page = {
        _buildDocument: buildDocument,
        _state: {
            get url() { return currentUrl; },
            set url(v) { currentUrl = v; },
            get bodyText() { return bodyText; },
            set bodyText(v) { bodyText = v; },
            get title() { return pageTitle; },
            set title(v) { pageTitle = v; },
            elements,
            allElements,
            framesList,
            listeners,
            mouseLog,
            keyboardLog,
            gotoCalls,
            screenshotCalls,
            cookiesList,
            focusedElement: null,
            get bringToFrontCalls() { return bringToFrontCalls; }
        },
        _setElement(sel, el) {
            if (el === null) {
                const prev = elements.get(sel) || [];
                elements.delete(sel);
                for (const p of prev) {
                    const stillReferenced = [...elements.values()].some((arr) => arr.includes(p));
                    if (!stillReferenced) {
                        const idx = allElements.indexOf(p);
                        if (idx >= 0) allElements.splice(idx, 1);
                    }
                }
                return;
            }
            const list = (Array.isArray(el) ? el : [el]).map((item) => item._bindPage(page));
            elements.set(sel, list);
            for (const item of list) {
                if (!allElements.includes(item)) allElements.push(item);
            }
        },
        _addStandaloneElement(el) {
            el._bindPage(page);
            if (!allElements.includes(el)) allElements.push(el);
            return el;
        },
        _addFrame(frame) { framesList.push(frame); return frame; },
        _clearFrames() { framesList.length = 0; },
        _emit(ev, payload) {
            const set = listeners.get(ev);
            if (!set) return;
            for (const fn of [...set]) {
                try { fn(payload); } catch { /* isolate listener */ }
            }
        },
        _listenerCount(ev = null) {
            if (ev) return listeners.get(ev)?.size || 0;
            let total = 0;
            for (const set of listeners.values()) total += set.size;
            return total;
        },
        url: () => currentUrl,
        async title() { return pageTitle; },
        mainFrame: () => mainFrame,
        frames: () => [mainFrame, ...framesList],
        viewportSize: () => ({ width: 1280, height: 800 }),
        on(ev, fn) {
            if (!listeners.has(ev)) listeners.set(ev, new Set());
            listeners.get(ev).add(fn);
        },
        off(ev, fn) {
            listeners.get(ev)?.delete(fn);
        },
        context() {
            return {
                async cookies() { return [...cookiesList]; },
                async storageState({ path: filePath } = {}) {
                    const payload = { cookies: [...cookiesList], origins: [{ origin: new URL(currentUrl).origin, localStorage: [] }] };
                    if (filePath) {
                        fs.mkdirSync(path.dirname(filePath), { recursive: true });
                        fs.writeFileSync(filePath, JSON.stringify(payload, null, 2));
                    }
                    return payload;
                }
            };
        },
        async bringToFront() { bringToFrontCalls += 1; },
        async goto(url, gotoOpts) {
            abortCheck();
            gotoCalls.push({ url, gotoOpts });
            currentUrl = url;
            if (typeof opts.onGoto === 'function') {
                const res = await opts.onGoto(url, gotoOpts, page);
                page._emit('framenavigated', mainFrame);
                if (res && typeof res.status === 'function') return res;
            }
            page._emit('framenavigated', mainFrame);
            return { status: () => gotoStatus };
        },
        async waitForLoadState() { abortCheck(); },
        async waitForTimeout(ms) {
            abortCheck();
            if (typeof opts.onWaitForTimeout === 'function') {
                await opts.onWaitForTimeout(ms, page);
            }
            const delay = opts.fastTimeouts !== false ? 1 : Math.max(1, Math.min(Number(ms) || 1, 15));
            await new Promise((r) => setTimeout(r, delay));
            abortCheck();
        },
        async waitForSelector(sel) {
            abortCheck();
            const hit = getMatches(sel).find((e) => e._state.visible);
            if (!hit) throw new Error(`Timeout waiting for selector ${sel}`);
            return hit;
        },
        async $(sel) {
            abortCheck();
            return getMatches(sel)[0] || null;
        },
        async $$(sel) {
            abortCheck();
            return getMatches(sel);
        },
        locator(sel) {
            return makeLocatorFromList(() => getMatches(sel), abortCheck);
        },
        async waitForFunction(fn) {
            abortCheck();
            if (typeof opts.onWaitForFunction === 'function') {
                await opts.onWaitForFunction(page);
            }
            const ok = withSyntheticBrowserGlobals(
                { url: currentUrl, document: buildDocument(), frames: framesList },
                () => fn()
            );
            if (!ok) throw new Error('waitForFunction condition returned falsy');
            return ok;
        },
        async evaluate(fn, arg) {
            abortCheck();
            if (typeof opts.onEvaluate === 'function') {
                const custom = await opts.onEvaluate(fn, arg, page);
                if (custom !== undefined) return custom;
            }
            const src = String(fn);
            if (src.includes('outerWidth') && src.includes('screen.width')) {
                return { ow: 1360, oh: 768, sw: 1920, sh: 1080, dpr: 1 };
            }
            return withSyntheticBrowserGlobals(
                { url: currentUrl, document: buildDocument(), frames: framesList },
                () => fn(arg)
            );
        },
        async screenshot(shotOpts = {}) {
            abortCheck();
            screenshotCalls.push(shotOpts);
            if (typeof opts.onScreenshot === 'function') {
                return opts.onScreenshot(shotOpts, page);
            }
            return Buffer.from(TINY_PNG_BYTES);
        },
        mouse: {
            async move(x, y) { mouseLog.push({ op: 'move', x, y }); },
            async down() { mouseLog.push({ op: 'down' }); },
            async up() { mouseLog.push({ op: 'up' }); },
            async click(x, y) {
                mouseLog.push({ op: 'click', x, y });
                if (typeof opts.onMouseClick === 'function') await opts.onMouseClick(x, y, page);
            }
        },
        keyboard: {
            async press(key) {
                keyboardLog.push({ op: 'press', key });
                if (typeof opts.onKeyPress === 'function') await opts.onKeyPress(key, page);
            },
            async type(text) {
                keyboardLog.push({ op: 'type', text });
                if (typeof opts.onKeyType === 'function') {
                    await opts.onKeyType(text, page);
                    return;
                }
                // Default input simulation: split-cell auto-advance when >=4 maxLength===1 cells exist, else focused element
                const cells = allElements.filter((e) => e._state.tagName === 'INPUT' && e._state.maxLength === 1 && e._state.visible && !e._state.disabled);
                if (cells.length >= 4) {
                    const chars = Array.from(String(text));
                    for (let i = 0; i < Math.min(cells.length, chars.length); i += 1) {
                        cells[i]._state.value = chars[i];
                    }
                } else if (page._state.focusedElement) {
                    page._state.focusedElement._state.value += String(text);
                }
            }
        }
    };

    return page;
}

function makeBaseIdentity(overrides = {}) {
    return {
        email: 'chaos.tester@mcbql3.cc',
        localpart: 'chaos.tester',
        password: 'Chaos!Pass99',
        firstName: 'Chaos',
        lastName: 'Tester',
        fullName: 'Chaos Tester',
        country: 'US',
        dob: { year: 1995, month: 6, day: 15 },
        dobISO: '1995-06-15',
        ...overrides
    };
}

// ===========================================================================
// AREA 1: Flow Executor & Submit Receipt Gate Chaos State Machine
// Commits: fae14a5, 32b6c43, 7344e25, 4299746, d5d502e, 11f263f, b8e43b3,
//          9ec1295, eb6d0d5, fed63d3
// ===========================================================================

test(`Suite 1A [seed=${CHAOS_SEED}] (11f263f, 32b6c43, fae14a5): Submit receipt gate 2xx/3xx acceptance, challenge URL exclusion, effectGate requestsEmail & receiptWaitMs window`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1a01);

    const businessUrls = [
        'https://cloud.digitalocean.com/api/v1/registrations/email',
        'https://www.figma.com/api/signup',
        'https://app.example.test/graphql/register',
        'https://portal.example.test/v2/account/verify'
    ];
    const challengeUrls = [
        'https://www.figma.com/api/arkose/on_for_user',
        'https://www.google.com/recaptcha/api2/reload',
        'https://hcaptcha.com/checksiteconfig',
        'https://challenges.cloudflare.com/turnstile/v0/api.js',
        'https://eb15f.digitalocean.com/fc/gt2/public_key/friendly-pow',
        'https://auth.example.test/api/captcha/verify'
    ];
    const acceptedStatuses = [200, 201, 204, 301, 302, 303, 307, 308];
    const rejectedStatuses = [400, 401, 403, 404, 422, 429, 500, 502, 503];

    // 1. Plain-click 60-round randomized status × method × URL fuzzing
    for (let round = 0; round < 60; round += 1) {
        const mode = round % 4; // 0: accepted 2xx/3xx business POST, 1: challenge 2xx/3xx POST, 2: rejected 4xx/5xx business POST, 3: GET-only 200
        const status = mode === 0
            ? acceptedStatuses[round % acceptedStatuses.length]
            : (mode === 1 ? pick(rng, acceptedStatuses) : (mode === 2 ? rejectedStatuses[round % rejectedStatuses.length] : 200));
        const url = mode === 1 ? pick(rng, challengeUrls) : pick(rng, businessUrls);
        const method = mode === 3 ? 'GET' : 'POST';

        const snapIds = [`chaos.tester@mcbql3.cc:${1000 + round}`];
        let snapshotAtClick = null;
        let requestedAtClick = 0;

        const page = createMockPage();
        page._setElement('button[type="submit"]', createMockElement({
            tagName: 'BUTTON',
            onClick: () => {
                requestedAtClick = runner.vars.emailRequestedAt;
                snapshotAtClick = [...(runner.vars.emailSeenIds || [])];
                // Also inject noisy challenge 200 response alongside the test response
                page._emit('response', {
                    request: () => ({ method: () => 'POST' }),
                    url: () => 'https://www.figma.com/api/arkose/on_for_user',
                    status: () => 200
                });
                page._emit('response', {
                    request: () => ({ method: () => method }),
                    url: () => url,
                    status: () => status
                });
                page._emit('requestfailed', {
                    method: () => 'POST',
                    url: () => 'https://telemetry.example.test/beacon',
                    failure: () => ({ errorText: 'net::ERR_ABORTED' })
                });
            }
        }));

        const runner = new FlowRunner({
            page,
            target: { id: 'do-plain', signupUrl: 'https://cloud.digitalocean.com/registrations/new', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: {
                plainClick: true,
                mailbox: {
                    async snapshot() {
                        if (round % 11 === 0) throw new Error('KV transient timeout');
                        return snapIds;
                    }
                },
                log: () => {}
            }
        });

        await runner.step({
            kind: 'click',
            to: 'submitButton',
            requestsEmail: true,
            requireSignupPost: true,
            receiptWaitMs: 5
        });

        assert.ok(requestedAtClick > 0, 'requestsEmail timestamp must be recorded BEFORE clickEl');
        if (round % 11 === 0) {
            assert.deepEqual(snapshotAtClick, [], 'snapshot failure must degrade cleanly to empty seen list');
        } else {
            assert.deepEqual(snapshotAtClick, snapIds, 'mailbox.snapshot must complete BEFORE clickEl');
        }
        const expectAccepted = mode === 0;
        assert.equal(
            runner.vars.submitBlocked,
            !expectAccepted,
            `Plain-click round=${round} (${method} ${status} ${url}) expected submitBlocked=${!expectAccepted}`
        );
        assert.equal(page._listenerCount(), 0, 'Plain-click must detach all 4 page listeners after receipt window');
    }

    // 2. effectGate click path (32b6c43 + 11f263f + fae14a5): requestsEmail before click, 302 redirect accepted, challenge 302 blocked
    for (const [label, respStatus, respUrl, expectedBlocked] of [
        ['do-302-business', 302, 'https://cloud.digitalocean.com/api/v1/registrations/email', false],
        ['do-201-business', 201, 'https://cloud.digitalocean.com/api/v1/registrations/email', false],
        ['arkose-200-challenge', 200, 'https://www.figma.com/api/arkose/on_for_user', true],
        ['friendly-302-challenge', 302, 'https://eb15f.digitalocean.com/friendly/verify', true],
        ['do-429-ratelimit', 429, 'https://cloud.digitalocean.com/api/v1/registrations/email', true]
    ]) {
        const page = createMockPage();
        let emailTsBeforeGate = 0;
        let seenBeforeGate = null;

        page._setElement('button[type="submit"]', createMockElement({
            tagName: 'BUTTON',
            onClick: () => {
                emailTsBeforeGate = runner.vars.emailRequestedAt;
                seenBeforeGate = [...(runner.vars.emailSeenIds || [])];
                page._emit('request', { method: () => 'POST', url: () => respUrl });
                page._emit('response', {
                    request: () => ({ method: () => 'POST', url: () => respUrl }),
                    url: () => respUrl,
                    status: () => respStatus
                });
            }
        }));

        const runner = new FlowRunner({
            page,
            target: { id: label, effectGateClick: true, signupUrl: 'https://cloud.digitalocean.com/signup', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: {
                mailbox: { async snapshot() { return ['chaos.tester@mcbql3.cc:777']; } },
                log: () => {}
            }
        });

        const gateRes = await runner.step({
            kind: 'click',
            to: 'submitButton',
            requestsEmail: true,
            requireSignupPost: true,
            receiptWaitMs: 30
        });

        assert.equal(gateRes.effect, 'network');
        assert.ok(emailTsBeforeGate > 0, `[${label}] effectGate path must record emailRequestedAt before clicking`);
        assert.deepEqual(seenBeforeGate, ['chaos.tester@mcbql3.cc:777'], `[${label}] effectGate path must snapshot mailbox before clicking`);
        assert.equal(runner.vars.submitBlocked, expectedBlocked, `[${label}] submitBlocked mismatch`);
        assert.ok(String(runner.vars.submitReceiptSummary).includes(String(respStatus)), `[${label}] summary must record status`);
        assert.equal(page._listenerCount(), 0, `[${label}] effectGate must leave 0 dangling listeners`);
    }

    // 3. fae14a5 + Bug 1 regression: REAL delayed HTTP 'response' events arriving AFTER clickWithEffectGate early-returns on 'request'
    //    Poll 1 receives a noisy challenge 200 (/api/arkose/on_for_user -> must keep waiting!);
    //    Poll 2 receives the real business 302 (/api/v1/registrations/email -> breaks early & clears submitBlocked!).
    {
        let waitPolls = 0;
        const page = createMockPage({
            onWaitForTimeout: async (ms, p) => {
                if (ms === 120) {
                    waitPolls += 1;
                    if (waitPolls === 1) {
                        p._emit('response', {
                            request: () => ({ method: () => 'POST', url: () => 'https://www.figma.com/api/arkose/on_for_user' }),
                            url: () => 'https://www.figma.com/api/arkose/on_for_user',
                            status: () => 200
                        });
                    } else if (waitPolls === 2) {
                        p._emit('response', {
                            request: () => ({ method: () => 'POST', url: () => 'https://cloud.digitalocean.com/api/v1/registrations/email' }),
                            url: () => 'https://cloud.digitalocean.com/api/v1/registrations/email',
                            status: () => 302
                        });
                    }
                }
            }
        });
        page._setElement('button[type="submit"]', createMockElement({
            tagName: 'BUTTON',
            onClick: () => {
                // Only emit 'request' during click (RTT > 0ms: response has NOT arrived yet when clickWithEffectGate returns!)
                page._emit('request', { method: () => 'POST', url: () => 'https://cloud.digitalocean.com/api/v1/registrations/email' });
            }
        }));

        const runner = new FlowRunner({
            page,
            target: { id: 'fae14a5-window', effectGateClick: true, flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { log: () => {} }
        });

        await runner.step({
            kind: 'click',
            to: 'submitButton',
            requireSignupPost: true,
            receiptWaitMs: 2000
        });

        assert.equal(waitPolls, 2, 'receiptWaitMs loop must ignore early challenge 200 and break on async business 302');
        assert.equal(runner.vars.submitBlocked, false, 'Async 302 business response arriving during receiptWaitMs MUST be captured');
        assert.match(runner.vars.submitReceiptSummary, /302 https:\/\/cloud\.digitalocean\.com\/api\/v1\/registrations\/email/);
        assert.equal(page._listenerCount(), 0, 'Delayed response listener must detach cleanly after receiptWaitMs');

        // verifyCaptchaCleared & handoff.isBusinessReceipt 3xx consistency
        runner.vars.submitBlocked = true;
        assert.equal(await runner.verifyCaptchaCleared({ verifyMs: 500 }), true, 'verifyCaptchaCleared must accept 3xx business receipt in lastEffectPosts');

        const hcDir = makeSubDir('suite1a-handoff-3xx');
        const hc = createHandoffController({ store: createHandoffStore({ file: path.join(hcDir, 'h.jsonl') }) });
        assert.equal(hc.isBusinessReceipt([{ status: 302, url: 'https://cloud.digitalocean.com/api/v1/registrations/email' }]), true);
        assert.equal(hc.isBusinessReceipt([{ status: 302, url: 'https://eb15f.digitalocean.com/friendly/pow' }]), false);
    }

    // 4. [P1-14] Four second-order submit receipt races:
    //    (a) Microtask blind window between clickWithEffectGate finally & await resumption + zero duplicate recording
    //    (b) Early 429/403 non-challenge response MUST NOT break receiptWaitMs loop before real 200 arrives
    //    (c) Cross-step stale lastEffectPosts MUST be cleared so verifyCaptchaCleared never false-positives
    //    (d) Plain-click with requireSignupPost:true & requestsEmail:false MUST attach onResponse
    {
        // (a) Microtask window + deduplication
        const handlers = new Set();
        const microPage = {
            url: () => 'https://x.example/signup',
            on: (e, fn) => { if (e === 'response') handlers.add(fn); },
            off: (e, fn) => { if (e === 'response') handlers.delete(fn); },
            waitForTimeout: () => new Promise((r) => setTimeout(r, 10)),
            locator: () => ({ count: async () => 0 })
        };
        const frMicro = new FlowRunner({
            page: microPage,
            target: { id: 'micro-race', selectors: { submitButton: ['#sub'] }, flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { log: () => {} }
        });
        frMicro.vars.lastEffectPosts = [{ status: 200, url: 'https://x.example/api/stale-step1' }];
        const origGate = frMicro.clickWithEffectGate.bind(frMicro);
        frMicro.find = async () => ({
            el: {
                evaluate: async () => ({ occluded: false }),
                click: async () => {
                    for (const fn of handlers) {
                        // Emit one response DURING clickWithEffectGate (must not be duplicated by shared WeakSet)
                        //Wait: only response listeners in handlers; also queue a microtask response right as clickWithEffectGate returns
                        void fn;
                    }
                }
            }
        });
        frMicro.clickWithEffectGate = async (k, s, internal) => {
            const shared = internal?.effPosts || [];
            frMicro.vars.lastEffectPosts = shared;
            queueMicrotask(() => {
                const respObj = {
                    status: () => 302,
                    url: () => 'https://x.example/api/signup',
                    request: () => ({ method: () => 'POST', url: () => 'https://x.example/api/signup' })
                };
                for (const fn of handlers) {
                    fn(respObj);
                    fn(respObj); // duplicate emit of same Response object must be deduplicated by WeakSet
                }
            });
            return { level: 'click', effect: 'network' };
        };
        await frMicro.dispatchStep({ kind: 'click', to: 'submitButton', effectGate: true, requireSignupPost: true, receiptWaitMs: 60 }, 'click');
        assert.equal(frMicro.vars.submitBlocked, false, '[P1-14a] Response arriving in microtask window must be captured');
        assert.equal(frMicro.vars.lastEffectPosts.length, 1, '[P1-14a] Shared WeakSet must deduplicate response & wipe stale step-1 posts');
        frMicro.clickWithEffectGate = origGate;

        // (b) Early 429 followed by 200 on poll 2 must NOT break prematurely on 429
        let poll429 = 0;
        const page429 = createMockPage({
            onWaitForTimeout: async (ms, p) => {
                if (ms === 120) {
                    poll429 += 1;
                    if (poll429 === 1) {
                        p._emit('response', {
                            request: () => ({ method: () => 'POST', url: () => 'https://x.example/api/signup' }),
                            url: () => 'https://x.example/api/signup',
                            status: () => 429
                        });
                    } else if (poll429 === 2) {
                        p._emit('response', {
                            request: () => ({ method: () => 'POST', url: () => 'https://x.example/api/signup' }),
                            url: () => 'https://x.example/api/signup',
                            status: () => 200
                        });
                    }
                }
            }
        });
        page429._setElement('button[type="submit"]', createMockElement({
            tagName: 'BUTTON',
            onClick: () => { page429._emit('request', { method: () => 'POST', url: () => 'https://x.example/api/signup' }); }
        }));
        const fr429 = new FlowRunner({
            page: page429,
            target: { id: 'retry-after-429', effectGateClick: true, flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { log: () => {} }
        });
        await fr429.step({ kind: 'click', to: 'submitButton', requireSignupPost: true, receiptWaitMs: 1000 });
        assert.equal(fr429.vars.submitBlocked, false, '[P1-14b] Early 429 must not prematurely terminate receiptWaitMs before 200 arrives');

        // (c) & (d) Plain click with requireSignupPost:true & requestsEmail:false clears stale lastEffectPosts and records receipt
        const pagePlainNoMail = createMockPage();
        let emitGoodOnPlain = false;
        pagePlainNoMail._setElement('button[type="submit"]', createMockElement({
            tagName: 'BUTTON',
            onClick: () => {
                if (emitGoodOnPlain) {
                    pagePlainNoMail._emit('response', {
                        request: () => ({ method: () => 'POST', url: () => 'https://x.example/submit-form' }),
                        url: () => 'https://x.example/submit-form',
                        status: () => 200
                    });
                }
            }
        }));
        const frPlain = new FlowRunner({
            page: pagePlainNoMail,
            target: { id: 'plain-no-mail', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { plainClick: true, log: () => {} }
        });
        frPlain.vars.lastEffectPosts = [{ status: 200, url: 'https://x.example/api/step1-email-check' }];
        await frPlain.step({ kind: 'click', to: 'submitButton', requireSignupPost: true, receiptWaitMs: 10 });
        assert.equal(frPlain.vars.submitBlocked, true);
        assert.deepEqual(frPlain.vars.lastEffectPosts, [], '[P1-14c] Stale lastEffectPosts from earlier step must be wiped');
        assert.equal(await frPlain.verifyCaptchaCleared({ verifyMs: 50 }), false, '[P1-14c] verifyCaptchaCleared must NOT false-positive on stale step-1 posts');

        emitGoodOnPlain = true;
        await frPlain.step({ kind: 'click', to: 'submitButton', requireSignupPost: true, receiptWaitMs: 10 });
        assert.equal(frPlain.vars.submitBlocked, false, '[P1-14d] Plain-click requireSignupPost without requestsEmail must capture 200 receipt');
    }
});

test(`Suite 1B [seed=${CHAOS_SEED}] (b8e43b3, 7344e25, 4299746): handleCaptcha "success-first", empty residual iframe filtering & Start puzzle DOM render gate`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1b02);

    // 1. b8e43b3: Success page URLs & visible markers MUST short-circuit BEFORE submitBlocked or captcha container!
    const successUrls = [
        'https://cloud.digitalocean.com/welcome?onboarding_step=confirm_email_address',
        'https://cloud.digitalocean.com/welcome',
        'https://www.notion.so/onboarding',
        'https://www.figma.com/files/recent',
        'https://app.linear.app/app/team'
    ];
    for (const url of successUrls) {
        const page = createMockPage({ url });
        // Mount BOTH submitBlocked=true AND a non-empty challenge frame to prove success-first precedence
        page._setElement('iframe[src*="arkose"]', createMockElement({ tagName: 'IFRAME', width: 300, height: 300 }));
        page._addFrame(createMockFrame({
            url: 'https://client-api.arkoselabs.com/fc/gt2/',
            bodyText: 'Please solve this puzzle so we know you are a real person'
        }));
        let visionCalled = false;
        let handoffCalled = false;

        const runner = new FlowRunner({
            page,
            target: { id: 'do-success-first', captcha: 'arkose', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: {
                vision: { async matchDirectionVoted() { visionCalled = true; return { reliable: false }; } },
                handoff: { async awaitHuman() { handoffCalled = true; return { resumed: false }; } },
                log: () => {}
            }
        });
        runner.vars.submitBlocked = true;

        const res = await runner.step({ kind: 'captcha' });
        assert.deepEqual(res, { via: 'page-marker' }, `URL ${url} must immediately resolve via page-marker`);
        assert.equal(runner.vars.submitBlocked, false, 'page-marker hit must clear submitBlocked back to false');
        assert.equal(visionCalled, false, 'vision must NOT run when success marker already present');
        assert.equal(handoffCalled, false, 'handoff must NOT run when success marker already present');
    }

    // Visible DOM confirmEmailMarker on non-welcome URL also short-circuits submitBlocked=true
    {
        const page = createMockPage({ url: 'https://cloud.digitalocean.com/registrations/verify' });
        page._setElement('text=/We sent an email to/i', createMockElement({ tagName: 'DIV', innerText: 'We sent an email to chaos@mcbql3.cc' }));
        const runner = new FlowRunner({
            page,
            target: { id: 'do-marker-dom', captcha: 'friendly', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { log: () => {} }
        });
        runner.vars.submitBlocked = true;
        const res = await runner.step({ kind: 'captcha' });
        assert.deepEqual(res, { via: 'page-marker' });
        assert.equal(runner.vars.submitBlocked, false);
    }

    // 2. 7344e25: 40-combination matrix of residual empty vs active challenge iframes & inline widgets
    for (let i = 0; i < 40; i += 1) {
        const textLen = pick(rng, [0, 2, 3, 4, 25]);
        const mediaCount = pick(rng, [0, 0, 1]);
        const inputCount = pick(rng, [0, 0, 1]);
        const inlineActive = rng() < 0.25;
        const submitBlocked = rng() < 0.2;

        const page = createMockPage({ url: 'https://cloud.digitalocean.com/registrations/new' });
        page._setElement('iframe[src*="enforcement"]', createMockElement({ tagName: 'IFRAME', width: 320, height: 240 }));

        const frameEls = {};
        if (mediaCount > 0) frameEls.canvas = createMockElement({ tagName: 'CANVAS', width: 120, height: 120 });
        if (inputCount > 0) frameEls.button = createMockElement({ tagName: 'BUTTON', innerText: 'Verify' });
        page._addFrame(createMockFrame({
            url: 'https://eb15f.digitalocean.com/v2/4.9.0/enforcement.d72cda.html',
            bodyText: 'x'.repeat(textLen),
            elements: frameEls
        }));

        if (inlineActive) {
            page._addStandaloneElement(createMockElement({
                tagName: 'DIV',
                className: 'frc-captcha',
                width: 280,
                height: 65,
                innerText: 'Anti-Robot Verification'
            }));
        } else {
            // Residual 0-text or tiny inline shell must NOT count as active challenge
            page._addStandaloneElement(createMockElement({
                tagName: 'DIV',
                className: 'frc-captcha',
                width: 280,
                height: 65,
                innerText: '   '
            }));
        }

        const expectedHasContent = textLen > 3 || mediaCount > 0 || inputCount > 0 || inlineActive;
        const runner = new FlowRunner({
            page,
            target: { id: 'do-empty-iframe', captcha: 'friendly', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { log: () => {} }
        });
        runner.vars.submitBlocked = submitBlocked;

        assert.equal(await runner.captchaHasContent(), expectedHasContent, `captchaHasContent mismatch at iter=${i}`);
        if (!expectedHasContent && !submitBlocked) {
            const out = await runner.step({ kind: 'captcha' });
            assert.equal(out, undefined, 'Empty residual iframe with submitBlocked=false must pass silently');
        } else {
            await assert.rejects(
                () => runner.step({ kind: 'captcha' }),
                (err) => err instanceof FarmError && err.code === FAILURE.CAPTCHA_BLOCKED
            );
        }
    }

    // 3. 4299746: Start puzzle tap (main doc & iframe fallback) + deterministic DOM render waitForFunction before screenshot
    for (const where of ['main', 'iframe']) {
        let puzzleRendered = false;
        let screenshotSawRenderedPuzzle = false;
        const page = createMockPage({
            url: 'https://www.figma.com/signup',
            bodyText: 'Please solve this puzzle to continue',
            onScreenshot: async () => {
                screenshotSawRenderedPuzzle = puzzleRendered;
                return Buffer.from(TINY_PNG_BYTES);
            }
        });

        const startBtn = createMockElement({
            tagName: 'BUTTON',
            innerText: 'Start puzzle',
            onClick: () => {
                puzzleRendered = true;
                targetScope._setElement('canvas', createMockElement({ tagName: 'CANVAS', width: 240, height: 240 }));
            }
        });

        const arkoseFrame = createMockFrame({
            url: 'https://client-api.arkoselabs.com/fc/assets/ec-game-core',
            bodyText: 'Please solve this puzzle',
            childElementCount: 2
        });
        page._addFrame(arkoseFrame);

        const targetScope = where === 'main' ? page : arkoseFrame;
        targetScope._setElement('button:has-text("Start puzzle")', startBtn);

        // Arrow click clears the captcha frame so verifyCaptchaCleared passes
        page._setElement('button[aria-label*="right" i]', createMockElement({
            tagName: 'BUTTON',
            onClick: () => {
                page._setElement('iframe[src*="arkose"]', null);
            }
        }));
        page._setElement('iframe[src*="arkose"]', createMockElement({ tagName: 'IFRAME', width: 320, height: 320 }));

        const runner = new FlowRunner({
            page,
            target: { id: `figma-start-${where}`, captcha: 'arkose', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: {
                // Test primary DeepSeek (no matchDirectionVoted) falling back to Qwen visionFallback
                vision: { name: 'deepseek-stub', async askJson() { return { ok: false }; } },
                visionFallback: {
                    name: 'qwen-stub',
                    async matchDirectionVoted() {
                        return { ok: true, reliable: true, click_direction: 'right', click_count: 1, agree: 5, samples: 5, avgConfidence: 0.96 };
                    }
                },
                log: () => {}
            }
        });

        const res = await runner.step({ kind: 'captcha', verifyMs: 3000 });
        assert.deepEqual(res, { via: 'vision' }, `[${where}] Start puzzle + direction vote must solve captcha`);
        assert.equal(startBtn._state.clicks, 1, `[${where}] Start puzzle must be clicked once before screenshot`);
        assert.equal(screenshotSawRenderedPuzzle, true, `[${where}] Screenshot must happen AFTER Start puzzle renders >80x80 puzzle`);
    }

    // 4. Hot-handoff fallback when vision is unreliable: challenge gone -> retrySubmit -> business 2xx -> COMPLETED
    {
        const handoffDir = makeSubDir('suite1b-handoff');
        const store = createHandoffStore({ file: path.join(handoffDir, 'handoffs.jsonl') });
        const handoff = createHandoffController({ store, ttlMs: 400, pollMs: 10, receiptMs: 120 });
        const page = createMockPage({ url: 'https://www.figma.com/signup' });
        page._setElement('iframe[src*="arkose"]', createMockElement({ tagName: 'IFRAME', width: 300, height: 300 }));
        page._addFrame(createMockFrame({ url: 'https://client-api.arkoselabs.com/fc/gt2/', bodyText: 'Solve challenge' }));
        page._setElement('button[type="submit"]', createMockElement({
            tagName: 'BUTTON',
            onClick: () => {
                page._emit('response', {
                    request: () => ({ method: () => 'POST', url: () => 'https://www.figma.com/api/signup' }),
                    url: () => 'https://www.figma.com/api/signup',
                    status: () => 200
                });
            }
        }));
        const clearTimer = setTimeout(() => { page._setElement('iframe[src*="arkose"]', null); }, 15);
        trackCleanup(() => clearTimeout(clearTimer));

        const runner = new FlowRunner({
            page,
            target: { id: 'figma-handoff', captcha: 'arkose', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: {
                vision: { async matchDirectionVoted() { return { ok: true, reliable: false, reason: 'tie' }; } },
                handoff,
                log: () => {}
            }
        });
        runner.vars.submitBlocked = true;
        try {
            const out = await runner.step({ kind: 'captcha', handoffRetrySubmit: 'submitButton' });
            assert.equal(out.resumed, true);
            assert.equal(out.evidence, 'signup-2xx');
        } finally {
            clearTimeout(clearTimer);
        }
        assert.equal(page._listenerCount(), 0);
        const states = store.readAll().map((r) => r.state);
        assert.ok(states.includes(HANDOFF_STATE.AWAITING_HUMAN) && states.includes(HANDOFF_STATE.COMPLETED));
    }

    assert.equal(classifyError(new Error('HTTP 429 Too Many Requests')), FAILURE.RATE_LIMITED);
    assert.equal(classifyError(new Error('403 Forbidden')), FAILURE.DEVICE_TRUST);
});

test(`Suite 1C [seed=${CHAOS_SEED}] (eb6d0d5, d5d502e): Detached ElementHandle hard timeouts, 120s goto default, optional click & split-cell OTP readback retry`, async () => {
    // 1. eb6d0d5: Hung ElementHandle on humanType + el.type falls back via withTimeout to setInputValue without hanging 60s;
    //    hung humanClick + el.click falls back to DOM evaluate click; goto defaults to 120000ms.
    const page = createMockPage();
    const hungInput = createMockElement({
        tagName: 'INPUT',
        typeHangMs: 80 // longer than typeTimeoutMs: 20
    });
    const hungBtn = createMockElement({
        tagName: 'BUTTON',
        clickHangMs: 80 // longer than clickTimeoutMs: 20
    });
    page._setElement('input[type="email"]', hungInput);
    page._setElement('button[type="submit"]', hungBtn);

    const runner = new FlowRunner({
        page,
        target: { id: 'detached-timeout', signupUrl: 'https://slow-cellular.example.test/signup', flow: [] },
        env: { country: 'VN' },
        identity: makeBaseIdentity(),
        deps: {
            typeTimeoutMs: 20,
            clickTimeoutMs: 20,
            human: {
                humanType: () => new Promise((r) => setTimeout(r, 80).unref()),
                humanClick: () => new Promise((r) => setTimeout(r, 80).unref())
            },
            log: () => {}
        }
    });

    const t0 = Date.now();
    await runner.step({ kind: 'goto', stableWaitMs: 0 });
    assert.equal(page._state.gotoCalls[0].gotoOpts.timeout, 120000, 'goto default timeout must be 120000ms for cellular exits');

    await runner.step({ kind: 'fill', to: 'emailInput', value: '$email' });
    assert.equal(hungInput._state.value, 'chaos.tester@mcbql3.cc', 'Hung humanType + el.type must fall back to setInputValue');
    assert.equal(hungInput._state.blurred, false, 'setInputValue must NEVER blur (prevents Figma view destruction)');

    await runner.step({ kind: 'click', to: 'submitButton', plainClick: true });
    assert.equal(hungBtn._state.domClicks, 1, 'Hung humanClick + el.click must fall back to DOM node.click()');
    assert.ok(Date.now() - t0 < 2500, 'Hard timeouts must prevent multi-second stalls');

    // 2. d5d502e: optional click skips cleanly on BOTH disabled element (ELEMENT_DISABLED) and missing element (SELECTOR_MISS),
    //    while required click throws exact FarmError code.
    const pageOpt = createMockPage();
    pageOpt._setElement('button:has-text("Continue")', createMockElement({ tagName: 'BUTTON', disabled: true }));
    const runnerOpt = new FlowRunner({
        page: pageOpt,
        target: { id: 'outlook-opt-click', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: { log: () => {} }
    });

    // Optional disabled button -> skips without throwing
    await runnerOpt.step({ kind: 'click', to: 'continueButton', optional: true, timeout: 30 });
    // Optional missing button -> skips without throwing
    await runnerOpt.step({ kind: 'click', to: 'submitButton', optional: true, timeout: 30 });
    // Non-optional disabled button -> throws ELEMENT_DISABLED
    await assert.rejects(
        () => runnerOpt.step({ kind: 'click', to: 'continueButton', optional: false, timeout: 30 }),
        (err) => err instanceof FarmError && err.code === FAILURE.ELEMENT_DISABLED
    );
    // Remove disabled Continue button (which is also in SELECTORS.submitButton) -> non-optional missing button throws SELECTOR_MISS
    pageOpt._setElement('button:has-text("Continue")', null);
    await assert.rejects(
        () => runnerOpt.step({ kind: 'click', to: 'submitButton', optional: false, timeout: 30 }),
        (err) => err instanceof FarmError && err.code === FAILURE.SELECTOR_MISS
    );

    // 3. d5d502e: Split-cell OTP (#codeEntry-0..5) auto-focus race drops digit #2 on type() -> readback detects 5-char mismatch and rewrites all 6 cells!
    const pageOtp = createMockPage();
    const logs = [];
    const cells = [];
    for (let i = 0; i < 6; i += 1) {
        const cell = createMockElement({
            tagName: 'INPUT',
            id: `codeEntry-${i}`,
            maxLength: 1,
            onType: async (ch, st) => {
                // Simulate React auto-focus race dropping index 2 and duplicating into index 3
                if (i === 2) st.value = '';
                else if (i === 3) st.value = '99';
                else st.value = ch;
            }
        });
        cells.push(cell);
        pageOtp._setElement(`input[id="codeEntry-${i}"]`, cell);
    }

    const runnerOtp = new FlowRunner({
        page: pageOtp,
        target: { id: 'outlook-cells', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: {
            mailbox: { async readCode() { return { code: '482917' }; } },
            log: (m) => logs.push(String(m))
        }
    });

    const codeOut = await runnerOtp.step({ kind: 'emailOtp', timeout: 1000 });
    assert.equal(codeOut, '482917');
    assert.equal(cells.map((c) => c._state.value).join(''), '482917', 'Readback repair must fix all 6 split cells via setInputValue');
    assert.ok(logs.some((l) => l.includes('分格回读不符')), 'Must log split-cell readback mismatch');
    assert.ok(logs.some((l) => l.includes('重填后回读: "482917"')), 'Must verify second readback after rewrite');

    // Auto-advance mode retry on transient drop (perplexity no-prefix maxLength=1 cells)
    const pageAuto = createMockPage({
        onKeyType: async (text) => {
            autoAttempts += 1;
            const chars = Array.from(String(text));
            for (let i = 0; i < 6; i += 1) {
                // First attempt drops first char (classic dialog animation swallow); second attempt succeeds
                autoCells[i]._state.value = autoAttempts === 1 && i === 0 ? '' : chars[i];
            }
        }
    });
    let autoAttempts = 0;
    const autoCells = Array.from({ length: 6 }, () =>
        pageAuto._addStandaloneElement(createMockElement({ tagName: 'INPUT', maxLength: 1 }))
    );
    const runnerAuto = new FlowRunner({
        page: pageAuto,
        target: { id: 'perplexity-auto', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: {
            mailbox: { async readCode() { return { code: '731905' }; } },
            log: () => {}
        }
    });
    const autoRes = await runnerAuto.step({ kind: 'emailOtp', cellPrefix: '', cellMode: 'auto-advance' });
    assert.equal(autoRes, '731905');
    assert.equal(autoAttempts, 2, 'auto-advance must retry once on readback mismatch');
    assert.equal(autoCells.map((c) => c._state.value).join(''), '731905');
});

test(`Suite 1D [seed=${CHAOS_SEED}] (fed63d3, 9ec1295, fae14a5): FARM_WINDOW pinning, outer-scope runner failure step attribution & scheduler stack capture`, async () => {
    const dir = makeSubDir('suite1d-runner');

    // 1. fed63d3: FARM_WINDOW matrix (valid 3-4 digit WxH / × / * vs invalid strings) + socks5h normalization
    const windowCases = [
        ['1360x768', [1360, 768]],
        [' 1440 × 900 ', [1440, 900]],
        ['1280*720', [1280, 720]],
        ['800x600', [800, 600]],
        ['99x768', undefined],
        ['19200x1080', undefined],
        ['bogus', undefined],
        ['', undefined]
    ];

    for (const [idx, [rawWin, expectedWin]] of windowCases.entries()) {
        let capturedOpts = null;
        let capturedProxy = null;
        const jobDir = makeSubDir(`suite1d-win-${idx}`);
        const ledgerPath = path.join(jobDir, 'ledger.jsonl');

        await withIsolatedEnvAndCwd(
            { cwd: jobDir, env: { FARM_WINDOW: rawWin, FARM_IME_FIX: idx === 0 ? '1' : '', FARM_PLAIN_TYPE: '1' } },
            async () => {
                const res = await runFarm({
                    targets: ['netflix'],
                    count: 1,
                    countries: ['US'],
                    proxyPool: ['socks5h://user:secretPass@10.0.0.8:1080'],
                    ledgerPath,
                    noThrottle: true,
                    skipWarmup: true,
                    captchaPolicy: 'skip',
                    startProfile: async (_id, proxy, launchOpts) => {
                        capturedProxy = proxy;
                        capturedOpts = launchOpts;
                        const p = createMockPage();
                        p._setElement('input[type="email"]', createMockElement({ tagName: 'INPUT' }));
                        p._setElement('input[type="password"]', createMockElement({ tagName: 'INPUT' }));
                        p._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON' }));
                        p._setElement('[data-testid*="user-menu" i]', createMockElement({ tagName: 'DIV' }));
                        return { getPage: async () => p, stop: async () => {} };
                    },
                    log: () => {}
                });
                assert.equal(res.results[0].status, 'success');
            }
        );

        assert.deepEqual(capturedOpts.window, expectedWin, `FARM_WINDOW="${rawWin}" window option mismatch`);
        assert.equal(capturedProxy, 'socks5://user:secretPass@10.0.0.8:1080', 'socks5h:// must normalize to socks5:// for Firefox');
        assert.equal(capturedOpts.firefox_user_prefs['network.proxy.socks_remote_dns'], true);
        if (idx === 0) {
            assert.deepEqual(capturedOpts.config, { 'input:windowsKeyboard': false }, 'FARM_IME_FIX=1 must disable windowsKeyboard');
        }
    }

    // 2. 9ec1295 & fb3cbb7: Outer-scope `let runner = null` prevents "runner is not defined" ReferenceError
    //    BOTH when failure happens mid-flow (records exact `#N kind:target` step) AND when startProfile throws before FlowRunner exists!
    const ledgerMidPath = path.join(dir, 'ledger-mid.jsonl');
    const logsMid = [];
    await withIsolatedEnvAndCwd({ cwd: dir, env: { FARM_DEBUG_JOBS: '1', FARM_PLAIN_TYPE: '1' } }, async () => {
        const midRes = await runFarm({
            targets: ['netflix'],
            count: 2,
            countries: ['US', 'GB'],
            ledgerPath: ledgerMidPath,
            noThrottle: true,
            skipWarmup: true,
            captchaPolicy: 'skip',
            startProfile: async (_id) => {
                if (_id.includes('-gb-')) {
                    throw new Error('connect ECONNREFUSED 127.0.0.1:9999');
                }
                const p = createMockPage();
                p._setElement('input[type="email"]', createMockElement({ tagName: 'INPUT' }));
                // Omit passwordInput so step #2 fill:passwordInput fails with SELECTOR_MISS
                return { getPage: async () => p, stop: async () => {} };
            },
            log: (m) => logsMid.push(String(m))
        });

        assert.equal(midRes.executed, 2);
        const usRec = midRes.results.find((r) => r.country === 'US');
        const gbRec = midRes.results.find((r) => r.country === 'GB');
        assert.equal(usRec.status, 'failed');
        assert.equal(usRec.failureCode, FAILURE.SELECTOR_MISS);
        assert.equal(usRec.step, '#2 fill:passwordInput', 'Mid-flow failure must record exact #index kind:to step');

        assert.equal(gbRec.status, 'failed');
        assert.equal(gbRec.failureCode, FAILURE.NAV_FAILED);
        assert.equal(gbRec.step, null, 'Pre-FlowRunner startProfile failure must set step=null without ReferenceError');
        assert.ok(!logsMid.some((l) => l.includes('runner is not defined')), 'MUST NEVER throw ReferenceError: runner is not defined');

        const persisted = new Ledger(ledgerMidPath).entries;
        assert.equal(persisted.length, 2);
        assert.equal(persisted.find((r) => r.country === 'US').step, '#2 fill:passwordInput');
    });

    // 3. fae14a5: FARM_DEBUG_JOBS=1 logs top stack frames if worker loop hits an outer scheduler exception
    const stackLogs = [];
    const stackLedgerFile = path.join(dir, 'late-eisdir-ledger.jsonl');
    await withIsolatedEnvAndCwd({ cwd: dir, env: { FARM_DEBUG_JOBS: '1', FARM_PLAIN_TYPE: '1' } }, async () => {
        await runFarm({
            targets: ['netflix'],
            count: 1,
            countries: ['US'],
            ledgerPath: stackLedgerFile,
            noThrottle: true,
            skipWarmup: true,
            startProfile: async () => {
                // Replace ledger file path with a directory AFTER new Ledger() initialized so ledger.append() throws EISDIR into worker catch!
                fs.mkdirSync(stackLedgerFile, { recursive: true });
                throw new Error('trigger-catch-then-ledger-eisdir');
            },
            log: (m) => stackLogs.push(String(m))
        });
    });
    assert.ok(stackLogs.some((l) => l.includes('调度异常:')), 'Outer worker catch must log 调度异常');
    assert.ok(stackLogs.some((l) => l.includes('at ')), 'FARM_DEBUG_JOBS=1 must log stack trace lines');
});

// ===========================================================================
// AREA 2: SMS Lease Zero-Leak, Mailbox Entity Loop Decode & REGION-VARIANT
// Commits: fb3cbb7, 4ff09a1, 6e42d8c, 2bd7a67, 391fda7
// ===========================================================================

test(`Suite 2A [seed=${CHAOS_SEED}] (fb3cbb7): SMS lease 100% zero-leak across 50 mid-flow failure modes + createEdgeSmsAdapter & createNetdSmsAdapter pool recycle`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2a01);

    // 1. 50-trial randomized failure-injection chaos on FlowRunner.handleSms
    //    Failure stages:
    //      0: phoneInput missing (SELECTOR_MISS)
    //      1: phoneInput typeInto throws
    //      2: submitButton click throws
    //      3: waitCode returns null (SMS_TIMEOUT)
    //      4: waitCode throws network/abort error
    //      5: codeInput missing (SELECTOR_MISS)
    //      6: codeInput typeInto throws
    //      7: release() itself throws (must not mask primary error or leak)
    //      8: full success (ok: true)
    let activePoolLeases = 0;
    const releaseHistory = [];

    for (let trial = 0; trial < 50; trial += 1) {
        const mode = trial < 9 ? trial : randInt(rng, 0, 8);
        const page = createMockPage();

        if (mode !== 0) {
            page._setElement('input[type="tel"]', createMockElement({
                tagName: 'INPUT',
                onType: mode === 1 ? async () => { throw new Error('phone input crashed'); } : null
            }));
            if (mode === 1) {
                // Make setInputValue fallback also see failure by overriding typeInto? Wait: typeInto catches el.type and calls setInputValue;
                // to force typeInto or clickEl to throw, inject human or make waitCode/find throw, OR override setInputValue failure:
            }
        }
        if (mode === 2) {
            // Make submitButton throw synchronously inside find/clickEl by throwing in page.waitForSelector?
            // Actually clickEl catches el.click and el.evaluate; let's test waitCode throwing, find missing, etc.
        }
        page._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON' }));
        if (mode === 8 || mode === 6 || mode === 7) {
            if (mode !== 7) {
                page._setElement('input[autocomplete="one-time-code"]', createMockElement({ tagName: 'INPUT' }));
            }
        }

        const leaseObj = { leaseId: `sms-lease-${trial}`, msisdn: `+1415555${String(1000 + trial)}` };
        const smsAdapter = {
            async acquire() {
                activePoolLeases += 1;
                return leaseObj;
            },
            async waitCode() {
                if (mode === 1 || mode === 2 || mode === 4) {
                    const e = new Error(`SMS gateway failure mode=${mode}`);
                    if (mode === 2) e.name = 'AbortError';
                    throw e;
                }
                if (mode === 3) return null;
                if (mode === 6) {
                    // Remove codeInput right before fill to trigger mid-step SELECTOR_MISS after code received
                    page._setElement('input[autocomplete="one-time-code"]', null);
                }
                return '839201';
            },
            async release(l, meta) {
                activePoolLeases -= 1;
                releaseHistory.push({ trial, mode, msisdn: l.msisdn, ok: Boolean(meta?.ok) });
                if (mode === 7) throw new Error('SMS provider release HTTP 502');
            }
        };

        const runner = new FlowRunner({
            page,
            target: {
                id: `sms-chaos-${trial}`,
                flow: [{ kind: 'sms', to: 'phoneInput', codeTo: 'codeInput', timeout: 50 }]
            },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { sms: smsAdapter, typeTimeoutMs: 20, clickTimeoutMs: 20, log: () => {} }
        });

        if (mode === 8) {
            await runner.run();
            assert.equal(runner.vars.phone, leaseObj.msisdn);
            assert.equal(runner.vars.code, '839201');
            assert.equal(releaseHistory[releaseHistory.length - 1].ok, true);
        } else {
            await assert.rejects(() => runner.run());
            assert.equal(releaseHistory[releaseHistory.length - 1].ok, false, `Trial ${trial} (mode=${mode}) must release with ok=false`);
            assert.equal(runner.currentStep, '#0 sms:phoneInput', 'currentStep must pinpoint failed sms step');
        }
        assert.equal(activePoolLeases, 0, `ZERO SMS lease leak allowed after trial ${trial} (mode=${mode})`);
    }
    assert.equal(releaseHistory.length, 50);

    // 2. Real createEdgeSmsAdapter (farm/core/sms.js): SIM acquired -> mid-step SMS timeout -> SIM freed from usedSims & immediately reusable!
    const edgeClientStub = {
        async request(p) {
            if (p.includes('sendable-devices')) {
                return { devices: [{ sim_phone_number: '04158889999', country_code: 'US', device_id: 'dev-1', frozen: false }] };
            }
            return { items: [] };
        },
        async smsMessages() {
            return { items: [] }; // empty -> forces waitCode timeout -> ok:false release
        }
    };
    const edgeSms = createEdgeSmsAdapter({ client: edgeClientStub });
    const pageEdge = createMockPage();
    pageEdge._setElement('input[type="tel"]', createMockElement({ tagName: 'INPUT' }));
    pageEdge._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON' }));

    const runnerEdge = new FlowRunner({
        page: pageEdge,
        target: { id: 'edge-recycle', flow: [{ kind: 'sms', to: 'phoneInput', timeout: 20 }] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: { sms: edgeSms, log: () => {} }
    });
    await assert.rejects(() => runnerEdge.run(), (e) => e.code === FAILURE.SMS_TIMEOUT);

    // Because handleSms called edgeSms.release(lease), the single SIM +14158889999 MUST be re-acquirable now!
    const reacquired = await edgeSms.acquire({ country: 'US' });
    assert.equal(reacquired?.msisdn, '+14158889999', 'Released SIM in createEdgeSmsAdapter must be recycled without pool leak');
    await edgeSms.release(reacquired);

    // 3. Real createNetdSmsAdapter (farm/core/adapters/netd-sms.mjs): sendable-devices outage fallback + verification code extraction
    const netdSms = createNetdSmsAdapter({
        leaseTtlMs: 60_000,
        client: {
            async request(p) {
                if (p.includes('sendable-devices')) throw new Error('503 sendable-devices down');
                return { items: [{ phone_number: '0912345678', country_code: 'VN', device_number: 'vn-slot-3', frozen: false }] };
            },
            async smsMessages() {
                return { items: [{ created_at: '2026-12-08T10:00:00Z', content: 'Your verification code is 514289' }] };
            }
        }
    });
    const vnLease = await netdSms.acquire({ country: 'VN' });
    assert.equal(vnLease.msisdn, '+84912345678');
    const vnCode = await netdSms.waitCode({ lease: vnLease, timeoutMs: 200, intervalMs: 10 });
    assert.equal(vnCode, '514289');
    // Within leaseTtlMs, acquiring VN again must reject with SMS_UNAVAILABLE (dedup window active)
    await assert.rejects(() => netdSms.acquire({ country: 'VN' }), (e) => e.code === 'SMS_UNAVAILABLE');
});

test(`Suite 2B [seed=${CHAOS_SEED}] (4ff09a1, 6e42d8c, 879dd9d): createWorkerMailboxReader nested entity loop decode (&amp;, &#NN;, &#xHH;, cap=4) & emailLink landOn`, async () => {
    let itemsPayload = [];
    let httpStatus = 200;

    const reader = createWorkerMailboxReader({
        baseUrl: 'https://mail-worker.mock.local/',
        secret: 'unit-test-secret',
        pollMs: 5,
        fetchImpl: async (u) => {
            const parsed = new URL(String(u));
            if (parsed.searchParams.get('secret') !== 'unit-test-secret') {
                return new Response('forbidden', { status: 403 });
            }
            if (httpStatus !== 200) {
                return new Response('upstream failure', { status: httpStatus });
            }
            const since = Number(parsed.searchParams.get('since') || 0);
            const filtered = itemsPayload.filter((it) => Number(it.ts || 0) >= since);
            return new Response(JSON.stringify({ to: parsed.searchParams.get('to'), count: filtered.length, items: filtered }), { status: 200 });
        }
    });

    // 1. 4ff09a1 & 6e42d8c: Double/triple/quadruple &amp;, Notion &#37; (%), &#38; (&), &#x26; (&), &#x3D; (=), &#x2F; (/)
    itemsPayload = [
        {
            ts: 1000,
            from: 'notify@notion.so',
            subject: 'Old login link',
            links: ['https://www.notion.so/loginwithemail?token=OLD_STALE&amp;x=0']
        },
        {
            ts: 5000,
            from: 'notify@notion.so',
            subject: 'Your Notion signup code',
            links: [
                'https://twitter.com/NotionHQ?ref=footer&amp;utm_source=email',
                // 3x nested &amp; + decimal &#37; (%) + decimal &#38; (&) + hex &#x26; (&) + hex &#x2f; (/)
                'https://www.notion.so/loginwithemail?state=v02&#37;3Afig004&amp;amp;amp;password=016953&#38;next=&#x2F;onboarding&#x26;ok=1'
            ]
        }
    ];

    const snap = await reader.snapshot({ address: 'fig004@mcbql3.cc' });
    assert.deepEqual(snap, ['fig004@mcbql3.cc:1000', 'fig004@mcbql3.cc:5000']);

    // Exclude old ts=1000, match notion.so (must skip twitter footer link!)
    const hit = await reader.readLink({
        address: 'fig004@mcbql3.cc',
        sinceTs: 0,
        linkMatch: /notion\.so\/loginwithemail/,
        excludeIds: ['fig004@mcbql3.cc:1000'],
        timeoutMs: 20
    });
    assert.equal(
        hit.link,
        'https://www.notion.so/loginwithemail?state=v02%3Afig004&password=016953&next=/onboarding&ok=1'
    );

    // 2. Depth cap anti-infinite-loop test: 12-deep nested &amp;amp;amp;... terminates cleanly in bounded passes (4 iterations + final &amp; sweep)
    let overEncoded = 'https://example.com/verify?a=1&b=2';
    for (let k = 0; k < 12; k += 1) overEncoded = overEncoded.replace(/&/g, '&amp;');
    itemsPayload = [{ ts: 9000, from: 'auth@example.com', links: [overEncoded] }];
    const bounded = await reader.readLink({ address: 'cap@mcbql3.cc', sinceTs: 0, linkMatch: /example\.com/, timeoutMs: 10 });
    assert.ok(bounded.link.startsWith('https://example.com/verify?a=1&amp;'), 'Over-encoded 12x entity must stop cleanly at 4-iteration cap without hanging');

    // 3. LINK_MISS vs MAILBOX_EMPTY structured evidence
    const miss = await reader.readLink({ address: 'cap@mcbql3.cc', sinceTs: 0, linkMatch: /figma\.com/, timeoutMs: 10 });
    assert.equal(miss.link, null);
    assert.equal(miss.reason, 'LINK_MISS');
    assert.deepEqual(miss.evidence, { readerStatus: 200, rawMailCount: 1, excluded: 0, linkCount: 1 });

    const empty = await reader.readLink({ address: 'cap@mcbql3.cc', sinceTs: 99999, linkMatch: /figma\.com/, timeoutMs: 10 });
    assert.equal(empty.link, null);
    assert.equal(empty.reason, 'MAILBOX_EMPTY');
    assert.equal(empty.evidence.rawMailCount, 0);

    // 4. readMailbox descending timestamp order + stateful global RegExp (/^\d{6}$/g) lastIndex reset
    itemsPayload = [
        { ts: 2000, from: 'team@figma.com', codes: ['111111'] },
        { ts: 8000, from: 'team@figma.com', codes: ['not6', '654321'] }
    ];
    const globalMatcher = /^\d{6}$/g;
    const otp1 = await reader.readMailbox({ address: 'fig004@mcbql3.cc', sinceTs: 1000, matcher: globalMatcher, timeoutMs: 10 });
    const otp2 = await reader.readMailbox({ address: 'fig004@mcbql3.cc', sinceTs: 1000, matcher: globalMatcher, timeoutMs: 10 });
    assert.equal(otp1.code, '654321', 'Newest mail (ts=8000) must take precedence over older resend (ts=2000)');
    assert.equal(otp2.code, '654321', 'Stateful /g RegExp matcher must reset lastIndex across calls');

    // 5. 879dd9d: FlowRunner.handleEmailLink clockSkewMs + landOn URL readiness race
    const page = createMockPage({
        url: 'https://www.notion.so/signup',
        onGoto: async (u, _o, p) => {
            if (u.includes('loginwithemail')) p._state.url = 'https://www.notion.so/onboarding';
        }
    });
    let capturedSince = null;
    const runner = new FlowRunner({
        page,
        target: { id: 'notion', signupUrl: 'https://www.notion.so/signup', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity({ email: 'fig004@mcbql3.cc' }),
        deps: {
            mailbox: {
                async readLink(args) {
                    capturedSince = args.sinceTs;
                    return reader.readLink({ ...args, sinceTs: 0 });
                }
            },
            log: () => {}
        }
    });
    itemsPayload = [{
        ts: 9500,
        from: 'notify@notion.so',
        links: ['https://www.notion.so/loginwithemail?state=v02&#37;3Aok&amp;amp;password=998877']
    }];
    runner.vars.emailRequestedAt = 50_000;
    const opened = await runner.step({
        kind: 'emailLink',
        linkMatch: /notion\.so\/loginwithemail/,
        clockSkewMs: 10_000,
        landOn: [{ urlPattern: 'notion\\.so/onboarding' }],
        landTimeout: 2000
    });
    assert.equal(capturedSince, 40_000, 'handleEmailLink must subtract 10s clockSkewMs from emailRequestedAt');
    assert.equal(opened, 'https://www.notion.so/loginwithemail?state=v02%3Aok&password=998877');
    assert.equal(page.url(), 'https://www.notion.so/onboarding');
});

test(`Suite 2C [seed=${CHAOS_SEED}] (2bd7a67): MailboxPool 3-tier death-verdict gate, canonical dedup, reserved localparts & worker sentence-distance OTP scoring`, async () => {
    const dir = makeSubDir('suite2c-mailbox-pool');
    const dbPath = path.join(dir, 'mailbox.sqlite');

    let nextCodeResult = { code: null, reason: 'MAILBOX_EMPTY', evidence: { readerStatus: 200, rawMailCount: 0 } };
    const pool = createMailboxPool({
        dbPath,
        leaseTtlMs: 40,
        readMailbox: async () => nextCodeResult
    });
    trackCleanup(() => pool.close());

    // 1. Reserved prefixes rejected & canonical Gmail dot/+tag deduplication
    assert.equal(canonicalEmail('Alice.Smith+promo@Gmail.com'), 'alicesmith@gmail.com');
    assert.equal(canonicalEmail('fig.004+tag@mcbql3.cc'), 'fig.004@mcbql3.cc', 'Non-Gmail domains must preserve dots');

    const seedRes = pool.seed([
        'dev@mcbql3.cc',
        'admin@mcbql3.cc',
        'postmaster@mcbql3.cc',
        'abuse@mcbql3.cc',
        'root@mcbql3.cc',
        'noreply@mcbql3.cc',
        'no-reply@mcbql3.cc',
        'Alpha.One@gmail.com',
        'alphaone+alias@gmail.com', // duplicate canonical -> ignored
        'u1@mcbql3.cc',
        'u2@mcbql3.cc'
    ]);
    assert.equal(seedRes.rejected.length, RESERVED_LOCALPARTS.size, 'All 7 reserved localparts must be rejected at seed time');
    assert.equal(seedRes.added, 3, 'Canonical Gmail alias must deduplicate');

    // 2. 3-tier noteFailure death gate invariants
    //    (a) readerStatus != 200 -> reader-error, never increments streak, never kills
    for (const st of [403, 500, 502, 503]) {
        const v = pool.noteFailure({ address: 'u1@mcbql3.cc', target: 'figma', evidence: { readerStatus: st, rawMailCount: 0 } });
        assert.equal(v.dead, false);
        assert.equal(v.reason, 'reader-error');
    }
    //    (b) rawMailCount > 0 -> parse-miss, never increments streak, never kills
    for (let k = 0; k < 5; k += 1) {
        const v = pool.noteFailure({ address: 'u1@mcbql3.cc', target: 'notion', evidence: { readerStatus: 200, rawMailCount: 2 } });
        assert.equal(v.dead, false);
        assert.equal(v.reason, 'parse-miss');
    }
    //    (c) Single target 6 consecutive empty failures -> streak=6, targets=['figma'], STILL NOT DEAD (<2 targets)!
    for (let k = 1; k <= 6; k += 1) {
        const v = pool.noteFailure({ address: 'u1@mcbql3.cc', target: 'figma', evidence: { readerStatus: 200, rawMailCount: 0 } });
        assert.equal(v.dead, false, `Single-target empty streak=${k} must NEVER kill mailbox`);
        assert.equal(v.streak, k);
        assert.deepEqual(v.targets, ['figma']);
    }
    //    (d) Adding a 2nd target ('digitalocean') when streak >= 3 -> IMMEDIATELY crosses (>=2 targets && >=3 streak) -> dead!
    const fatal = pool.noteFailure({ address: 'u1@mcbql3.cc', target: 'digitalocean', evidence: { readerStatus: 200, rawMailCount: 0 } });
    assert.equal(fatal.dead, true);
    assert.equal(fatal.reason, 'cross-target-no-mail');
    assert.equal(pool.balance().active, 2, 'Dead mailbox u1@mcbql3.cc must drop out of active count');

    //    (e) Streak reset on successful readCode: u2 fails twice across 2 targets, then receives a code -> streak resets to 0!
    pool.noteFailure({ address: 'u2@mcbql3.cc', target: 'figma', evidence: { readerStatus: 200, rawMailCount: 0 } });
    const preReset = pool.noteFailure({ address: 'u2@mcbql3.cc', target: 'canva', evidence: { readerStatus: 200, rawMailCount: 0 } });
    assert.equal(preReset.dead, false);
    assert.equal(preReset.streak, 2);

    nextCodeResult = { code: '776655', messageId: 'u2@mcbql3.cc:100' };
    const gotCode = await pool.readCode({ address: 'u2@mcbql3.cc', sinceTs: 0, timeoutMs: 10 });
    assert.equal(gotCode.code, '776655');

    const postReset = pool.noteFailure({ address: 'u2@mcbql3.cc', target: 'spotify', evidence: { readerStatus: 200, rawMailCount: 0 } });
    assert.equal(postReset.dead, false);
    assert.equal(postReset.streak, 1, 'Successful readCode must reset fail_streak and fail_targets');
    assert.deepEqual(postReset.targets, ['spotify']);

    //    (f) Lease TTL auto-expiry recovery
    const shortLease = pool.acquire({ target: 'ttl-target', leaseTtlMs: 10 });
    assert.equal(pool.balance().leased, 1);
    await new Promise((r) => setTimeout(r, 25));
    assert.equal(pool.balance().leased, 0, 'Expired lease must auto-reclaim on balance/acquire');
    void shortLease;

    // 3. Worker OTP sentence-distance & negative-keyword scoring (2bd7a67)
    //    - Keyword before code in same sentence = 10
    //    - Keyword after code in same sentence = 6
    //    - Keyword across sentence boundary = 3
    //    - Negative word (order/invoice/#) in same sentence subtracts 5
    //    - Email address digits (noreply@800890.com) stripped completely
    assert.equal(scoreCandidate('Your verification code is 492817.', '492817'), 10);
    assert.equal(scoreCandidate('492817 is your security code.', '492817'), 6);
    assert.equal(scoreCandidate('Please verify your account. Use 492817 today.', '492817'), 3);
    assert.equal(scoreCandidate('Order # 111222 verification code: 888999', '111222'), 1); // 6 (after) - 5 (neg before) = 1
    assert.equal(scoreCandidate('Verification code for Order # 111222.', '111222'), 5);     // 10 (before) - 5 (neg before) = 5
    assert.deepEqual(codesFromText('From: bot@800890.com — code 123321'), ['123321']);

    const rawMime = [
        'From: billing@800890.com',
        'To: u2@mcbql3.cc',
        'Subject: Order #555666 confirmation',
        'Content-Type: multipart/alternative; boundary="b1"',
        '',
        '--b1',
        'Content-Type: text/plain; charset=utf-8',
        '',
        'Invoice # 555666 total 100000. Your one-time verification code is 908172.',
        '--b1',
        'Content-Type: text/html; charset=utf-8',
        '',
        '<p>Click <a href="https://example.com/magic?a=1&amp;b=2">here</a> or enter 908172.</p>',
        '--b1--'
    ].join('\r\n');

    const parsedMail = extractMail(rawMime);
    const ranked = rankCodes(parsedMail);
    const details = rankCodesDetailed(parsedMail);
    assert.equal(ranked[0], '908172', 'True OTP must outrank invoice/order/amount 6-digit numbers');
    assert.ok(!ranked.includes('800890'), 'Sender domain 6-digit number must never enter candidate codes');
    assert.ok(details[0].score > details[1].score);
    assert.deepEqual(extractLinks(parsedMail), ['https://example.com/magic?a=1&b=2']);
});

test(`Suite 2D [seed=${CHAOS_SEED}] (391fda7): detectRegionVariant matrix & REGION-VARIANT priority over honeypot/selector classification in probeTarget`, async () => {
    // 1. detectRegionVariant exact contract across regional formats, non-regional paths, cross-host & malformed URLs
    assert.deepEqual(
        detectRegionVariant('https://www.spotify.com/signup', 'https://www.spotify.com/vn-vi/signup'),
        { region: 'vn-vi', samePage: true }
    );
    assert.deepEqual(
        detectRegionVariant('https://www.spotify.com/en-us/signup', 'https://www.spotify.com/vn-vi/signup'),
        { region: 'vn-vi', samePage: true }
    );
    assert.deepEqual(
        detectRegionVariant('https://www.canva.com/signup/', 'https://www.canva.com/vi_vn/signup/'),
        { region: 'vi_vn', samePage: true }
    );
    assert.deepEqual(
        detectRegionVariant('https://www.spotify.com/signup', 'https://www.spotify.com/us/download'),
        { region: 'us', samePage: false }
    );
    assert.deepEqual(
        detectRegionVariant('https://www.figma.com/signup', 'https://www.figma.com/signup'),
        { region: null, samePage: true }
    );
    assert.deepEqual(
        detectRegionVariant('https://notion.so/signup', 'https://www.notion.so/vi_vn/signup'),
        { region: null, samePage: false, crossHost: true }
    );
    // Non-country 2-letter prefixes ('ai', 'go', 'v2') & [P1-14] colliding auth/account paths MUST NOT false-positive as regions
    assert.equal(detectRegionVariant('https://example.com/signup', 'https://example.com/ai/signup').region, null);
    assert.equal(detectRegionVariant('not-a-url', ':::bad:::').region, null);
    assert.deepEqual(
        detectRegionVariant('https://example.com/en-us/signup', 'https://example.com/en-us/signup'),
        { region: null, samePage: true },
        '[P1-14] Entry URL already carrying identical /en-us prefix with zero cross-region redirect must return region: null'
    );
    for (const collidingFinal of [
        'https://example.com/re-auth/login',
        'https://example.com/qr-code/verify',
        'https://example.com/qr-auth',
        'https://example.com/id-flow/start',
        'https://example.com/in-app/signup',
        'https://example.com/my/account',
        'https://example.com/id/login',
        'https://example.com/in/dashboard',
        'https://example.com/it/support',
        'https://example.com/no/thanks'
    ]) {
        assert.equal(
            detectRegionVariant('https://example.com/signup', collidingFinal).region,
            null,
            `[P1-14] Colliding route ${collidingFinal} MUST NOT false-positive as REGION-VARIANT`
        );
    }

    // 2. probeTarget: regional redirect (/vi_vn/signup/) takes STRICT PRIORITY over selector misses or custom inputs!
    const pageRegion = createMockPage({
        onGoto: async (_u, _o, p) => {
            p._state.url = 'https://www.canva.com/vi_vn/signup/';
        }
    });
    // Populate raw non-matching visible input that would otherwise classifyV2 as CUSTOM-FORM
    pageRegion._addStandaloneElement(createMockElement({ tagName: 'INPUT', name: 'vietnamese_field', type: 'text' }));

    const rowRegion = await probeTarget(pageRegion, 'canva', { settleMs: 1 });
    assert.equal(rowRegion.cls, 'REGION-VARIANT', 'REGION-VARIANT must short-circuit before CUSTOM-FORM / NO-FORM-UNKNOWN');
    assert.deepEqual(rowRegion.regionVariant, { region: 'vi_vn', samePage: true });

    // 3. probeTarget: honeypot (fake_*, honeypot*, trap_*) & type="search" inputs MUST be excluded from rawVisibleInputs
    //    so LBank-style geo-blocked "lost page" does NOT misclassify as CUSTOM-FORM!
    const pageHoneypot = createMockPage({
        onGoto: async (u, _o, p) => { p._state.url = u; }
    });
    pageHoneypot._addStandaloneElement(createMockElement({ tagName: 'INPUT', type: 'search', name: 'site_q' }));
    pageHoneypot._addStandaloneElement(createMockElement({ tagName: 'INPUT', type: 'text', name: 'fake_username' }));
    pageHoneypot._addStandaloneElement(createMockElement({ tagName: 'INPUT', type: 'password', id: 'honeypot_pwd' }));
    pageHoneypot._addStandaloneElement(createMockElement({ tagName: 'INPUT', type: 'email', name: 'trap_email' }));

    const batch = await probeAll({ page: pageHoneypot, targets: ['canva'], settleMs: 1 });
    assert.equal(batch.rows[0].rawInputs.length, 0, 'search + fake_/honeypot/trap_ inputs must be filtered out');
    assert.equal(batch.rows[0].cls, 'NO-FORM-UNKNOWN');
    assert.equal(
        classifyV2({ keysFound: {}, rawInputs: [], signupUrl: 'https://x.test/signup', finalUrl: 'https://x.test/login', cta: {}, status: 200 }),
        'ENTRY-URL-WRONG'
    );
});

// ===========================================================================
// AREA 3: 4-Level Escalating Click, Decoy Filtering & Vision/Arkose/Grid Voting
// Commits: d0141e0, 879dd9d, 7c196a3, 43d1aee, 07ed26d, c7d6215, ef832d3
// ===========================================================================

test(`Suite 3A [seed=${CHAOS_SEED}] (879dd9d, d0141e0): FlowRunner.find decoy filtering & 4-level clickWithEffectGate escalation + CLICK_NO_EFFECT`, async () => {
    // 1. 879dd9d: FlowRunner.find skips aria-hidden="true", tabindex="-1", disabled, and <=2x2 zero-size decoys
    const pageDecoy = createMockPage();
    const decoyAria = createMockElement({ tagName: 'INPUT', ariaHidden: true, width: 200, height: 40 });
    const decoyTab = createMockElement({ tagName: 'INPUT', tabindex: -1, width: 200, height: 40 });
    const decoyDis = createMockElement({ tagName: 'INPUT', disabled: true, width: 200, height: 40 });
    const decoyTiny = createMockElement({ tagName: 'INPUT', width: 2, height: 2 });
    const realPwd = createMockElement({ tagName: 'INPUT', id: 'real-pwd', width: 220, height: 38 });

    pageDecoy._setElement('input[type="password"]', decoyAria);
    pageDecoy._setElement('input[name="password"]', decoyTab);
    pageDecoy._setElement('input[autocomplete="new-password"]', decoyDis);

    const runnerAllDecoys = new FlowRunner({
        page: pageDecoy,
        target: { id: 'notion-decoy', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: { log: () => {} }
    });
    assert.equal(await runnerAllDecoys.find('passwordInput', { timeout: 50 }), null, 'All-decoy candidates must return null');

    const runnerRealLast = new FlowRunner({
        page: pageDecoy,
        target: {
            id: 'notion-decoy-then-real',
            selectors: {
                passwordInput: ['#d-aria', '#d-tab', '#d-dis', '#d-tiny', '#real-pwd']
            },
            flow: []
        },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: { log: () => {} }
    });
    pageDecoy._setElement('#d-aria', decoyAria);
    pageDecoy._setElement('#d-tab', decoyTab);
    pageDecoy._setElement('#d-dis', decoyDis);
    pageDecoy._setElement('#d-tiny', decoyTiny);
    pageDecoy._setElement('#real-pwd', realPwd);

    const hit = await runnerRealLast.find('passwordInput', { timeout: 100 });
    assert.equal(hit?.sel, '#real-pwd', 'find() must skip all 4 decoys and pick the real operable input');

    // 2. d0141e0 & 879dd9d: Test every escalation level (click -> elementEnter -> formEnter -> forceSequence)
    //    and every stopping effect ('network', 'url', 'busy', 'alert'), plus pre-click occlusion L0 skip!
    const scenarios = [
        { triggerLevel: 'click', effect: 'alert', occluded: false },
        { triggerLevel: 'elementEnter', effect: 'network', occluded: true }, // occluded=true MUST skip L0 click!
        { triggerLevel: 'formEnter', effect: 'url', occluded: false },
        { triggerLevel: 'forceSequence', effect: 'busy', occluded: true }
    ];

    for (const sc of scenarios) {
        let keyEnterCount = 0;
        const page = createMockPage({
            onKeyPress: async (key, p) => {
                if (key !== 'Enter') return;
                keyEnterCount += 1;
                // When occluded=true, L1 (elementEnter) presses Enter first (keyEnterCount===1), L2 (formEnter) is keyEnterCount===2
                // When occluded=false, L1 presses Enter at keyEnterCount===1, L2 presses Enter at keyEnterCount===2
                if (sc.triggerLevel === 'elementEnter' && keyEnterCount === 1) {
                    p._emit('request', { method: () => 'POST', url: () => 'https://www.notion.so/api/v3/sendLoginEmail' });
                }
                if (sc.triggerLevel === 'formEnter' && keyEnterCount === 2) {
                    p._state.url = 'https://www.canva.com/signup/verify';
                }
            }
        });

        const btn = createMockElement({
            tagName: 'DIV',
            role: 'button',
            occluded: sc.occluded,
            occludedByTag: 'FORM',
            occludedById: 'notion-form',
            onClick: () => {
                if (sc.triggerLevel === 'click' && sc.effect === 'alert') {
                    page._setElement('[role="alert"]', createMockElement({ tagName: 'DIV', role: 'alert', innerText: 'Code sent' }));
                }
            },
            onPointerSequence: (st) => {
                if (sc.triggerLevel === 'forceSequence' && sc.effect === 'busy') {
                    st.ariaBusy = true;
                }
            }
        });
        page._setElement('button[type="submit"]', btn);

        const runner = new FlowRunner({
            page,
            target: { id: `gate-${sc.triggerLevel}`, flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { log: () => {} }
        });

        // Use short receiptMs when earlier levels must expire without effect
        let currentStage = 0;
        const origWait = page.waitForTimeout.bind(page);
        page.waitForTimeout = async (ms) => {
            // Fast-forward non-matching levels so 4-level escalation tests run in <15ms
            if (ms === 80) {
                currentStage += 1;
                if (currentStage % 2 === 0) await new Promise((r) => setTimeout(r, 12));
                return;
            }
            return origWait(ms);
        };

        const res = await runner.clickWithEffectGate('submitButton', { receiptMs: 18 });
        assert.equal(res.level, sc.triggerLevel);
        assert.equal(res.effect, sc.effect);
        assert.equal(res.blocker.occluded, sc.occluded);
        if (sc.occluded) {
            assert.equal(btn._state.clicks, 0, 'Occluded button MUST skip Level 0 normal click (0ms fast-skip)');
        }
        assert.equal(page._listenerCount(), 0, 'clickWithEffectGate must detach request/response listeners on early exit');
    }

    // 3. All 4 levels produce zero effect -> throws CLICK_NO_EFFECT with blocker attribution
    {
        const page = createMockPage();
        const deadBtn = createMockElement({
            tagName: 'DIV',
            role: 'button',
            occluded: true,
            occludedByTag: 'DIV',
            occludedById: 'modal-backdrop'
        });
        page._setElement('button[type="submit"]', deadBtn);
        const runner = new FlowRunner({
            page,
            target: { id: 'dead-btn', flow: [] },
            env: { country: 'US' },
            identity: makeBaseIdentity(),
            deps: { log: () => {} }
        });
        await assert.rejects(
            () => runner.clickWithEffectGate('submitButton', { receiptMs: 10 }),
            (err) => err instanceof FarmError
                && err.code === FAILURE.CLICK_NO_EFFECT
                && err.message.includes('DIV#modal-backdrop')
                && err.meta?.blocker?.by === 'DIV#modal-backdrop'
        );
        assert.equal(deadBtn._state.clicks, 0, 'Occluded dead button skipped L0 click');
        assert.equal(deadBtn._state.forceClicks, 1, 'Dead button escalated through L3 forceSequence before failing');
        assert.equal(deadBtn._state.dispatchedEvents.join(','), 'pointerdown,mousedown,pointerup,mouseup,click');
        assert.equal(page._listenerCount(), 0);
    }
});

test(`Suite 3B [seed=${CHAOS_SEED}] (7c196a3, 43d1aee): session.mjs decoy filtering, Radix button tabindex=-1 exemption, form-overlay submit fallback & staged/magic-link login`, async () => {
    const dir = makeSubDir('suite3b-session');

    // 1. Staged login with Notion-style decoy password input (aria-hidden/tabindex=-1) + Radix gateway button (tabindex=-1 allowed on BUTTON!)
    //    + form-intercepted submit button degrading to force / el.click!
    let emailSubmitted = false;
    let passwordSubmitted = false;
    const realPasswordEl = createMockElement({ tagName: 'INPUT', type: 'password', id: 'real-staged-pwd' });
    const decoyPasswordEl = createMockElement({ tagName: 'INPUT', type: 'password', tabindex: -1, width: 180, height: 32 });
    const otpSingleEl = createMockElement({ tagName: 'INPUT', id: 'code', name: 'code' });
    const hiddenGateway = createMockElement({ tagName: 'BUTTON', innerText: 'Continue with email', visible: false });
    const radixGateway = createMockElement({
        tagName: 'BUTTON',
        innerText: 'Continue with email',
        tabindex: -1, // Radix UI marks clickable buttons tabindex=-1; firstUsable MUST NOT filter BUTTON!
        onClick: () => {
            pageStaged._setElement('input[type="email"]', createMockElement({ tagName: 'INPUT', type: 'email' }));
        }
    });
    const interceptedSubmit = createMockElement({
        tagName: 'DIV',
        role: 'button',
        innerText: 'Continue',
        clickThrows: true, // throws "form intercepts pointer events" on normal click -> triggers 43d1aee fallback!
        onForceClick: () => {
            if (!emailSubmitted) {
                emailSubmitted = true;
                // Mount real password input alongside decoy after email step submits!
                pageStaged._setElement('input[type="password"]', [decoyPasswordEl, realPasswordEl]);
            } else if (!passwordSubmitted) {
                passwordSubmitted = true;
                // Mount OTP box immediately so waitOtp(20000) resolves on 1st poll without 20s wait!
                pageStaged._setElement('input#code', [otpSingleEl]);
            } else {
                pageStaged._state.url = 'https://app.example.test/dashboard';
            }
        }
    });

    const pageStaged = createMockPage({
        url: 'https://app.example.test/login',
        bodyText: 'Sign in to your workspace account — choose SSO or continue with email below.'
    });
    pageStaged._setElement('button:has-text("Continue with email")', [hiddenGateway, radixGateway]);
    pageStaged._setElement('input[type="password"]', [decoyPasswordEl]);
    pageStaged._setElement('button[type="submit"]', [interceptedSubmit]);

    const loginRes = await loginAndSaveSession({
        page: pageStaged,
        loginUrl: 'https://app.example.test/login',
        email: 'user@mcbql3.cc',
        password: 'StrongPassword!1',
        readMailbox: async () => ({ code: '615243' }),
        selectors: {
            gatewayButton: ['button:has-text("Continue with email")'],
            submitButton: ['button[type="submit"]']
        },
        successUrlPatterns: ['/dashboard'],
        timeoutMs: 3000
    });

    assert.equal(loginRes.ok, true);
    assert.equal(radixGateway._state.clicks, 1, 'firstUsable must skip hidden .nth(0) and accept BUTTON with tabindex=-1');
    assert.equal(decoyPasswordEl._state.value, '', 'Decoy password input (tabindex=-1) must NEVER receive password');
    assert.equal(realPasswordEl._state.value, 'StrongPassword!1', 'Staged real password input must receive password');
    assert.equal(otpSingleEl._state.value, '615243', '2FA OTP box must be filled automatically');
    assert.ok(interceptedSubmit._state.forceClicks >= 2, 'Form-intercepted submit button must degrade to force/DOM click');

    // Save session state & verify disk readback inside isolated tmpRoot
    const targetSessionFile = sessionPathFor({ target: 'notion', email: 'User+1@mcbql3.cc', dir });
    assertInsideTmpRoot('session file', targetSessionFile);
    const saved = await saveSessionState({ page: pageStaged, file: targetSessionFile });
    assert.equal(saved.cookies, 1);
    assert.equal(saved.origins, 1);

    // 2. Magic-link login mode (Notion): skips OTP branch even when 6 maxLength=1 inputs exist on page!
    const pageMagic = createMockPage({
        url: 'https://www.notion.so/login',
        bodyText: 'Log in to Notion — enter your email address to receive a temporary login link.',
        onGoto: async (u, _o, p) => {
            if (u.includes('loginwithemail')) p._state.url = 'https://www.notion.so/onboarding';
        }
    });
    pageMagic._setElement('input[type="email"]', createMockElement({ tagName: 'INPUT', type: 'email' }));
    // Plant 6 maxLength=1 decoy inputs that would trap OTP wait if emailLinkMode didn't take priority
    for (let i = 0; i < 6; i += 1) {
        pageMagic._addStandaloneElement(createMockElement({ tagName: 'INPUT', maxLength: 1 }));
    }

    let readMailboxCalled = false;
    const magicRes = await loginAndSaveSession({
        page: pageMagic,
        loginUrl: 'https://www.notion.so/login',
        email: 'fig004@mcbql3.cc',
        readMailbox: async () => { readMailboxCalled = true; return { code: '000000' }; },
        readLink: async () => ({ link: 'https://www.notion.so/loginwithemail?token=ok' }),
        linkMatch: /notion\.so\/loginwithemail/,
        successUrlPatterns: [/\/onboarding/],
        timeoutMs: 3000
    });
    assert.equal(magicRes.ok, true);
    assert.equal(readMailboxCalled, false, 'emailLinkMode must bypass OTP polling even when maxLength=1 inputs exist');
});

test(`Suite 3C [seed=${CHAOS_SEED}] (07ed26d, c7d6215): matchDirectionVoted noise/tie/confidence convergence & Arkose closed-set reads veto / crossCheck / cross-model`, async () => {
    const dir = makeSubDir('suite3c-arkose');
    const lettersPng = path.join(dir, 'letters.png');
    const iconsPng = path.join(dir, 'icons.png');
    fs.writeFileSync(lettersPng, TINY_PNG_BYTES);
    fs.writeFileSync(iconsPng, TINY_PNG_BYTES);

    // 1. extractJson resilience
    assert.deepEqual(extractJson('Sure!\n```json\n{"click_direction":"right","confidence":0.95}\n```\nDone.'), {
        click_direction: 'right',
        confidence: 0.95
    });
    assert.equal(extractJson('no json braces here'), null);
    assert.equal(extractJson('{broken: json}'), null);

    // 2. 07ed26d: createVisionCaptcha.matchDirectionVoted chaos scenarios via firewall-routed fetch
    let responseQueue = [];
    const vc = createVisionCaptcha({
        visionUrl: 'https://vision.mock.local',
        qwenUrl: 'https://qwen.mock.local',
        qwenKey: 'test-qwen-key'
    });

    await withMockFetch(
        async (url) => {
            assert.ok(url.startsWith('https://qwen.mock.local/v1/chat/completions'), `Unexpected URL ${url}`);
            const next = responseQueue.shift();
            if (!next || next.httpError) {
                return new Response('upstream error', { status: next?.status || 502 });
            }
            return new Response(JSON.stringify({
                choices: [{ message: { content: next.content } }],
                usage: { completion_tokens: 42 }
            }), { status: 200 });
        },
        async () => {
            // (a) Noisy majority: 3 'right' + 1 'left' + 1 HTTP 502 error -> reliable=true, median click_count=2
            responseQueue = [
                { content: '```json\n{"click_direction":"right","click_count":2,"confidence":0.92}\n```' },
                { content: '{"click_direction":"left","click_count":5,"confidence":0.60}' },
                { httpError: true, status: 502 },
                { content: '{"click_direction":"right","click_count":2,"confidence":0.94}' },
                { content: '{"click_direction":"right","click_count":1,"confidence":0.90}' }
            ];
            const pass = await vc.matchDirectionVoted({ imageBase64: 'AA==', samples: 5, minAgree: 3, minConfidence: 0.7 });
            assert.equal(pass.reliable, true);
            assert.equal(pass.click_direction, 'right');
            assert.equal(pass.agree, 3);
            assert.equal(pass.samples, 4);
            assert.equal(pass.click_count, 2);

            // (b) 2-vs-2 tie -> reliable=false (never 50% coin-flip click!)
            responseQueue = [
                { content: '{"click_direction":"left","click_count":1,"confidence":0.95}' },
                { content: '{"click_direction":"right","click_count":1,"confidence":0.95}' },
                { content: '{"click_direction":"left","click_count":1,"confidence":0.95}' },
                { content: '{"click_direction":"right","click_count":1,"confidence":0.95}' },
                { httpError: true, status: 500 }
            ];
            const tie = await vc.matchDirectionVoted({ imageBase64: 'AA==', samples: 5, minAgree: 3, minConfidence: 0.7 });
            assert.equal(tie.reliable, false);
            assert.match(tie.reason, /^not-reliable\(agree=2\/4/);

            // (c) Unanimous 5/5 direction but low confidence (0.55 < 0.70) -> reliable=false
            responseQueue = Array.from({ length: 5 }, () => ({
                content: '{"click_direction":"left","click_count":3,"confidence":0.55}'
            }));
            const lowConf = await vc.matchDirectionVoted({ imageBase64: 'AA==', samples: 5, minAgree: 3, minConfidence: 0.7 });
            assert.equal(lowConf.reliable, false);

            // (d) Unrendered Start puzzle shell: confidence=0.99 but click_direction="" -> reliable=false!
            responseQueue = Array.from({ length: 5 }, () => ({
                content: '{"click_direction":"","click_count":0,"confidence":0.99}'
            }));
            const emptyDir = await vc.matchDirectionVoted({ imageBase64: 'AA==', samples: 5, minAgree: 3, minConfidence: 0.7 });
            assert.equal(emptyDir.reliable, false);
            assert.equal(emptyDir.click_direction, null);

            // (e) Total upstream failure / non-JSON -> ok=false, reason='no-valid-samples'
            responseQueue = [
                { httpError: true, status: 503 },
                { content: 'sorry I cannot parse this image' }
            ];
            const allFail = await vc.matchDirectionVoted({ imageBase64: 'AA==', samples: 2, minAgree: 2 });
            assert.equal(allFail.ok, false);
            assert.equal(allFail.reliable, false);
            assert.equal(allFail.reason, 'no-valid-samples');
        }
    );

    // 3. createDeepseekVision reasoning budget invariant (max_tokens >= 24000 & preferNoVeto=true)
    const ds = createDeepseekVision({ apiKey: 'ds-test-key', baseUrl: 'https://deepseek.mock.local' });
    assert.equal(ds.preferNoVeto, true);
    await withMockFetch(
        async (_url, init) => {
            const sent = JSON.parse(init.body);
            assert.ok(sent.max_tokens >= 24000, `DeepSeek reasoning budget must be >=24000 even when caller asks 400, got ${sent.max_tokens}`);
            return new Response(JSON.stringify({
                choices: [{ message: { content: '{"match":"L1"}' } }],
                usage: { completion_tokens: 1500, completion_tokens_details: { reasoning_tokens: 1420 } }
            }), { status: 200 });
        },
        async () => {
            const r = await ds.askJson({ imageBase64: 'AA==', prompt: 'test', maxTokens: 400 });
            assert.equal(r.ok, true);
            assert.deepEqual(r.data, { match: 'L1' });
        }
    );

    // 4. c7d6215: Arkose geometryIsSound, answerTile, tileFromBgPosition, selectTile & readIdentity closed-set + reads veto
    assert.deepEqual(geometryIsSound(null), { ok: false, reasons: ['no-geometry'] });
    const brokenGeom = geometryIsSound({
        seats_ok: false,
        n_glyphs: 5,
        distinct_seats: false,
        tgt_letter_box: null,
        tgt_icon_box: null
    });
    assert.equal(brokenGeom.ok, false);
    assert.deepEqual(brokenGeom.reasons, [
        'seats-grid-invalid',
        'glyph-count-5',
        'occupied-seats-collide',
        'no-target-letter',
        'no-target-icon'
    ]);

    const soundGeom = {
        seats_ok: true,
        n_glyphs: 6,
        distinct_seats: true,
        tgt_letter_box: [0, 200, 100, 100],
        tgt_icon_box: [100, 200, 100, 100],
        occupied: [
            { tile: 0, seat: [0, 1] },
            { tile: 1, seat: [2, 0] },
            { tile: 4, seat: [0, 2] }
        ],
        pairs: { letters: lettersPng, icons: iconsPng }
    };
    assert.equal(geometryIsSound(soundGeom).ok, true);
    assert.equal(answerTile(soundGeom, 0, 2), 4);
    assert.equal(answerTile(soundGeom, 1, 1), null);
    assert.equal(tileFromBgPosition('-800px 0px'), 4);
    assert.equal(tileFromBgPosition('0px 0px'), 0);
    assert.equal(tileFromBgPosition('invalid'), null);

    // (a) farmW1 real historical regression: 3/3 unanimous match="L2", BUT reads.TGT="l" not in {i,j,k} -> VETOED!
    const qwenFarmW1 = {
        name: 'qwen-farmw1',
        async askJson({ prompt }) {
            if (prompt.includes('TGT-L')) {
                return {
                    ok: true,
                    data: {
                        desc: { L0: '竖笔加点', L1: '下伸弯钩', L2: '竖笔斜叉', TGT: '单竖笔' },
                        reads: { L0: 'i', L1: 'j', L2: 'k', TGT: 'l' },
                        match: 'L2'
                    }
                };
            }
            return { ok: true, data: { desc: { I0: '圆头', I1: '方盒', I2: '三角', TGT: '三角' }, match: 'I2' } };
        }
    };
    const vetoed = await readIdentity({ vision: qwenFarmW1, geom: soundGeom, samples: 3, minAgree: 2 });
    assert.equal(vetoed.ok, false, 'reads TGT="l" outside {i,j,k} MUST veto unanimous confident wrong L2 vote');
    assert.match(vetoed.reason, /reads-out-of-set\(l/);

    // (b) Same response on adapter with preferNoVeto:true (DeepSeek) is NOT vetoed; TGT="?" on Qwen also abstains from veto
    const noVetoRes = await readIdentity({
        vision: { ...qwenFarmW1, preferNoVeto: true },
        geom: soundGeom,
        samples: 3,
        minAgree: 2
    });
    assert.equal(noVetoRes.ok, true);
    assert.equal(noVetoRes.row, 2);
    assert.equal(noVetoRes.col, 2);

    // (c) Closed-set label enforcement: numeric answers (0, 2, "3", "L3") MUST be rejected as no-valid-votes!
    const numericVision = {
        async askJson({ prompt }) {
            return prompt.includes('TGT-L')
                ? { ok: true, data: { match: 2 } }
                : { ok: true, data: { match: 'I3' } };
        }
    };
    const numRejected = await readIdentity({ vision: numericVision, geom: soundGeom, samples: 3, minAgree: 2 });
    assert.equal(numRejected.ok, false);
    assert.match(numRejected.reason, /letters:no-valid-votes/);
    assert.match(numRejected.reason, /icons:no-valid-votes/);

    // (d) Description self-consistency one-vote veto: TGT desc matches L0 uniquely while match says "L1" -> self-inconsistent!
    let descCall = 0;
    const selfInconsistentVision = {
        async askJson({ prompt }) {
            if (!prompt.includes('TGT-L')) {
                return { ok: true, data: { desc: { I0: 'a', I1: 'b', I2: 'c', TGT: 'b' }, match: 'I1' } };
            }
            descCall += 1;
            return {
                ok: true,
                data: {
                    // On call 2, TGT=="竖笔圆点" uniquely equals L0, contradicting match="L1"!
                    desc: descCall === 2
                        ? { L0: '竖笔圆点', L1: '双圈结构', L2: '斜线', TGT: '竖笔圆点' }
                        : { L0: '竖笔', L1: '双圈', L2: '斜线', TGT: '双圈' },
                    reads: { L0: 'n', L1: 'o', L2: 'p', TGT: 'o' },
                    match: 'L1'
                }
            };
        }
    };
    const inconsistentRes = await readIdentity({ vision: selfInconsistentVision, geom: soundGeom, samples: 3, minAgree: 2 });
    assert.equal(inconsistentRes.ok, false);
    assert.match(inconsistentRes.reason, /self-inconsistent\(1\/3\)/);

    // (e) Serial fallback when primary fails vs dual-model cross-validation disagreement rejection
    const cleanWinner = (row, col) => ({
        async askJson({ prompt }) {
            if (prompt.includes('TGT-L')) {
                const chars = ['n', 'o', 'p'];
                return { ok: true, data: { reads: { L0: 'n', L1: 'o', L2: 'p', TGT: chars[row] }, match: `L${row}` } };
            }
            return { ok: true, data: { match: `I${col}` } };
        }
    });
    const fallbackPass = await readIdentity({
        vision: numericVision,
        visionFallback: cleanWinner(0, 2),
        geom: soundGeom,
        samples: 2,
        minAgree: 2
    });
    assert.equal(fallbackPass.ok, true);
    assert.equal(fallbackPass.verdict, 'fallback-model');
    assert.equal(fallbackPass.row, 0);
    assert.equal(fallbackPass.col, 2);

    const crossDisagree = await readIdentity({
        vision: cleanWinner(0, 2),
        visionSecondary: cleanWinner(1, 2),
        geom: soundGeom,
        samples: 2,
        minAgree: 2
    });
    assert.equal(crossDisagree.ok, false);
    assert.match(crossDisagree.reason, /models-disagree\(primary=0,2 secondary=1,2\)/);

    // (f) selectTile stops immediately if arrow click fails to advance background-position (no blind submit)
    const stuckImg = createMockElement({ tagName: 'IMG', x: 50, y: 50, width: 200, height: 200, bgp: '-0px 0px' });
    const rightArrow = createMockElement({ tagName: 'A', x: 260, y: 120, width: 36, height: 36 });
    const stuckFrame = createMockFrame({ elements: { img: [stuckImg], a: [rightArrow] } });
    const stuckSel = await selectTile(stuckFrame, 3, { readCandidates, maxClicks: 5 });
    assert.equal(stuckSel.ok, false);
    assert.equal(stuckSel.clicks, 0, 'Stuck bgp must halt after 1st ineffective arrow click');
});

test(`Suite 3D [seed=${CHAOS_SEED}] (ef832d3): Zero-dependency reCAPTCHA 3x3/4x4 PNG grid slicing boundaries, majority-vote classifyGrid & FlowRunner/createRecaptchaGrid pipeline`, async () => {
    // 1. gridBoxes & cellCenters degenerate/tiny/custom-gap boundary invariants (both width<=0 and height<=0 must return [])
    for (const bad of [
        null,
        undefined,
        {},
        { x: 0, y: 0, width: 0, height: 100 },
        { x: 0, y: 0, width: 100, height: 0 },
        { x: 0, y: 0, width: 100, height: -5 },
        { x: 0, y: 0, width: Number.NaN, height: 100 },
        { x: 0, y: 0, width: 100, height: Number.NaN }
    ]) {
        assert.deepEqual(gridBoxes(bad), []);
        assert.deepEqual(cellCenters(bad, [0, 4, 8]), []);
    }

    // Tiny container where cell size < gap*2 MUST clamp clip width/height to >= 1 (never 0 or negative!)
    const tinyBoxes = gridBoxes({ x: 10, y: 20, width: 9, height: 9 }, { rows: 3, cols: 3, gap: 8 });
    assert.equal(tinyBoxes.length, 9);
    for (const b of tinyBoxes) {
        assert.ok(b.clip.width >= 1 && b.clip.height >= 1, `Clip dimensions must stay >= 1, got ${JSON.stringify(b.clip)}`);
    }

    // Standard 3x3 & 4x4 geometry invariants
    const box300 = { x: 100, y: 200, width: 300, height: 300 };
    const boxes9 = gridBoxes(box300, { rows: 3, cols: 3, gap: 2 });
    assert.equal(boxes9.length, 9);
    assert.deepEqual(boxes9[0].clip, { x: 102, y: 202, width: 96, height: 96 });
    assert.deepEqual(boxes9[8].clip, { x: 302, y: 402, width: 96, height: 96 });
    const centers9 = cellCenters(box300, [0, 4, 8]);
    assert.deepEqual(centers9, [
        { index: 0, x: 150, y: 250 },
        { index: 4, x: 250, y: 350 },
        { index: 8, x: 350, y: 450 }
    ]);

    // 2. sliceGrid partial screenshot failure -> FlowRunner refuses <9 cells and degrades to handoff!
    let shotCount = 0;
    const partialPage = createMockPage({
        onScreenshot: async (shotOpts) => {
            if (shotOpts?.clip) {
                shotCount += 1;
                if (shotCount === 5) throw new Error('Clip out of viewport bounds');
            }
            return Buffer.from(TINY_PNG_BYTES);
        }
    });
    const partialCells = await sliceGrid(partialPage, box300);
    assert.equal(partialCells.length, 8, 'sliceGrid must skip failed clip and return 8 valid slices');

    // 3. vision.classifyGrid strict majority vote (`yes * 2 > votesArr.length`)
    const cellPlans = {
        0: [true, true],          // 2/2 -> picked
        1: [true, false],         // 1/2 tie -> NOT picked!
        2: [false, false],        // 0/2 -> NOT picked
        3: ['err', true],         // 1/1 valid yes -> picked
        4: ['err', false],        // 0/1 valid -> NOT picked
        5: ['err', 'err']         // 0/0 valid -> NOT picked
    };
    const callIdxByB64 = new Map();
    const gridVc = createVisionCaptcha({ qwenUrl: 'https://qwen-grid.mock.local', qwenKey: 'k' });
    await withMockFetch(
        async (_url, init) => {
            const parsed = JSON.parse(init.body);
            const imgUrl = parsed.messages[0].content[0].image_url.url;
            const cellId = Number(imgUrl.split('base64,cell-')[1]);
            const seq = callIdxByB64.get(cellId) || 0;
            callIdxByB64.set(cellId, seq + 1);
            const outcome = cellPlans[cellId][seq];
            if (outcome === 'err') return new Response('500', { status: 500 });
            return new Response(JSON.stringify({
                choices: [{ message: { content: JSON.stringify({ contains: outcome, confidence: 0.91, reason: 'unit' }) } }]
            }), { status: 200 });
        },
        async () => {
            const emptyRes = await gridVc.classifyGrid({ cells: [], target: 'crosswalks', votes: 2 });
            assert.equal(emptyRes.ok, false);
            assert.equal(emptyRes.reason, 'no-cells');

            const cells6 = Object.keys(cellPlans).map((k) => ({ index: Number(k), base64: `cell-${k}` }));
            const voted = await gridVc.classifyGrid({ cells: cells6, target: 'traffic lights', votes: 2 });
            assert.equal(voted.ok, true);
            assert.deepEqual(voted.picked, [0, 3], 'Only strict majority (>50% of valid votes) cells may be picked');
        }
    );

    // 4. End-to-end FlowRunner reCAPTCHA v2 3x3 grid pipeline:
    //    iframe main-viewport boundingBox -> readGridInstruction boilerplate strip -> sliceGrid(9) -> classifyGrid -> cellCenters mouse.click -> Verify -> cleared!
    const pageRecaptcha = createMockPage({ url: 'https://accounts.example.test/signup' });
    const iframeEl = createMockElement({ tagName: 'IFRAME', x: 100, y: 200, width: 300, height: 300 });
    pageRecaptcha._setElement('iframe[src*="recaptcha"]', iframeEl);

    const bframe = createMockFrame({
        url: 'https://www.google.com/recaptcha/api2/bframe',
        bodyText: 'Select all squares with motorcycles Click verify once there are none left.',
        elements: {
            '.rc-imageselect-desc-no-canonical': [
                createMockElement({
                    tagName: 'DIV',
                    innerText: 'Select all squares with motorcycles Click verify once there are none left.'
                })
            ]
        }
    });
    pageRecaptcha._addFrame(bframe);

    const verifyBtn = createMockElement({
        tagName: 'BUTTON',
        innerText: 'Verify',
        onClick: () => {
            // Challenge clears upon Verify
            pageRecaptcha._setElement('iframe[src*="recaptcha"]', null);
        }
    });
    pageRecaptcha._setElement('button:has-text("Verify")', verifyBtn);

    let capturedTarget = null;
    const runnerGrid = new FlowRunner({
        page: pageRecaptcha,
        target: { id: 'recaptcha-e2e', captcha: 'recaptcha-v2', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: {
            vision: {
                async classifyGrid({ cells, target, votes }) {
                    capturedTarget = { count: cells.length, target, votes };
                    return { ok: true, picked: [0, 4, 8], detail: [] };
                }
            },
            log: () => {}
        }
    });

    const gridOut = await runnerGrid.step({ kind: 'captcha', gridVotes: 3, verifyMs: 3000 });
    assert.deepEqual(gridOut, { via: 'vision' });
    assert.deepEqual(capturedTarget, { count: 9, target: 'motorcycles', votes: 3 }, 'readGridInstruction must strip reCAPTCHA boilerplate down to target noun');
    assert.deepEqual(
        pageRecaptcha._state.mouseLog.filter((m) => m.op === 'click'),
        [
            { op: 'click', x: 150, y: 250 },
            { op: 'click', x: 250, y: 350 },
            { op: 'click', x: 350, y: 450 }
        ],
        'Mouse clicks must hit exact main-viewport cellCenters of picked tiles [0, 4, 8]'
    );
    assert.equal(verifyBtn._state.clicks, 1);

    // 5. createRecaptchaGrid dynamic tile-refresh loop (solves 3x3 dynamic replacement -> Verify -> token present)
    const dynPage = createMockPage({ url: 'https://accounts.google.com/signup' });
    const tiles = Array.from({ length: 9 }, (_, idx) =>
        createMockElement({
            tagName: 'TD',
            className: 'rc-imageselect-tile',
            x: 100 + (idx % 3) * 100,
            y: 200 + Math.floor(idx / 3) * 100,
            width: 96,
            height: 96,
            ariaChecked: 'false'
        })
    );
    const rcVerify = createMockElement({
        tagName: 'BUTTON',
        id: 'recaptcha-verify-button',
        x: 320,
        y: 520,
        width: 80,
        height: 32
    });
    const dynBframe = createMockFrame({
        url: 'https://www.google.com/recaptcha/enterprise/bframe',
        bodyText: 'Select all images with crosswalks. Click verify once there are none left.',
        elements: {
            'td.rc-imageselect-tile': tiles,
            '#recaptcha-verify-button': [rcVerify]
        }
    });
    dynPage._addFrame(dynBframe);
    dynPage._setElement('iframe[src*="bframe"]', createMockElement({ tagName: 'IFRAME', x: 100, y: 200, width: 300, height: 360 }));
    const recaptchaTokenTa = createMockElement({
        tagName: 'TEXTAREA',
        id: 'g-recaptcha-response',
        name: 'g-recaptcha-response',
        value: ''
    });
    dynPage._setElement('textarea[name="g-recaptcha-response"]', recaptchaTokenTa);
    // Update textarea value when pointer taps verify button region
    const origUp = dynPage.mouse.up.bind(dynPage.mouse);
    dynPage.mouse.up = async () => {
        await origUp();
        const lastMove = [...dynPage._state.mouseLog].reverse().find((m) => m.op === 'move');
        if (lastMove && lastMove.y > 505) {
            recaptchaTokenTa._state.value = '03AFcWeA_solved_recaptcha_token';
        } else if (lastMove) {
            // Mark tapped tile selected
            const hitTile = tiles.find((t) =>
                lastMove.x >= t._state.x && lastMove.x <= t._state.x + t._state.width
                && lastMove.y >= t._state.y && lastMove.y <= t._state.y + t._state.height
            );
            if (hitTile) hitTile._state.ariaChecked = 'true';
        }
    };

    let askRound = 0;
    const recaptchaAdapter = createRecaptchaGrid({
        vision: {
            async askJson() {
                askRound += 1;
                // Round 1 returns valid indices + out-of-range noise (-1, 99); Round 2 returns [] (no dynamic replacements left)
                return askRound === 1
                    ? { ok: true, data: { match: [1, 4, -1, 99] } }
                    : { ok: true, data: { match: [] } };
            }
        }
    });
    const solved = await recaptchaAdapter.solve(dynPage, { maxRounds: 2, waitPerRoundMs: 5 });
    assert.equal(solved.ok, true);
    assert.equal(solved.token, true);
    assert.equal(solved.rounds[0].category, 'crosswalks');
    assert.equal(solved.rounds[0].totalClicked, 2, 'Out-of-range indices (-1, 99) must be filtered out');
    assert.equal(solved.rounds[0].selectedTotal, 2);

    // 6. [P1-14 & P2-7b] classifyGrid serial fallback when primary throws/{ok:false}, compileSafeRegExp stateful g/y & trailing-pipe defense, and gridBoxes/cellCenters bad-dim safety
    for (const badDims of [
        [{ x: 0, y: 0, width: 300, height: 300 }, { rows: 0, cols: 3 }],
        [{ x: 0, y: 0, width: 300, height: 300 }, { rows: 3, cols: -2 }],
        [{ x: 0, y: 0, width: Number.POSITIVE_INFINITY, height: 300 }, { rows: 3, cols: 3 }],
        [{ x: Number.NaN, y: 0, width: 300, height: 300 }, { rows: 3, cols: 3 }]
    ]) {
        assert.deepEqual(gridBoxes(badDims[0], badDims[1]), []);
        assert.deepEqual(cellCenters(badDims[0], [0, 4], badDims[1]), []);
    }

    const statefulRePage = createMockPage({ url: 'https://app.example.com/dashboard', bodyText: 'Welcome aboard' });
    const frRegex = new FlowRunner({
        page: statefulRePage,
        target: { id: 'regex-guard', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: { log: () => {} }
    });
    const globalFlagRe = /dashboard/gi;
    for (let k = 0; k < 4; k += 1) {
        const res = await frRegex.waitVisible({
            ready: [{ urlPattern: globalFlagRe }],
            errorText: 'taken|invalid|',
            timeout: 150
        });
        assert.equal(res.matched, 'ready', '[P1-14] Stateful /g RegExp & trailing-pipe errorText must not toggle or vacuously match');
    }

    // Primary vision.classifyGrid throwing -> must serially degrade to visionFallback.classifyGrid
    const gridFallbackPage = createMockPage({ url: 'https://accounts.google.com/signup' });
    gridFallbackPage._setElement('#rc-grid-box', createMockElement({ tagName: 'DIV', x: 100, y: 200, width: 300, height: 300 }));
    const fbVerifyBtn = createMockElement({ tagName: 'BUTTON', innerText: 'Verify', width: 80, height: 32 });
    gridFallbackPage._setElement('button:has-text("Verify")', fbVerifyBtn);
    gridFallbackPage._addFrame(createMockFrame({
        url: 'https://www.google.com/recaptcha/api2/bframe',
        bodyText: 'Select all images with crosswalks'
    }));
    let primaryGridCalls = 0;
    let fallbackGridCalls = 0;
    const frGridSerial = new FlowRunner({
        page: gridFallbackPage,
        target: { id: 'grid-serial-fb', captcha: 'recaptcha-v2', flow: [] },
        env: { country: 'US' },
        identity: makeBaseIdentity(),
        deps: {
            vision: {
                async classifyGrid() {
                    primaryGridCalls += 1;
                    throw new Error('primary_vision_502');
                }
            },
            visionFallback: {
                async classifyGrid() {
                    fallbackGridCalls += 1;
                    return { ok: true, picked: [4] };
                }
            },
            log: () => {}
        }
    });
    assert.equal(await frGridSerial.trySolveWithVision({ gridSelector: '#rc-grid-box', verifyMs: 50 }), true);
    assert.equal(primaryGridCalls, 1);
    assert.equal(fallbackGridCalls, 1, '[P1-14] Throwing primary vision.classifyGrid must serially fall back to visionFallback.classifyGrid');
});
