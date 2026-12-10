// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Farm Full-Engine Chaos Test Suite.
// Covers all 11 farm/core modules with 100% isolated temp state (NEVER touches real farm/state/).

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import { FlowRunner, FarmError, FAILURE, classifyError } from '../farm/core/flow.js';
import { Ledger } from '../farm/core/ledger.js';
import {
    EmailPool,
    EMAIL_POOL_PROVIDERS,
    normalizeEmailProvider,
    inferProviderFromEmail,
    buildSelfEmailAddress
} from '../farm/core/email-pool.js';
import {
    ProxyPool,
    normalizeProxyEntry,
    toBrowserProxyUrl,
    redactProxyUrl,
    isProxyTransportError
} from '../farm/core/proxy-pool.js';
import { createTunnelRegistry } from '../farm/core/tunnels.js';
import { createHandoffStore, createHandoffController, HANDOFF_STATE } from '../farm/core/handoff.js';
import {
    rankTargets,
    formatRanking,
    bucketOf,
    emailVerificationOf,
    challengeTypeOf,
    loadObservations
} from '../farm/core/schedule.js';
import { checkContract, countStepKinds } from '../farm/core/contract.js';
import {
    TARGETS,
    SKU,
    PHONE_STAGE,
    SELECTORS,
    resolveTarget,
    listTargets,
    listSkus
} from '../farm/core/registry.js';
import {
    generateIdentity,
    generatePassword,
    NAME_POOLS,
    mulberry32,
    hashSeed
} from '../farm/core/identity.js';
import { SUPPORTED_COUNTRIES } from '../farm/core/env-matrix.js';
import { runFarm } from '../farm/core/runner.js';

// ---------------------------------------------------------------------------
// 0. Strict Temp Isolation & Deterministic Seeded PRNG (CHAOS_SEED)
// ---------------------------------------------------------------------------
const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const REAL_FARM_STATE_DIR = path.join(REPO_ROOT, 'farm', 'state');

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-farm-chaos-')));

function assertInsideTmpRoot(label, targetPath) {
    const checkTarget = fs.existsSync(targetPath) ? targetPath : path.dirname(targetPath);
    const resolved = fs.realpathSync(checkTarget);
    const rel = path.relative(tmpRoot, resolved);
    assert.ok(
        rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel),
        `${label} (${targetPath}) must stay strictly inside isolated tmpRoot (${tmpRoot})`
    );
    const relReal = path.relative(REAL_FARM_STATE_DIR, resolved);
    assert.ok(
        relReal.startsWith('..') || path.isAbsolute(relReal),
        `${label} (${targetPath}) must NEVER point inside real farm/state (${REAL_FARM_STATE_DIR})`
    );
}

function makeSubDir(name) {
    const dir = path.join(tmpRoot, name);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    assertInsideTmpRoot(name, dir);
    return dir;
}

const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261210;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261210;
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

function shuffle(rng, list) {
    const arr = [...list];
    for (let i = arr.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rng() * (i + 1));
        [arr[i], arr[j]] = [arr[j], arr[i]];
    }
    return arr;
}

const unhandledRejections = [];
const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
};
process.on('unhandledRejection', onUnhandledRejection);

const globalCleanups = new Set();
function trackCleanup(fn) {
    globalCleanups.add(fn);
    return fn;
}

/**
 * Load an isolated copy of farm/core/identity-store.mjs inside tmpRoot so its
 * hardcoded import.meta.url-relative STATE_DIR resolves to tmpRoot/<name>/state
 * and NEVER touches real farm/state/identities.jsonl.
 */
async function loadIsolatedIdentityStore(subName) {
    const base = makeSubDir(subName);
    const coreDir = path.join(base, 'core');
    const stateDir = path.join(base, 'state');
    fs.mkdirSync(coreDir, { recursive: true, mode: 0o700 });
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
    const src = path.join(REPO_ROOT, 'farm', 'core', 'identity-store.mjs');
    const dst = path.join(coreDir, 'identity-store.mjs');
    fs.copyFileSync(src, dst);
    const mod = await import(pathToFileURL(dst).href);
    assertInsideTmpRoot(`identity-store EVENTS_PATH (${subName})`, mod.EVENTS_PATH);
    return mod;
}

test.after(async () => {
    for (const fn of [...globalCleanups]) {
        globalCleanups.delete(fn);
        try {
            await fn();
        } catch {
            // best-effort cleanup
        }
    }
    process.off('unhandledRejection', onUnhandledRejection);
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {
        // ignore cleanup errors
    }
    assert.equal(
        unhandledRejections.length,
        0,
        `Zero unhandledRejections expected, got ${unhandledRejections.length}: ${unhandledRejections.map((r) => String(r)).join('; ')}`
    );
});

// ---------------------------------------------------------------------------
// Lightweight Mock Playwright Page & Element Factory (No Real Browser!)
// ---------------------------------------------------------------------------
function createMockElement(spec = {}) {
    const state = {
        selector: spec.selector || '',
        tagName: spec.tagName || 'INPUT',
        visible: spec.visible !== false,
        disabled: Boolean(spec.disabled),
        ariaDisabled: Boolean(spec.ariaDisabled),
        ariaHidden: Boolean(spec.ariaHidden),
        ariaBusy: Boolean(spec.ariaBusy),
        tabindex: spec.tabindex ?? null,
        maxLength: spec.maxLength ?? -1,
        width: spec.width ?? 140,
        height: spec.height ?? 36,
        x: spec.x ?? 100,
        y: spec.y ?? 100,
        value: spec.value ?? '',
        checked: Boolean(spec.checked),
        occluded: Boolean(spec.occluded),
        occludedBy: spec.occludedBy || 'DIV#overlay',
        options: Array.isArray(spec.options) ? spec.options : [],
        selectedValue: '',
        clicks: 0,
        forceClicks: 0,
        presses: [],
        focused: false,
        typeThrows: Boolean(spec.typeThrows),
        clickThrows: Boolean(spec.clickThrows),
        onClick: spec.onClick || null,
        onForceClick: spec.onForceClick || null,
        onPress: spec.onPress || null
    };

    const domNode = {
        tagName: state.tagName,
        get disabled() { return state.disabled; },
        get maxLength() { return state.maxLength; },
        get value() { return state.value; },
        set value(v) { state.value = String(v); },
        getAttribute(name) {
            if (name === 'aria-hidden') return state.ariaHidden ? 'true' : null;
            if (name === 'aria-disabled') return state.ariaDisabled ? 'true' : null;
            if (name === 'aria-busy') return state.ariaBusy ? 'true' : null;
            if (name === 'tabindex') return state.tabindex === null ? null : String(state.tabindex);
            return null;
        },
        getBoundingClientRect() {
            return {
                x: state.x,
                y: state.y,
                left: state.x,
                top: state.y,
                width: state.width,
                height: state.height
            };
        },
        click() {
            state.clicks += 1;
            state.onClick?.(state);
        },
        dispatchEvent() {
            return true;
        }
    };

    const el = {
        _state: state,
        async evaluate(fn, arg) {
            const src = String(fn);
            if (src.includes('HTMLInputElement') || src.includes('HTMLTextAreaElement')) {
                state.value = String(arg ?? '');
                return state.value;
            }
            if (src.includes('elementFromPoint')) {
                return state.occluded
                    ? { occluded: true, by: state.occludedBy }
                    : { occluded: false };
            }
            if (src.includes('pointerdown') && src.includes('MouseEvent')) {
                state.forceClicks += 1;
                state.onForceClick?.(state);
                return undefined;
            }
            return fn(domNode, arg);
        },
        async type(text) {
            if (state.typeThrows) throw new Error('Element is detached from DOM');
            state.value += String(text);
        },
        async fill(text) {
            state.value = String(text ?? '');
        },
        async inputValue() {
            return state.value;
        },
        async click(opts = {}) {
            if (opts.force) {
                state.forceClicks += 1;
                state.onForceClick?.(state);
                return;
            }
            if (state.clickThrows) throw new Error('Element click intercepted by overlay');
            state.clicks += 1;
            state.onClick?.(state);
        },
        async check() {
            if (state.disabled) throw new Error('Checkbox disabled');
            state.checked = true;
        },
        async focus() {
            state.focused = true;
        },
        async press(key) {
            state.presses.push(key);
            state.onPress?.(key, state);
        },
        async selectOption(val) {
            const want = typeof val === 'object' ? val.label : String(val);
            if (state.options.length > 0 && !state.options.includes(want)) {
                throw new Error(`Option "${want}" not found`);
            }
            state.selectedValue = want;
        },
        async boundingBox() {
            return { x: state.x, y: state.y, width: state.width, height: state.height };
        }
    };

    return el;
}

function createMockPage(opts = {}) {
    let currentUrl = opts.url || 'https://example.test/signup';
    let bodyText = opts.bodyText || 'Sign up for an account';
    let inlineCaptcha = Boolean(opts.inlineCaptcha);
    const elements = new Map(); // selector -> mockElement | mockElement[]
    const framesList = [];
    const listeners = new Map(); // event -> Set<fn>
    const mouseLog = [];
    const keyboardLog = [];
    const gotoCalls = [];
    let bringToFrontCalls = 0;

    const signal = opts.signal || null;
    const abortCheck = (where) => {
        if (signal?.aborted) {
            const err = new Error(`Aborted at ${where}`);
            err.name = 'AbortError';
            err.code = 'ABORT_ERR';
            throw err;
        }
    };

    const mainFrame = {
        url: () => currentUrl,
        async evaluate() {
            return null;
        }
    };

    const getMatches = (sel) => {
        const entry = elements.get(sel);
        if (!entry) return [];
        const arr = Array.isArray(entry) ? entry : [entry];
        return arr.filter(Boolean);
    };

    const page = {
        _state: {
            get url() { return currentUrl; },
            set url(v) { currentUrl = v; },
            get bodyText() { return bodyText; },
            set bodyText(v) { bodyText = v; },
            get inlineCaptcha() { return inlineCaptcha; },
            set inlineCaptcha(v) { inlineCaptcha = Boolean(v); },
            elements,
            framesList,
            listeners,
            mouseLog,
            keyboardLog,
            gotoCalls,
            get bringToFrontCalls() { return bringToFrontCalls; }
        },
        _setElement(sel, el) {
            if (el === null) elements.delete(sel);
            else elements.set(sel, el);
        },
        _addFrame(frame) {
            framesList.push(frame);
        },
        _clearFrames() {
            framesList.length = 0;
        },
        _emit(ev, payload) {
            const set = listeners.get(ev);
            if (!set) return;
            for (const fn of [...set]) {
                try { fn(payload); } catch { /* listener error isolated */ }
            }
        },
        _listenerCount(ev = null) {
            if (ev) return listeners.get(ev)?.size || 0;
            let total = 0;
            for (const set of listeners.values()) total += set.size;
            return total;
        },
        url() {
            return currentUrl;
        },
        mainFrame() {
            return mainFrame;
        },
        frames() {
            return [mainFrame, ...framesList];
        },
        viewportSize() {
            return { width: 1280, height: 800 };
        },
        on(ev, fn) {
            if (!listeners.has(ev)) listeners.set(ev, new Set());
            listeners.get(ev).add(fn);
        },
        off(ev, fn) {
            listeners.get(ev)?.delete(fn);
        },
        async bringToFront() {
            bringToFrontCalls += 1;
        },
        async goto(url, gotoOpts) {
            abortCheck('goto');
            gotoCalls.push({ url, gotoOpts });
            if (typeof opts.onGoto === 'function') {
                await opts.onGoto(url, gotoOpts, page);
            }
            currentUrl = url;
            page._emit('framenavigated', mainFrame);
        },
        async waitForLoadState() {
            abortCheck('waitForLoadState');
        },
        async waitForTimeout(ms) {
            abortCheck('waitForTimeout');
            const clamped = Math.max(1, Math.min(Number(ms) || 1, 15));
            await new Promise((resolve) => {
                setTimeout(resolve, clamped);
            });
            abortCheck('waitForTimeout:after');
        },
        async waitForSelector(sel) {
            abortCheck(`waitForSelector:${sel}`);
            const list = getMatches(sel);
            const hit = list.find((el) => el._state.visible);
            if (!hit) {
                throw new Error(`Timeout waiting for selector ${sel}`);
            }
            return hit;
        },
        async $(sel) {
            abortCheck(`$:${sel}`);
            const list = getMatches(sel);
            return list[0] || null;
        },
        async $$(sel) {
            abortCheck(`$$:${sel}`);
            if (sel === 'input') {
                const out = [];
                for (const v of elements.values()) {
                    const arr = Array.isArray(v) ? v : [v];
                    for (const el of arr) {
                        if (el._state.tagName === 'INPUT') out.push(el);
                    }
                }
                return out;
            }
            return getMatches(sel);
        },
        locator(sel) {
            const makeLoc = () => ({
                first() {
                    return makeLoc();
                },
                async count() {
                    abortCheck(`locator.count:${sel}`);
                    return getMatches(sel).length;
                },
                async isVisible() {
                    abortCheck(`locator.isVisible:${sel}`);
                    const first = getMatches(sel)[0];
                    return Boolean(first && first._state.visible);
                },
                async click(clickOpts) {
                    abortCheck(`locator.click:${sel}`);
                    const first = getMatches(sel)[0];
                    if (!first) throw new Error(`Locator missing: ${sel}`);
                    return first.click(clickOpts);
                },
                async evaluate(fn, arg) {
                    abortCheck(`locator.evaluate:${sel}`);
                    const first = getMatches(sel)[0];
                    if (!first) throw new Error(`Locator missing: ${sel}`);
                    return first.evaluate(fn, arg);
                }
            });
            return makeLoc();
        },
        async evaluate(fn) {
            abortCheck('page.evaluate');
            const src = String(fn);
            if (src.includes('.frc-captcha') || src.includes('.cf-turnstile')) {
                return inlineCaptcha;
            }
            if (src.includes('querySelectorAll(\'input,textarea\')')) {
                return {
                    url: currentUrl,
                    title: 'Mock Page',
                    inputs: [],
                    buttons: [],
                    alerts: [],
                    body: bodyText.slice(0, 160)
                };
            }
            if (src.includes('innerText || \'\').length')) {
                return bodyText.length;
            }
            if (src.includes('querySelectorAll(\'canvas\')')) {
                return null;
            }
            if (src.includes('location.href') && src.includes('body:')) {
                return { url: currentUrl, body: bodyText.slice(0, 120) };
            }
            return bodyText;
        },
        async waitForFunction() {
            abortCheck('waitForFunction');
        },
        async screenshot() {
            abortCheck('screenshot');
            return Buffer.from('mock-png-bytes');
        },
        mouse: {
            async move(x, y) { mouseLog.push({ op: 'move', x, y }); },
            async down() { mouseLog.push({ op: 'down' }); },
            async up() { mouseLog.push({ op: 'up' }); },
            async click(x, y) { mouseLog.push({ op: 'click', x, y }); }
        },
        keyboard: {
            async press(key) {
                keyboardLog.push({ op: 'press', key });
                if (typeof opts.onKeyPress === 'function') {
                    await opts.onKeyPress(key, page);
                }
            },
            async type(text) {
                keyboardLog.push({ op: 'type', text });
                if (typeof opts.onKeyType === 'function') {
                    await opts.onKeyType(text, page);
                }
            }
        }
    };

    return page;
}

// ===========================================================================
// SUITE 1: EmailPool, ProxyPool & Ledger Concurrency, Exhaustion & Corruption
// ===========================================================================

test(`Suite 1A [seed=${CHAOS_SEED}]: EmailPool concurrency, zero double-lease, exhaustion, quarantine/ban & reload persistence`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x11a1);
    const dir = makeSubDir('suite1a-email-pool');
    const poolPath = path.join(dir, 'email-pool.jsonl');
    const importPath1 = path.join(dir, 'seed-import-1.txt');
    const importPath2 = path.join(dir, 'seed-import-2.txt');

    // Pre-seed corrupt/truncated/empty/null JSONL lines before instantiation
    fs.writeFileSync(
        poolPath,
        [
            '',
            '   ',
            '{"event":"upsert","email":"truncated@gmail.com"',
            'NOT_JSON_AT_ALL',
            'null',
            '42',
            '"bare-string"',
            JSON.stringify({
                event: 'upsert',
                email: 'PreSeeded@Gmail.com',
                password: 'pw0',
                provider: 'gmail',
                country: 'us',
                status: 'active'
            })
        ].join('\n') + '\n'
    );

    const pool = new EmailPool(poolPath);
    assert.equal(pool.stats().total, 1);
    assert.equal(pool.get('preseeded@gmail.com')?.provider, 'google');
    assert.equal(pool.get('preseeded@gmail.com')?.country, 'US');

    // Verify invalid addAccount fails closed
    assert.throws(() => pool.addAccount({ email: 'not-an-email' }), /无效邮箱/);
    assert.throws(() => pool.addAccount(null), /无效邮箱/);

    // Verify helper normalization & email building invariants
    assert.equal(normalizeEmailProvider('gmail'), 'google');
    assert.equal(normalizeEmailProvider('hotmail'), 'outlook');
    assert.equal(normalizeEmailProvider('protonmail'), 'proton');
    assert.equal(normalizeEmailProvider('zohomail'), 'zoho');
    assert.equal(inferProviderFromEmail('x@googlemail.com'), 'google');
    assert.equal(inferProviderFromEmail('x@pm.me'), 'proton');
    assert.equal(inferProviderFromEmail('x@live.co.uk'), 'outlook');
    assert.equal(inferProviderFromEmail('x@zohomail.eu'), 'zoho');
    assert.equal(buildSelfEmailAddress('google', 'Alice.1'), 'alice.1@gmail.com');
    assert.equal(buildSelfEmailAddress('outlook', 'Bob.2'), 'bob.2@outlook.com');
    assert.equal(buildSelfEmailAddress('proton', 'Carol.3'), 'carol.3@proton.me');
    assert.equal(buildSelfEmailAddress('zoho', 'Dan.4'), 'dan.4@zohomail.com');
    assert.equal(buildSelfEmailAddress('google', 'already@custom.org'), 'already@custom.org');
    assert.equal(buildSelfEmailAddress('unknown-target', 'foo'), '');
    assert.ok(EMAIL_POOL_PROVIDERS.has('google') && EMAIL_POOL_PROVIDERS.has('outlook'));

    // Seed mixed-format import file (JSONL + error/bad-status skips + CSV + colon passwords + comments)
    const providers = ['gmail', 'outlook', 'protonmail', 'zoho'];
    const domains = { gmail: 'gmail.com', outlook: 'outlook.com', protonmail: 'proton.me', zoho: 'zohomail.com' };
    const countries = ['US', 'VN', 'GB', 'JP', 'DE'];
    const importLines1 = ['# chaos seed comment', '', 'invalid-line-no-at-sign'];
    for (let i = 0; i < 16; i += 1) {
        const prov = providers[i % providers.length];
        const cc = countries[i % countries.length];
        const addr = `seed${i}@${domains[prov]}`;
        if (i % 3 === 0) {
            importLines1.push(JSON.stringify({ email: addr, password: `Pw:${i}:x`, provider: prov, country: cc, status: 'success' }));
        } else if (i % 3 === 1) {
            importLines1.push(`${addr},CsvPass${i},${prov},${cc}`);
        } else {
            importLines1.push(`${addr}:Pass:With:Colons:${i}`);
        }
    }
    // Add lines that MUST be skipped
    importLines1.push(JSON.stringify({ email: 'failed1@gmail.com', error: '502' }));
    importLines1.push(JSON.stringify({ email: 'failed2@gmail.com', status: 'failed' }));
    importLines1.push('{broken-json-line');
    fs.writeFileSync(importPath1, importLines1.join('\n') + '\n');

    const imp1 = pool.importFromFile(importPath1);
    assert.equal(imp1.imported, 16);
    assert.equal(imp1.skipped, 4);
    assert.equal(pool.get('failed1@gmail.com'), null);
    assert.equal(pool.get('failed2@gmail.com'), null);
    assert.equal(pool.get('seed2@proton.me')?.password, 'Pass:With:Colons:2');

    // Prepare a second mid-flight import file
    const importLines2 = [];
    for (let i = 16; i < 22; i += 1) {
        const prov = providers[i % providers.length];
        const cc = countries[i % countries.length];
        importLines2.push(`${`seed${i}@${domains[prov]}`},MidPass${i},${prov},${cc}`);
    }
    fs.writeFileSync(importPath2, importLines2.join('\n') + '\n');

    // 80 interleaved async acquire/release/markUsed/markStatus/import cycles across multiple targets
    const targets = ['mexc', 'figma', 'canva', 'notion', 'digitalocean', 'weex'];
    const activeLeases = new Set(); // email(lower) currently held
    const expectedUsed = new Map(); // email(lower) -> Set<targetId>
    const expectedStatus = new Map(); // email(lower) -> status
    let doubleLeaseViolations = 0;
    let totalAcquired = 0;
    let totalExhaustedNulls = 0;
    let midFlightImported = false;

    const runWorker = async (workerId) => {
        for (let step = 0; step < 10; step += 1) {
            const targetId = pick(rng, targets);
            const country = rng() < 0.7 ? pick(rng, countries) : null;
            const provFilter = rng() < 0.25 ? [pick(rng, ['google', 'outlook', 'proton', 'zoho'])] : null;

            // Mid-flight import injection
            if (!midFlightImported && workerId === 3 && step === 4) {
                midFlightImported = true;
                const imp2 = pool.importFromFile(importPath2);
                assert.equal(imp2.imported, 6);
            }

            const acc = pool.acquire({ targetId, country, providers: provFilter });
            if (!acc) {
                totalExhaustedNulls += 1;
                await Promise.resolve();
                continue;
            }

            totalAcquired += 1;
            const key = acc.email.toLowerCase();
            if (activeLeases.has(key)) doubleLeaseViolations += 1;
            activeLeases.add(key);

            // Invariants on acquired account
            assert.equal(acc.status, 'active', `Acquired non-active account ${acc.email} (${acc.status})`);
            assert.ok(!acc.usedBy.includes(targetId), `Re-acquired ${acc.email} already used by ${targetId}`);
            if (provFilter) {
                assert.ok(
                    provFilter.includes(acc.provider),
                    `Provider filter mismatch: expected ${provFilter}, got ${acc.provider}`
                );
            }

            // Interleave across async ticks so multiple workers hold leases simultaneously
            const ticks = randInt(rng, 1, 3);
            for (let t = 0; t < ticks; t += 1) await Promise.resolve();

            const roll = rng();
            activeLeases.delete(key);
            if (roll < 0.55) {
                pool.release(acc.email, { targetId, succeeded: true });
                if (!expectedUsed.has(key)) expectedUsed.set(key, new Set());
                expectedUsed.get(key).add(targetId);
            } else if (roll < 0.85) {
                pool.release(acc.email, { targetId, succeeded: false });
            } else {
                const badStatus = roll < 0.93 ? 'banned' : 'quarantined';
                assert.equal(pool.markStatus(acc.email, badStatus, `chaos-${workerId}-${step}`), true);
                expectedStatus.set(key, badStatus);
            }
        }
    };

    await Promise.all(Array.from({ length: 8 }, (_, idx) => runWorker(idx)));

    assert.equal(doubleLeaseViolations, 0, 'EmailPool MUST NEVER double-lease the same address');
    assert.ok(totalAcquired >= 40, `Expected >=40 acquisitions across 80 chaos ops, got ${totalAcquired}`);
    assert.equal(pool.stats().inUse, 0, 'All leases must be released after workers finish');

    // Clean exhaustion verification on a fresh target
    const exhaustTarget = 'exhaust-chaos-target';
    const leasedForExhaust = [];
    while (true) {
        const next = pool.acquire({ targetId: exhaustTarget });
        if (!next) break;
        assert.equal(next.status, 'active');
        assert.ok(!leasedForExhaust.some((x) => x.email.toLowerCase() === next.email.toLowerCase()));
        leasedForExhaust.push(next);
    }
    assert.equal(leasedForExhaust.length, pool.stats().active);
    assert.equal(pool.acquire({ targetId: exhaustTarget }), null, 'Exhausted pool must cleanly return null');
    for (const acc of leasedForExhaust) {
        pool.release(acc.email, { targetId: exhaustTarget, succeeded: true });
        const key = acc.email.toLowerCase();
        if (!expectedUsed.has(key)) expectedUsed.set(key, new Set());
        expectedUsed.get(key).add(exhaustTarget);
    }
    // Even after releasing, every active account is now marked used for exhaustTarget -> must still return null
    assert.equal(pool.acquire({ targetId: exhaustTarget }), null);

    // Reload persistence verification
    const reloaded = new EmailPool(poolPath);
    assert.equal(reloaded.stats().total, pool.stats().total);
    assert.equal(reloaded.stats().active, pool.stats().active);
    assert.equal(reloaded.stats().disabled, pool.stats().disabled);
    assert.equal(reloaded.stats().inUse, 0);

    for (const [key, usedSet] of expectedUsed.entries()) {
        const acc = reloaded.get(key);
        assert.ok(acc, `Reloaded pool missing ${key}`);
        for (const t of usedSet) {
            assert.ok(acc.usedBy.includes(t), `Reloaded ${key} missing usedBy target ${t}`);
        }
    }
    for (const [key, st] of expectedStatus.entries()) {
        const acc = reloaded.get(key);
        assert.equal(acc?.status, st, `Reloaded ${key} status mismatch`);
    }
    assert.equal(reloaded.acquire({ targetId: exhaustTarget }), null, 'Exhausted target must stay exhausted after reload');
    assert.ok(totalExhaustedNulls >= 0);
});

test(`Suite 1B [seed=${CHAOS_SEED}]: ProxyPool flapping probes, minHealthy gate, rapid failures & fail-closed exhaustion`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1b2b);
    let nowMs = 10_000_000;

    const specs = [
        { id: 'us-1', host: '10.20.0.1', port: '1080', type: 'socks5h', username: 'u+1', password: 'secRet!', url: 'socks5h://u+1:secRet!@10.20.0.1:1080', country: 'US' },
        { id: 'us-2', host: '10.20.0.2', port: '1080', type: 'socks5h', username: 'u+2', password: 'pass2', url: 'socks5h://u+2:pass2@10.20.0.2:1080', country: 'US' },
        { id: 'us-3', host: '10.20.0.3', port: '8080', type: 'http', username: 'u3', password: 'pw3', url: 'http://u3:pw3@10.20.0.3:8080', country: 'US' },
        { id: 'gb-1', host: '10.20.0.4', port: '1080', type: 'socks5h', username: 'u4', password: 'pw4', url: 'socks5h://u4:pw4@10.20.0.4:1080', country: 'GB' },
        { id: 'gb-2', host: '10.20.0.5', port: '1080', type: 'socks5h', username: 'u5', password: 'pw5', url: 'socks5h://u5:pw5@10.20.0.5:1080', country: 'GB' },
        { id: 'vn-1', host: '10.20.0.6', port: '1080', type: 'socks5h', username: 'u6', password: 'pw6', url: 'socks5h://u6:pw6@10.20.0.6:1080', country: 'VN' },
        { id: 'vn-2', host: '10.20.0.7', port: '1080', type: 'socks5h', username: 'u7', password: 'pw7', url: 'socks5h://u7:pw7@10.20.0.7:1080', country: 'VN' },
        { id: 'gen-1', host: '10.20.0.8', port: '1080', type: 'socks5h', username: 'u8', password: 'pw8', url: 'socks5h://u8:pw8@10.20.0.8:1080', country: null },
        { id: 'gen-2', host: '10.20.0.9', port: '8080', type: 'http', username: 'u9', password: 'pw9', url: 'http://u9:pw9@10.20.0.9:8080', country: null },
        { id: 'dead-1', host: '10.20.0.10', port: '1080', type: 'socks5h', username: 'dead', password: 'pw', url: 'socks5h://dead:pw@10.20.0.10:1080', country: 'US' },
        { id: 'dead-2', host: '10.20.0.11', port: '1080', type: 'socks5h', username: 'dead2', password: 'pw', url: 'socks5h://dead2:pw@10.20.0.11:1080', country: null },
        { id: 'flap-1', host: '10.20.0.12', port: '1080', type: 'socks5h', username: 'flap', password: 'pw', url: 'socks5h://flap:pw@10.20.0.12:1080', country: 'US' }
    ];

    const healthMap = new Map(specs.map((s) => [s.url, !s.id.startsWith('dead-')]));
    const releasedOnClose = [];
    let refillFn = async () => null;

    const pool = new ProxyPool({
        proxies: specs.map((s) => ({
            id: s.id,
            host: s.host,
            port: s.port,
            type: s.type,
            username: s.username,
            password: s.password,
            url: s.url,
            country: s.country
        })),
        probe: async (entry) => {
            const alive = Boolean(healthMap.get(entry.url));
            return alive
                ? { ok: true, exitIp: `198.51.100.${entry.ip.split('.').pop()}`, latencyMs: 12 }
                : { ok: false, reason: 'connection_refused', latencyMs: 5 };
        },
        refill: async (ctx) => refillFn(ctx),
        release: async (entry) => {
            releasedOnClose.push(entry.id);
            if (entry.id === 'us-1') throw new Error('simulated release hook failure');
        },
        healthCheckTtlMs: 30_000,
        cooldownMs: 60_000,
        maxConsecutiveFailures: 2,
        minHealthy: 5,
        now: () => nowMs,
        log: () => {}
    });

    // Helper checks
    assert.equal(pool.size(), 12);
    assert.equal(pool.addProxy(specs[0].url), null, 'Duplicate proxy URL must be deduplicated');
    assert.equal(normalizeProxyEntry(null), null);
    assert.equal(toBrowserProxyUrl('socks5h://1.2.3.4:1080'), 'socks5://1.2.3.4:1080');
    assert.equal(toBrowserProxyUrl(null), null);
    assert.equal(redactProxyUrl('socks5h://user:mySuperSecret@1.2.3.4:1080'), 'socks5h://user:***@1.2.3.4:1080');
    assert.equal(isProxyTransportError(new Error('ERR_TUNNEL_CONNECTION_FAILED')), true);
    assert.equal(isProxyTransportError(new Error('NS_ERROR_PROXY_CONNECTION_REFUSED')), true);
    assert.equal(isProxyTransportError(new Error('HTTP 403 Forbidden')), false);

    // Initial checkAll
    const st0 = await pool.checkAll({ concurrency: 4 });
    assert.equal(st0.total, 12);
    assert.equal(st0.healthy, 10);
    assert.equal(st0.cooldown, 2);
    assert.equal(st0.belowMinimum, false);
    for (const item of st0.items) {
        assert.ok(!item.url.includes('secRet!'), `Redacted URL leaked credential: ${item.url}`);
    }

    // 80 randomized chaos rounds with flapping probes, failures, clock jumps, country filters & exclusions
    const activeLeases = [];
    for (let i = 0; i < 80; i += 1) {
        // Randomly flap non-permanently-dead proxies and expire health TTL so acquire({ verify: true }) re-probes
        if (i % 5 === 0) {
            healthMap.set(specs[11].url, rng() > 0.5);
            const targetSpec = pick(rng, specs.slice(0, 9));
            healthMap.set(targetSpec.url, rng() > 0.25);
            nowMs += 31_000;
        }
        // Randomly advance virtual clock (sometimes crossing cooldown)
        if (i % 7 === 0) {
            nowMs += randInt(rng, 5_000, 70_000);
        }

        const wantCountry = rng() < 0.6 ? pick(rng, ['US', 'GB', 'VN']) : null;
        const excluded = rng() < 0.2 && activeLeases.length ? [pick(rng, activeLeases).id] : [];
        const lease = await pool.acquire({ country: wantCountry, excludeIds: excluded, verify: true });

        if (lease) {
            assert.equal(healthMap.get(lease.url), true, `DEAD proxy ${lease.id} was handed out!`);
            assert.ok(!excluded.includes(lease.id), `Excluded proxy ${lease.id} was handed out!`);
            assert.ok(lease.browserUrl.startsWith('socks5://') || lease.browserUrl.startsWith('http://'));
            if (wantCountry && lease.entry.country) {
                assert.equal(lease.entry.country, wantCountry, `Wrong country proxy ${lease.entry.country} for ${wantCountry}`);
            }
            activeLeases.push(lease);
        }

        // Complete or fail a held lease
        if (activeLeases.length > 0 && (rng() < 0.7 || activeLeases.length >= 5)) {
            const idx = randInt(rng, 0, activeLeases.length - 1);
            const [done] = activeLeases.splice(idx, 1);
            const outcome = rng();
            if (outcome < 0.45) {
                pool.reportSuccess(done);
            } else if (outcome < 0.75) {
                pool.reportFailure(done, 'ERR_CONNECTION_REFUSED', { immediate: rng() < 0.5 });
            } else {
                pool.release(done);
                // Redundant release must never make inFlight negative
                pool.release(done);
            }
            assert.ok(done.slot.inFlight >= 0, 'inFlight must never go negative');
        }

        const st = pool.stats();
        assert.equal(st.belowMinimum, st.healthy < pool.minHealthy, 'belowMinimum gate must match healthy < minHealthy');
    }

    // Drain remaining leases
    for (const l of activeLeases) pool.release(l);
    pool.release(null);
    pool.reportFailure(null);
    pool.reportSuccess(null);

    // Total exhaustion -> fail closed!
    for (const s of specs) healthMap.set(s.url, false);
    const stDead = await pool.checkAll({ concurrency: 4 });
    assert.equal(stDead.healthy, 0);
    assert.equal(stDead.belowMinimum, true);
    assert.equal(await pool.acquire({ verify: true }), null, 'Exhausted pool must fail closed with null');
    assert.equal(await pool.acquire({ verify: false }), null, 'Cooling-down pool must fail closed even with verify:false');

    // Refill returning a DEAD proxy still fails closed
    const deadRefillUrl = 'socks5h://refill-dead:pw@10.20.0.98:1080';
    healthMap.set(deadRefillUrl, false);
    refillFn = async () => ({ id: 'refill-dead', host: '10.20.0.98', port: 1080, type: 'socks5h', url: deadRefillUrl });
    assert.equal(await pool.acquire({ verify: true }), null, 'Dead refill proxy must not be handed out');

    // Refill returning a HEALTHY proxy recovers cleanly
    const okRefillUrl = 'socks5h://refill-ok:pw@10.20.0.99:1080';
    healthMap.set(okRefillUrl, true);
    refillFn = async () => ({ id: 'refill-ok', host: '10.20.0.99', port: 1080, type: 'socks5h', url: okRefillUrl, country: 'US' });
    const recovered = await pool.acquire({ country: 'US', verify: true });
    assert.ok(recovered, 'Healthy refill proxy must recover pool');
    assert.equal(recovered.id, 'refill-ok');
    pool.reportSuccess(recovered);

    // Cooldown expiry recovery
    nowMs += 65_000;
    healthMap.set(specs[0].url, true);
    const cooledBack = await pool.acquire({ country: 'US', excludeIds: ['refill-ok'], verify: true });
    assert.equal(cooledBack?.id, 'us-1');
    pool.release(cooledBack);

    // close() calls release hook on every slot even when one throws
    await pool.close();
    assert.equal(releasedOnClose.length, pool.size());
});

test(`Suite 1C [seed=${CHAOS_SEED}]: Ledger concurrent appends, corrupt/truncated/empty/null JSONL resilience & resume accuracy`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x1c3c);
    const dir = makeSubDir('suite1c-ledger');
    const ledgerPath = path.join(dir, 'ledger.jsonl');

    // Pre-seed valid + severely corrupted JSONL lines (including JSON null / primitives / arrays)
    fs.writeFileSync(
        ledgerPath,
        [
            '',
            '   \t  ',
            '{"targetId":"mexc","profileId":"p-pre-1","country":"US","status":"success"}',
            '{"targetId":"figma","profileId":"p-pre-2","country":"GB","status":"failed","failureCode":"CAPTCHA_BLOCKED"}',
            '{"targetId":"truncated","status":',
            '<<<totally corrupt binary-ish \u0000 line>>>',
            'null',
            '12345',
            '"plain-json-string"',
            '["json","array"]'
        ].join('\n') + '\n'
    );

    const ledger = new Ledger(ledgerPath);
    assert.equal(ledger.hasSucceeded('mexc', 'p-pre-1'), true);
    assert.equal(ledger.hasSucceeded('figma', 'p-pre-2'), false);
    assert.ok(ledger.succeededKeys().has('mexc:US'));
    assert.equal(ledger.succeededKeys().has('figma:GB'), false);

    const c0 = ledger.counters();
    assert.equal(c0.attempts, 2, 'Corrupt/null/primitive lines must be ignored in counters()');
    assert.equal(c0.success, 1);
    assert.equal(c0.failed, 1);
    assert.equal(c0.byFailure.CAPTCHA_BLOCKED, 1);

    // 60 concurrent/interleaved appends across targets, countries & outcomes
    const targetIds = ['mexc', 'figma', 'canva', 'notion', 'digitalocean', 'perplexity'];
    const countryCodes = ['US', 'GB', 'VN', 'DE', 'JP'];
    const failCodes = ['SELECTOR_MISS', 'NAV_FAILED', 'CAPTCHA_BLOCKED', 'RATE_LIMITED', 'EMAIL_CODE_REQUIRED'];

    const expectedSuccKeys = new Set(['mexc:US']);
    let expectedSuccess = 1;
    let expectedFailed = 1;
    const expectedByFailure = { CAPTCHA_BLOCKED: 1 };

    await Promise.all(
        Array.from({ length: 60 }, (_, idx) => (async () => {
            if (idx % 3 === 0) await Promise.resolve();
            const targetId = pick(rng, targetIds);
            const country = pick(rng, countryCodes);
            const ok = rng() < 0.45;
            const failureCode = ok ? null : pick(rng, failCodes);
            const profileId = `prof-${idx}`;
            ledger.append({
                targetId,
                profileId,
                country,
                status: ok ? 'success' : 'failed',
                ...(failureCode ? { failureCode } : {})
            });
            if (ok) {
                expectedSuccess += 1;
                expectedSuccKeys.add(`${targetId}:${country}`);
            } else {
                expectedFailed += 1;
                expectedByFailure[failureCode] = (expectedByFailure[failureCode] || 0) + 1;
            }
        })())
    );

    // Reload from disk and cross-check every metric + resume filtering
    const reloaded = new Ledger(ledgerPath);
    const counters = reloaded.counters();
    assert.equal(counters.success, expectedSuccess);
    assert.equal(counters.failed, expectedFailed);
    assert.equal(counters.attempts, expectedSuccess + expectedFailed);
    assert.equal(counters.rate, Number((expectedSuccess / (expectedSuccess + expectedFailed)).toFixed(4)));
    assert.deepEqual(counters.byFailure, expectedByFailure);

    const gotKeys = reloaded.succeededKeys();
    assert.deepEqual([...gotKeys].sort(), [...expectedSuccKeys].sort());

    // Resume filtering accuracy
    const candidateJobs = targetIds.flatMap((t) => countryCodes.map((c) => ({ targetId: t, country: c })));
    const remaining = candidateJobs.filter((j) => !gotKeys.has(`${j.targetId}:${j.country}`));
    assert.equal(remaining.length + gotKeys.size, candidateJobs.length);
    for (const j of remaining) {
        assert.equal(gotKeys.has(`${j.targetId}:${j.country}`), false);
    }
});

// ===========================================================================
// SUITE 2: tunnels.js & identity-store.mjs State, Cooldown & Corruption Chaos
// ===========================================================================

test(`Suite 2A [seed=${CHAOS_SEED}]: tunnels.js upsert/resolve/pickHealthy/cooldownMs/touch fuzzing & corrupt tunnels.json recovery`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x2a1a);
    const dir = makeSubDir('suite2a-tunnels');
    const file = path.join(dir, 'tunnels.json');
    const reg = createTunnelRegistry({ file, log: () => {} });

    // Empty registry invariants (fail-closed resolve, null pickHealthy/cooldownMs)
    assert.deepEqual(reg.list(), []);
    assert.equal(reg.pickHealthy(), null);
    assert.equal(reg.cooldownMs('missing'), null);
    assert.equal(reg.touch('missing'), null);
    assert.throws(() => reg.resolve(''), /未指定隧道组/);
    assert.throws(() => reg.resolve('nonexistent'), /隧道组不存在/);
    assert.throws(() => reg.upsert('', { proxy: 'socks5://1.2.3.4:1080' }), /组名必填/);
    assert.throws(() => reg.upsert('g1', { proxy: '' }), /proxy 必填/);

    // Fuzz 8 groups across 50 randomized state transitions
    const groupNames = Array.from({ length: 8 }, (_, i) => `grp-${i}`);
    const knownDead = new Set();
    const expectedAccounts = new Map();

    for (const name of groupNames) {
        reg.upsert(name, {
            proxy: `socks5h://user:pw@10.30.0.${groupNames.indexOf(name) + 1}:1080`,
            country: pick(rng, ['US', 'VN', 'GB', 'JP']),
            note: `init-${name}`
        });
        expectedAccounts.set(name, 0);
    }

    for (let iter = 0; iter < 50; iter += 1) {
        const name = pick(rng, groupNames);
        const op = randInt(rng, 0, 5);
        if (op === 0) {
            reg.markProbe(name, { state: 'DEAD', error: 'connection refused' });
            knownDead.add(name);
        } else if (op === 1) {
            reg.markProbe(name, { state: 'ALIVE', ip: `198.51.100.${iter}`, country: 'US', org: 'TestISP' });
            knownDead.delete(name);
        } else if (op === 2) {
            // PROBE_ERROR must NOT exclude group from pickHealthy
            reg.markProbe(name, { state: 'PROBE_ERROR', error: 'unparseable ipinfo output' });
            knownDead.delete(name);
        } else if (op === 3) {
            const delta = randInt(rng, 0, 3);
            const g = reg.touch(name, { addAccounts: delta });
            expectedAccounts.set(name, (expectedAccounts.get(name) || 0) + delta);
            assert.equal(g.accounts, expectedAccounts.get(name));
            const cd = reg.cooldownMs(name);
            assert.ok(Number.isFinite(cd) && cd >= -1000 && cd < 10_000, `Unexpected cooldownMs=${cd}`);
        } else if (op === 4) {
            // Re-upserting a DEAD group replaces proxy & resets probe state, preserving accounts/createdAt
            const before = reg.list().find((x) => x.name === name);
            reg.upsert(name, {
                proxy: `socks5h://rotated:pw@10.30.1.${iter}:1080`,
                country: before.country,
                note: `rotated-${iter}`
            });
            knownDead.delete(name);
            const after = reg.list().find((x) => x.name === name);
            assert.equal(after.createdAt, before.createdAt);
            assert.equal(after.accounts, before.accounts);
            const resolved = reg.resolve(name);
            assert.ok(resolved.proxy.startsWith('socks5://'), 'resolve must normalize socks5h:// to socks5://');
        } else {
            // pickHealthy invariant: NEVER pick a DEAD group
            const picked = reg.pickHealthy();
            if (knownDead.size === groupNames.length) {
                assert.equal(picked, null);
            } else {
                assert.ok(picked !== null, 'Expected a healthy group when non-DEAD groups exist');
                assert.equal(knownDead.has(picked), false, `pickHealthy returned DEAD group ${picked}!`);
            }
        }
    }

    // Mark ALL groups DEAD -> pickHealthy MUST return null
    for (const name of groupNames) reg.markProbe(name, { state: 'DEAD', error: 'all dead' });
    assert.equal(reg.pickHealthy(), null, 'All-DEAD registry must return null from pickHealthy()');

    // Clock edge cases in cooldownMs
    const rawData = JSON.parse(fs.readFileSync(file, 'utf8'));
    rawData.groups['clock-invalid'] = { proxy: 'socks5://1.1.1.1:1080', lastUsedAt: 'not-a-timestamp' };
    rawData.groups['clock-future'] = { proxy: 'socks5://1.1.1.2:1080', lastUsedAt: new Date(Date.now() + 120_000).toISOString() };
    rawData.groups['clock-epoch'] = { proxy: 'socks5://1.1.1.3:1080', lastUsedAt: new Date(0).toISOString() };
    rawData.groups['no-proxy'] = { proxy: '', country: 'US' };
    fs.writeFileSync(file, JSON.stringify(rawData, null, 2));

    assert.equal(reg.cooldownMs('clock-invalid'), null, 'Invalid timestamp must return null, not NaN');
    const futureCd = reg.cooldownMs('clock-future');
    assert.ok(typeof futureCd === 'number' && Number.isFinite(futureCd), `Future timestamp cooldown must be finite, got ${futureCd}`);
    const epochCd = reg.cooldownMs('clock-epoch');
    assert.ok(typeof epochCd === 'number' && Number.isFinite(epochCd) && epochCd > 0);
    assert.throws(() => reg.resolve('no-proxy'), /没有 proxy 字段/);
    assert.throws(() => reg.resolve('completely-unknown'), /隧道组不存在/);

    // Corrupt tunnels.json recovery tests (truncated JSON, empty file, JSON null)
    const corruptPayloads = [
        ['truncated', '{"groups":{"grp-0":{"proxy":"socks5://1.2.3.4:1080"'],
        ['empty', ''],
        ['json-null', 'null'],
        ['json-array', '["not","an","object"]']
    ];
    for (const [label, payload] of corruptPayloads) {
        const cFile = path.join(dir, `corrupt-${label}.json`);
        fs.writeFileSync(cFile, payload);
        const cReg = createTunnelRegistry({ file: cFile, log: () => {} });
        // Unknown group MUST fail closed (never silently fall back to a default proxy)
        assert.throws(() => cReg.resolve('grp-0'), `Corrupt (${label}) resolve must fail closed`);
        // Listing, pickHealthy, cooldownMs & upsert must recover cleanly without crashing
        assert.deepEqual(cReg.list(), [], `Corrupt (${label}) list() must recover to []`);
        assert.equal(cReg.pickHealthy(), null, `Corrupt (${label}) pickHealthy() must recover to null`);
        assert.equal(cReg.cooldownMs('grp-0'), null, `Corrupt (${label}) cooldownMs() must recover to null`);
        cReg.upsert('recovered', { proxy: 'socks5h://127.0.0.1:9050', country: 'US', note: label });
        assert.equal(cReg.pickHealthy(), 'recovered');
        assert.equal(cReg.resolve('recovered').proxy, 'socks5://127.0.0.1:9050');
    }
});

test(`Suite 2B [seed=${CHAOS_SEED}]: identity-store.mjs isolated concurrency, deterministic profileId, multi-account binding & corrupt JSONL resilience`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2b2b);
    const store = await loadIsolatedIdentityStore('suite2b-identity-store');

    // Deterministic profileIdForIdentity & unique newIdentityId
    const seenNewIds = new Set();
    for (let i = 0; i < 60; i += 1) {
        const nid = store.newIdentityId();
        assert.match(nid, /^id-[0-9a-f]{8}$/);
        assert.equal(seenNewIds.has(nid), false, `Duplicate newIdentityId generated: ${nid}`);
        seenNewIds.add(nid);

        const p1 = store.profileIdForIdentity(nid);
        const p2 = store.profileIdForIdentity(nid);
        assert.equal(p1, p2);
        assert.match(p1, /^acct-[0-9a-f]{12}$/);
    }
    assert.equal(store.profileIdForIdentity(''), store.profileIdForIdentity(null));
    assert.match(store.profileIdForIdentity('unicode-身份-🚀'), /^acct-[0-9a-f]{12}$/);

    // Pre-seed corrupt JSONL lines + orphan events into isolated identities.jsonl
    fs.writeFileSync(
        store.EVENTS_PATH,
        [
            '',
            'not json',
            '{"type":"identity.created","identityId":"trunc',
            'null',
            '123',
            '{}',
            JSON.stringify({ type: 'unknown.event', identityId: 'id-ghost' }),
            JSON.stringify({ type: 'account.attached', identityId: 'id-orphan', target: 'figma', email: 'orphan@example.com' }),
            JSON.stringify({ type: 'exit.changed', identityId: 'id-orphan', to: 'vn-01', reason: 'orphan' })
        ].join('\n') + '\n'
    );
    assert.equal(store.loadIdentities().size, 0, 'Corrupt & orphan events must produce empty clean identity map');

    // Concurrent/interleaved creation of 25 identities + multi-account binding + exit switches
    const createdIds = [];
    await Promise.all(
        Array.from({ length: 25 }, (_, i) => (async () => {
            if (i % 2 === 0) await Promise.resolve();
            const customId = `id-chaos${String(i).padStart(2, '0')}`;
            const rec = store.createIdentity({
                identityId: customId,
                exit: `vn-${i % 5}`,
                note: `chaos-${i}`,
                log: () => {}
            });
            assert.equal(rec.identityId, customId);
            assert.equal(rec.profileId, store.profileIdForIdentity(customId));
            createdIds.push(customId);
        })())
    );

    // Duplicate identityId must throw EEXIST
    assert.throws(
        () => store.createIdentity({ identityId: createdIds[0], log: () => {} }),
        (err) => err.code === 'EEXIST'
    );

    // Missing identity / invalid account args must fail closed
    assert.throws(
        () => store.attachAccount('id-does-not-exist', { target: 'figma', email: 'x@y.com' }, { log: () => {} }),
        (err) => err.code === 'ENOENT'
    );
    assert.throws(
        () => store.attachAccount(createdIds[0], { target: '', email: 'x@y.com' }, { log: () => {} }),
        (err) => err.code === 'EINVAL'
    );
    assert.throws(
        () => store.attachAccount(createdIds[0], { target: 'figma', email: '' }, { log: () => {} }),
        (err) => err.code === 'EINVAL'
    );
    assert.throws(
        () => store.changeExit('id-does-not-exist', 'us-1', { log: () => {} }),
        (err) => err.code === 'ENOENT'
    );

    // Multi-account attachment on a single identity root (including idempotent duplicates & mixed-case target/email)
    const rootId = createdIds[0];
    const attachedSpecs = [
        { target: 'google', email: 'Root.User@Gmail.com', authMethod: 'self' },
        { target: 'gemini', email: 'Root.User@Gmail.com', authMethod: 'sso-google' },
        { target: 'Figma', email: 'Design.User@Example.COM', authMethod: 'email-link' },
        { target: 'canva', email: 'design.user@example.com', authMethod: 'email-otp' }
    ];
    for (const acc of attachedSpecs) {
        store.attachAccount(rootId, acc, { log: () => {} });
        // Idempotent duplicate attach must not duplicate entry
        store.attachAccount(rootId, acc, { log: () => {} });
    }

    const loadedRoot = store.getIdentity(rootId);
    assert.equal(loadedRoot.accounts.length, attachedSpecs.length);
    assert.equal(store.findIdentityByProfile(loadedRoot.profileId)?.identityId, rootId);
    assert.equal(store.findIdentityByProfile('acct-000000000000'), null);
    assert.equal(store.getIdentity('id-missing'), null);
    assert.equal(store.findIdentityByAccount('google', 'root.user@gmail.com')?.identityId, rootId);
    assert.equal(
        store.findIdentityByAccount('figma', 'design.user@example.com')?.identityId,
        rootId,
        'findIdentityByAccount must match target case-insensitively'
    );
    assert.equal(store.findIdentityByAccount('mexc', 'nobody@example.com'), null);

    // Exit change history & no-op same-exit idempotency across random identities
    for (let step = 0; step < 30; step += 1) {
        const id = pick(rng, createdIds);
        const cur = store.getIdentity(id);
        const nextExit = rng() < 0.2 ? cur.exit : `exit-${randInt(rng, 1, 9)}`;
        const prevHistLen = cur.exitHistory.length;
        store.changeExit(id, nextExit, { reason: `chaos-step-${step}`, log: () => {} });
        const after = store.getIdentity(id);
        assert.equal(after.exit, nextExit);
        if (nextExit === cur.exit) {
            assert.equal(after.exitHistory.length, prevHistLen, 'No-op exit change must not append history');
        } else {
            assert.equal(after.exitHistory.length, prevHistLen + 1);
            assert.equal(after.exitHistory.at(-1).from, cur.exit);
            assert.equal(after.exitHistory.at(-1).to, nextExit);
        }
    }

    // Explicit custom profileId migration preservation
    const migrated = store.createIdentity({
        identityId: 'id-migrated',
        profileId: 'acct-legacy-profile',
        exit: 'sg-01',
        log: () => {}
    });
    assert.equal(migrated.profileId, 'acct-legacy-profile');
    assert.equal(store.findIdentityByProfile('acct-legacy-profile')?.identityId, 'id-migrated');
});

// ===========================================================================
// SUITE 3: FlowRunner Fault-Injection, Abort & Error-Classification Chaos
// ===========================================================================

test(`Suite 3A [seed=${CHAOS_SEED}]: FlowRunner classifyError matrix & randomized fault-injection with mock page`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3a1a);

    // 1. Exhaustive classifyError matrix
    for (const code of Object.values(FAILURE)) {
        assert.equal(classifyError(new FarmError(code, 'test')), code);
    }
    assert.equal(classifyError(new Error('Timeout 12000ms exceeded')), FAILURE.SELECTOR_MISS);
    assert.equal(classifyError(new Error('operation timed out')), FAILURE.SELECTOR_MISS);
    assert.equal(classifyError(new Error('page.goto: net::ERR_CONNECTION_REFUSED')), FAILURE.NAV_FAILED);
    assert.equal(classifyError(new Error('connect ECONNREFUSED 127.0.0.1:1080')), FAILURE.NAV_FAILED);
    assert.equal(classifyError(new Error('getaddrinfo ENOTFOUND example.com')), FAILURE.NAV_FAILED);
    assert.equal(classifyError(new Error('socket hang up')), FAILURE.NAV_FAILED);
    assert.equal(classifyError(new Error('Arkose challenge failed')), FAILURE.CAPTCHA_BLOCKED);
    assert.equal(classifyError(new Error('HTTP 429 Too Many Requests')), FAILURE.RATE_LIMITED);
    assert.equal(classifyError(new Error('rate limit exceeded')), FAILURE.RATE_LIMITED);
    assert.equal(classifyError(new Error('Email already exists')), FAILURE.ASSERT_FAILED);
    assert.equal(classifyError(new Error('Username is already taken')), FAILURE.ASSERT_FAILED);
    assert.equal(classifyError(new Error('403 Forbidden by WAF')), FAILURE.DEVICE_TRUST);
    assert.equal(classifyError(new Error('something completely unexpected')), FAILURE.UNKNOWN);
    assert.equal(classifyError(null), FAILURE.UNKNOWN);

    const baseIdentity = {
        email: 'chaos.tester@example.test',
        password: 'Strong#Pass99',
        firstName: 'Chaos',
        lastName: 'Tester',
        fullName: 'Chaos Tester',
        localpart: 'chaos.tester',
        dob: { year: 1995, month: 6, day: 15 },
        dobISO: '1995-06-15',
        country: 'US'
    };

    // 2. Randomized fault-injection scenarios across 10 distinct fault modes
    const scenarios = shuffle(rng, [
        'nav-error',
        'selector-miss-required',
        'selector-aria-hidden-trap',
        'element-disabled',
        'click-no-effect',
        'overlay-dismiss-and-succeed',
        'waitVisible-abortOn-validation',
        'waitVisible-url-transition-timeout',
        'sms-timeout-releases-lease',
        'mailbox-timeout-and-split-otp'
    ]);

    for (const scenario of scenarios) {
        if (scenario === 'nav-error') {
            const page = createMockPage({
                onGoto: async () => { throw new Error('page.goto: net::ERR_TUNNEL_CONNECTION_FAILED'); }
            });
            const runner = new FlowRunner({
                page,
                target: { id: 'mock-nav', signupUrl: 'https://mock.test/signup', flow: [{ kind: 'goto', url: '$signupUrl', stableWaitMs: 0 }] },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => classifyError(err) === FAILURE.NAV_FAILED
            );
            assert.equal(runner.currentStep, '#0 goto');
            assert.equal(page._listenerCount(), 0);
        } else if (scenario === 'selector-miss-required') {
            const page = createMockPage();
            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-miss',
                    signupUrl: 'https://mock.test/signup',
                    flow: [
                        { kind: 'goto', url: '$signupUrl', stableWaitMs: 0 },
                        { kind: 'fill', to: 'emailInput', value: '$email', timeout: 30 }
                    ]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.SELECTOR_MISS
            );
            assert.equal(runner.currentStep, '#1 fill:emailInput');
            assert.equal(page._listenerCount(), 0);
        } else if (scenario === 'selector-aria-hidden-trap') {
            // Decoy password input with aria-hidden="true" must be skipped; optional fill passes, required throws SELECTOR_MISS
            const page = createMockPage();
            page._setElement('input[type="password"]', createMockElement({ ariaHidden: true, tabindex: -1 }));
            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-trap',
                    signupUrl: 'https://mock.test/signup',
                    flow: [
                        { kind: 'fill', to: 'passwordInput', value: '$password', optional: true, timeout: 30 },
                        { kind: 'fill', to: 'passwordInput', value: '$password', timeout: 30 }
                    ]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.SELECTOR_MISS
            );
            assert.equal(runner.currentStep, '#1 fill:passwordInput');
        } else if (scenario === 'element-disabled') {
            const page = createMockPage();
            page._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON', disabled: true }));
            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-disabled',
                    signupUrl: 'https://mock.test/signup',
                    flow: [{ kind: 'click', to: 'submitButton', timeout: 60 }]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.ELEMENT_DISABLED
            );
            assert.equal(runner.currentStep, '#0 click:submitButton');
        } else if (scenario === 'click-no-effect') {
            // effectGateClick: all 4 escalation levels produce zero network/url/busy/alert effect -> CLICK_NO_EFFECT + zero leaked listeners
            const page = createMockPage();
            page._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON', occluded: true }));
            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-no-effect',
                    signupUrl: 'https://mock.test/signup',
                    effectGateClick: true,
                    flow: [{ kind: 'click', to: 'submitButton', timeout: 60, receiptMs: 25 }]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.CLICK_NO_EFFECT
            );
            assert.equal(runner.currentStep, '#0 click:submitButton');
            assert.equal(page._listenerCount(), 0, 'effectGate must clean up request/response listeners on CLICK_NO_EFFECT');
        } else if (scenario === 'overlay-dismiss-and-succeed') {
            const page = createMockPage();
            let overlayDismissed = false;
            const overlayBtn = createMockElement({
                tagName: 'BUTTON',
                onForceClick: () => {
                    overlayDismissed = true;
                    page._setElement('button.onetrust-close-btn-handler', null);
                    page._setElement('input[type="email"]', createMockElement({ tagName: 'INPUT' }));
                }
            });
            page._setElement('button.onetrust-close-btn-handler', overlayBtn);
            const submitBtn = createMockElement({
                tagName: 'BUTTON',
                onClick: () => {
                    page._emit('request', {});
                    page._emit('response', {
                        request: () => ({ method: () => 'POST' }),
                        url: () => 'https://mock.test/api/signup',
                        status: () => 200
                    });
                    page._state.url = 'https://mock.test/onboarding';
                }
            });
            page._setElement('button[type="submit"]', submitBtn);

            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-overlay',
                    signupUrl: 'https://mock.test/signup',
                    flow: [
                        { kind: 'goto', url: '$signupUrl', stableWaitMs: 0 },
                        { kind: 'waitVisible', ready: [{ key: 'emailInput' }], dismissOnStall: true, timeout: 40, dismissTimeout: 60 },
                        { kind: 'fill', to: 'emailInput', value: '$email' },
                        { kind: 'click', to: 'submitButton', requestsEmail: true, receiptWaitMs: 15, requireSignupPost: true },
                        { kind: 'waitVisible', ready: [{ urlPattern: '/onboarding' }], timeout: 50 }
                    ]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await runner.run();
            assert.equal(overlayDismissed, true);
            assert.equal(runner.vars.submitBlocked, false);
            assert.equal(page._listenerCount(), 0, 'requestsEmail click must clean up all 4 page listeners');
        } else if (scenario === 'waitVisible-abortOn-validation') {
            const page = createMockPage();
            page._setElement('.form-error', createMockElement({ tagName: 'DIV' }));
            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-abort-on',
                    signupUrl: 'https://mock.test/signup',
                    selectors: { errBanner: ['.form-error'] },
                    flow: [
                        {
                            kind: 'waitVisible',
                            ready: [{ key: 'passwordInput' }],
                            abortOn: [{ key: 'errBanner', reason: 'FORM_VALIDATION_ERROR' }],
                            timeout: 120
                        }
                    ]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.FORM_VALIDATION_ERROR
            );
        } else if (scenario === 'waitVisible-url-transition-timeout') {
            const page = createMockPage({ url: 'https://mock.test/step1' });
            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-trans',
                    signupUrl: 'https://mock.test/step1',
                    flow: [{ kind: 'waitVisible', ready: [{ urlPattern: '/step2' }], timeout: 40 }]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.TRANSITION_TIMEOUT
            );
        } else if (scenario === 'sms-timeout-releases-lease') {
            const page = createMockPage();
            page._setElement('input[type="tel"]', createMockElement({ tagName: 'INPUT' }));
            page._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON' }));
            const released = [];
            const sms = {
                async acquire() { return { id: 'sms-lease-1', msisdn: '+15550001234' }; },
                async waitCode() { return null; }, // simulated timeout
                async release(lease, meta) { released.push({ lease, meta }); }
            };
            const runner = new FlowRunner({
                page,
                target: {
                    id: 'mock-sms',
                    signupUrl: 'https://mock.test/signup',
                    flow: [{ kind: 'sms', to: 'phoneInput', codeTo: 'codeInput', timeout: 30 }]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: { sms, log: () => {} }
            });
            await assert.rejects(
                () => runner.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.SMS_TIMEOUT
            );
            assert.equal(released.length, 1, 'SMS lease MUST be released in finally on timeout');
            assert.equal(released[0].lease.id, 'sms-lease-1');
            assert.equal(released[0].meta.ok, false);
        } else if (scenario === 'mailbox-timeout-and-split-otp') {
            // First: mailbox timeout returns EMAIL_CODE_REQUIRED with evidence
            const page = createMockPage();
            const runnerFail = new FlowRunner({
                page,
                target: {
                    id: 'mock-otp-fail',
                    signupUrl: 'https://mock.test/signup',
                    flow: [{ kind: 'emailOtp', codeTo: 'emailCodeInput', timeout: 25 }]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: {
                    mailbox: { readCode: async () => ({ code: null, reason: 'timeout', evidence: '0 msgs' }) },
                    log: () => {}
                }
            });
            await assert.rejects(
                () => runnerFail.run(),
                (err) => err instanceof FarmError && err.code === FAILURE.EMAIL_CODE_REQUIRED && err.reason === 'timeout'
            );

            // Second: 6-cell split OTP input fills all 6 cells accurately
            const cells = [];
            for (let i = 0; i < 6; i += 1) {
                const cell = createMockElement({ tagName: 'INPUT', maxLength: 1 });
                cells.push(cell);
                page._setElement(`input[id="codeEntry-${i}"]`, cell);
            }
            const runnerSplit = new FlowRunner({
                page,
                target: {
                    id: 'mock-otp-split',
                    signupUrl: 'https://mock.test/signup',
                    flow: [{ kind: 'emailOtp', codeTo: 'emailCodeInput', cellPrefix: 'codeEntry', timeout: 50 }]
                },
                env: { country: 'US' },
                identity: baseIdentity,
                deps: {
                    mailbox: { readCode: async () => ({ code: '492817' }) },
                    log: () => {}
                }
            });
            await runnerSplit.run();
            assert.equal(cells.map((c) => c._state.value).join(''), '492817');
        }
    }
});

test(`Suite 3B [seed=${CHAOS_SEED}]: FlowRunner captcha fault-injection, vision degradation & handoff trigger/resume/expiry`, async () => {
    const dir = makeSubDir('suite3b-handoff');
    const handoffFile = path.join(dir, 'handoffs.jsonl');

    // Pre-seed corrupt JSONL lines in handoffs.jsonl
    fs.writeFileSync(handoffFile, '{"state":"BROKEN\nnull\nnot-json\n');
    const store = createHandoffStore({ file: handoffFile });
    assert.deepEqual(store.readAll(), []);
    assert.deepEqual(store.pending(), []);

    const identity = {
        email: 'captcha.user@example.test',
        password: 'Strong#Pass99',
        firstName: 'Cap',
        lastName: 'User',
        fullName: 'Cap User',
        localpart: 'captcha.user'
    };

    // 1. Page already shows success marker -> bypasses captcha even when submitBlocked=true
    {
        const page = createMockPage({ url: 'https://mock.test/welcome?onboarding_step=confirm_email_address' });
        const runner = new FlowRunner({
            page,
            target: { id: 'do-test', captcha: 'arkose', flow: [{ kind: 'captcha' }] },
            env: { country: 'US' },
            identity,
            deps: { log: () => {} }
        });
        runner.vars.submitBlocked = true;
        const res = await runner.step({ kind: 'captcha' });
        assert.equal(res?.via, 'page-marker');
        assert.equal(runner.vars.submitBlocked, false);
    }

    const makeMockCaptchaFrame = (frameUrl, sig) => ({
        url: () => frameUrl,
        evaluate: async () => sig,
        locator: () => ({
            first: () => ({
                count: async () => 0,
                isVisible: async () => false,
                click: async () => {}
            })
        }),
        waitForFunction: async () => {}
    });

    // 2. Empty captcha iframe -> treated as no active challenge
    {
        const page = createMockPage();
        page._setElement('iframe[src*="arkose"]', createMockElement({ tagName: 'IFRAME' }));
        page._addFrame(makeMockCaptchaFrame('https://client-api.arkoselabs.com/fc/gc/', { text: 0, media: 0, inputs: 0 }));
        const runner = new FlowRunner({
            page,
            target: { id: 'empty-cap', captcha: 'arkose', flow: [{ kind: 'captcha' }] },
            env: { country: 'US' },
            identity,
            deps: { log: () => {} }
        });
        const res = await runner.step({ kind: 'captcha' });
        assert.equal(res, undefined);
    }

    // 3. Flapping/throwing vision mock degrades cleanly (bounded single attempt, no infinite loop) to CAPTCHA_BLOCKED
    {
        const page = createMockPage();
        page._setElement('iframe[src*="arkose"]', createMockElement({ tagName: 'IFRAME' }));
        page._addFrame(makeMockCaptchaFrame('https://client-api.arkoselabs.com/fc/gc/', { text: 25, media: 1, inputs: 2 }));
        let visionCalls = 0;
        const runner = new FlowRunner({
            page,
            target: { id: 'vision-fail', captcha: 'arkose', flow: [{ kind: 'captcha' }] },
            env: { country: 'US' },
            identity,
            deps: {
                vision: {
                    async matchDirectionVoted() {
                        visionCalls += 1;
                        throw new Error('vision API 503 overloaded');
                    }
                },
                log: () => {}
            }
        });
        await assert.rejects(
            () => runner.run(),
            (err) => err instanceof FarmError && err.code === FAILURE.CAPTCHA_BLOCKED
        );
        assert.equal(visionCalls, 1, 'Vision solver must NOT enter unbounded retry loop on failure');
    }

    // 4. Reliable direction-matching vision mock clicks arrow & verifies challenge cleared
    {
        const page = createMockPage();
        page._setElement('iframe[src*="arkose"]', createMockElement({ tagName: 'IFRAME' }));
        page._addFrame(makeMockCaptchaFrame('https://client-api.arkoselabs.com/fc/gc/', { text: 25, media: 1, inputs: 2 }));
        let rightClicks = 0;
        page._setElement(
            'button[aria-label*="right" i]',
            createMockElement({ tagName: 'BUTTON', onClick: () => { rightClicks += 1; } })
        );
        page._setElement(
            'button:has-text("Submit")',
            createMockElement({
                tagName: 'BUTTON',
                onClick: () => {
                    page._setElement('iframe[src*="arkose"]', null);
                }
            })
        );
        const runner = new FlowRunner({
            page,
            target: { id: 'vision-ok', captcha: 'arkose', flow: [{ kind: 'captcha', verifyMs: 80 }] },
            env: { country: 'US' },
            identity,
            deps: {
                vision: {
                    async matchDirectionVoted() {
                        return { reliable: true, click_direction: 'right', click_count: 2, agree: 3, samples: 3, avgConfidence: 0.96 };
                    }
                },
                log: () => {}
            }
        });
        const res = await runner.step({ kind: 'captcha', verifyMs: 80 });
        assert.equal(rightClicks, 2, 'Direction-matching vision must click right arrow twice');
        assert.equal(res?.via, 'vision');
    }

    // 5. Handoff controller: isBusinessReceipt excludes challenge URLs & accepts business 2xx
    const handoff = createHandoffController({
        store,
        ttlMs: 120,
        pollMs: 15,
        receiptMs: 60,
        log: () => {}
    });
    assert.equal(
        handoff.isBusinessReceipt([{ status: 200, url: 'https://www.figma.com/api/arkose/on_for_user' }]),
        false,
        'Challenge endpoint 200 must NOT count as business receipt'
    );
    assert.equal(
        handoff.isBusinessReceipt([{ status: 403, url: 'https://www.figma.com/api/signup' }]),
        false
    );
    assert.equal(
        handoff.isBusinessReceipt([{ status: 201, url: 'https://www.figma.com/api/signup' }]),
        true
    );

    // 6. Handoff happy path: challenge clears -> retrySubmit -> business 2xx -> COMPLETED
    {
        const page = createMockPage();
        page._setElement('iframe[src*="recaptcha"]', createMockElement({ tagName: 'IFRAME' }));
        page._addFrame({
            url: () => 'https://www.google.com/recaptcha/api2/bframe',
            evaluate: async () => ({ text: 40, media: 1, inputs: 1 })
        });
        let retried = false;
        page._setElement(
            'button[type="submit"]',
            createMockElement({
                tagName: 'BUTTON',
                onClick: () => {
                    retried = true;
                    page._emit('response', {
                        request: () => ({ method: () => 'POST' }),
                        url: () => 'https://mock.test/api/register',
                        status: () => 200
                    });
                }
            })
        );
        // Simulate human clearing challenge after 30ms
        const clearTimer = setTimeout(() => {
            page._setElement('iframe[src*="recaptcha"]', null);
        }, 30);
        trackCleanup(() => clearTimeout(clearTimer));

        const runner = new FlowRunner({
            page,
            target: { id: 'handoff-ok', captcha: 'recaptcha-v2', flow: [] },
            env: { country: 'US' },
            identity,
            deps: { handoff, log: () => {} }
        });
        let res;
        try {
            res = await runner.step({ kind: 'captcha', handoffRetrySubmit: 'submitButton' });
        } finally {
            clearTimeout(clearTimer);
        }
        assert.equal(res?.resumed, true);
        assert.equal(res?.evidence, 'signup-2xx');
        assert.equal(retried, true);
        assert.equal(page._state.bringToFrontCalls, 1);
        assert.equal(page._listenerCount('response'), 0, 'handoffToHuman must remove response listener');
        const records = store.readAll().filter((r) => r.targetId === 'handoff-ok');
        assert.ok(records.some((r) => r.state === HANDOFF_STATE.AWAITING_HUMAN));
        assert.ok(records.some((r) => r.state === HANDOFF_STATE.COMPLETED));
    }

    // 7. Handoff TTL expiry path: challenge stays present -> FAILED_OR_EXPIRED + CAPTCHA_BLOCKED
    {
        const page = createMockPage();
        page._setElement('iframe[src*="turnstile"]', createMockElement({ tagName: 'IFRAME' }));
        page._addFrame({
            url: () => 'https://challenges.cloudflare.com/turnstile',
            evaluate: async () => ({ text: 20, media: 1, inputs: 1 })
        });
        const shortHandoff = createHandoffController({
            store,
            ttlMs: 65,
            pollMs: 15,
            receiptMs: 40,
            log: () => {}
        });
        const runner = new FlowRunner({
            page,
            target: { id: 'handoff-expire', captcha: 'cloudflare-turnstile', flow: [{ kind: 'captcha' }] },
            env: { country: 'US' },
            identity,
            deps: { handoff: shortHandoff, log: () => {} }
        });
        await assert.rejects(
            () => runner.run(),
            (err) => err instanceof FarmError && err.code === FAILURE.CAPTCHA_BLOCKED && /ttl-expired/.test(err.message)
        );
        assert.equal(page._listenerCount('response'), 0);
        const expiredRecs = store.readAll().filter((r) => r.targetId === 'handoff-expire');
        assert.ok(expiredRecs.some((r) => r.state === HANDOFF_STATE.FAILED_OR_EXPIRED && r.resumeEvidence === 'ttl-expired'));
    }
});

test(`Suite 3C [seed=${CHAOS_SEED}]: Mid-step AbortSignal cancellation (FlowRunner & runFarm batch)`, async () => {
    // 1. Mid-step abort inside FlowRunner stops immediately & cleans up SMS lease + listeners
    const controller = new AbortController();
    const smsReleased = [];
    const executedSteps = [];
    const page = createMockPage({
        signal: controller.signal,
        onGoto: async () => { executedSteps.push('goto'); }
    });
    page._setElement('input[type="tel"]', createMockElement({ tagName: 'INPUT' }));
    page._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON' }));

    const runner = new FlowRunner({
        page,
        target: {
            id: 'abort-mid-step',
            signupUrl: 'https://mock.test/signup',
            flow: [
                { kind: 'goto', url: '$signupUrl', stableWaitMs: 0 },
                { kind: 'sms', to: 'phoneInput', codeTo: 'codeInput', timeout: 5000 },
                { kind: 'click', to: 'submitButton' }
            ]
        },
        env: { country: 'US' },
        identity: { email: 'a@b.test', password: 'pw', firstName: 'A', lastName: 'B', fullName: 'A B', localpart: 'a' },
        deps: {
            sms: {
                async acquire() { return { id: 'abort-sms-1', msisdn: '+15551112222' }; },
                async waitCode() {
                    controller.abort();
                    const err = new Error('SMS wait aborted');
                    err.name = 'AbortError';
                    throw err;
                },
                async release(lease, meta) { smsReleased.push({ lease, meta }); }
            },
            log: () => {}
        }
    });

    await assert.rejects(
        () => runner.run(),
        (err) => err.name === 'AbortError'
    );
    assert.deepEqual(executedSteps, ['goto']);
    assert.equal(runner.currentStep, '#1 sms:phoneInput', 'currentStep must pinpoint exact aborted step');
    assert.equal(smsReleased.length, 1, 'Aborted SMS step must still release lease');
    assert.equal(smsReleased[0].meta.ok, false);
    assert.equal(page._listenerCount(), 0);

    // 2. Batch abort via runFarm({ signal }) skips remaining queued jobs cleanly
    const dir = makeSubDir('suite3c-runfarm-abort');
    const ledgerPath = path.join(dir, 'ledger.jsonl');
    const batchCtrl = new AbortController();
    let startedCount = 0;

    const batchRes = await runFarm({
        targets: ['netflix'],
        count: 6,
        concurrency: 1,
        countries: ['US', 'GB', 'DE'],
        requireProxy: false,
        emailDomain: 'abort.example',
        ledgerPath,
        noThrottle: true,
        skipWarmup: true,
        captchaPolicy: 'skip',
        signal: batchCtrl.signal,
        startProfile: async () => {
            startedCount += 1;
            const pageMock = createMockPage();
            pageMock._setElement('input[type="email"]', createMockElement({ tagName: 'INPUT' }));
            pageMock._setElement('input[type="password"]', createMockElement({ tagName: 'INPUT' }));
            pageMock._setElement('button[type="submit"]', createMockElement({ tagName: 'BUTTON' }));
            pageMock._setElement('[data-testid*="user-menu" i]', createMockElement({ tagName: 'DIV' }));
            if (startedCount >= 2) batchCtrl.abort();
            return {
                getPage: async () => pageMock,
                stop: async () => true
            };
        },
        log: () => {}
    });

    assert.equal(batchRes.planned, 6);
    assert.equal(batchRes.executed, 2, 'Aborted batch must stop launching queued jobs');
    assert.equal(batchRes.counters.attempts, 2);
});

// ===========================================================================
// SUITE 4: registry.js, contract.js, schedule.js & identity.js Catalog Chaos
// ===========================================================================

test(`Suite 4A [seed=${CHAOS_SEED}]: registry.js & contract.js full-catalog invariant matrix across all 8 {sms,captcha,mailbox} combos`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x4a1a);
    const allTargets = listTargets();
    const allIds = allTargets.map((t) => t.id);
    const validSkus = new Set(Object.values(SKU));
    const validPhoneStages = new Set(Object.values(PHONE_STAGE));

    assert.ok(allTargets.length >= 20, `Expected >= 20 catalog targets, got ${allTargets.length}`);
    assert.equal(new Set(allIds).size, allTargets.length, 'Every target id in listTargets() must be unique');

    // Validate every target's static invariants, limits, warmup & every selector key in its flow
    for (const t of allTargets) {
        assert.ok(typeof t.id === 'string' && t.id.length > 0);
        assert.ok(typeof t.label === 'string' && t.label.length > 0);
        assert.ok(validSkus.has(t.sku), `${t.id}: invalid sku ${t.sku}`);
        assert.ok(validPhoneStages.has(t.phoneStage), `${t.id}: invalid phoneStage ${t.phoneStage}`);
        assert.match(t.signupUrl, /^https:\/\//, `${t.id}: signupUrl must be https`);
        assert.ok(Array.isArray(t.flow) && t.flow.length > 0, `${t.id}: flow must be non-empty`);

        // Rate / limit / warmup numeric bounds (zero NaN/Infinity)
        assert.ok(Number.isFinite(t.limits.perEnvPerDay) && t.limits.perEnvPerDay > 0, `${t.id}: invalid perEnvPerDay`);
        assert.ok(Number.isFinite(t.limits.perIpPerDay) && t.limits.perIpPerDay > 0, `${t.id}: invalid perIpPerDay`);
        assert.ok(Number.isFinite(t.limits.minIntervalMs) && t.limits.minIntervalMs >= 0, `${t.id}: invalid minIntervalMs`);
        assert.ok(Number.isFinite(t.warmup.pages) && t.warmup.pages >= 0, `${t.id}: invalid warmup.pages`);
        assert.ok(
            Array.isArray(t.warmup.dwellMs) &&
            t.warmup.dwellMs.length === 2 &&
            Number.isFinite(t.warmup.dwellMs[0]) &&
            Number.isFinite(t.warmup.dwellMs[1]) &&
            t.warmup.dwellMs[0] >= 0 &&
            t.warmup.dwellMs[0] <= t.warmup.dwellMs[1],
            `${t.id}: invalid warmup.dwellMs`
        );

        // Check every referenced selector key (to, codeTo, open, ready[].key, abortOn[].key)
        for (const [idx, step] of t.flow.entries()) {
            assert.ok(typeof step.kind === 'string' && step.kind.length > 0, `${t.id} step#${idx} missing kind`);
            const keys = [];
            if (step.to) keys.push(...(Array.isArray(step.to) ? step.to : [step.to]));
            if (step.codeTo) keys.push(step.codeTo);
            if (step.open) keys.push(step.open);
            if (Array.isArray(step.ready)) {
                for (const b of step.ready) if (b?.key) keys.push(b.key);
            }
            if (Array.isArray(step.abortOn)) {
                for (const a of step.abortOn) if (a?.key) keys.push(a.key);
            }
            for (const k of keys) {
                const resolved = (t.selectors || {})[k] || SELECTORS[k];
                assert.ok(resolved, `${t.id} step#${idx} references undefined selector key "${k}"`);
            }
        }
    }

    // resolveTarget & listSkus invariants
    assert.equal(resolveTarget('  MEXC ').id, 'mexc');
    assert.throws(() => resolveTarget('definitely-not-a-target'), (e) => e.code === 'UNKNOWN_TARGET');
    const skuMap = listSkus();
    const flattenedSkuIds = Object.values(skuMap).flat();
    assert.equal(flattenedSkuIds.length, allTargets.length);

    // Exhaustive 8-combination { sms, captcha, mailbox } dependency matrix over full catalog + every single target + 20 random subsets
    const bools = [false, true];
    const depMatrix = [];
    for (const sms of bools) {
        for (const captcha of bools) {
            for (const mailbox of bools) {
                depMatrix.push({
                    sms: sms ? { acquire: async () => {} } : null,
                    captcha: captcha ? { solve: async () => {} } : null,
                    mailbox: mailbox ? { readCode: async () => {} } : null
                });
            }
        }
    }
    assert.equal(depMatrix.length, 8);

    const verifyContract = (subsetIds, deps) => {
        const res = checkContract({ targets: subsetIds, deps });
        assert.equal(res.missingSelector.length, 0, `Unexpected missingSelector: ${res.missingSelector.join('; ')}`);
        assert.equal(res.coverage.missingSelectorKeys, 0);

        const stepInfo = countStepKinds(subsetIds);
        const mapping = [['captcha', 'captcha'], ['sms', 'sms'], ['emailOtp', 'mailbox']];
        let expectedBlockers = 0;
        let expectedWarnings = 0;
        for (const [kind, depKey] of mapping) {
            const declaredCount = (stepInfo.byKind[kind] || []).length;
            const injected = Boolean(deps[depKey]);
            assert.equal(res.coverage[kind].declaredTargets, declaredCount);
            assert.equal(res.coverage[kind].injected, injected);
            if (declaredCount > 0 && !injected) expectedBlockers += 1;
            if (declaredCount === 0 && injected) expectedWarnings += 1;
        }
        assert.equal(res.blockers.length, expectedBlockers);
        assert.equal(res.warnings.length, expectedWarnings);
    };

    for (const deps of depMatrix) {
        verifyContract(null, deps);
        for (const id of allIds) verifyContract([id], deps);
    }
    for (let i = 0; i < 20; i += 1) {
        const count = randInt(rng, 1, Math.min(8, allIds.length));
        const subset = shuffle(rng, allIds).slice(0, count);
        verifyContract(subset, pick(rng, depMatrix));
    }
});

test(`Suite 4B [seed=${CHAOS_SEED}]: identity.js fuzz across all 20 countries × 50 random seeds (1,000 identities)`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x4b2b);
    assert.equal(SUPPORTED_COUNTRIES.length, 20, 'Expected 20 supported countries in COUNTRY_MATRIX');
    const curYear = new Date().getUTCFullYear();

    let totalGenerated = 0;
    for (const country of SUPPORTED_COUNTRIES) {
        for (let s = 0; s < 50; s += 1) {
            const seed = `chaos-${CHAOS_SEED}-${country}-${s}-${randInt(rng, 1, 999999)}`;
            const id1 = generateIdentity({ country, seed });
            const id2 = generateIdentity({ country, seed });
            assert.deepStrictEqual(id1, id2, `generateIdentity must be deterministic for (${country}, ${seed})`);

            // No undefined, null, or NaN fields
            for (const [k, v] of Object.entries(id1)) {
                assert.notEqual(v, undefined, `Field ${k} was undefined`);
                assert.notEqual(v, null, `Field ${k} was null`);
                if (typeof v === 'number') assert.ok(!Number.isNaN(v), `Field ${k} was NaN`);
            }
            assert.equal(id1.country, country);
            assert.equal(id1.fullName, `${id1.firstName} ${id1.lastName}`);

            // Valid email localpart
            assert.match(id1.localpart, /^[a-z0-9.]+$/, `Invalid localpart: ${id1.localpart}`);
            assert.ok(id1.localpart.length >= 5, `Localpart too short: ${id1.localpart}`);
            assert.ok(!id1.localpart.startsWith('.') && !id1.localpart.endsWith('.') && !id1.localpart.includes('..'));

            // Strong password (12..16 chars, upper + lower + digit + symbol)
            assert.ok(id1.password.length >= 12 && id1.password.length <= 16, `Unexpected password length: ${id1.password.length}`);
            assert.match(id1.password, /[A-Z]/, 'Password missing uppercase');
            assert.match(id1.password, /[a-z]/, 'Password missing lowercase');
            assert.match(id1.password, /[0-9]/, 'Password missing digit');
            assert.match(id1.password, /[!@#$%^&*\-_]/, 'Password missing symbol');

            // Valid DOB range & ISO formatting
            assert.ok(Number.isInteger(id1.dob.year) && id1.dob.year >= curYear - 45 && id1.dob.year <= curYear - 24);
            assert.ok(Number.isInteger(id1.dob.month) && id1.dob.month >= 1 && id1.dob.month <= 12);
            assert.ok(Number.isInteger(id1.dob.day) && id1.dob.day >= 1 && id1.dob.day <= 27);
            assert.match(id1.dobISO, /^\d{4}-\d{2}-\d{2}$/);
            assert.ok(Number.isFinite(Date.parse(id1.dobISO)), `Unparseable dobISO: ${id1.dobISO}`);

            totalGenerated += 1;
        }
    }
    assert.equal(totalGenerated, 1000);

    // Edge cases: allowSymbol=false, custom age bounds, unknown country fallback, PRNG bounds
    const noSym = generateIdentity({ country: 'ZZ', seed: 'edge-0', allowSymbol: false, minAge: 21, maxAge: 22 });
    assert.ok(NAME_POOLS.US.first.includes(noSym.firstName));
    assert.doesNotMatch(noSym.password, /[!@#$%^&*\-_]/);
    assert.ok(noSym.dob.year === curYear - 21 || noSym.dob.year === curYear - 22);

    const prng = mulberry32(hashSeed(`seed-${CHAOS_SEED}`));
    for (let i = 0; i < 200; i += 1) {
        const v = prng();
        assert.ok(typeof v === 'number' && Number.isFinite(v) && v >= 0 && v < 1);
    }
    const fixedLenPw = generatePassword(mulberry32(12345), { allowSymbol: true, length: 20 });
    assert.equal(fixedLenPw.length, 20);
});

test(`Suite 4C [seed=${CHAOS_SEED}]: schedule.js deterministic ranking, edge-case observation fuzzing & corrupt observation file resilience`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x4c3c);
    const dir = makeSubDir('suite4c-schedule');
    const allIds = Object.keys(TARGETS);

    const probeClasses = [
        'STAGED-EMAIL-FIRST',
        'PARTIAL',
        'CUSTOM-FORM',
        'SUBMIT-ONLY',
        'ENTRY-URL-WRONG',
        'NO-FORM-UNKNOWN',
        'TIMEOUT',
        null,
        'UNKNOWN-CUSTOM-CLASS'
    ];
    const edgeRates = [0, 0.1, 0.5, 1, null, undefined, -0.25, 2.5, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY];

    // 40 randomized observation matrices
    for (let round = 0; round < 40; round += 1) {
        const observations = {};
        for (const id of allIds) {
            if (rng() < 0.85) {
                observations[id] = {
                    probeClass: pick(rng, probeClasses),
                    challengeTriggerRate: pick(rng, edgeRates)
                };
            }
        }

        const subset = rng() < 0.5 ? null : [...shuffle(rng, allIds).slice(0, randInt(rng, 1, 10)), 'nonexistent-id'];
        const rows1 = rankTargets({ observations, ids: subset });
        const rows2 = rankTargets({ observations, ids: subset });
        assert.deepStrictEqual(rows1, rows2, 'rankTargets must be strictly deterministic');

        for (let i = 0; i < rows1.length; i += 1) {
            const r = rows1[i];
            assert.ok([0, 1, 2, 3].includes(r.bucket), `Invalid bucket ${r.bucket}`);
            assert.ok([1, 2, 3].includes(r.valueTier), `Invalid valueTier ${r.valueTier}`);
            assert.ok(['none', 'turnstile', 'recaptcha-v2', 'arkose', 'unknown'].includes(r.challengeType));
            assert.ok(['none', 'otp', 'magic_link'].includes(r.emailVerification));

            if (i > 0) {
                const prev = rows1[i - 1];
                assert.ok(
                    prev.bucket <= r.bucket,
                    `Bucket monotonicity violated at round=${round}: ${prev.id}(b=${prev.bucket}) before ${r.id}(b=${r.bucket})`
                );
                if (prev.bucket === r.bucket) {
                    assert.ok(
                        prev.valueTier >= r.valueTier,
                        `valueTier ordering violated inside bucket ${r.bucket}: ${prev.id}(t=${prev.valueTier}) before ${r.id}(t=${r.valueTier})`
                    );
                }
            }
        }

        // formatRanking output integrity
        const formatted = formatRanking(rows1);
        const lines = formatted.split('\n');
        assert.equal(lines.length, rows1.length + 1);
        assert.ok(!formatted.includes('NaN'), `formatRanking produced NaN:\n${formatted}`);
        assert.ok(!formatted.includes('undefined'), `formatRanking produced undefined:\n${formatted}`);
    }

    // Direct unit invariants for bucketOf / emailVerificationOf / challengeTypeOf
    assert.equal(bucketOf({ flow: [{ kind: 'sms' }], captcha: 'none' }, { probeClass: 'PARTIAL' }), 3);
    assert.equal(bucketOf({ flow: [], captcha: 'none' }, { probeClass: 'TIMEOUT' }), 2);
    assert.equal(bucketOf({ flow: [], captcha: 'none' }, {}), 2);
    assert.equal(bucketOf({ flow: [], captcha: 'none' }, { probeClass: 'PARTIAL' }), 0);
    assert.equal(bucketOf({ flow: [], captcha: 'arkose' }, { probeClass: 'PARTIAL' }), 1);
    assert.equal(emailVerificationOf({ flow: [{ kind: 'emailLink' }] }), 'magic_link');
    assert.equal(emailVerificationOf({ flow: [{ kind: 'emailOtp' }] }), 'otp');
    assert.equal(emailVerificationOf({ flow: [{ kind: 'goto' }] }), 'none');
    assert.equal(challengeTypeOf({ captcha: 'cloudflare-turnstile' }), 'turnstile');
    assert.equal(challengeTypeOf({ captcha: 'recaptcha-enterprise' }), 'recaptcha-v2');
    assert.equal(challengeTypeOf({ captcha: 'arkose-coordinatesmatch' }), 'arkose');
    assert.equal(challengeTypeOf({ captcha: 'none' }), 'none');
    assert.equal(challengeTypeOf({ captcha: 'mystery' }), 'unknown');

    // loadObservations resilience: missing, valid, corrupt JSON, JSON null
    assert.deepEqual(loadObservations(path.join(dir, 'missing-obs.json')), {});

    const validObsPath = path.join(dir, 'valid-obs.json');
    fs.writeFileSync(validObsPath, JSON.stringify({ classes: { mexc: 'PARTIAL', netflix: 'STAGED-EMAIL-FIRST' } }));
    assert.deepEqual(loadObservations(validObsPath), {
        mexc: { probeClass: 'PARTIAL' },
        netflix: { probeClass: 'STAGED-EMAIL-FIRST' }
    });

    const corruptObsPath = path.join(dir, 'corrupt-obs.json');
    fs.writeFileSync(corruptObsPath, '{"classes": {broken');
    assert.deepEqual(loadObservations(corruptObsPath), {});

    const nullObsPath = path.join(dir, 'null-obs.json');
    fs.writeFileSync(nullObsPath, 'null');
    assert.deepEqual(loadObservations(nullObsPath), {}, 'JSON null observation file must return {} without TypeError');
});
