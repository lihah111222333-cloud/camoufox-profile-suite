import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Isolation BEFORE importing server.mjs or client.js
// ---------------------------------------------------------------------------
const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-runtime-concurrency-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const { getStateDirectory, getDefaultProfilesDirectory } = await import(
    '../src/utils/state-paths.js'
);
const assertInsideTmpRoot = (label, targetPath) => {
    const rel = path.relative(tmpRoot, fs.realpathSync(targetPath));
    assert.ok(
        rel && !rel.startsWith('..') && !path.isAbsolute(rel),
        `${label} (${targetPath}) must stay strictly inside isolated tmpRoot (${tmpRoot})`
    );
};
assertInsideTmpRoot('resolvedStateDir', getStateDirectory());
assertInsideTmpRoot('resolvedStorageDir', getDefaultProfilesDirectory());
assertInsideTmpRoot(
    'resolvedProfilesDir',
    getDefaultProfilesDirectory({ ...process.env, CAMOUFOX_STORAGE_DIR: '' })
);

const serverMod = await import('../desktop/server.mjs');
const { __serverTestHooks: hooks } = serverMod;
const client = await import('../src/camoufox/client.js');

const {
    BROWSER_CHROME_HEIGHT,
    resolveCanonicalWebglDonor,
    buildCoherentLaunchSpec,
    selectHostAffinityPresetPool,
    validateFinalCamouConfig
} = await import('../src/camoufox/launch-profile-builder.js');
const { USABLE_DEVICE_PRESET_CATALOG } = await import('../src/camoufox/device-presets.js');

let camouUtils = null;
let parsePyJson = null;
try {
    camouUtils = await import('camoufox/dist/utils.js');
    const pycompat = await import('camoufox/dist/pycompat.js');
    parsePyJson = pycompat.parsePyJson;
} catch {
    // Camoufox SDK optional when running outside full SDK env
}

const serverSource = fs.readFileSync(new URL('../desktop/server.mjs', import.meta.url), 'utf8');

test.after(async () => {
    try {
        await client.stopAllActiveProfiles('runtime-concurrency-chaos-cleanup');
    } catch {}
    try {
        await client.closeSharedBrowser();
    } catch {}
    try {
        client.setCamoufoxModule(null);
    } catch {}
    try {
        hooks.flushPendingStateSync();
    } catch {}
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {}
});

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG (override via CHAOS_SEED=<int> for repro)
// ---------------------------------------------------------------------------
const RAW_CHAOS_SEED = Number.parseInt(String(process.env.CHAOS_SEED || '20261210'), 10);
const CHAOS_SEED = Number.isFinite(RAW_CHAOS_SEED) ? (RAW_CHAOS_SEED >>> 0) || 1 : 20261210;

function createRng(seed) {
    let a = (Number(seed) >>> 0) || 0x9e3779b9;
    const next = () => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return {
        float: () => next(),
        bool: (p = 0.5) => next() < p,
        int: (min, max) => min + Math.floor(next() * (max - min + 1)),
        pick: (arr) => arr[Math.floor(next() * arr.length)],
        shuffle(arr) {
            const out = [...arr];
            for (let i = out.length - 1; i > 0; i--) {
                const j = Math.floor(next() * (i + 1));
                [out[i], out[j]] = [out[j], out[i]];
            }
            return out;
        }
    };
}

async function detectInstalledCamoufoxExecutable() {
    try {
        const candidates = hooks.discoverInstalledCamoufoxCandidates?.() || [];
        const hit = candidates.find((c) => c?.executable && fs.existsSync(c.executable));
        if (hit) return hit.executable;
    } catch {}
    try {
        const { launchPath } = await import('camoufox/dist/pkgman.js');
        const p = launchPath();
        if (p && fs.existsSync(p)) return p;
    } catch {}
    return null;
}

function assertSpecCoherent(spec, label) {
    const validationSnapshot = {
        ...spec.config,
        'webGl:vendor': spec.webgl_config[0],
        'webGl:renderer': spec.webgl_config[1],
        'cpu:arch': spec.cpu.arch,
        'cpu:manufacturer': spec.cpu.manufacturer
    };
    const result = validateFinalCamouConfig(validationSnapshot, spec.shortOs, {
        firefoxUserPrefs: spec.firefox_user_prefs
    });
    assert.equal(
        result.ok,
        true,
        `${label}: expected 0 coherence violations, got ${JSON.stringify(result.violations)}`
    );
    assert.equal(result.violations.length, 0, `${label}: violations array must be empty`);
}

function startLocalRotateMockServer(rng) {
    const hits = new Map();
    return new Promise((resolve, reject) => {
        const srv = http.createServer((req, res) => {
            const urlPath = String(req.url || '/');
            const delayMs = rng.int(2, 10);
            setTimeout(() => {
                if (urlPath.startsWith('/rotate/')) {
                    hits.set(urlPath, (hits.get(urlPath) || 0) + 1);
                    res.writeHead(200, { 'content-type': 'application/json' });
                    res.end(JSON.stringify({ ok: true, path: urlPath }));
                    return;
                }
                if (urlPath.startsWith('/fail/')) {
                    hits.set(urlPath, (hits.get(urlPath) || 0) + 1);
                    res.writeHead(503, { 'content-type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'upstream_busy' }));
                    return;
                }
                res.writeHead(404);
                res.end('not found');
            }, delayMs);
        });
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            resolve({
                server: srv,
                baseUrl: `http://127.0.0.1:${addr.port}`,
                hits,
                close: () =>
                    new Promise((done) => {
                        srv.close(() => done());
                    })
            });
        });
    });
}

function createChaosMockCamoufoxEngine(rng, faultConfig = {}) {
    let browserIdSeq = 0;
    let contextIdSeq = 0;
    let pageIdSeq = 0;
    const launchCalls = [];
    const launchedBrowsers = [];
    const contextCalls = [];
    const createdContexts = [];
    const failLaunchOnceForOs = new Set(faultConfig.failLaunchOnceForOs || []);
    const failContextOnceForOs = new Map(Object.entries(faultConfig.failContextOnceForOs || {}));

    function makeEventEmitter() {
        const listeners = new Map();
        return {
            on(event, handler) {
                if (!listeners.has(event)) listeners.set(event, []);
                listeners.get(event).push(handler);
            },
            once(event, handler) {
                const wrapped = (...args) => {
                    this.off(event, wrapped);
                    handler(...args);
                };
                this.on(event, wrapped);
            },
            off(event, handler) {
                const arr = listeners.get(event);
                if (!arr) return;
                const idx = arr.indexOf(handler);
                if (idx >= 0) arr.splice(idx, 1);
            },
            emit(event, ...args) {
                for (const fn of [...(listeners.get(event) || [])]) {
                    try {
                        fn(...args);
                    } catch {}
                }
            }
        };
    }

    function createMockPage(context) {
        const pageId = ++pageIdSeq;
        let closed = false;
        const emitter = makeEventEmitter();
        return {
            pageId,
            ...emitter,
            context: () => context,
            url: () => 'about:blank',
            isClosed: () => closed,
            async close() {
                if (closed) return;
                closed = true;
                emitter.emit('close');
            }
        };
    }

    function createMockContext(browser, ctxOpts = {}) {
        const contextId = ++contextIdSeq;
        let closed = false;
        const pages = [];
        const emitter = makeEventEmitter();
        let cookieJar = Array.isArray(ctxOpts.storageState?.cookies)
            ? ctxOpts.storageState.cookies.map((c) => ({ ...c }))
            : [];

        const context = {
            contextId,
            _rawBrowserId: browser.browserId,
            _rawBrowserOs: browser.launchOptions.os,
            options: { ...ctxOpts },
            ...emitter,
            browser: () => browser,
            isClosed: () => closed,
            pages: () => pages.filter((p) => !p.isClosed()),
            async route() {},
            async unroute() {},
            async addInitScript() {},
            async newPage() {
                if (closed) throw new Error(`Mock context #${contextId} already closed`);
                const page = createMockPage(context);
                pages.push(page);
                return page;
            },
            async addCookies(cookies = []) {
                for (const cookie of cookies) {
                    const idx = cookieJar.findIndex(
                        (c) => c.name === cookie.name && c.domain === cookie.domain
                    );
                    if (idx >= 0) cookieJar[idx] = { ...cookie };
                    else cookieJar.push({ ...cookie });
                }
            },
            async cookies() {
                return cookieJar.map((c) => ({ ...c }));
            },
            async clearCookies() {
                cookieJar = [];
            },
            async storageState({ path: savePath } = {}) {
                const snapshot = {
                    cookies: cookieJar.map((c) => ({ ...c })),
                    origins: []
                };
                if (savePath) {
                    fs.mkdirSync(path.dirname(savePath), { recursive: true });
                    fs.writeFileSync(savePath, JSON.stringify(snapshot, null, 2), 'utf8');
                }
                return snapshot;
            },
            async close() {
                if (closed) return;
                closed = true;
                for (const p of pages) {
                    await p.close();
                }
                emitter.emit('close');
            }
        };
        createdContexts.push(context);
        return context;
    }

    function createMockBrowser(launchOpts = {}) {
        const browserId = ++browserIdSeq;
        let connected = true;
        const contexts = [];
        const emitter = makeEventEmitter();

        const browser = {
            browserId,
            launchOptions: structuredClone(launchOpts),
            ...emitter,
            isConnected: () => connected,
            contexts: () => contexts.filter((c) => !c.isClosed()),
            async newContext(ctxOpts = {}) {
                await new Promise((r) => setTimeout(r, rng.int(2, 8)));
                if (!connected) {
                    throw new Error(`Mock browser #${browserId} disconnected`);
                }
                const targetOs = ctxOpts.os || launchOpts.os;
                const failRemaining = failContextOnceForOs.get(targetOs) || 0;
                if (failRemaining > 0) {
                    failContextOnceForOs.set(targetOs, failRemaining - 1);
                    throw new Error(`Simulated transient newContext failure on ${targetOs}`);
                }
                contextCalls.push({
                    browserId,
                    browserOs: launchOpts.os,
                    ctxOpts: structuredClone(ctxOpts)
                });
                const ctx = createMockContext(browser, ctxOpts);
                contexts.push(ctx);
                return ctx;
            },
            async close() {
                if (!connected) return;
                connected = false;
                for (const ctx of contexts) {
                    if (!ctx.isClosed()) await ctx.close();
                }
                emitter.emit('disconnected');
            }
        };
        launchedBrowsers.push(browser);
        return browser;
    }

    async function launchImpl(launchOpts = {}) {
        launchCalls.push(structuredClone(launchOpts));
        await new Promise((r) => setTimeout(r, rng.int(3, 12)));
        const targetOs = launchOpts.os;
        if (failLaunchOnceForOs.has(targetOs)) {
            failLaunchOnceForOs.delete(targetOs);
            throw new Error(`Simulated Camoufox launcher crash for os=${targetOs}`);
        }
        return createMockBrowser(launchOpts);
    }

    return {
        launchCalls,
        launchedBrowsers,
        contextCalls,
        createdContexts,
        failLaunchOnceForOs,
        failContextOnceForOs,
        AsyncCamoufox: launchImpl,
        Camoufox: launchImpl,
        async AsyncNewContext(browser, ctxOpts = {}) {
            return browser.newContext(ctxOpts);
        },
        async NewContext(browser, ctxOpts = {}) {
            return browser.newContext(ctxOpts);
        }
    };
}

// ---------------------------------------------------------------------------
// Chaos Suite 1: Studio RPC Concurrency Storm (server.mjs handleRpc)
// ---------------------------------------------------------------------------
test(`Chaos Suite 1 (seed=${CHAOS_SEED}): Studio RPC concurrency storm (48+ interleaved ops across windows/macos/linux)`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x10a5c101);
    const unhandledRejections = [];
    const onUnhandled = (reason) => {
        unhandledRejections.push(reason);
    };
    process.on('unhandledRejection', onUnhandled);

    const rotateServer = await startLocalRotateMockServer(rng);
    const closedPinnedRelays = new Set();

    try {
        const usablePresets = hooks.getStudioUsablePresets();
        const presetsByOs = {
            windows: usablePresets.filter((p) => p.os === 'windows'),
            macos: usablePresets.filter((p) => p.os === 'macos'),
            linux: usablePresets.filter((p) => p.os === 'linux')
        };
        assert.ok(presetsByOs.windows.length >= 2, 'Need >= 2 usable Windows presets');
        assert.ok(presetsByOs.macos.length >= 2, 'Need >= 2 usable macOS presets');
        assert.ok(presetsByOs.linux.length >= 2, 'Need >= 2 usable Linux presets');

        // Phase A: Bootstrap surviving profiles (2 per OS), purge targets (2 per OS), and proxies
        const surviving = [];
        const purgeTargets = [];
        const targetOses = ['windows', 'macos', 'linux'];

        for (const targetOs of targetOses) {
            for (let i = 0; i < 2; i++) {
                const preset = rng.pick(presetsByOs[targetOs]);
                const initialSeed = rng.int(10000, 999999);
                const created = await hooks.handleRpc('save_profile', {
                    profile: {
                        name: `chaos-survive-${targetOs}-${i}`,
                        persona_id: preset.presetId,
                        fp_seed: initialSeed,
                        notes: `init-${targetOs}-${i}`,
                        tags: [targetOs, 'survive']
                    }
                });
                assert.ok(created?.id, `Failed to create surviving ${targetOs} profile`);
                surviving.push({
                    id: created.id,
                    os: targetOs,
                    presetId: preset.presetId,
                    initialSeed
                });
            }

            for (let i = 0; i < 2; i++) {
                const preset = rng.pick(presetsByOs[targetOs]);
                const created = await hooks.handleRpc('save_profile', {
                    profile: {
                        name: `chaos-purge-${targetOs}-${i}`,
                        persona_id: preset.presetId,
                        fp_seed: rng.int(10000, 999999),
                        tags: [targetOs, 'purge-target']
                    }
                });
                assert.ok(created?.id, `Failed to create purge target ${targetOs} profile`);

                // Seed BOTH v14 (current: ['v14', process.platform, id, exe]) and legacy v13 cache keys
                // plus a mocked pinned relay entry before trashing
                const v14Key = JSON.stringify(['v14', process.platform, created.id, '/bin/camoufox']);
                const v13Key = JSON.stringify(['v13', created.id, '/bin/camoufox']);
                hooks.launchBundleCache.set(v14Key, { dummy: 'v14', profileId: created.id });
                hooks.launchBundleCache.set(v13Key, { dummy: 'v13', profileId: created.id });
                hooks.pinnedRelays.set(created.id, {
                    close: async () => {
                        await new Promise((r) => setTimeout(r, rng.int(1, 5)));
                        closedPinnedRelays.add(created.id);
                    }
                });

                const trashed = await hooks.handleRpc('delete_profile', { id: created.id });
                assert.equal(trashed?.ok, true);
                purgeTargets.push({
                    id: created.id,
                    os: targetOs,
                    v14Key,
                    v13Key
                });
            }
        }

        // Create 4 initial proxies: 2 rotatable (200), 1 failing rotate (503), 1 without rotate_url
        const pxRotateOk1 = await hooks.handleRpc('save_proxy', {
            proxy: {
                name: 'Chaos Rotate OK 1',
                kind: 'socks5',
                host: '198.51.100.11',
                port: 1080,
                username: 'u1',
                password: 'p1',
                last_ip: '203.0.113.11',
                last_country: 'US',
                last_timezone: 'America/New_York',
                last_lat: 40.71,
                last_lon: -74.0,
                rotate_url: `${rotateServer.baseUrl}/rotate/px1`
            }
        });
        const pxRotateOk2 = await hooks.handleRpc('save_proxy', {
            proxy: {
                name: 'Chaos Rotate OK 2',
                kind: 'http',
                host: '198.51.100.12',
                port: 8080,
                last_ip: '203.0.113.12',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_lat: 35.68,
                last_lon: 139.76,
                rotate_url: `${rotateServer.baseUrl}/rotate/px2`
            }
        });
        const pxRotateFail = await hooks.handleRpc('save_proxy', {
            proxy: {
                name: 'Chaos Rotate Fail 503',
                kind: 'socks5',
                host: '198.51.100.13',
                port: 1080,
                last_ip: '203.0.113.13',
                last_country: 'DE',
                last_timezone: 'Europe/Berlin',
                rotate_url: `${rotateServer.baseUrl}/fail/px3`
            }
        });
        const pxNoRotate = await hooks.handleRpc('save_proxy', {
            proxy: {
                name: 'Chaos No Rotate',
                kind: 'http',
                host: '198.51.100.14',
                port: 8080,
                last_ip: '203.0.113.14',
                last_country: 'GB',
                last_timezone: 'Europe/London'
            }
        });

        // Phase B: Build 48 interleaved concurrent RPC operations and shuffle deterministically
        const stormTasks = [];
        const createdDuringStormIds = [];
        const createdProxyIds = [pxRotateOk1.id, pxRotateOk2.id, pxRotateFail.id, pxNoRotate.id];
        const reseedResultsById = new Map();
        const previewResults = [];

        // 6 concurrent save_profile edits on surviving profiles
        for (let i = 0; i < surviving.length; i++) {
            const target = surviving[i];
            stormTasks.push({
                kind: 'save_profile_edit',
                run: async () => {
                    const res = await hooks.handleRpc('save_profile', {
                        profile: {
                            id: target.id,
                            name: `chaos-edited-${target.os}-${i}`,
                            persona_id: target.presetId,
                            notes: `storm-edit-seed-${CHAOS_SEED}-${i}`,
                            tags: [target.os, 'survive', `wave-${i}`],
                            proxy_id: i % 2 === 0 ? pxNoRotate.id : null
                        }
                    });
                    assert.equal(res.id, target.id);
                    return res;
                }
            });
        }

        // 3 concurrent brand-new save_profile creations (1 per OS)
        for (const targetOs of targetOses) {
            const preset = rng.pick(presetsByOs[targetOs]);
            stormTasks.push({
                kind: 'save_profile_new',
                run: async () => {
                    const res = await hooks.handleRpc('save_profile', {
                        profile: {
                            name: `chaos-new-storm-${targetOs}`,
                            persona_id: preset.presetId,
                            fp_seed: rng.int(1000, 999999),
                            tags: ['storm-new', targetOs]
                        }
                    });
                    assert.ok(res?.id);
                    createdDuringStormIds.push(res.id);
                    return res;
                }
            });
        }

        // 12 concurrent reseed_profile calls (2 per surviving profile)
        for (let round = 0; round < 2; round++) {
            for (const target of surviving) {
                stormTasks.push({
                    kind: 'reseed_profile',
                    run: async () => {
                        const res = await hooks.handleRpc('reseed_profile', {
                            id: target.id,
                            rotatePreset: round === 1 && rng.bool(0.5),
                            os: target.os,
                            headless: true
                        });
                        assert.equal(res.id, target.id);
                        assert.ok(
                            Number.isInteger(res.fp_seed) &&
                                res.fp_seed >= 1 &&
                                res.fp_seed < 0x7fffffff,
                            `Invalid rotated fp_seed: ${res.fp_seed}`
                        );
                        if (!reseedResultsById.has(target.id)) {
                            reseedResultsById.set(target.id, []);
                        }
                        reseedResultsById.get(target.id).push(res);
                        return res;
                    }
                });
            }
        }

        // 6 concurrent save_proxy operations (3 updates + 3 new proxies)
        for (let i = 0; i < 3; i++) {
            const oct = 50 + i;
            stormTasks.push({
                kind: 'save_proxy_new',
                run: async () => {
                    const res = await hooks.handleRpc('save_proxy', {
                        proxy: {
                            name: `Storm Proxy ${i}`,
                            kind: i % 2 === 0 ? 'socks5' : 'http',
                            host: `198.51.100.${oct}`,
                            port: 10080 + i,
                            username: `storm-u-${i}`,
                            password: `storm-p-${i}`
                        }
                    });
                    assert.ok(res?.id);
                    createdProxyIds.push(res.id);
                    return res;
                }
            });
        }
        for (let i = 0; i < 3; i++) {
            stormTasks.push({
                kind: 'save_proxy_edit',
                run: async () => {
                    const res = await hooks.handleRpc('save_proxy', {
                        proxy: {
                            id: pxNoRotate.id,
                            name: `Chaos No Rotate Edit ${i}`,
                            kind: 'http',
                            host: '198.51.100.14',
                            port: 8080,
                            last_ip: '203.0.113.14',
                            last_country: 'GB',
                            last_timezone: 'Europe/London'
                        }
                    });
                    assert.equal(res.id, pxNoRotate.id);
                    return res;
                }
            });
        }

        // 6 concurrent rotate_proxy calls (200 OK x3, 503 fail x2, no_rotate_url x1)
        const rotateCases = [
            { id: pxRotateOk1.id, expectOk: true },
            { id: pxRotateOk1.id, expectOk: true },
            { id: pxRotateOk2.id, expectOk: true },
            { id: pxRotateFail.id, expectOk: false, expectStatus: 503 },
            { id: pxRotateFail.id, expectOk: false, expectStatus: 503 },
            { id: pxNoRotate.id, expectOk: false, expectCode: 'no_rotate_url' }
        ];
        for (const rc of rotateCases) {
            stormTasks.push({
                kind: 'rotate_proxy',
                run: async () => {
                    const res = await hooks.handleRpc('rotate_proxy', { id: rc.id });
                    assert.equal(res.ok, rc.expectOk);
                    if (rc.expectStatus) assert.equal(res.status, rc.expectStatus);
                    if (rc.expectCode) assert.equal(res.error_code, rc.expectCode);
                    return res;
                }
            });
        }

        // 6 concurrent preview RPC + buildPreview calls across all 3 OSes
        for (let i = 0; i < 6; i++) {
            const targetOs = targetOses[i % 3];
            const preset = rng.pick(presetsByOs[targetOs]);
            const spec = {
                persona_id: preset.presetId,
                fp_seed: rng.int(1, 0x7fffffff),
                country: rng.pick(['US', 'JP', 'DE', 'GB']),
                headless: true
            };
            stormTasks.push({
                kind: 'preview',
                run: async () => {
                    const res =
                        i % 2 === 0
                            ? await hooks.handleRpc('preview', { spec })
                            : hooks.buildPreview(spec);
                    assert.ok(typeof res.user_agent === 'string' && res.user_agent.includes('Firefox/'));
                    assert.ok(Number.isInteger(res.hardware_concurrency) && res.hardware_concurrency > 0);
                    assert.ok(typeof res.gpu_vendor === 'string' && res.gpu_vendor.length > 0);
                    assert.ok(typeof res.gpu_renderer === 'string' && res.gpu_renderer.length > 0);
                    assert.equal(res.color_depth, targetOs === 'macos' ? 30 : 24);
                    previewResults.push(res);
                    return res;
                }
            });
        }

        // 6 concurrent get_ui_prefs / set_ui_prefs calls with allowlist + disallowed injection probes
        const prefOps = [
            { method: 'set_ui_prefs', params: { patch: { language: 'zh', evil_key: 'drop-me', __proto__: 'bad' } } },
            { method: 'get_ui_prefs', params: {} },
            { method: 'set_ui_prefs', params: { patch: { theme: 'dark', sort: 'name', injected_admin: true } } },
            { method: 'set_ui_prefs', params: { patch: { when: 'relative', update_auto: '1' } } },
            { method: 'get_ui_prefs', params: {} },
            { method: 'set_ui_prefs', params: { patch: { workspace_mode: 'local', disallowed_x: 123 } } }
        ];
        for (const op of prefOps) {
            stormTasks.push({
                kind: op.method,
                run: async () => {
                    const res = await hooks.handleRpc(op.method, op.params);
                    assert.ok(res && typeof res === 'object' && !Array.isArray(res));
                    assert.equal('evil_key' in res, false);
                    assert.equal('injected_admin' in res, false);
                    assert.equal('disallowed_x' in res, false);
                    return res;
                }
            });
        }

        // 6 concurrent purge_profile calls on trashed targets
        for (const pt of purgeTargets) {
            stormTasks.push({
                kind: 'purge_profile',
                run: async () => {
                    const res = await hooks.handleRpc('purge_profile', { id: pt.id });
                    assert.equal(res?.ok, true);
                    return res;
                }
            });
        }

        assert.ok(stormTasks.length >= 48, `Expected >= 48 storm ops, got ${stormTasks.length}`);
        const shuffledTasks = rng.shuffle(stormTasks);
        const results = await Promise.all(shuffledTasks.map((t) => t.run()));
        assert.equal(results.length, shuffledTasks.length);
        assert.equal(previewResults.length, 6);

        // Phase C: Post-storm invariants
        assert.equal(
            unhandledRejections.length,
            0,
            `Expected 0 unhandled rejections during RPC storm, got: ${unhandledRejections.map(String).join('; ')}`
        );

        // Verify fp_seed rotation on every reseeded surviving profile
        for (const target of surviving) {
            const reseeds = reseedResultsById.get(target.id) || [];
            assert.equal(reseeds.length, 2, `Expected 2 reseed results for ${target.id}`);
            assert.ok(
                reseeds.some((r) => r.fp_seed !== target.initialSeed),
                `fp_seed for ${target.id} must rotate away from initialSeed ${target.initialSeed}`
            );
        }

        // Verify purge_profile completely evicted pinnedRelays AND both v13 & v14 launchBundleCache keys
        for (const pt of purgeTargets) {
            assert.equal(
                hooks.pinnedRelays.has(pt.id),
                false,
                `pinnedRelays must be evicted for purged profile ${pt.id}`
            );
            assert.equal(
                closedPinnedRelays.has(pt.id),
                true,
                `pinnedRelays.close() must have been awaited for purged profile ${pt.id}`
            );
            assert.equal(
                hooks.launchBundleCache.has(pt.v13Key),
                false,
                `Legacy v13 launchBundleCache entry must be evicted for purged profile ${pt.id}`
            );
            assert.equal(
                hooks.launchBundleCache.has(pt.v14Key),
                false,
                `Current v14 launchBundleCache entry (['v14', platform, id, exe]) must be evicted for purged profile ${pt.id}`
            );
        }

        // Flush deferred state sync and validate on-disk desktop-state.json integrity
        hooks.flushPendingStateSync();
        const diskStatePath = path.join(isolatedStateDir, 'desktop-state.json');
        assert.equal(fs.existsSync(diskStatePath), true, 'desktop-state.json must exist after flush');
        const diskState = JSON.parse(fs.readFileSync(diskStatePath, 'utf8'));

        assert.ok(Array.isArray(diskState.profiles), 'diskState.profiles must be an array');
        assert.ok(Array.isArray(diskState.trash), 'diskState.trash must be an array');
        assert.ok(Array.isArray(diskState.proxies), 'diskState.proxies must be an array');
        assert.ok(Array.isArray(diskState.audit) && diskState.audit.length > 0, 'diskState.audit must be populated');

        const diskProfileIds = new Set(diskState.profiles.map((p) => p.id));
        const diskTrashIds = new Set(diskState.trash.map((p) => p.id));
        for (const s of surviving) {
            assert.equal(diskProfileIds.has(s.id), true, `Surviving profile ${s.id} lost on disk`);
            const saved = diskState.profiles.find((p) => p.id === s.id);
            assert.ok(Number.isInteger(saved.fp_seed) && saved.fp_seed > 0);
        }
        for (const newId of createdDuringStormIds) {
            assert.equal(diskProfileIds.has(newId), true, `Storm-created profile ${newId} lost on disk`);
        }
        for (const pt of purgeTargets) {
            assert.equal(diskProfileIds.has(pt.id), false, `Purged profile ${pt.id} must not remain in profiles`);
            assert.equal(diskTrashIds.has(pt.id), false, `Purged profile ${pt.id} must not remain in trash`);
        }

        const diskProxyMap = new Map(diskState.proxies.map((px) => [px.id, px]));
        for (const pxId of createdProxyIds) {
            assert.equal(diskProxyMap.has(pxId), true, `Proxy ${pxId} lost on disk`);
        }
        // Rotated 200-OK proxies must have stale geo cleared; 503 proxy retains prior geo
        assert.equal(diskProxyMap.get(pxRotateOk1.id).last_ip, null);
        assert.equal(diskProxyMap.get(pxRotateOk1.id).last_country, null);
        assert.equal(diskProxyMap.get(pxRotateOk2.id).last_ip, null);
        assert.equal(diskProxyMap.get(pxRotateFail.id).last_ip, '203.0.113.13');
        assert.equal(diskProxyMap.get(pxRotateFail.id).last_country, 'DE');

        // UI prefs on disk contain only allowlisted keys
        for (const key of Object.keys(diskState.uiPrefs || {})) {
            assert.equal(
                hooks.ALLOWED_UI_PREF_KEYS.has(key),
                true,
                `Unexpected non-allowlisted uiPref key "${key}" persisted on disk`
            );
        }
    } finally {
        process.off('unhandledRejection', onUnhandled);
        await rotateServer.close();
    }
});

// ---------------------------------------------------------------------------
// Chaos Suite 2A: Corrupt xulstore.json Storm (26+ Adversarial Payloads)
// ---------------------------------------------------------------------------
test(`Chaos Suite 2A (seed=${CHAOS_SEED}): Corrupt & adversarial xulstore.json storm (26+ payloads + randomized clamping)`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x2a7f9102);
    const xulBaseDir = path.join(tmpRoot, 'xulstore-storm');
    fs.mkdirSync(xulBaseDir, { recursive: true, mode: 0o700 });

    // 1. Guard checks on invalid dir / invalid bounds
    assert.equal(hooks.clampXulStoreWindowBounds(path.join(xulBaseDir, 'does-not-exist'), 1280, 720), false);
    assert.equal(hooks.clampXulStoreWindowBounds('', 1280, 720), false);
    assert.equal(hooks.clampXulStoreWindowBounds(xulBaseDir, NaN, 720), false);
    assert.equal(hooks.clampXulStoreWindowBounds(xulBaseDir, 1280, Infinity), false);
    assert.equal(hooks.clampXulStoreWindowBounds(xulBaseDir, null, 720), false);

    // 2. 14 Corrupt / Truncated / Non-object / Missing-main-window payloads
    const corruptPayloads = [
        '',
        '{',
        '{corrupt json',
        '{"chrome://browser/content/browser.xhtml":{"main-window":{"width":"1920',
        '{"chrome://browser/content/browser.xhtml":{"main-window":{"width":NaN,"height":Infinity}}}',
        'null',
        'true',
        'false',
        '42',
        '"plain-string"',
        '[]',
        '[1,2,3]',
        '{}',
        '{"chrome://browser/content/browser.xhtml":{}}',
        '{"chrome://browser/content/browser.xhtml":{"main-window":null}}',
        '{"chrome://browser/content/browser.xhtml":{"main-window":"bad-type"}}'
    ];
    for (let i = 0; i < corruptPayloads.length; i++) {
        const dir = path.join(xulBaseDir, `corrupt-${i}`);
        fs.mkdirSync(dir, { recursive: true });
        fs.writeFileSync(path.join(dir, 'xulstore.json'), corruptPayloads[i], 'utf8');
        const changed = hooks.clampXulStoreWindowBounds(dir, 1280, 768);
        assert.equal(changed, false, `Corrupt xulstore payload #${i} must return false cleanly`);
    }

    // 3. 12 Valid-JSON adversarial dimension / sizemode / screenX-Y payloads
    const outerW = 1280;
    const outerH = 768;
    const adversarialValidCases = [
        {
            label: 'huge-numeric-999999-maximized',
            mainWin: { width: 999999, height: 999999, sizemode: 'maximized' },
            expectChanged: true,
            expectClampedW: true,
            expectClampedH: true,
            expectNormalSizeMode: true
        },
        {
            label: 'huge-string-999999-fullscreen',
            mainWin: { width: '999999', height: '999999', sizemode: 'fullscreen' },
            expectChanged: true,
            expectClampedW: true,
            expectClampedH: true,
            expectNormalSizeMode: true
        },
        {
            label: 'string-1920x1080-normal',
            mainWin: { width: '1920', height: '1080', sizemode: 'normal' },
            expectChanged: true,
            expectClampedW: true,
            expectClampedH: true,
            expectNormalSizeMode: true
        },
        {
            label: 'float-3840x2160-oob-screenXY',
            mainWin: { width: '3840.75', height: '2160.25', screenX: '-9999', screenY: '99999', sizemode: 'maximized' },
            expectChanged: true,
            expectClampedW: true,
            expectClampedH: true,
            expectNormalSizeMode: true
        },
        {
            label: 'negative-width-and-height',
            mainWin: { width: -500, height: -300, screenX: -4000, screenY: -4000, sizemode: 'normal' },
            expectChanged: false,
            expectClampedW: false,
            expectClampedH: false
        },
        {
            label: 'negative-string-width-huge-height',
            mainWin: { width: '-1920', height: '999999', sizemode: 'normal' },
            expectChanged: true,
            expectClampedW: false,
            expectClampedH: true
        },
        {
            label: 'string-NaN-and-Infinity',
            mainWin: { width: 'NaN', height: 'Infinity', sizemode: 'normal' },
            expectChanged: false
        },
        {
            label: 'string-NaN-width-oversized-height-fullscreen',
            mainWin: { width: 'NaN', height: '999999', sizemode: 'fullscreen' },
            expectChanged: true,
            expectClampedH: true,
            expectNormalSizeMode: true
        },
        {
            label: 'string-Infinity-negative-Infinity-maximized',
            mainWin: { width: 'Infinity', height: '-Infinity', sizemode: 'maximized' },
            expectChanged: true,
            expectNormalSizeMode: true
        },
        {
            label: 'zero-dims-oob-screenXY',
            mainWin: { width: '0', height: '0', screenX: '999999', screenY: '999999', sizemode: 'normal' },
            expectChanged: false
        },
        {
            label: 'exact-boundary-1280x768-oob-screenXY',
            mainWin: { width: '1280', height: '768', screenX: '-500', screenY: '50000', sizemode: 'normal' },
            expectChanged: false
        },
        {
            label: 'empty-and-null-dims-fullscreen',
            mainWin: { width: '', height: null, sizemode: 'fullscreen' },
            expectChanged: true,
            expectNormalSizeMode: true
        }
    ];

    for (const tc of adversarialValidCases) {
        const dir = path.join(xulBaseDir, `valid-${tc.label}`);
        fs.mkdirSync(dir, { recursive: true });
        const xulPath = path.join(dir, 'xulstore.json');
        fs.writeFileSync(
            xulPath,
            JSON.stringify({
                'chrome://browser/content/browser.xhtml': {
                    'main-window': tc.mainWin
                }
            }),
            'utf8'
        );

        const changed = hooks.clampXulStoreWindowBounds(dir, outerW, outerH);
        assert.equal(changed, tc.expectChanged, `Case "${tc.label}": unexpected changed=${changed}`);

        const after = JSON.parse(fs.readFileSync(xulPath, 'utf8'));
        const mw = after['chrome://browser/content/browser.xhtml']['main-window'];
        assert.ok(mw && typeof mw === 'object', `Case "${tc.label}": output main-window must remain object`);

        const parsedW = Number(mw.width);
        const parsedH = Number(mw.height);
        if (Number.isFinite(parsedW)) {
            assert.ok(parsedW <= outerW, `Case "${tc.label}": width ${parsedW} > outerW ${outerW}`);
        }
        if (Number.isFinite(parsedH)) {
            assert.ok(parsedH <= outerH, `Case "${tc.label}": height ${parsedH} > outerH ${outerH}`);
        }
        if (tc.expectClampedW) {
            assert.equal(parsedW, outerW, `Case "${tc.label}": expected clamped width ${outerW}, got ${mw.width}`);
        }
        if (tc.expectClampedH) {
            assert.equal(parsedH, outerH, `Case "${tc.label}": expected clamped height ${outerH}, got ${mw.height}`);
        }
        if (tc.expectNormalSizeMode) {
            assert.equal(mw.sizemode, 'normal', `Case "${tc.label}": sizemode must normalize to "normal"`);
        }
    }

    // 4. 10 seeded randomized oversized xulstore trials
    for (let i = 0; i < 10; i++) {
        const dir = path.join(xulBaseDir, `rand-${i}`);
        fs.mkdirSync(dir, { recursive: true });
        const targetOuterW = rng.int(960, 1920);
        const targetOuterH = rng.int(Math.max(BROWSER_CHROME_HEIGHT + 240, 640), 1080);
        const xulPath = path.join(dir, 'xulstore.json');
        fs.writeFileSync(
            xulPath,
            JSON.stringify({
                'chrome://browser/content/browser.xhtml': {
                    'main-window': {
                        width: String(targetOuterW + rng.int(1, 5000)),
                        height: String(targetOuterH + rng.int(1, 5000)),
                        screenX: String(rng.int(-5000, 9999)),
                        screenY: String(rng.int(-5000, 9999)),
                        sizemode: rng.pick(['maximized', 'fullscreen', 'normal'])
                    }
                }
            }),
            'utf8'
        );

        assert.equal(hooks.clampXulStoreWindowBounds(dir, targetOuterW, targetOuterH), true);
        const after = JSON.parse(fs.readFileSync(xulPath, 'utf8'));
        const mw = after['chrome://browser/content/browser.xhtml']['main-window'];
        assert.ok(Number(mw.width) <= targetOuterW);
        assert.ok(Number(mw.height) <= targetOuterH);
        assert.equal(mw.sizemode, 'normal');
    }
});

// ---------------------------------------------------------------------------
// Chaos Suite 2B: Cross-Platform camou-static-catalog.json Migration Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 2B (seed=${CHAOS_SEED}): Cross-platform camou-static-catalog.json partitioning & corrupt recovery`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x2b8c3203);

    // Structural guarantee: server.mjs static catalog cacheKey MUST include process.platform
    const catalogBlockStart = serverSource.indexOf("const staticCatalogPath = path.join(storageInfo.profileDir, 'camou-static-catalog.json');");
    assert.ok(catalogBlockStart > 0, 'server.mjs must persist camou-static-catalog.json');
    const catalogBlock = serverSource.slice(catalogBlockStart, catalogBlockStart + 1200);
    assert.ok(
        catalogBlock.includes('process.platform'),
        'camou-static-catalog.json cacheKey must partition strictly by process.platform'
    );

    const installedExe = await detectInstalledCamoufoxExecutable();
    if (!installedExe || !camouUtils || !parsePyJson) {
        return;
    }

    const evictProfileFromBundleCache = (profileId) => {
        for (const key of [...hooks.launchBundleCache.keys()]) {
            if (key.includes(`"${profileId}"`)) {
                hooks.launchBundleCache.delete(key);
            }
        }
    };

    const targetPresets = [
        hooks.findPreset('win-dell-xps16-9640-rtx4070-32g'),
        hooks.findPreset('mac-mbp14-m3-pro-12c-18g'),
        hooks.findPreset('lin-system76-lemur-pro-i7-32g')
    ];
    const foreignPlatforms = ['darwin', 'linux', 'win32'].filter((p) => p !== process.platform);
    assert.equal(foreignPlatforms.length, 2);

    // 1. Foreign-platform cache poisoning MUST be ignored and regenerated for process.platform
    for (let idx = 0; idx < foreignPlatforms.length; idx++) {
        const foreignPlatform = foreignPlatforms[idx];
        const preset = targetPresets[idx % targetPresets.length];
        const profId = `chaos-catalog-xplat-${foreignPlatform}-${rng.int(1000, 999999)}`;
        const profile = {
            id: profId,
            name: profId,
            persona_id: preset.presetId,
            fp_seed: rng.int(100, 999999)
        };
        const geoLocale = hooks.resolveProfileGeoAndLocale(profile, preset, null);
        const storageInfo = client.ensureProfileStorage(profId, isolatedStorageDir);
        const catalogPath = path.join(storageInfo.profileDir, 'camou-static-catalog.json');

        // Build a plausible foreign cacheKey (matching every field EXCEPT process.platform)
        const poisonedKey = JSON.stringify([
            'v6',
            foreignPlatform,
            preset.presetId,
            preset.os,
            geoLocale.country || '',
            geoLocale.primaryLang || '',
            geoLocale.languages || [],
            profile.fp_seed,
            '159'
        ]);
        fs.writeFileSync(
            catalogPath,
            JSON.stringify({
                cacheKey: poisonedKey,
                updatedAt: new Date().toISOString(),
                fonts: ['__FOREIGN_PLATFORM_POISON_FONT__'],
                voices: [
                    {
                        name: '__FOREIGN_POISON_VOICE__',
                        lang: 'en-US',
                        voiceUri: 'urn:moz-tts:sapi:poison',
                        isDefault: false,
                        isLocalService: true
                    }
                ]
            }),
            { encoding: 'utf8', mode: 0o600 }
        );
        fs.chmodSync(catalogPath, 0o600);

        evictProfileFromBundleCache(profId);
        const bundle = await hooks.buildCamoufoxLaunchBundle({
            profile,
            preset,
            proxy: null,
            relay: null,
            executablePath: installedExe,
            browserMajor: null,
            browserKind: 'camoufox',
            geoLocale,
            headless: true
        });
        const parsedCfg = parsePyJson(camouUtils.camouConfigBlob(bundle));
        assert.equal(
            (parsedCfg.fonts || []).includes('__FOREIGN_PLATFORM_POISON_FONT__'),
            false,
            `Foreign-platform (${foreignPlatform}) poisoned font must never leak onto ${process.platform}`
        );
        assert.equal(
            (parsedCfg.voices || []).some((v) => v?.name === '__FOREIGN_POISON_VOICE__'),
            false,
            `Foreign-platform (${foreignPlatform}) poisoned voice must never leak onto ${process.platform}`
        );

        const regenerated = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
        const parsedKey = JSON.parse(regenerated.cacheKey);
        assert.equal(parsedKey[0], 'v6');
        assert.equal(
            parsedKey[1],
            process.platform,
            `Regenerated camou-static-catalog.json cacheKey must carry host platform "${process.platform}", got "${parsedKey[1]}"`
        );
        assert.ok(Array.isArray(regenerated.fonts) && regenerated.fonts.length > 0);
    }

    // 2. Corrupt / truncated / garbage camou-static-catalog.json storm -> graceful regeneration
    const corruptPreset = targetPresets[0];
    const corruptProfId = `chaos-catalog-corrupt-${rng.int(1000, 999999)}`;
    const corruptProfile = {
        id: corruptProfId,
        name: corruptProfId,
        persona_id: corruptPreset.presetId,
        fp_seed: rng.int(100, 999999)
    };
    const corruptGeo = hooks.resolveProfileGeoAndLocale(corruptProfile, corruptPreset, null);
    const corruptStorage = client.ensureProfileStorage(corruptProfId, isolatedStorageDir);
    const corruptCatalogPath = path.join(corruptStorage.profileDir, 'camou-static-catalog.json');

    const corruptCatalogPayloads = [
        Buffer.from('{"cacheKey":"v6', 'utf8'),
        Buffer.from([0x00, 0xff, 0xfe, 0x7b, 0x22, 0x80]),
        Buffer.from('', 'utf8'),
        Buffer.from('null', 'utf8'),
        Buffer.from('[]', 'utf8'),
        Buffer.from('{}', 'utf8'),
        Buffer.from(JSON.stringify({ cacheKey: 'stale', fonts: [], voices: [] }), 'utf8'),
        Buffer.from(JSON.stringify({ cacheKey: 'stale', fonts: 'not-an-array', voices: null }), 'utf8')
    ];

    let lastRegeneratedFonts = null;
    for (let i = 0; i < corruptCatalogPayloads.length; i++) {
        fs.writeFileSync(corruptCatalogPath, corruptCatalogPayloads[i], { mode: 0o600 });
        fs.chmodSync(corruptCatalogPath, 0o600);
        evictProfileFromBundleCache(corruptProfId);

        const bundle = await hooks.buildCamoufoxLaunchBundle({
            profile: corruptProfile,
            preset: corruptPreset,
            proxy: null,
            relay: null,
            executablePath: installedExe,
            browserMajor: null,
            browserKind: 'camoufox',
            geoLocale: corruptGeo,
            headless: true
        });
        assert.ok(camouUtils.camouConfigBlob(bundle), `Corrupt catalog #${i} must still build valid bundle`);

        const diskCatalog = JSON.parse(fs.readFileSync(corruptCatalogPath, 'utf8'));
        const keyParts = JSON.parse(diskCatalog.cacheKey);
        assert.equal(keyParts[1], process.platform);
        assert.ok(Array.isArray(diskCatalog.fonts) && diskCatalog.fonts.length > 0);
        assert.ok(Array.isArray(diskCatalog.voices) && diskCatalog.voices.length > 0);
        lastRegeneratedFonts = diskCatalog.fonts;
    }

    // 3. Same-platform restart cache hit preserves fonts deterministically
    evictProfileFromBundleCache(corruptProfId);
    const reusedBundle = await hooks.buildCamoufoxLaunchBundle({
        profile: corruptProfile,
        preset: corruptPreset,
        proxy: null,
        relay: null,
        executablePath: installedExe,
        browserMajor: null,
        browserKind: 'camoufox',
        geoLocale: corruptGeo,
        headless: true
    });
    const reusedCfg = parsePyJson(camouUtils.camouConfigBlob(reusedBundle));
    assert.deepEqual(reusedCfg.fonts, lastRegeneratedFonts);
});

// ---------------------------------------------------------------------------
// Chaos Suite 2C: Cross-Device Portability (darwin/arm64 <-> tp5 linux/x64)
// ---------------------------------------------------------------------------
test(`Chaos Suite 2C (seed=${CHAOS_SEED}): Cross-device profile portability (darwin/arm64 -> tp5 linux/x64 headless & cloud -> reseed -> darwin/arm64)`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x2c9d4304);

    // Verify host-affinity pool behavior on headed Mac M3 Pro vs tp5 Linux headless/cloud
    const macM3AffinityPool = selectHostAffinityPresetPool(USABLE_DEVICE_PRESET_CATALOG, {
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostArch: 'arm64',
        hostCpuModel: 'Apple M3 Pro',
        cloudMode: false,
        headless: false
    });
    assert.ok(macM3AffinityPool.length > 0, 'Headed Mac M3 Pro affinity pool must be non-empty');
    for (const p of macM3AffinityPool) {
        assert.equal(p.os, 'macos');
        assert.equal(p.architecture, 'arm', `Headed darwin/arm64 affinity must prefer Apple Silicon, got ${p.presetId}`);
        assert.match(String(p.cpuModel || ''), /Apple M[3-9]/i);
    }

    const tp5HeadlessPool = selectHostAffinityPresetPool(USABLE_DEVICE_PRESET_CATALOG, {
        targetOs: null,
        hostPlatform: 'linux',
        hostArch: 'x64',
        hostCpuModel: 'AMD EPYC 9654 96-Core Processor',
        cloudMode: false,
        headless: true
    });
    const tp5CloudPool = selectHostAffinityPresetPool(USABLE_DEVICE_PRESET_CATALOG, {
        targetOs: null,
        hostPlatform: 'linux',
        hostArch: 'x64',
        hostCpuModel: 'AMD EPYC 9654 96-Core Processor',
        cloudMode: true,
        headless: false
    });
    for (const pool of [tp5HeadlessPool, tp5CloudPool]) {
        const osSet = new Set(pool.map((p) => p.os));
        assert.equal(osSet.has('windows'), true);
        assert.equal(osSet.has('macos'), true);
        assert.equal(osSet.has('linux'), true);
        assert.ok(pool.some((p) => p.os === 'macos' && p.architecture === 'arm'));
        assert.ok(pool.some((p) => p.os === 'macos' && p.architecture === 'x86'));
    }

    const locales = [
        { locale: ['en-US', 'en'], timezoneId: 'America/New_York' },
        { locale: ['ja-JP', 'ja', 'en-US', 'en'], timezoneId: 'Asia/Tokyo' },
        { locale: ['de-DE', 'de', 'en-US', 'en'], timezoneId: 'Europe/Berlin' },
        { locale: ['en-GB', 'en'], timezoneId: 'Europe/London' },
        { locale: ['fr-FR', 'fr', 'en-US', 'en'], timezoneId: 'Europe/Paris' }
    ];

    const findCatalogPreset = (presetId) =>
        USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === presetId);

    const intelMacPresets = USABLE_DEVICE_PRESET_CATALOG.filter(
        (p) => p.os === 'macos' && p.architecture === 'x86'
    );
    const winPresets = USABLE_DEVICE_PRESET_CATALOG.filter((p) => p.os === 'windows');
    const linPresets = USABLE_DEVICE_PRESET_CATALOG.filter((p) => p.os === 'linux');

    // Run 15 full 4-hop migration trials: darwin/arm64 -> tp5 linux/x64 -> reseed on tp5 -> darwin/arm64
    for (let trial = 0; trial < 15; trial++) {
        const geo = rng.pick(locales);
        // Trial 0..5 start with native Apple Silicon Mac; trial 6..14 mix Windows, Linux, Intel Mac
        const initialPreset =
            trial < 6
                ? rng.pick(macM3AffinityPool)
                : trial < 9
                  ? rng.pick(winPresets)
                  : trial < 12
                    ? rng.pick(linPresets)
                    : rng.pick(intelMacPresets);

        let serializedProfile = JSON.stringify({
            id: `migrate-trial-${trial}`,
            persona_id: initialPreset.presetId,
            os: initialPreset.os,
            fp_seed: rng.int(1000, 9999999),
            locale: geo.locale,
            timezoneId: geo.timezoneId
        });

        // --- HOP 1: Created on headed darwin/arm64 (Mac M3 Pro) ---
        const hop1Profile = JSON.parse(serializedProfile);
        const hop1Preset = findCatalogPreset(hop1Profile.persona_id);
        const hop1Spec = buildCoherentLaunchSpec({
            preset: hop1Preset,
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M3 Pro',
            headless: false,
            cloudMode: false,
            maxDisplayWidth: 1728,
            maxDisplayHeight: 1117,
            locale: hop1Profile.locale,
            timezoneId: hop1Profile.timezoneId
        });
        assertSpecCoherent(hop1Spec, `trial=${trial} hop1(darwin/arm64)`);
        if (hop1Preset.os === 'macos' && hop1Preset.architecture === 'arm') {
            assert.equal(hop1Spec.canvas_noise, false, `trial=${trial} hop1: native Apple Silicon Mac must default canvas_noise=false`);
            assert.notEqual(hop1Spec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
        } else if (hop1Preset.os !== 'macos') {
            assert.equal(hop1Spec.canvas_noise, true, `trial=${trial} hop1: cross-OS on Mac must default canvas_noise=true`);
            assert.equal(hop1Spec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
        } else {
            // Intel Mac preset on Apple Silicon host -> heterogeneous GPU -> canvas_noise=true
            assert.equal(hop1Spec.canvas_noise, true);
        }

        // --- HOP 2: Serialized & migrated to tp5 linux/x64 (headless AND cloudMode) ---
        serializedProfile = JSON.stringify(hop1Profile);
        const hop2Profile = JSON.parse(serializedProfile);
        const hop2Preset = findCatalogPreset(hop2Profile.persona_id);

        const hop2Headless = buildCoherentLaunchSpec({
            preset: hop2Preset,
            hostPlatform: 'linux',
            hostCpuModel: 'AMD EPYC 9654 96-Core Processor',
            headless: true,
            cloudMode: false,
            locale: hop2Profile.locale,
            timezoneId: hop2Profile.timezoneId
        });
        assertSpecCoherent(hop2Headless, `trial=${trial} hop2(tp5-headless)`);
        assert.equal(hop2Headless.canvas_noise, true);
        assert.equal(hop2Headless.firefox_user_prefs['gfx.blacklist.webgpu'], 4);

        const hop2Cloud = buildCoherentLaunchSpec({
            preset: hop2Preset,
            hostPlatform: 'linux',
            hostCpuModel: 'AMD EPYC 9654 96-Core Processor',
            headless: false,
            cloudMode: true,
            maxDisplayWidth: 1440,
            maxDisplayHeight: 900,
            locale: hop2Profile.locale,
            timezoneId: hop2Profile.timezoneId
        });
        assertSpecCoherent(hop2Cloud, `trial=${trial} hop2(tp5-cloud)`);
        assert.equal(hop2Cloud.canvas_noise, true);
        assert.equal(hop2Cloud.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
        assert.equal(hop2Cloud.config['window.devicePixelRatio'], 1);
        assert.equal(hop2Cloud.firefox_user_prefs['layout.css.devPixelsPerPx'], '1.0');
        assert.ok(hop2Cloud.config['screen.width'] <= 1440);
        assert.ok(hop2Cloud.config['screen.height'] <= 900);

        // --- HOP 3: Reseeded on tp5 linux/x64 (new fp_seed + preset rotation from full tp5 pool) ---
        const reseededPreset =
            trial % 3 === 0 ? rng.pick(macM3AffinityPool) : rng.pick(tp5HeadlessPool);
        const nextGeo = rng.pick(locales);
        const hop3Profile = JSON.parse(
            JSON.stringify({
                ...hop2Profile,
                fp_seed: hop2Profile.fp_seed + rng.int(1, 100000),
                persona_id: reseededPreset.presetId,
                os: reseededPreset.os,
                locale: nextGeo.locale,
                timezoneId: nextGeo.timezoneId
            })
        );
        const hop3Preset = findCatalogPreset(hop3Profile.persona_id);

        const hop3Headless = buildCoherentLaunchSpec({
            preset: hop3Preset,
            hostPlatform: 'linux',
            hostCpuModel: 'AMD EPYC 9654 96-Core Processor',
            headless: true,
            cloudMode: false,
            locale: hop3Profile.locale,
            timezoneId: hop3Profile.timezoneId
        });
        assertSpecCoherent(hop3Headless, `trial=${trial} hop3(tp5-reseed-headless)`);
        assert.equal(hop3Headless.canvas_noise, true);
        assert.equal(hop3Headless.firefox_user_prefs['gfx.blacklist.webgpu'], 4);

        // --- HOP 4: Migrated back to headed darwin/arm64 (Mac M3 Pro) ---
        const hop4Profile = JSON.parse(JSON.stringify(hop3Profile));
        const hop4Preset = findCatalogPreset(hop4Profile.persona_id);
        const hop4Spec = buildCoherentLaunchSpec({
            preset: hop4Preset,
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M3 Pro',
            headless: false,
            cloudMode: false,
            maxDisplayWidth: 1728,
            maxDisplayHeight: 1117,
            locale: hop4Profile.locale,
            timezoneId: hop4Profile.timezoneId
        });
        assertSpecCoherent(hop4Spec, `trial=${trial} hop4(return-darwin/arm64)`);
        assert.ok(hop4Spec.config['window.outerWidth'] <= 1728);
        assert.ok(hop4Spec.config['window.outerHeight'] <= 1117);

        if (hop4Preset.os === 'macos' && hop4Preset.architecture === 'arm') {
            assert.equal(hop4Spec.canvas_noise, false, `trial=${trial} hop4: returning Apple Silicon Mac must restore canvas_noise=false`);
            assert.notEqual(hop4Spec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
        } else if (hop4Preset.os !== 'macos') {
            assert.equal(hop4Spec.canvas_noise, true);
            assert.equal(hop4Spec.firefox_user_prefs['gfx.blacklist.webgpu'], 4);
        } else {
            assert.equal(hop4Spec.canvas_noise, true);
        }
    }
});

// ---------------------------------------------------------------------------
// Chaos Suite 3A: Shared-Browser (client.js) 18-Cycle Multi-OS Concurrency & Fault Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 3A (seed=${CHAOS_SEED}): Shared-browser 18-cycle multi-OS concurrency, OS isolation, launcher fault recovery & zero geo leak`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3a6e5405);
    const sharedProfilesDir = path.join(tmpRoot, 'shared-browser-chaos');
    fs.mkdirSync(sharedProfilesDir, { recursive: true, mode: 0o700 });

    const presetsByOs = {
        windows: USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'win-dell-xps16-9640-rtx4070-32g'),
        macos: USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'mac-mbp14-m3-pro-12c-18g'),
        linux: USABLE_DEVICE_PRESET_CATALOG.find((p) => p.presetId === 'lin-system76-lemur-pro-i7-32g')
    };
    assert.ok(presetsByOs.windows && presetsByOs.macos && presetsByOs.linux, 'All 3 OS presets must resolve');
    const donorsByOs = {
        windows: resolveCanonicalWebglDonor(presetsByOs.windows, 'windows'),
        macos: resolveCanonicalWebglDonor(presetsByOs.macos, 'macos'),
        linux: resolveCanonicalWebglDonor(presetsByOs.linux, 'linux')
    };
    const localeFixtures = [
        { country: 'US', locale: ['en-US', 'en'], timezoneId: 'America/New_York' },
        { country: 'JP', locale: ['ja-JP', 'ja', 'en-US', 'en'], timezoneId: 'Asia/Tokyo' },
        { country: 'DE', locale: ['de-DE', 'de', 'en-US', 'en'], timezoneId: 'Europe/Berlin' },
        { country: 'GB', locale: ['en-GB', 'en'], timezoneId: 'Europe/London' },
        { country: 'FR', locale: ['fr-FR', 'fr', 'en-US', 'en'], timezoneId: 'Europe/Paris' },
        { country: 'SG', locale: ['en-SG', 'en-GB', 'en'], timezoneId: 'Asia/Singapore' }
    ];

    // Inject mock launcher with simulated initial launch crash on 'macos'
    const mockEngine = createChaosMockCamoufoxEngine(rng, {
        failLaunchOnceForOs: ['macos']
    });
    client.setCamoufoxModule(mockEngine);

    const activeSessions = new Map();
    const browserIdsByOs = {
        windows: new Set(),
        macos: new Set(),
        linux: new Set()
    };

    try {
        await client.closeSharedBrowser();

        const makeSharedOpts = (targetOs, idx) => {
            const loc = localeFixtures[idx % localeFixtures.length];
            const donor = donorsByOs[targetOs];
            return {
                os: targetOs,
                profilesDir: sharedProfilesDir,
                useSharedBrowser: true,
                headless: true,
                cloudMode: false,
                humanize: true,
                geoip: false,
                canvas_noise: true,
                webgl_config: donor.webgl_config,
                cpu: donor.cpu,
                country: loc.country,
                locale: loc.locale,
                timezoneId: loc.timezoneId,
                proxy: `http://198.51.100.${100 + idx}:8080`
            };
        };

        // --- WAVE 1: 9 concurrent starts (3 per OS) while 'macos' launcher crashes mid-storm ---
        const wave1Jobs = [];
        for (const targetOs of ['windows', 'macos', 'linux']) {
            for (let i = 0; i < 3; i++) {
                const profileId = `shared-chaos-${targetOs}-${i}`;
                wave1Jobs.push({
                    profileId,
                    targetOs,
                    opts: makeSharedOpts(targetOs, i)
                });
            }
        }
        const wave1Settled = await Promise.allSettled(
            rng.shuffle(wave1Jobs).map(async (job) => {
                const session = await client.startProfile(job.profileId, job.opts);
                return { job, session };
            })
        );

        let macWave1Failures = 0;
        for (const outcome of wave1Settled) {
            if (outcome.status === 'fulfilled') {
                const { job, session } = outcome.value;
                assert.notEqual(job.targetOs, 'macos', 'Wave 1 macos launch must fail under injected crash');
                activeSessions.set(job.profileId, { targetOs: job.targetOs, session });
                browserIdsByOs[job.targetOs].add(session.context._rawBrowserId);
            } else {
                assert.match(
                    String(outcome.reason?.message || outcome.reason),
                    /Simulated Camoufox launcher crash for os=macos/
                );
                macWave1Failures += 1;
            }
        }
        assert.equal(macWave1Failures, 3, 'All 3 concurrent wave-1 macos starts must reject cleanly');
        assert.equal(browserIdsByOs.windows.size, 1, 'All 3 wave-1 windows profiles must share 1 browser');
        assert.equal(browserIdsByOs.linux.size, 1, 'All 3 wave-1 linux profiles must share 1 browser');
        const [winBrowserId] = [...browserIdsByOs.windows];
        const [linBrowserId] = [...browserIdsByOs.linux];
        assert.notEqual(winBrowserId, linBrowserId, 'windows and linux MUST NEVER share a browser process');

        // Verify per-context cookie isolation on active shared contexts
        const win0 = activeSessions.get('shared-chaos-windows-0').session;
        const win1 = activeSessions.get('shared-chaos-windows-1').session;
        const lin0 = activeSessions.get('shared-chaos-linux-0').session;
        await Promise.all([
            win0.context.addCookies([{ name: 'sid', value: 'win-0-secret', domain: '.example.com', path: '/' }]),
            win1.context.addCookies([{ name: 'sid', value: 'win-1-secret', domain: '.example.com', path: '/' }]),
            lin0.context.addCookies([{ name: 'sid', value: 'lin-0-secret', domain: '.example.com', path: '/' }])
        ]);
        assert.equal((await win0.context.cookies())[0].value, 'win-0-secret');
        assert.equal((await win1.context.cookies())[0].value, 'win-1-secret');
        assert.equal((await lin0.context.cookies())[0].value, 'lin-0-secret');

        // --- WAVE 2: Interleaved storm (recover 3 macos + start 9 new profiles [3 per OS]
        //             + stop 2 wave-1 profiles per OS + inject 1 transient newContext fault on linux) ---
        mockEngine.failContextOnceForOs.set('linux', 1);

        const wave2Actions = [];
        // Recover the exact 3 macos profiles that failed in wave 1 (proves zero cache/lease poisoning)
        for (let i = 0; i < 3; i++) {
            const profileId = `shared-chaos-macos-${i}`;
            wave2Actions.push(async () => {
                const session = await client.startProfile(profileId, makeSharedOpts('macos', i));
                activeSessions.set(profileId, { targetOs: 'macos', session });
                browserIdsByOs.macos.add(session.context._rawBrowserId);
            });
        }
        // Start 3 MORE profiles per OS (indices 3..5 => 18 total profile cycles across windows/macos/linux)
        for (const targetOs of ['windows', 'macos', 'linux']) {
            for (let i = 3; i < 6; i++) {
                const profileId = `shared-chaos-${targetOs}-${i}`;
                wave2Actions.push(async () => {
                    try {
                        const session = await client.startProfile(profileId, makeSharedOpts(targetOs, i));
                        activeSessions.set(profileId, { targetOs, session });
                        browserIdsByOs[targetOs].add(session.context._rawBrowserId);
                    } catch (err) {
                        // One linux context gets our simulated transient newContext fault; retry immediately
                        assert.equal(targetOs, 'linux');
                        assert.match(String(err?.message || err), /Simulated transient newContext failure on linux/);
                        const retrySession = await client.startProfile(profileId, makeSharedOpts(targetOs, i));
                        activeSessions.set(profileId, { targetOs, session: retrySession });
                        browserIdsByOs[targetOs].add(retrySession.context._rawBrowserId);
                    }
                });
            }
        }
        // Concurrently stop 4 wave-1 profiles (2 windows, 2 linux) mid-storm while sibling contexts run
        for (const stopId of [
            'shared-chaos-windows-0',
            'shared-chaos-windows-1',
            'shared-chaos-linux-0',
            'shared-chaos-linux-1'
        ]) {
            wave2Actions.push(async () => {
                const stopped = await client.stopProfile(stopId, { profilesDir: sharedProfilesDir });
                assert.equal(stopped, true, `Mid-storm stopProfile(${stopId}) must succeed`);
                activeSessions.delete(stopId);
            });
        }

        await Promise.all(rng.shuffle(wave2Actions).map((fn) => fn()));

        // Strict OS partitioning & same-OS process sharing invariants across all 18 cycles
        assert.equal(browserIdsByOs.windows.size, 1, 'All 6 windows profiles must share exactly 1 browser');
        assert.equal(browserIdsByOs.macos.size, 1, 'All 6 macos profiles (post-recovery) must share exactly 1 browser');
        assert.equal(browserIdsByOs.linux.size, 1, 'All 6 linux profiles (including post-context-fault) must share exactly 1 browser');

        const allUniqueBrowsers = new Set([
            ...browserIdsByOs.windows,
            ...browserIdsByOs.macos,
            ...browserIdsByOs.linux
        ]);
        assert.equal(
            allUniqueBrowsers.size,
            3,
            'windows, macos, and linux MUST strictly partition into 3 disjoint shared browser processes'
        );
        // 3 healthy browsers created (plus 1 failed launch attempt on macos in launchCalls -> 4 total launchCalls)
        assert.equal(mockEngine.launchedBrowsers.length, 3);
        assert.equal(mockEngine.launchCalls.length, 4);

        // Verify forwarded options & zero geolocation leakage on EVERY launchCall and contextCall
        for (const opts of mockEngine.launchCalls) {
            assert.equal(opts.canvas_noise, true, `Shared launch (${opts.os}) must forward canvas_noise=true`);
            assert.ok(
                Array.isArray(opts.webgl_config) && opts.webgl_config.length === 2,
                `Shared launch (${opts.os}) must forward webgl_config`
            );
            assert.ok(
                opts.cpu && typeof opts.cpu.arch === 'string' && typeof opts.cpu.manufacturer === 'string',
                `Shared launch (${opts.os}) must forward cpu identity`
            );
            assert.equal(Object.hasOwn(opts.config || {}, 'geolocation:latitude'), false);
            assert.equal(Object.hasOwn(opts.config || {}, 'geolocation:longitude'), false);
            assert.notEqual(opts.firefox_user_prefs?.['permissions.default.geo'], 1);
            assert.equal(opts.firefox_user_prefs?.['gfx.blacklist.webgpu'], 4);
        }

        assert.ok(mockEngine.contextCalls.length >= 18, `Expected >= 18 context creations, got ${mockEngine.contextCalls.length}`);
        for (const { browserOs, ctxOpts } of mockEngine.contextCalls) {
            assert.equal(ctxOpts.os, browserOs, 'Context OS must match its shared browser OS');
            assert.equal(
                Object.hasOwn(ctxOpts, 'geolocation'),
                false,
                'geoip=false without explicit grant must NEVER leak geolocation into newContext()'
            );
            assert.ok(typeof ctxOpts.locale === 'string' && ctxOpts.locale.length >= 2);
            assert.ok(typeof ctxOpts.timezoneId === 'string' && ctxOpts.timezoneId.includes('/'));
        }

        // Concurrently stop all remaining active profiles and close shared browsers
        const remainingIds = [...activeSessions.keys()];
        const stopResults = await Promise.all(
            remainingIds.map((id) => client.stopProfile(id, { profilesDir: sharedProfilesDir }))
        );
        assert.equal(stopResults.every((r) => r === true), true);
        await client.closeSharedBrowser();

        assert.deepEqual(client.getActiveProfileIds(), []);
        assert.equal(
            mockEngine.launchedBrowsers.every((b) => b.isConnected() === false),
            true,
            'All shared mock browsers must be disconnected after closeSharedBrowser()'
        );
    } finally {
        await client.stopAllActiveProfiles('suite-3a-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
    }
});

// ---------------------------------------------------------------------------
// Chaos Suite 3B: Dedicated-Browser Multi-OS Forwarding (locale array, timezone,
// webgl_config, cpu, canvas_noise) & Strict Geolocation Non-Leakage Chaos
// ---------------------------------------------------------------------------
test(`Chaos Suite 3B (seed=${CHAOS_SEED}): Dedicated-browser multi-OS option forwarding (locale array, timezone, webgl_config, cpu, canvas_noise) & zero geo leak`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x3b7f6506);
    const dedicatedProfilesDir = path.join(tmpRoot, 'dedicated-browser-chaos');
    fs.mkdirSync(dedicatedProfilesDir, { recursive: true, mode: 0o700 });

    const mockEngine = createChaosMockCamoufoxEngine(rng);
    client.setCamoufoxModule(mockEngine);

    const cases = [
        {
            os: 'windows',
            presetId: 'win-desktop-i9-14900k-rtx4090-64g',
            country: 'US',
            locale: ['en-US', 'en'],
            timezoneId: 'America/New_York'
        },
        {
            os: 'windows',
            presetId: 'win-dell-xps16-9640-rtx4070-32g',
            country: 'DE',
            locale: ['de-DE', 'de', 'en-US', 'en'],
            timezoneId: 'Europe/Berlin'
        },
        {
            os: 'macos',
            presetId: 'mac-mbp14-m3-pro-12c-18g',
            country: 'JP',
            locale: ['ja-JP', 'ja', 'en-US', 'en'],
            timezoneId: 'Asia/Tokyo'
        },
        {
            os: 'macos',
            presetId: 'mac-mbp16-m4-max-16c-128g',
            country: 'GB',
            locale: ['en-GB', 'en'],
            timezoneId: 'Europe/London'
        },
        {
            os: 'linux',
            presetId: 'lin-system76-lemur-pro-i7-32g',
            country: 'FR',
            locale: ['fr-FR', 'fr', 'en-US', 'en'],
            timezoneId: 'Europe/Paris'
        },
        {
            os: 'linux',
            presetId: 'lin-thinkpad-t14-gen4-amd-32g',
            country: 'SG',
            locale: ['en-SG', 'en-GB', 'en'],
            timezoneId: 'Asia/Singapore'
        }
    ];

    try {
        // Launch all 6 multi-OS dedicated profiles concurrently with geoip=false
        const started = await Promise.all(
            rng.shuffle(cases).map(async (tc, idx) => {
                const profileId = `ded-chaos-${tc.os}-${idx}`;
                await client.createProfile(profileId, null, {
                    profileId,
                    os: tc.os,
                    presetId: tc.presetId,
                    profilesDir: dedicatedProfilesDir,
                    useSharedBrowser: false,
                    geoip: false,
                    country: tc.country,
                    locale: tc.locale,
                    timezoneId: tc.timezoneId
                });
                const session = await client.startProfile(profileId, {
                    profilesDir: dedicatedProfilesDir,
                    useSharedBrowser: false,
                    headless: true,
                    geoip: false
                });
                return { tc, profileId, session };
            })
        );

        assert.equal(mockEngine.launchCalls.length, cases.length);
        assert.equal(mockEngine.contextCalls.length, cases.length);

        for (const launchOpts of mockEngine.launchCalls) {
            assert.equal(launchOpts.canvas_noise, true, `Dedicated headless launch (${launchOpts.os}) must forward canvas_noise=true`);
            assert.ok(
                Array.isArray(launchOpts.webgl_config) && launchOpts.webgl_config.length === 2,
                `Dedicated launch (${launchOpts.os}) must forward [vendor, renderer] webgl_config`
            );
            assert.ok(
                launchOpts.cpu &&
                    typeof launchOpts.cpu.arch === 'string' &&
                    typeof launchOpts.cpu.manufacturer === 'string',
                `Dedicated launch (${launchOpts.os}) must forward cpu identity`
            );
            assert.ok(
                Array.isArray(launchOpts.locale) && launchOpts.locale.length >= 2,
                `Dedicated launch (${launchOpts.os}) must forward locale array, got ${JSON.stringify(launchOpts.locale)}`
            );
            assert.ok(
                typeof launchOpts.config?.timezone === 'string' &&
                    launchOpts.config.timezone.includes('/'),
                `Dedicated launch (${launchOpts.os}) must forward timezone in config`
            );
            assert.equal(
                Object.hasOwn(launchOpts.config || {}, 'geolocation:latitude'),
                false,
                'geoip=false without explicit geolocation grant must NOT inject geolocation:latitude'
            );
            assert.equal(
                Object.hasOwn(launchOpts.config || {}, 'geolocation:longitude'),
                false,
                'geoip=false without explicit geolocation grant must NOT inject geolocation:longitude'
            );
            assert.notEqual(
                launchOpts.firefox_user_prefs?.['permissions.default.geo'],
                1,
                'geoip=false without explicit grant must NEVER set permissions.default.geo = 1'
            );
            assert.equal(launchOpts.firefox_user_prefs?.['gfx.blacklist.webgpu'], 4);
        }

        for (const { ctxOpts } of mockEngine.contextCalls) {
            assert.equal(Object.hasOwn(ctxOpts, 'geolocation'), false);
            assert.ok(typeof ctxOpts.timezoneId === 'string' && ctxOpts.timezoneId.includes('/'));
        }

        // Stop all 6 concurrently
        await Promise.all(
            started.map(({ profileId }) =>
                client.stopProfile(profileId, { profilesDir: dedicatedProfilesDir })
            )
        );
        assert.deepEqual(client.getActiveProfileIds(), []);
    } finally {
        await client.stopAllActiveProfiles('suite-3b-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
    }
});
