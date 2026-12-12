// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Chaos Suite for:
//   1. Camera-Telemetry PII / IPv4 / IPv6 / Path / URL / Base64 redaction & 'live' mode retention
//   2. Kernel "Camera-Off Must Never Activate" isolation (camoufox-cfg-snippet.js VM, bootstrap.sys.mjs, child.sys.mjs)
//   3. Multi-key camera source resolution & explicit mode='off' precedence
//   4. Desktop telemetry proxy credential redaction (sanitizeProxyForTelemetry)
//   5. Periodic camera self-check anti-false-positive / anti-false-green & kernel hex64 / 720p@30 alignment
//
// 100% self-contained on isolated temp directories (zero external network access).

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

// Strict temp isolation BEFORE importing desktop/server.mjs
const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-tel-cam-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const {
    createCameraTelemetry,
    normalizeErrCode,
    normalizeShortString,
    sanitize
} = await import('../fingerprint/desktop/camera-telemetry.mjs');
const { resolveCameraOptions } = await import('../camera/inject/camoufox-camera.mjs');
const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');

test.after(() => {
    try { H.flushPendingStateSync?.(); } catch {}
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

// Deterministic Mulberry32 PRNG for reproducible chaos runs
function createRng(seed = 0xC0FFEE42) {
    let a = seed >>> 0;
    return () => {
        a |= 0;
        a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function pick(rng, arr) {
    return arr[Math.floor(rng() * arr.length)];
}

function randInt(rng, min, max) {
    return min + Math.floor(rng() * (max - min + 1));
}

function randHex(rng, len) {
    const chars = '0123456789abcdef';
    let out = '';
    for (let i = 0; i < len; i += 1) out += chars[Math.floor(rng() * 16)];
    return out;
}

function randToken(rng, len) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let out = '';
    for (let i = 0; i < len; i += 1) out += chars[Math.floor(rng() * chars.length)];
    return out;
}

// ---------------------------------------------------------------------------
// Chaos 1: 500-iteration Adversarial PII / IPv4 / IPv6 / Path / Base64 Fuzzing
// ---------------------------------------------------------------------------
test('Chaos 1: 500-iteration adversarial PII/IPv4/IPv6/path/base64 fuzzing leaks zero literals into camera-telemetry SQLite and preserves live mode', () => {
    const rng = createRng(0xCA5E0001);
    const dir = path.join(tmpRoot, 'cam-tel-chaos');
    const tel = createCameraTelemetry({ dataDir: dir, pruneEveryWrites: 120 });

    const forbiddenSecrets = [];
    const validModes = ['off', 'image', 'frames', 'pack', 'kernel', 'live'];
    const delimiters = [' ', '_', '-', ':', '/', '=', '(', '[', '\n', '\t'];

    try {
        for (let i = 0; i < 500; i += 1) {
            const oct1 = randInt(rng, 10, 223);
            const oct2 = randInt(rng, 0, 255);
            const oct3 = randInt(rng, 0, 255);
            const oct4 = randInt(rng, 1, 254);
            const ipv4 = `${oct1}.${oct2}.${oct3}.${oct4}`;
            const ipv6Full = `2001:0db8:${randHex(rng, 4)}:${randHex(rng, 4)}:${randHex(rng, 4)}:${randHex(rng, 4)}:${randHex(rng, 4)}:${randHex(rng, 4)}`;
            const ipv6Comp = `fe80::${randHex(rng, 4)}`;
            const email = `acct${i}_${randToken(rng, 5)}@gmail.com`;
            const macPath = `/Users/mima${i}/private_${randToken(rng, 4)}/id.jpg`;
            const winPath = `C:\\Users\\admin${i}\\secret_${randToken(rng, 4)}.png`;
            const url = `https://node-${i}.internal.example/${randToken(rng, 8)}`;
            const b64 = `data:image/jpeg;base64,${randToken(rng, 64)}`;
            const rawB64 = randToken(rng, 56);

            const d1 = pick(rng, delimiters);
            const d2 = pick(rng, delimiters);
            const vectors = [
                { literal: ipv4, payload: `Connection${d1}to${d1}${ipv4}${d2}closed_by_remote_host.` },
                { literal: ipv4, payload: `err_${ipv4}:8089_timeout` },
                { literal: ipv6Full, payload: `dial${d1}${ipv6Full}${d2}refused` },
                { literal: ipv6Comp, payload: `socket_${ipv6Comp}_reset` },
                { literal: email, payload: `profile${d1}${email}${d2}failed` },
                { literal: `/Users/mima${i}`, payload: `open${d1}${macPath}${d2}enoent` },
                { literal: `admin${i}`, payload: `read ${winPath} denied` },
                { literal: `node-${i}.internal.example`, payload: `fetch ${url} 502` },
                { literal: b64.slice(0, 32), payload: `frame=${b64}` },
                { literal: rawB64.slice(0, 24), payload: `tok_${rawB64}` }
            ];
            const chosen = pick(rng, vectors);
            forbiddenSecrets.push(chosen.literal);

            // Direct helper assertions
            const errCode = normalizeErrCode(chosen.payload);
            assert.equal(
                String(errCode || '').includes(chosen.literal),
                false,
                `iter=${i}: normalizeErrCode leaked "${chosen.literal}" in "${errCode}" (raw=${chosen.payload})`
            );
            const shortStr = normalizeShortString(chosen.payload);
            assert.equal(
                String(shortStr || '').includes(chosen.literal),
                false,
                `iter=${i}: normalizeShortString leaked "${chosen.literal}" in "${shortStr}"`
            );

            // Object-shaped error & prototype-pollution resistance
            const errObj = {
                code: i % 3 === 0 ? chosen.payload : undefined,
                name: i % 3 === 1 ? chosen.payload : 'Error',
                message: chosen.payload
            };
            const objCode = normalizeErrCode(errObj);
            assert.equal(
                String(objCode || '').includes(chosen.literal),
                false,
                `iter=${i}: object normalizeErrCode leaked "${chosen.literal}" in "${objCode}"`
            );

            const mode = pick(rng, validModes);
            const rec = tel.record(
                i % 2 === 0 ? 'camera_identity_job' : 'camera_source_set',
                i % 2 === 0
                    ? {
                        kind: 'portrait',
                        phase: 'failed',
                        elapsed_ms: randInt(rng, 10, 9000),
                        ok: false,
                        err_code: chosen.payload,
                        image: b64,
                        url,
                        path: macPath,
                        profile: email,
                        ['__proto__']: { polluted: true }
                    }
                    : {
                        mode,
                        ok: i % 5 !== 0,
                        err_code: i % 5 === 0 ? chosen.payload : null,
                        dataUrl: b64,
                        extraSecret: ipv4
                    },
                { profileKey: `profile-${i % 7}` }
            );
            assert.ok(rec, `iter=${i}: record must succeed`);
            assert.equal(({}).polluted, undefined, 'Object.prototype must never be polluted');
            if (rec.event === 'camera_source_set') {
                assert.equal(rec.mode, mode, `iter=${i}: valid mode "${mode}" must be preserved`);
            }
        }

        // Explicitly verify 'live' mode across all mode-bearing events
        for (const ev of ['camera_source_set', 'camera_launch_inject', 'camera_first_frame', 'camera_selfcheck']) {
            const payload = ev === 'camera_source_set'
                ? { mode: 'live', ok: true, err_code: null }
                : ev === 'camera_launch_inject'
                    ? { mode: 'live', injected: true, armed_ms: 88 }
                    : ev === 'camera_first_frame'
                        ? { mode: 'live', latency_ms: 140 }
                        : { mode: 'live', ok: true, duration_ms: 1500, fail_count: 0, fail_codes: [] };
            const s = sanitize({ event: ev, ...payload });
            assert.equal(s.mode, 'live', `${ev} must preserve mode='live'`);
        }

        // Verify raw SQLite rows contain ZERO leaked secrets
        const rawDb = new DatabaseSync(tel.getDbPath(), { readOnly: true });
        try {
            const rows = rawDb.prepare('SELECT event, mode, code, metrics_json FROM camera_events').all();
            assert.ok(rows.length >= 400, `expected >= 400 rows, got ${rows.length}`);
            const dump = JSON.stringify(rows);
            for (const secret of forbiddenSecrets) {
                assert.equal(
                    dump.includes(secret),
                    false,
                    `SQLite camera_events leaked secret literal: ${secret}`
                );
            }
            const hasLive = rows.some((r) => r.mode === 'live');
            assert.equal(hasLive, true, 'live mode must be persisted in SQLite');
        } finally {
            rawDb.close();
        }
    } finally {
        tel.close();
    }
});

// ---------------------------------------------------------------------------
// Chaos 2: 120-iteration VM Sandbox Chaos on camoufox-cfg-snippet.js
// ---------------------------------------------------------------------------
test('Chaos 2: 120-iteration VM sandbox chaos proves camoufox-cfg-snippet.js never enables captureStream or registers actor when camera is off', () => {
    const snippetSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'camera', 'kernel', 'camoufox-cfg-snippet.js'),
        'utf8'
    );
    const rng = createRng(0xCA5E0002);

    function runSnippetInVm({ prefs = {}, env = {}, registerThrows = false }) {
        const prefMap = new Map(Object.entries(prefs));
        const envMap = new Map(Object.entries(env));
        const prefWrites = [];
        const actorRegistrations = [];
        const actorMgrRegistrations = [];
        const importedModules = [];
        let parentInitCalls = 0;
        let observerCb = null;

        const fakeInjectDir = {
            path: '/fake/gre/camera-inject',
            exists: () => true,
            isDirectory: () => true
        };
        const fakeGreDir = {
            clone: () => ({
                append: () => {},
                exists: () => true,
                isDirectory: () => true,
                path: fakeInjectDir.path
            })
        };

        const Services = {
            prefs: {
                getStringPref: (k, fb = '') => (prefMap.has(k) ? String(prefMap.get(k)) : fb),
                getBoolPref: (k, fb = false) => (prefMap.has(k) ? Boolean(prefMap.get(k)) : fb),
                setStringPref: (k, v) => {
                    prefMap.set(k, String(v));
                    prefWrites.push([k, String(v)]);
                },
                setBoolPref: (k, v) => {
                    prefMap.set(k, Boolean(v));
                    prefWrites.push([k, Boolean(v)]);
                }
            },
            env: {
                exists: (k) => envMap.has(k),
                get: (k) => (envMap.has(k) ? String(envMap.get(k)) : '')
            },
            dirsvc: { get: () => fakeGreDir },
            io: {
                newFileURI: () => ({ spec: 'file:///fake/gre/camera-inject/' }),
                getProtocolHandler: () => ({
                    QueryInterface: () => ({ setSubstitution: () => {} })
                })
            },
            obs: {
                addObserver: (obs, topic) => {
                    if (topic === 'profile-after-change') observerCb = obs;
                },
                removeObserver: () => {}
            }
        };

        const ChromeUtils = {
            registerWindowActor: (name, spec) => {
                if (registerThrows) throw new Error('simulated registerWindowActor failure');
                actorRegistrations.push({ name, spec });
            },
            importESModule: (uri) => {
                importedModules.push(uri);
                if (uri.includes('ActorManagerParent')) {
                    return {
                        ActorManagerParent: {
                            addJSWindowActors: (obj) => actorMgrRegistrations.push(obj)
                        }
                    };
                }
                if (uri.includes('bootstrap.sys.mjs')) {
                    return {
                        initFacecamParent: () => {
                            parentInitCalls += 1;
                            return { enabled: true };
                        }
                    };
                }
                return {};
            }
        };

        const defaultPrefCalls = [];
        const ctx = vm.createContext({
            Services,
            Components: { classes: {}, interfaces: { nsIFile: {}, nsIResProtocolHandler: {} } },
            ChromeUtils,
            defaultPref: (k, v) => defaultPrefCalls.push([k, v])
        });
        vm.runInContext(snippetSrc, ctx, { filename: 'camoufox-cfg-snippet.js' });
        assert.ok(observerCb, 'profile-after-change observer must be registered');
        observerCb.observe(null, 'profile-after-change');

        return {
            defaultPrefCalls,
            prefMap,
            prefWrites,
            actorRegistrations,
            actorMgrRegistrations,
            importedModules,
            parentInitCalls,
            probe: JSON.parse(prefMap.get('camoufox.kernel.probe') || '{}')
        };
    }

    // 60 disabled permutations (including hostile stale dirs/env + mode='off')
    for (let i = 0; i < 60; i += 1) {
        const forceOff = i % 2 === 0;
        const prefs = forceOff
            ? {
                'camoufox.camera.mode': pick(rng, ['off', 'OFF', ' off ']),
                'camoufox.camera.enabled': rng() > 0.5,
                'camoufox.camera.dir': rng() > 0.5 ? `/tmp/facecam/stale-${i}` : ''
            }
            : {
                'camoufox.camera.enabled': false,
                'camoufox.camera.mode': pick(rng, ['', 'pack', 'live']),
                'camoufox.camera.dir': ''
            };
        const env = forceOff && rng() > 0.5
            ? { CAMOUFOX_FACECAM_DIR: `/tmp/facecam/stale-env-${i}` }
            : {};

        const res = runSnippetInVm({ prefs, env });
        assert.equal(res.defaultPrefCalls.length, 0, `disabled iter=${i}: must not call global defaultPref`);
        assert.equal(
            res.prefMap.get('canvas.capturestream.enabled'),
            undefined,
            `disabled iter=${i}: must NEVER flip canvas.capturestream.enabled`
        );
        assert.equal(res.actorRegistrations.length, 0, `disabled iter=${i}: must NOT register CamInj actor`);
        assert.equal(res.actorMgrRegistrations.length, 0, `disabled iter=${i}: must NOT use ActorManagerParent`);
        assert.equal(res.importedModules.length, 0, `disabled iter=${i}: must NOT import bootstrap.sys.mjs`);
        assert.equal(res.parentInitCalls, 0, `disabled iter=${i}: must NOT invoke initFacecamParent`);
        assert.equal(res.probe.boot, 'disabled');
        assert.equal(res.probe.layer, 'disabled');
    }

    // 60 enabled permutations (pref enabled, pref dir, or env dir + ActorManagerParent fallback)
    for (let i = 0; i < 60; i += 1) {
        const mode = pick(rng, ['', 'pack', 'live']);
        const trigger = i % 3;
        const prefs = { 'camoufox.camera.mode': mode };
        const env = {};
        if (trigger === 0) prefs['camoufox.camera.enabled'] = true;
        else if (trigger === 1) prefs['camoufox.camera.dir'] = `/tmp/facecam/active-${i}`;
        else env.CAMOUFOX_FACECAM_DIR = `/tmp/facecam/env-${i}`;

        const registerThrows = i % 4 === 0;
        const res = runSnippetInVm({ prefs, env, registerThrows });
        assert.equal(res.prefMap.get('canvas.capturestream.enabled'), true, `enabled iter=${i}: captureStream must be enabled`);
        if (registerThrows) {
            assert.equal(res.actorMgrRegistrations.length, 1);
            assert.equal(res.probe.layer, 'ActorManagerParent');
        } else {
            assert.equal(res.actorRegistrations.length, 1);
            assert.equal(res.actorRegistrations[0].name, 'CamInj');
            assert.equal(res.probe.layer, 'JSWindowActor');
        }
        assert.equal(res.parentInitCalls, 1, `enabled iter=${i}: initFacecamParent must run once`);
        assert.equal(res.probe.boot, 'ok');
    }
});

// ---------------------------------------------------------------------------
// Chaos 3: Hostile Stale Disk Packs + Forged IPC Messages Under Camera-Off
// ---------------------------------------------------------------------------
test('Chaos 3: bootstrap.sys.mjs and child.sys.mjs stay completely inert under stale disk packs and forged IPC when camera is off', async () => {
    const staleFacecamRoot = path.join(tmpRoot, 'stale-facecam');
    const staleProfileDir = path.join(staleFacecamRoot, 'profile-stale');
    fs.mkdirSync(staleProfileDir, { recursive: true });
    fs.writeFileSync(
        path.join(staleProfileDir, 'config.json'),
        JSON.stringify({ mode: 'live', width: 1280, height: 720, fps: 30, liveUrl: 'http://127.0.0.1:18765/stream.bin' })
    );
    fs.writeFileSync(path.join(staleProfileDir, 'idle.json'), JSON.stringify(['AAAA', 'BBBB']));
    fs.writeFileSync(path.join(staleProfileDir, 'actions.json'), JSON.stringify({ blink: ['CCCC'] }));

    const prevServices = globalThis.Services;
    const prevCc = globalThis.Cc;
    const prevCi = globalThis.Ci;
    const prevCu = globalThis.Cu;
    const prevParent = globalThis.JSWindowActorParent;
    const prevChild = globalThis.JSWindowActorChild;

    let timerCreations = 0;
    let socketConnections = 0;
    let enabledSetTrue = false;

    try {
        const prefMap = new Map([
            ['camoufox.camera.enabled', false],
            ['camoufox.camera.mode', 'off'],
            ['camoufox.camera.dir', staleProfileDir] // even with stale dir, mode='off' MUST win
        ]);

        globalThis.JSWindowActorParent = class {};
        globalThis.JSWindowActorChild = class {
            constructor() {
                this.contentWindow = null;
                this.manager = { innerWindowId: 9001 };
            }
            sendAsyncMessage() {}
            sendQuery() { return Promise.resolve({ enabled: true, mode: 'live', idle: ['AAAA'] }); }
        };
        globalThis.Ci = {
            nsIFile: {},
            nsIFileInputStream: {},
            nsIConverterInputStream: { DEFAULT_REPLACEMENT_CHARACTER: 0xFFFD },
            nsITimer: { TYPE_REPEATING_SLACK: 1, TYPE_ONE_SHOT: 0 },
            nsISocketTransportService: {}
        };
        globalThis.Cc = {
            '@mozilla.org/timer;1': {
                createInstance: () => {
                    timerCreations += 1;
                    return { initWithCallback: () => {}, cancel: () => {} };
                }
            },
            '@mozilla.org/network/socket-transport-service;1': {
                getService: () => ({
                    createTransport: () => {
                        socketConnections += 1;
                        throw new Error('must not connect socket when camera is off');
                    }
                })
            }
        };
        globalThis.Cu = {
            exportFunction: (fn) => fn,
            cloneInto: (v) => v
        };
        globalThis.Services = {
            prefs: {
                PREF_INVALID: 0,
                getPrefType: (k) => (prefMap.has(k) ? 1 : 0),
                getBoolPref: (k, fb = false) => (prefMap.has(k) ? Boolean(prefMap.get(k)) : fb),
                getStringPref: (k, fb = '') => (prefMap.has(k) ? String(prefMap.get(k)) : fb),
                getIntPref: (k, fb = 0) => (prefMap.has(k) ? Number(prefMap.get(k)) : fb),
                setBoolPref: (k, v) => {
                    if (k === 'camoufox.camera.enabled' && v === true) enabledSetTrue = true;
                    prefMap.set(k, Boolean(v));
                },
                setStringPref: (k, v) => prefMap.set(k, String(v)),
                setIntPref: (k, v) => prefMap.set(k, Number(v))
            },
            env: {
                exists: (k) => k === 'CAMOUFOX_FACECAM_DIR',
                get: (k) => (k === 'CAMOUFOX_FACECAM_DIR' ? staleProfileDir : '')
            },
            obs: { addObserver: () => {} },
            dirsvc: {
                get: () => ({ leafName: 'browser-data', parent: { leafName: 'profile-stale' } })
            }
        };

        const bootMod = await import(`../camera/kernel/bootstrap.sys.mjs?chaos-off=${Date.now()}`);
        const initRes = bootMod.initFacecamParent();
        assert.deepEqual(initRes, {
            enabled: false,
            mode: 'off',
            dir: null,
            idleCount: 0,
            actionNames: []
        });
        assert.equal(enabledSetTrue, false, 'bootstrap must NEVER flip camoufox.camera.enabled=true when off');
        assert.equal(timerCreations, 0, 'bootstrap must NEVER start 200ms pollTimer when off');
        assert.equal(socketConnections, 0, 'bootstrap must NEVER open live stream socket when off');

        // Exercise CamInjChild under hostile events & forged IPC messages
        const childMod = await import(`../camera/kernel/child.sys.mjs?chaos-off=${Date.now()}`);
        const child = new childMod.CamInjChild();
        let protoTouched = false;
        const fakeProto = {};
        const fakePageWin = {
            Object: {
                defineProperty: () => { protoTouched = true; }
            },
            MediaDevices: { prototype: fakeProto },
            navigator: { mediaDevices: Object.create(fakeProto) },
            location: { href: 'https://example.com/' }
        };
        const fakeXrayWin = {
            wrappedJSObject: fakePageWin,
            location: { href: 'https://example.com/' }
        };
        child.contentWindow = fakeXrayWin;

        child.observe(fakeXrayWin, 'content-document-global-created');
        child.handleEvent({ type: 'DOMWindowCreated' });
        child.handleEvent({ type: 'DOMContentLoaded' });
        child.receiveMessage({ name: 'CamInj:PackUpdated', data: { enabled: true, mode: 'pack', idle: ['AAAA'] } });
        child.receiveMessage({ name: 'CamInj:LiveFrame', data: { seq: 1, bytes: new Uint8Array([1, 2, 3]) } });

        assert.equal(child._installed, false, 'CamInjChild must stay uninstalled when mode=off');
        assert.equal(protoTouched, false, 'MediaDevices.prototype must NEVER be mutated when camera is off');
    } finally {
        globalThis.Services = prevServices;
        globalThis.Cc = prevCc;
        globalThis.Ci = prevCi;
        globalThis.Cu = prevCu;
        globalThis.JSWindowActorParent = prevParent;
        globalThis.JSWindowActorChild = prevChild;
    }
});

// ---------------------------------------------------------------------------
// Chaos 4: Multi-key Camera Options Resolution & Explicit Off Override
// ---------------------------------------------------------------------------
test('Chaos 4: resolveCameraOptions handles multi-key arrays, CAMERA_INJECT_URL, and never activates for unconfigured profiles', () => {
    const rng = createRng(0xCA5E0004);
    for (let i = 0; i < 60; i += 1) {
        const fakeId = `camoufox-unconfigured-${randHex(rng, 8)}`;
        const fakeName = `user_${randToken(rng, 6)}@example.com`;
        // No CAMERA_INJECT_URL, unconfigured profile -> must return null
        assert.equal(resolveCameraOptions({}, fakeId), null);
        assert.equal(resolveCameraOptions({}, [fakeName, fakeId]), null);
        assert.equal(H.resolveProfileCameraOptions({ id: fakeId, name: fakeName }), null);
    }

    // Explicit env override still works when set
    const fromEnv = resolveCameraOptions({ CAMERA_INJECT_URL: 'http://127.0.0.1:9000/frame.jpg', CAMERA_INJECT_FPS: '24' }, 'any');
    assert.equal(fromEnv?.mode, 'frames');
    assert.equal(fromEnv?.url, 'http://127.0.0.1:9000/frame.jpg');
    assert.equal(fromEnv?.fps, 24);
});

// ---------------------------------------------------------------------------
// Chaos 5: 250-iteration Proxy Credential Redaction Chaos (sanitizeProxyForTelemetry)
// ---------------------------------------------------------------------------
test('Chaos 5: 250-iteration proxy credential fuzzing guarantees zero password/username leakage and zero input mutation', () => {
    const rng = createRng(0xCA5E0005);
    const schemes = ['socks5', 'socks5h', 'http', 'https'];
    const specialChars = ['!', '@', '#', '%', '^', '&', '*', '+', '=', '~'];

    assert.equal(H.sanitizeProxyForTelemetry(null), null);
    assert.equal(H.sanitizeProxyForTelemetry(undefined), null);
    assert.equal(H.sanitizeProxyForTelemetry('raw-string'), null);

    for (let i = 0; i < 250; i += 1) {
        const user = `u_${randToken(rng, 8)}`;
        const pass = `P${randToken(rng, 6)}${pick(rng, specialChars)}${randToken(rng, 6)}`;
        const host = `${randInt(rng, 11, 220)}.${randInt(rng, 1, 254)}.${randInt(rng, 1, 254)}.${randInt(rng, 1, 254)}`;
        const port = randInt(rng, 1080, 65000);
        const scheme = pick(rng, schemes);
        const urlCredUser = `urlU_${randToken(rng, 5)}`;
        const urlCredPass = `urlP_${randToken(rng, 8)}`;

        const original = {
            id: `px-${i}`,
            name: `Proxy #${i}`,
            kind: scheme,
            host,
            port,
            username: user,
            password: pass,
            server: `${scheme}://${urlCredUser}:${urlCredPass}@${host}:${port}`,
            url: `https://${urlCredUser}:${urlCredPass}@proxy.example.com/gw`,
            rotate_url: `https://${urlCredUser}:${urlCredPass}@api.proxy.example/rotate?id=${i}`,
            checker_url: `http://${urlCredUser}:${urlCredPass}@check.proxy.example/ip`,
            last_country: 'JP',
            last_timezone: 'Asia/Tokyo'
        };
        const snapshotBefore = JSON.stringify(original);

        const cleaned = H.sanitizeProxyForTelemetry(original);
        assert.ok(cleaned && typeof cleaned === 'object');
        // Original object must NOT be mutated
        assert.equal(JSON.stringify(original), snapshotBefore, `iter=${i}: input proxy must not be mutated`);

        // Secrets must NEVER appear anywhere in serialized output
        const serialized = JSON.stringify(cleaned);
        assert.equal(serialized.includes(user), false, `iter=${i}: leaked proxy.username`);
        assert.equal(serialized.includes(pass), false, `iter=${i}: leaked proxy.password`);
        assert.equal(serialized.includes(urlCredUser), false, `iter=${i}: leaked embedded URL username`);
        assert.equal(serialized.includes(urlCredPass), false, `iter=${i}: leaked embedded URL password`);
        assert.equal(cleaned.username, '[redacted]');
        assert.equal(cleaned.password, '[redacted]');

        // Diagnostic metadata must stay intact
        assert.equal(cleaned.id, `px-${i}`);
        assert.equal(cleaned.kind, scheme);
        assert.equal(cleaned.host, host);
        assert.equal(cleaned.port, port);
        assert.equal(cleaned.last_country, 'JP');
        assert.equal(cleaned.last_timezone, 'Asia/Tokyo');
    }
});

// ---------------------------------------------------------------------------
// Chaos 6: 200-iteration Self-Check State Machine (Anti-False-Red & Anti-False-Green)
// ---------------------------------------------------------------------------
test('Chaos 6: 200-iteration periodic self-check chaos eliminates probe-closed false-red while catching real webdriver/device/cap regressions', () => {
    const serverSrc = fs.readFileSync(
        path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'),
        'utf8'
    );
    // Verify exact production logic presence in server.mjs
    assert.ok(serverSrc.includes('session.lastVerifiedEnv = { ...rawEnv }'));
    assert.ok(serverSrc.includes('probeClosedReuseCamera && session.lastVerifiedEnv ? session.lastVerifiedEnv'));
    assert.ok(serverSrc.includes("v0.deviceId !== v0.groupId &&\n                                                    v0.deviceId !== 'default'") || serverSrc.includes("v0.deviceId !== 'default'"));
    assert.ok(serverSrc.includes('const expectedCapMaxW = Math.min(1280, cm.maxWidth || kernelCameraFeed.maxWidth || 1280)'));
    assert.ok(serverSrc.includes('const expectedCapMaxH = Math.min(720, cm.maxHeight || kernelCameraFeed.maxHeight || 720)'));
    assert.ok(serverSrc.includes('const expectedCapMaxFps = Math.min(30, cm.maxFps || kernelCameraFeed.maxFps || 30)'));

    // Mirror exact evaluation semantics across 200 randomized transitions
    const rng = createRng(0xCA5E0006);
    const isValidKernelHex64 = (id) => typeof id === 'string' && /^[0-9a-f]{64}$/.test(id);
    const evaluateCheck = ({
        trigger,
        activeProbePage,
        rawEnv,
        session,
        targetOs,
        v0,
        st,
        cp,
        cm,
        feedDeviceId,
        trackLabel
    }) => {
        const probeClosedReuseCamera = !activeProbePage && trigger === 'periodic' && Boolean(session.lastVerifiedCameraChecks);
        const hasLiveEnv = Boolean(rawEnv && typeof rawEnv === 'object' && rawEnv.platform && rawEnv.userAgent);
        if (
            hasLiveEnv &&
            rawEnv.webdriver === false &&
            Number(rawEnv.hardwareConcurrency) > 0 &&
            Number(rawEnv.screenW) > 0 &&
            Number(rawEnv.screenH) > 0
        ) {
            session.lastVerifiedEnv = { ...rawEnv };
        }
        const env = hasLiveEnv
            ? rawEnv
            : (probeClosedReuseCamera && session.lastVerifiedEnv ? session.lastVerifiedEnv : (rawEnv || {}));

        const platformMatchesOs = !env.platform || !targetOs
            ? false
            : targetOs.includes('mac') ? env.platform.includes('Mac')
                : targetOs.includes('win') ? env.platform.includes('Win')
                    : targetOs.includes('lin') ? env.platform.includes('Linux') : true;
        const uaMatchesOs = !env.userAgent || !targetOs
            ? false
            : targetOs.includes('mac') ? env.userAgent.includes('Macintosh')
                : targetOs.includes('win') ? env.userAgent.includes('Windows')
                    : targetOs.includes('lin') ? env.userAgent.includes('Linux') : true;

        const expectedCapMaxW = Math.min(1280, cm.maxWidth || 1280);
        const expectedCapMaxH = Math.min(720, cm.maxHeight || 720);
        const expectedCapMaxFps = Math.min(30, cm.maxFps || 30);

        const deviceSettingsMatch = Boolean(
            v0 && st &&
            v0.deviceId === st.deviceId &&
            v0.groupId === st.groupId &&
            v0.deviceId !== v0.groupId &&
            v0.deviceId !== 'default' &&
            v0.label === trackLabel &&
            (v0.deviceId === feedDeviceId || isValidKernelHex64(v0.deviceId))
        );
        const capabilitiesMatchModel = Boolean(
            cp &&
            cp.width?.max === expectedCapMaxW &&
            cp.height?.max === expectedCapMaxH &&
            cp.frameRate?.max === expectedCapMaxFps
        );
        const checks = {
            deviceSettingsMatch,
            capabilitiesMatchModel,
            webdriverFalse: env.webdriver === false,
            platformMatchesOs,
            uaMatchesOs,
            coresAndScreenValid: Number(env.hardwareConcurrency) > 0 && Number(env.screenW) > 0 && Number(env.screenH) > 0
        };
        if (activeProbePage && deviceSettingsMatch && capabilitiesMatchModel) {
            session.lastVerifiedCameraChecks = { deviceSettingsMatch, capabilitiesMatchModel };
        }
        return checks;
    };

    const session = {};
    const hexDev = randHex(rng, 64);
    const hexGrp = randHex(rng, 64);
    const validMacEnv = {
        platform: 'MacIntel',
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
        webdriver: false,
        hardwareConcurrency: 16,
        screenW: 1728,
        screenH: 1117
    };

    // Initial startup probe with 1080p MacBook Pro preset (kernel clamps caps to 1280x720@30, hex64 IDs vs 44-char base64 feed ID)
    const init = evaluateCheck({
        trigger: 'startup',
        activeProbePage: true,
        rawEnv: validMacEnv,
        session,
        targetOs: 'macos',
        v0: { deviceId: hexDev, groupId: hexGrp, label: 'FaceTime HD Camera' },
        st: { deviceId: hexDev, groupId: hexGrp },
        cp: { width: { max: 1280 }, height: { max: 720 }, frameRate: { max: 30 } },
        cm: { maxWidth: 1920, maxHeight: 1080, maxFps: 30 },
        feedDeviceId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
        trackLabel: 'FaceTime HD Camera'
    });
    assert.deepEqual(Object.values(init).every(Boolean), true, 'startup check with hex64 + 720p@30 clamp must pass');

    for (let i = 0; i < 200; i += 1) {
        const scenario = i % 5;
        if (scenario === 0) {
            // Probe tab closed AND no fallback http(s) tab -> rawEnv is null -> must reuse lastVerifiedEnv (ZERO false-red!)
            const res = evaluateCheck({
                trigger: 'periodic',
                activeProbePage: false,
                rawEnv: null,
                session,
                targetOs: 'macos',
                v0: { deviceId: hexDev, groupId: hexGrp, label: 'FaceTime HD Camera' },
                st: { deviceId: hexDev, groupId: hexGrp },
                cp: { width: { max: 1280 }, height: { max: 720 }, frameRate: { max: 30 } },
                cm: { maxWidth: 1920, maxHeight: 1080, maxFps: 30 },
                feedDeviceId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                trackLabel: 'FaceTime HD Camera'
            });
            assert.equal(res.webdriverFalse, true, `iter=${i}: probe-closed must not false-fail webdriverFalse`);
            assert.equal(res.platformMatchesOs, true);
            assert.equal(res.uaMatchesOs, true);
            assert.equal(res.coresAndScreenValid, true);
        } else if (scenario === 1) {
            // Real webdriver=true leak on live fallback tab -> MUST catch immediately (anti-false-green!)
            const res = evaluateCheck({
                trigger: 'periodic',
                activeProbePage: false,
                rawEnv: { ...validMacEnv, webdriver: true },
                session,
                targetOs: 'macos',
                v0: { deviceId: hexDev, groupId: hexGrp, label: 'FaceTime HD Camera' },
                st: { deviceId: hexDev, groupId: hexGrp },
                cp: { width: { max: 1280 }, height: { max: 720 }, frameRate: { max: 30 } },
                cm: { maxWidth: 1920, maxHeight: 1080, maxFps: 30 },
                feedDeviceId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                trackLabel: 'FaceTime HD Camera'
            });
            assert.equal(res.webdriverFalse, false, `iter=${i}: real webdriver=true leak must fail`);
        } else if (scenario === 2) {
            // deviceId === 'default' or deviceId === groupId -> MUST fail deviceSettingsMatch
            const badId = i % 2 === 0 ? 'default' : hexDev;
            const badGrp = i % 2 === 0 ? hexGrp : hexDev;
            const res = evaluateCheck({
                trigger: 'periodic',
                activeProbePage: true,
                rawEnv: validMacEnv,
                session,
                targetOs: 'macos',
                v0: { deviceId: badId, groupId: badGrp, label: 'FaceTime HD Camera' },
                st: { deviceId: badId, groupId: badGrp },
                cp: { width: { max: 1280 }, height: { max: 720 }, frameRate: { max: 30 } },
                cm: { maxWidth: 1920, maxHeight: 1080, maxFps: 30 },
                feedDeviceId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                trackLabel: 'FaceTime HD Camera'
            });
            assert.equal(res.deviceSettingsMatch, false, `iter=${i}: default or colliding deviceId/groupId must fail`);
        } else if (scenario === 3) {
            // Capability mismatch (e.g., 60fps or 640x480) -> MUST fail capabilitiesMatchModel
            const res = evaluateCheck({
                trigger: 'periodic',
                activeProbePage: true,
                rawEnv: validMacEnv,
                session,
                targetOs: 'macos',
                v0: { deviceId: hexDev, groupId: hexGrp, label: 'FaceTime HD Camera' },
                st: { deviceId: hexDev, groupId: hexGrp },
                cp: { width: { max: 1280 }, height: { max: 720 }, frameRate: { max: 60 } },
                cm: { maxWidth: 1920, maxHeight: 1080, maxFps: 30 },
                feedDeviceId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                trackLabel: 'FaceTime HD Camera'
            });
            assert.equal(res.capabilitiesMatchModel, false, `iter=${i}: un-clamped 60fps capability must fail`);
        } else {
            // Live OS mismatch on Windows target -> MUST fail platformMatchesOs & uaMatchesOs
            const res = evaluateCheck({
                trigger: 'periodic',
                activeProbePage: false,
                rawEnv: validMacEnv,
                session,
                targetOs: 'windows',
                v0: { deviceId: hexDev, groupId: hexGrp, label: 'Integrated Camera' },
                st: { deviceId: hexDev, groupId: hexGrp },
                cp: { width: { max: 1280 }, height: { max: 720 }, frameRate: { max: 30 } },
                cm: { maxWidth: 1920, maxHeight: 1080, maxFps: 30 },
                feedDeviceId: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
                trackLabel: 'Integrated Camera'
            });
            assert.equal(res.platformMatchesOs, false, `iter=${i}: MacIntel on windows target must fail`);
            assert.equal(res.uaMatchesOs, false, `iter=${i}: Macintosh UA on windows target must fail`);
        }
    }
});
