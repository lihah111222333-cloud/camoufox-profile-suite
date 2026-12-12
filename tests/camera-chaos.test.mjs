#!/usr/bin/env node
/**
 * 13-scenario repeatable camera chaos test suite.
 *
 * Usage (live against local Camoufox Studio + running profile):
 *   node tests/camera-chaos.test.mjs [--profile camoufox-684fc687-64b] [--studio http://127.0.0.1:17420] [--only 1,8,11] [--json-out report.json]
 *
 * When invoked via `node --test` without CAMOUFOX_CHAOS_LIVE=1 (e.g. remote CI on tp5),
 * runs offline pure-Node fault-tolerance assertions so `npm test` stays deterministic.
 */
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const DEFAULT_STUDIO = process.env.CAMOUFOX_STUDIO_URL || 'http://127.0.0.1:17420';
const DEFAULT_PROFILE = process.env.CAMOUFOX_CHAOS_PROFILE || 'camoufox-684fc687-64b';
const DEFAULT_PROBE_URL = process.env.CAMERA_SELFTEST_URL || 'http://127.0.0.1:18080/';
const TEMP_SERVER_PORT = 17499;
const TOTAL_SCENARIOS = 13;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function parseOnlyList(raw) {
    if (raw === null || raw === undefined || raw === '') return null;
    if (raw instanceof Set) return new Set(raw);
    if (Array.isArray(raw)) {
        const set = new Set();
        for (const item of raw) {
            const n = Number.parseInt(String(item).trim(), 10);
            if (!Number.isInteger(n) || n < 1 || n > TOTAL_SCENARIOS) {
                throw new Error(`Invalid scenario id in --only: ${item} (expected 1..${TOTAL_SCENARIOS})`);
            }
            set.add(n);
        }
        return set.size > 0 ? set : null;
    }
    const parts = String(raw)
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
    if (parts.length === 0) return null;
    return parseOnlyList(parts);
}

export function parseCliArgs(argv = []) {
    let studio = DEFAULT_STUDIO;
    let profileId = DEFAULT_PROFILE;
    let probeUrl = DEFAULT_PROBE_URL;
    let only = null;
    let jsonOut = null;

    for (let i = 0; i < argv.length; i += 1) {
        const arg = String(argv[i] || '');
        if (arg === '--studio' && argv[i + 1]) {
            studio = argv[++i];
        } else if (arg.startsWith('--studio=')) {
            studio = arg.slice('--studio='.length);
        } else if (arg === '--profile' && argv[i + 1]) {
            profileId = argv[++i];
        } else if (arg.startsWith('--profile=')) {
            profileId = arg.slice('--profile='.length);
        } else if (arg === '--probe' && argv[i + 1]) {
            probeUrl = argv[++i];
        } else if (arg.startsWith('--probe=')) {
            probeUrl = arg.slice('--probe='.length);
        } else if (arg === '--only' && argv[i + 1]) {
            only = parseOnlyList(argv[++i]);
        } else if (arg.startsWith('--only=')) {
            only = parseOnlyList(arg.slice('--only='.length));
        } else if (arg === '--json-out' && argv[i + 1]) {
            jsonOut = argv[++i];
        } else if (arg.startsWith('--json-out=')) {
            jsonOut = arg.slice('--json-out='.length);
        }
    }
    return { studio, profileId, probeUrl, only, jsonOut };
}

function writeAtomic(filePath, content) {
    const tmp = `${filePath}.chaos-${process.pid}-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
    try {
        fs.writeFileSync(tmp, content, 'utf8');
        fs.renameSync(tmp, filePath);
    } catch (err) {
        try {
            if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
        } catch {
            // ignore
        }
        throw err;
    }
}

function touchMtime(filePath) {
    const now = new Date(Date.now() + 2000);
    fs.utimesSync(filePath, now, now);
}

/**
 * Guarantees synchronous restoration of any backed-up files and termination of
 * spawned processes / temporary servers even on SIGINT / SIGTERM / abort.
 */
export class CleanupRegistry {
    constructor() {
        this._entries = new Map();
        this._nextId = 1;
        this._handlersInstalled = false;
        this._running = false;
        this._onSigInt = () => {
            this.runAllSync('SIGINT');
            process.exit(130);
        };
        this._onSigTerm = () => {
            this.runAllSync('SIGTERM');
            process.exit(143);
        };
    }

    installSignalHandlers() {
        if (this._handlersInstalled) return;
        this._handlersInstalled = true;
        process.on('SIGINT', this._onSigInt);
        process.on('SIGTERM', this._onSigTerm);
    }

    uninstallSignalHandlers() {
        if (!this._handlersInstalled) return;
        this._handlersInstalled = false;
        process.off('SIGINT', this._onSigInt);
        process.off('SIGTERM', this._onSigTerm);
    }

    register(label, fn) {
        const id = this._nextId++;
        this._entries.set(id, { label, fn });
        return () => {
            this._entries.delete(id);
        };
    }

    registerRenameBackup(origPath, bakPath) {
        return this.register(`restore-rename:${path.basename(origPath)}`, () => {
            if (fs.existsSync(bakPath) && !fs.existsSync(origPath)) {
                fs.renameSync(bakPath, origPath);
            } else if (fs.existsSync(bakPath) && fs.existsSync(origPath)) {
                fs.unlinkSync(bakPath);
            }
        });
    }

    registerContentBackup(filePath, origContentOrNull, { touchAfter = null } = {}) {
        return this.register(`restore-content:${path.basename(filePath)}`, () => {
            if (origContentOrNull !== null) {
                writeAtomic(filePath, origContentOrNull);
            } else if (fs.existsSync(filePath)) {
                fs.unlinkSync(filePath);
            }
            if (touchAfter && fs.existsSync(touchAfter)) {
                touchMtime(touchAfter);
            }
        });
    }

    registerChildProcess(child, label = 'child') {
        return this.register(`kill-proc:${label}`, () => {
            if (!child || child.killed || child.exitCode !== null) return;
            try { child.kill('SIGTERM'); } catch { /* ignore */ }
            try { child.kill('SIGKILL'); } catch { /* ignore */ }
        });
    }

    registerHttpServer(server, sockets, label = 'http-server') {
        return this.register(`close-http:${label}`, () => {
            if (sockets) {
                for (const sock of sockets) {
                    try { sock.destroy(); } catch { /* ignore */ }
                }
                sockets.clear();
            }
            if (server) {
                try { server.close(); } catch { /* ignore */ }
            }
        });
    }

    registerTempDir(dirPath) {
        return this.register(`rm-tmpdir:${path.basename(dirPath)}`, () => {
            try {
                fs.rmSync(dirPath, { recursive: true, force: true });
            } catch {
                // ignore
            }
        });
    }

    runAllSync(reason = 'cleanup') {
        if (this._running) return;
        this._running = true;
        try {
            const entries = Array.from(this._entries.entries()).reverse();
            this._entries.clear();
            for (const [, entry] of entries) {
                try {
                    entry.fn(reason);
                } catch {
                    // best-effort cleanup
                }
            }
        } finally {
            this._running = false;
        }
    }

    get size() {
        return this._entries.size;
    }
}

async function httpJson(url, { method = 'GET', body = null, timeoutMs = 15000 } = {}) {
    const res = await fetch(url, {
        method,
        headers: body !== null ? { 'content-type': 'application/json' } : undefined,
        body: body !== null ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(timeoutMs)
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-json */ }
    return { status: res.status, ok: res.ok, json, text };
}

async function rpc(studio, method, params, timeoutMs = 20000) {
    const r = await httpJson(`${studio}/rpc`, { method: 'POST', body: { method, params }, timeoutMs });
    if (!r.ok || !r.json?.ok) {
        throw new Error(`RPC ${method} failed (HTTP ${r.status}): ${r.text.slice(0, 200)}`);
    }
    return r.json.result;
}

async function findProbePageIndex(studio, profileId, needle = '127.0.0.1:18080') {
    for (let idx = 0; idx < 8; idx += 1) {
        try {
            const res = await rpc(studio, 'profile.pageAction', {
                profileId,
                pageIndex: idx,
                actions: [{ eval: 'location.href' }]
            }, 8000);
            const url = String(res?.done?.[0]?.value || '');
            if (url.includes(needle)) return idx;
        } catch {
            break;
        }
    }
    return -1;
}

async function evalInMainWorld(studio, profileId, pageIndex, asyncBodyJs, timeoutMs = 12000) {
    const outId = `cfx-chaos-${Date.now()}-${Math.floor(Math.random() * 1e6)}`;
    const wrapped = `(() => new Promise(resolve => {
        const id = ${JSON.stringify(outId)};
        let el = document.getElementById(id);
        if (el) el.remove();
        el = document.createElement('pre');
        el.id = id;
        el.style.display = 'none';
        document.body.appendChild(el);
        const s = document.createElement('script');
        s.textContent = ${JSON.stringify(`(async () => {
            let result = null;
            try {
                result = await (async () => { ${asyncBodyJs} })();
            } catch (e) {
                result = { __threw: true, name: e?.name || 'Error', message: e?.message || String(e) };
            }
            const outEl = document.getElementById(${JSON.stringify(outId)});
            if (outEl) outEl.textContent = JSON.stringify(result);
        })();`)};
        document.body.appendChild(s);
        s.remove();
        const t0 = Date.now();
        const iv = setInterval(() => {
            const txt = document.getElementById(id)?.textContent || '';
            if (txt || Date.now() - t0 > ${Number(timeoutMs) || 12000}) {
                clearInterval(iv);
                document.getElementById(id)?.remove();
                resolve(txt ? JSON.parse(txt) : { __timeout: true });
            }
        }, 80);
    }))()`;
    const res = await rpc(studio, 'profile.pageAction', {
        profileId,
        pageIndex,
        actions: [{ eval: wrapped }]
    }, Math.max(18000, (Number(timeoutMs) || 12000) + 6000));
    return res?.done?.[0]?.value;
}

function findProfileChildSysMjs(profileId) {
    const sharedRoot = '/Users/Shared';
    if (!fs.existsSync(sharedRoot)) return null;
    for (const d of fs.readdirSync(sharedRoot)) {
        if (!d.startsWith('.CamoufoxStudio-')) continue;
        const profDir = path.join(sharedRoot, d, profileId);
        if (!fs.existsSync(profDir)) continue;
        for (const app of fs.readdirSync(profDir)) {
            if (!app.endsWith('.app')) continue;
            const candidate = path.join(profDir, app, 'Contents', 'Resources', 'camera-inject', 'child.sys.mjs');
            if (fs.existsSync(candidate)) return candidate;
        }
    }
    return null;
}

async function waitForStatus(studio, profileId, predicate, timeoutMs = 42000, prevCheckedAt = null) {
    const deadline = Date.now() + timeoutMs;
    let last = null;
    while (Date.now() < deadline) {
        const r = await httpJson(`${studio}/api/camera/status?profileId=${encodeURIComponent(profileId)}`, { timeoutMs: 6000 });
        const sc = r.json?.selfcheck || null;
        last = sc;
        if (sc && (!prevCheckedAt || sc.checkedAt !== prevCheckedAt) && predicate(sc)) {
            return sc;
        }
        await sleep(1500);
    }
    return last;
}

async function listenLocalServer(handler) {
    const sockets = new Set();
    const server = http.createServer(handler);
    server.on('connection', (sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', () => {
            server.off('error', reject);
            resolve();
        });
    });
    const addr = server.address();
    return { server, sockets, port: addr.port };
}

async function closeLocalServer(server, sockets) {
    if (sockets) {
        for (const sock of sockets) {
            try { sock.destroy(); } catch { /* ignore */ }
        }
        sockets.clear();
    }
    if (server) {
        await new Promise((resolve) => {
            try { server.close(() => resolve()); } catch { resolve(); }
        });
    }
}

async function terminateChild(child, timeoutMs = 4000) {
    if (!child || child.exitCode !== null) return;
    await new Promise((resolve) => {
        let done = false;
        const finish = () => {
            if (done) return;
            done = true;
            resolve();
        };
        child.once('exit', finish);
        try { child.kill('SIGTERM'); } catch { finish(); }
        setTimeout(() => {
            if (!done && child.exitCode === null) {
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
            }
            setTimeout(finish, 300);
        }, timeoutMs);
    });
}

export async function runLiveChaosSuite({
    studio = DEFAULT_STUDIO,
    profileId = DEFAULT_PROFILE,
    probeUrl = DEFAULT_PROBE_URL,
    only = null,
    jsonOut = null
} = {}) {
    const selected = parseOnlyList(only);
    const shouldRun = (id) => !selected || selected.has(id);

    const facecamDir = `/tmp/facecam/${profileId}`;
    const results = [];
    const cleanup = new CleanupRegistry();
    cleanup.installSignalHandlers();

    const record = (id, scene, expected, actual, pass, extra = null) => {
        results.push({
            id,
            scene,
            expected,
            actual,
            verdict: pass ? 'PASS' : 'FAIL',
            ...(extra ? { extra } : {})
        });
    };

    try {
        // Pre-check Studio reachable (only required when any live Studio scenario is selected)
        const needsStudio = [1, 2, 3, 4, 5, 6, 7, 9, 10, 11, 12].some((id) => shouldRun(id));
        if (needsStudio) {
            const health = await httpJson(`${studio}/api/health`, { timeoutMs: 4000 });
            assert.ok(health.ok, `Studio health check failed on ${studio}`);
        }

        // ---- 1. 注入缺失 ----
        if (shouldRun(1)) {
            const childPath = findProfileChildSysMjs(profileId);
            assert.ok(childPath, `cannot locate Browser-*.app child.sys.mjs for ${profileId}`);
            const bakPath = `${childPath}.bak`;
            const beforeSc = (await httpJson(`${studio}/api/camera/status?profileId=${encodeURIComponent(profileId)}`)).json?.selfcheck;
            let failedSc = null;
            let recoveredSc = null;
            const unregister = cleanup.registerRenameBackup(childPath, bakPath);
            try {
                fs.renameSync(childPath, bakPath);
                failedSc = await waitForStatus(
                    studio,
                    profileId,
                    (sc) => sc.ok === false && Array.isArray(sc.failures) && sc.failures.includes('actorFilesPresent'),
                    42000,
                    beforeSc?.checkedAt
                );
            } finally {
                if (fs.existsSync(bakPath) && !fs.existsSync(childPath)) {
                    fs.renameSync(bakPath, childPath);
                }
                unregister();
            }
            recoveredSc = await waitForStatus(
                studio,
                profileId,
                (sc) => sc.ok === true && Array.isArray(sc.failures) && sc.failures.length === 0,
                42000,
                failedSc?.checkedAt
            );
            const pass = Boolean(
                failedSc?.ok === false &&
                failedSc.failures?.includes('actorFilesPresent') &&
                recoveredSc?.ok === true &&
                recoveredSc.failures?.length === 0
            );
            record(
                1,
                '1. 注入缺失 (mv child.sys.mjs)',
                '35s内 selfcheck.ok=false 且 failures 含 actorFilesPresent；恢复后转绿',
                `故障 ok=${failedSc?.ok} failures=${JSON.stringify(failedSc?.failures || [])} → 恢复 ok=${recoveredSc?.ok} failures=${JSON.stringify(recoveredSc?.failures || [])}`,
                pass
            );
        }

        // ---- 2. 帧包损坏 ----
        if (shouldRun(2)) {
            const idlePath = path.join(facecamDir, 'idle.json');
            const idleBak = fs.readFileSync(idlePath, 'utf8');
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 2');
            let faultObs = null;
            let recoveredObs = null;
            const unregister = cleanup.registerContentBackup(idlePath, idleBak);
            try {
                writeAtomic(idlePath, JSON.stringify(['!!!not-valid-base64!!!']));
                await sleep(1200);
                faultObs = await evalInMainWorld(studio, profileId, probeIdx, `
                    const kBefore = window.__CAMERA_KERNEL__ ? JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)) : null;
                    let gumOutcome = null;
                    try {
                        const st = await navigator.mediaDevices.getUserMedia({ video: true });
                        const tr = st.getVideoTracks()[0];
                        gumOutcome = { ok: true, readyState: tr?.readyState, settings: tr?.getSettings?.() };
                        st.getTracks().forEach(t => t.stop());
                    } catch (e) {
                        gumOutcome = { ok: false, name: e?.name, message: e?.message };
                    }
                    const kAfter = window.__CAMERA_KERNEL__ ? JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)) : null;
                    return { errorBefore: kBefore?.error, errorAfter: kAfter?.error, framesReady: kAfter?.framesReady, gumOutcome };
                `);
            } finally {
                writeAtomic(idlePath, idleBak);
                unregister();
                await sleep(1200);
            }
            recoveredObs = await evalInMainWorld(studio, profileId, probeIdx, `
                return { framesReady: window.__CAMERA_KERNEL__?.framesReady, error: window.__CAMERA_KERNEL__?.error, idleCount: window.__CAMERA_KERNEL__?.idleCount };
            `);
            const pass = Boolean(
                faultObs &&
                !faultObs.__timeout &&
                typeof faultObs.errorAfter === 'string' &&
                faultObs.errorAfter.length > 0 &&
                faultObs.gumOutcome !== null &&
                recoveredObs?.framesReady === true &&
                recoveredObs?.error === null
            );
            record(
                2,
                '2. 帧包损坏 (非法 base64 idle.json)',
                '__CAMERA_KERNEL__.error 非空、gUM 返回黑帧流或抛错、进程不崩；恢复后正常',
                `error="${faultObs?.errorAfter}" framesReady=${faultObs?.framesReady} gUM=${faultObs?.gumOutcome?.ok ? '返回流(live)' : faultObs?.gumOutcome?.name} → 恢复 framesReady=${recoveredObs?.framesReady} error=${recoveredObs?.error}`,
                pass
            );
        }

        // ---- 3. 动作文件被塞垃圾 ----
        if (shouldRun(3)) {
            const actionPath = path.join(facecamDir, 'action');
            const actionBak = fs.existsSync(actionPath) ? fs.readFileSync(actionPath, 'utf8') : null;
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 3');
            let gestureResp = null;
            let k1 = null;
            let k2 = null;
            const unregister = cleanup.registerContentBackup(actionPath, actionBak);
            try {
                writeAtomic(actionPath, '{"action":"不存在"}');
                await sleep(500);
                gestureResp = await httpJson(`${studio}/api/camera/gesture`, {
                    method: 'POST',
                    body: { profileId, action: '不存在', ms: 1000 }
                });
                k1 = await evalInMainWorld(studio, profileId, probeIdx, `return { ok: window.__CAMERA_KERNEL__?.ok, framesDrawn: window.__CAMERA_KERNEL__?.framesDrawn, currentAction: window.__CAMERA_KERNEL__?.currentAction };`);
                await sleep(500);
                k2 = await evalInMainWorld(studio, profileId, probeIdx, `return { ok: window.__CAMERA_KERNEL__?.ok, framesDrawn: window.__CAMERA_KERNEL__?.framesDrawn, currentAction: window.__CAMERA_KERNEL__?.currentAction };`);
            } finally {
                writeAtomic(actionPath, '');
                unregister();
            }
            const pass = Boolean(
                gestureResp &&
                gestureResp.status !== 500 &&
                gestureResp.status === 400 &&
                k1?.ok === true &&
                k2?.ok === true &&
                k2.framesDrawn > k1.framesDrawn
            );
            record(
                3,
                '3. 动作文件塞垃圾 ({"action":"不存在"})',
                'POST /api/camera/gesture 不 500、内核不崩且持续出帧',
                `HTTP ${gestureResp?.status} (${gestureResp?.json?.message}); kernel.ok=${k2?.ok}, framesDrawn ${k1?.framesDrawn}->${k2?.framesDrawn}`,
                pass
            );
        }

        // ---- 4. config 越界 (width=100000) ----
        if (shouldRun(4)) {
            const cfgPath = path.join(facecamDir, 'config.json');
            const cfgBak = fs.readFileSync(cfgPath, 'utf8');
            const origCfg = JSON.parse(cfgBak);
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 4');
            let obs = null;
            let restored = null;
            const unregister = cleanup.registerContentBackup(cfgPath, cfgBak);
            try {
                const mutated = JSON.parse(cfgBak);
                mutated.width = 100000;
                writeAtomic(cfgPath, JSON.stringify(mutated, null, 2));
                await sleep(900);
                obs = await evalInMainWorld(studio, profileId, probeIdx, `
                    const st = await navigator.mediaDevices.getUserMedia({ video: true });
                    const tr = st.getVideoTracks()[0];
                    const settings = tr.getSettings();
                    st.getTracks().forEach(t => t.stop());
                    return { settingsW: settings.width, settingsH: settings.height, configClamped: window.__CAMERA_KERNEL__?.configClamped || null };
                `);
            } finally {
                writeAtomic(cfgPath, cfgBak);
                unregister();
                await sleep(900);
                restored = await evalInMainWorld(studio, profileId, probeIdx, `
                    const st = await navigator.mediaDevices.getUserMedia({ video: true });
                    const tr = st.getVideoTracks()[0];
                    const settings = tr.getSettings();
                    st.getTracks().forEach(t => t.stop());
                    return { settingsW: settings.width, settingsH: settings.height, configClamped: window.__CAMERA_KERNEL__?.configClamped || null };
                `);
            }
            const pass = Boolean(
                obs &&
                obs.settingsW >= 160 &&
                obs.settingsW <= 1920 &&
                obs.configClamped?.requested?.[0] === 100000 &&
                restored?.settingsW === origCfg.width &&
                restored?.settingsH === origCfg.height
            );
            record(
                4,
                '4. config 越界 (width=100000)',
                `width 被钳制到能力上限（<=1920）且不崩；恢复后回到 ${origCfg.width}x${origCfg.height}`,
                `钳制生效 ${obs?.settingsW}x${obs?.settingsH} (clamped=${JSON.stringify(obs?.configClamped?.applied)}) → 恢复 ${restored?.settingsW}x${restored?.settingsH}`,
                pass
            );
        }

        // ---- 5. 缺动作 (删除 actions.json 的 turn) ----
        if (shouldRun(5)) {
            const actionsPath = path.join(facecamDir, 'actions.json');
            const actionsBak = fs.readFileSync(actionsPath, 'utf8');
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 5');
            let gestureTurnResp = null;
            let obs = null;
            let restored = null;
            const unregister = cleanup.registerContentBackup(actionsPath, actionsBak);
            try {
                const obj = JSON.parse(actionsBak);
                delete obj.turn;
                writeAtomic(actionsPath, JSON.stringify(obj));
                await sleep(1000);
                gestureTurnResp = await httpJson(`${studio}/api/camera/gesture`, {
                    method: 'POST',
                    body: { profileId, action: 'turn', ms: 1000 }
                });
                obs = await evalInMainWorld(studio, profileId, probeIdx, `
                    const f0 = window.__CAMERA_KERNEL__?.framesDrawn || 0;
                    const trigRet = typeof window.__CAMERA_GESTURE__ === 'function' ? window.__CAMERA_GESTURE__('turn', 1000) : null;
                    await new Promise(r => setTimeout(r, 500));
                    const f1 = window.__CAMERA_KERNEL__?.framesDrawn || 0;
                    return { trigRet, f0, f1, actionNames: window.__CAMERA_KERNEL__?.actionNames || [] };
                `);
            } finally {
                writeAtomic(actionsPath, actionsBak);
                unregister();
                await sleep(1000);
                restored = await evalInMainWorld(studio, profileId, probeIdx, `return { actionNames: window.__CAMERA_KERNEL__?.actionNames || [] };`);
            }
            const pass = Boolean(
                gestureTurnResp?.status === 409 &&
                obs?.trigRet === false &&
                obs.f1 > obs.f0 &&
                !obs.actionNames.includes('turn') &&
                restored?.actionNames?.includes('turn')
            );
            record(
                5,
                '5. 缺动作 (删除 actions.json 中 turn)',
                'idle 持续播放、请求 turn 返回 409 / 不崩；恢复后 turn 回归',
                `POST turn HTTP ${gestureTurnResp?.status}, __CAMERA_GESTURE__('turn')=${obs?.trigRet}, idle帧 ${obs?.f0}->${obs?.f1} → 恢复 ${restored?.actionNames?.length} 个动作`,
                pass
            );
        }

        // ---- 6. 探针页关闭 ----
        if (shouldRun(6)) {
            // Locate all open :18080 probe tabs and detect whether another http(s) tab exists
            const probeIndices = [];
            let hasOtherHttpTab = false;
            for (let idx = 0; idx < 10; idx += 1) {
                try {
                    const r = await rpc(studio, 'profile.pageAction', {
                        profileId,
                        pageIndex: idx,
                        actions: [{ eval: 'location.href' }]
                    }, 5000);
                    const u = String(r?.done?.[0]?.value || '');
                    if (u.includes('127.0.0.1:18080')) {
                        probeIndices.push(idx);
                    } else if (/^https?:\/\//i.test(u)) {
                        hasOtherHttpTab = true;
                    }
                } catch {
                    break;
                }
            }
            assert.ok(probeIndices.length > 0, 'probe page not found for scenario 6');
            const beforeSc = (await httpJson(`${studio}/api/camera/status?profileId=${encodeURIComponent(profileId)}`)).json?.selfcheck;
            let closedSc = null;
            let probeStillOpen = true;
            let blankedTabIdx = -1;
            let recoveredSc = null;
            try {
                // Close all :18080 tabs in reverse order; if Firefox blocks window.close() on a launch tab,
                // navigate it to about:blank so the probe page and its CamInjChild actor truly unload.
                for (let i = probeIndices.length - 1; i >= 0; i -= 1) {
                    const idx = probeIndices[i];
                    await rpc(studio, 'profile.pageAction', {
                        profileId,
                        pageIndex: idx,
                        actions: [{ eval: 'window.close()' }]
                    }).catch(() => {});
                }
                await sleep(600);
                // Any remaining :18080 tab that refused window.close() gets unloaded via goto about:blank
                while (true) {
                    const remIdx = await findProbePageIndex(studio, profileId);
                    if (remIdx < 0) break;
                    await rpc(studio, 'profile.pageAction', {
                        profileId,
                        pageIndex: remIdx,
                        actions: [{ goto: 'about:blank' }]
                    });
                    blankedTabIdx = remIdx;
                    await sleep(400);
                }
                probeStillOpen = (await findProbePageIndex(studio, profileId)) >= 0;
                const closedAtMs = Date.now();
                closedSc = await waitForStatus(
                    studio,
                    profileId,
                    (sc) => sc.trigger === 'periodic' && Date.parse(sc.checkedAt || 0) >= closedAtMs + 2500,
                    45000,
                    beforeSc?.checkedAt
                );
            } finally {
                if (blankedTabIdx >= 0) {
                    await rpc(studio, 'profile.pageAction', {
                        profileId,
                        pageIndex: blankedTabIdx,
                        actions: [{ goto: probeUrl }]
                    }).catch(async () => {
                        await httpJson(`${studio}/api/camera/test-page`, {
                            method: 'POST',
                            body: { profileId, url: probeUrl }
                        });
                    });
                } else {
                    await httpJson(`${studio}/api/camera/test-page`, {
                        method: 'POST',
                        body: { profileId, url: probeUrl }
                    });
                }
                await sleep(2500);
            }
            recoveredSc = await waitForStatus(
                studio,
                profileId,
                (sc) => sc.ok === true && Array.isArray(sc.failures) && sc.failures.length === 0 && Number(sc.framesDrawn?.delta || 0) > 0,
                42000,
                closedSc?.checkedAt
            );
            const closedChecks = closedSc?.detail?.checks || {};
            const probeActuallyClosed = !probeStillOpen && Number(closedSc?.framesDrawn?.t1 || 0) === 0;
            const kernelNotBlamed =
                closedChecks.kernelOk === true &&
                closedChecks.framesGrowing === true &&
                !closedSc?.failures?.includes('kernelOk') &&
                !closedSc?.failures?.includes('framesGrowing');
            const envHandlingOk = hasOtherHttpTab
                ? (closedSc?.ok === true && Array.isArray(closedSc?.failures) && closedSc.failures.length === 0)
                : (closedSc?.ok === false && !closedSc?.failures?.includes('kernelOk'));
            const pass = Boolean(
                probeActuallyClosed &&
                kernelNotBlamed &&
                envHandlingOk &&
                recoveredSc?.ok === true &&
                Number(recoveredSc?.framesDrawn?.delta || 0) > 0
            );
            record(
                6,
                '6. 探针页关闭 (关闭 :18080 标签)',
                '不误报内核故障 (kernelOk=true)，区分探针页缺失/回退其他 https 页；重开后恢复探测转绿',
                `关闭后(otherHttpTab=${hasOtherHttpTab}) probeFrames=${closedSc?.framesDrawn?.t1}, kernelOk=${closedChecks.kernelOk}, framesGrowing=${closedChecks.framesGrowing}, ok=${closedSc?.ok}, failures=${JSON.stringify(closedSc?.failures || [])} → 重开 ok=${recoveredSc?.ok} (Δframes=${recoveredSc?.framesDrawn?.delta})`,
                pass
            );
        }

        // ---- 7. 真实设备被占用 / realProbe=denied ----
        if (shouldRun(7)) {
            const rpPath = path.join(facecamDir, 'real-probe.json');
            const cfgPath = path.join(facecamDir, 'config.json');
            const rpBak = fs.existsSync(rpPath) ? fs.readFileSync(rpPath, 'utf8') : null;
            let denyRes = null;
            let restoreRes = null;
            const unregister = cleanup.registerContentBackup(rpPath, rpBak, { touchAfter: cfgPath });
            try {
                writeAtomic(rpPath, JSON.stringify({ done: true, result: 'denied', at: new Date().toISOString() }));
                touchMtime(cfgPath);
                await sleep(700);

                const denyUrl = `${probeUrl}?chaos_deny=1`;
                await httpJson(`${studio}/api/camera/test-page`, {
                    method: 'POST',
                    body: { profileId, url: denyUrl }
                });
                await sleep(2000);
                const denyIdx = await findProbePageIndex(studio, profileId, 'chaos_deny=1');
                assert.ok(denyIdx >= 0, 'temp deny probe tab not found');
                denyRes = await evalInMainWorld(studio, profileId, denyIdx, `
                    let errName = null;
                    try {
                        await navigator.mediaDevices.getUserMedia({ video: true });
                    } catch (e) {
                        errName = e?.name || String(e);
                    }
                    return { errName, realProbe: window.__CAMERA_KERNEL__?.realProbe, lastRealProbe: window.__CAMERA_KERNEL__?.lastRealProbe };
                `);
                await rpc(studio, 'profile.pageAction', {
                    profileId,
                    pageIndex: denyIdx,
                    actions: [{ eval: 'window.close()' }]
                }).catch(() => {});
            } finally {
                if (rpBak !== null) {
                    writeAtomic(rpPath, rpBak);
                } else if (fs.existsSync(rpPath)) {
                    fs.unlinkSync(rpPath);
                }
                touchMtime(cfgPath);
                unregister();
                await sleep(700);
            }
            const mainIdx = await findProbePageIndex(studio, profileId);
            restoreRes = await evalInMainWorld(studio, profileId, mainIdx, `
                const st = await navigator.mediaDevices.getUserMedia({ video: true });
                const ok = st.getVideoTracks().length === 1 && st.getVideoTracks()[0].readyState === 'live';
                st.getTracks().forEach(t => t.stop());
                return { ok, realProbe: window.__CAMERA_KERNEL__?.realProbe };
            `);
            const pass = Boolean(denyRes?.errName === 'NotAllowedError' && restoreRes?.ok === true);
            record(
                7,
                '7. realProbe=denied (模拟真实设备拒绝/占用)',
                '新页面 gUM 抛 NotAllowedError，且不影响其它环境/主页面恢复',
                `denied页 err=${denyRes?.errName} (lastRealProbe=${denyRes?.lastRealProbe}) → 恢复后主页面 gUM ok=${restoreRes?.ok}`,
                pass
            );
        }

        // ---- 8. 上游帧源超时/空包故障注入 ----
        if (shouldRun(8)) {
            const packErrPath = '/tmp/facecam/pack-error.json';
            const packLogPath = '/tmp/facecam/pack.log';
            const packErrBak = fs.existsSync(packErrPath) ? fs.readFileSync(packErrPath, 'utf8') : null;
            const logSizeBefore = fs.existsSync(packLogPath) ? fs.statSync(packLogPath).size : 0;
            const syntheticProfile = `chaos-pack-timeout-${Date.now()}`;

            // Isolated state dir so spawned server.mjs never touches live Studio state/active-browsers
            const tmpStateDir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'cfx-chaos-s8-'));
            fs.chmodSync(tmpStateDir, 0o700);
            const unregisterTmpDir = cleanup.registerTempDir(tmpStateDir);
            const unregisterPackErr = cleanup.registerContentBackup(packErrPath, packErrBak);

            // Two local fault-injection upstreams:
            // 1) blackhole server: accepts TCP/HTTP and hangs indefinitely (triggers timeout + retry)
            // 2) empty-pack server: returns 200 {"idle":[],"actions":{}} (triggers empty_actions rejection)
            const hangSrv = await listenLocalServer((_req, _res) => {
                // Deliberate blackhole: never end response
            });
            const unregisterHang = cleanup.registerHttpServer(hangSrv.server, hangSrv.sockets, 'blackhole-feed');

            const emptySrv = await listenLocalServer((_req, res) => {
                const payload = JSON.stringify({ idle: [], actions: {} });
                res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(payload) });
                res.end(payload);
            });
            const unregisterEmpty = cleanup.registerHttpServer(emptySrv.server, emptySrv.sockets, 'empty-feed');

            const serverScript = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs');
            const childEnv = {
                ...process.env,
                CAMOUFOX_UI_PORT: String(TEMP_SERVER_PORT),
                CAMOUFOX_DISABLE_AUTO_RESTART: '1',
                CAMERA_PACK_TIMEOUT_MS: '1200',
                CAMERA_FEED_NODES: `http://127.0.0.1:${hangSrv.port},http://127.0.0.1:${emptySrv.port},http://127.0.0.1:${hangSrv.port}`,
                GMAIL_CREATOR_STATE_DIR: tmpStateDir
            };
            const child = spawn(process.execPath, [serverScript], {
                cwd: REPO_ROOT,
                env: childEnv,
                stdio: ['ignore', 'pipe', 'pipe']
            });
            const unregisterChild = cleanup.registerChildProcess(child, 'temp-server-17499');

            let packResp = null;
            let packErrDoc = null;
            let appendedLog = '';
            let childExitedCleanly = false;
            try {
                // Wait for temp server.mjs /api/health
                const bootDeadline = Date.now() + 15000;
                let healthy = false;
                while (Date.now() < bootDeadline) {
                    if (child.exitCode !== null) {
                        throw new Error(`temp server.mjs exited early with code ${child.exitCode}`);
                    }
                    try {
                        const h = await httpJson(`http://127.0.0.1:${TEMP_SERVER_PORT}/api/health`, { timeoutMs: 1500 });
                        if (h.ok) {
                            healthy = true;
                            break;
                        }
                    } catch {
                        // still booting
                    }
                    await sleep(250);
                }
                assert.ok(healthy, `temp server.mjs failed to become healthy on port ${TEMP_SERVER_PORT}`);

                packResp = await httpJson(
                    `http://127.0.0.1:${TEMP_SERVER_PORT}/api/camera/pack?profile=${encodeURIComponent(syntheticProfile)}`,
                    { timeoutMs: 15000 }
                );

                if (fs.existsSync(packErrPath)) {
                    try {
                        packErrDoc = JSON.parse(fs.readFileSync(packErrPath, 'utf8'));
                    } catch {
                        packErrDoc = null;
                    }
                }
                if (fs.existsSync(packLogPath)) {
                    const fullBuf = fs.readFileSync(packLogPath);
                    appendedLog = fullBuf.subarray(Math.min(logSizeBefore, fullBuf.length)).toString('utf8');
                }
            } finally {
                await terminateChild(child);
                childExitedCleanly = child.exitCode !== null || child.signalCode !== null;
                unregisterChild();
                await closeLocalServer(hangSrv.server, hangSrv.sockets);
                unregisterHang();
                await closeLocalServer(emptySrv.server, emptySrv.sockets);
                unregisterEmpty();
                if (packErrBak !== null) {
                    writeAtomic(packErrPath, packErrBak);
                } else if (fs.existsSync(packErrPath)) {
                    fs.unlinkSync(packErrPath);
                }
                unregisterPackErr();
                try { fs.rmSync(tmpStateDir, { recursive: true, force: true }); } catch { /* ignore */ }
                unregisterTmpDir();
            }

            const profileLogLines = appendedLog
                .split('\n')
                .filter((line) => line.includes(`profile=${syntheticProfile}`));
            const timeoutLogHits = profileLogLines.filter((line) => /err=timeout_/.test(line)).length;
            const emptyLogHits = profileLogLines.filter((line) => /err=empty_(actions|idle)/.test(line)).length;
            const attempts = Array.isArray(packErrDoc?.attempts) ? packErrDoc.attempts : [];

            const pass = Boolean(
                packResp?.status === 504 &&
                packResp.json?.ok === false &&
                packErrDoc?.profile === syntheticProfile &&
                attempts.length >= 3 &&
                timeoutLogHits >= 2 &&
                emptyLogHits >= 1 &&
                childExitedCleanly
            );
            record(
                8,
                '8. 上游帧源超时/空包故障注入 (黑洞+空包 -> :17499)',
                'HTTP 504、pack-error.json 落盘、pack.log 记录超时重试与空包拒收，子进程/服务自动清理',
                `HTTP ${packResp?.status}, pack-error attempts=${attempts.length} (reason=${packErrDoc?.reason}), pack.log timeout=${timeoutLogHits} empty=${emptyLogHits}, childCleaned=${childExitedCleanly}`,
                pass
            );
        }

        // ---- 9. 高频动作风暴与 reset 恢复 ----
        if (shouldRun(9)) {
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 9');
            const actionPath = path.join(facecamDir, 'action');
            const actionBak = fs.existsSync(actionPath) ? fs.readFileSync(actionPath, 'utf8') : null;
            const unregister = cleanup.registerContentBackup(actionPath, actionBak);

            const before = await evalInMainWorld(studio, profileId, probeIdx, `
                const k = window.__CAMERA_KERNEL__;
                return { ok: k?.ok, framesDrawn: k?.framesDrawn || 0, actionTriggerCount: k?.actionTriggerCount || 0, currentAction: k?.currentAction ?? null };
            `);

            const burstPlan = [
                { action: 'blink', expectStatus: 200 },
                { action: 'invalid_storm_alpha', expectStatus: 400 },
                { action: 'left', expectStatus: 200 },
                { action: 'mouth', expectStatus: 200 },
                { action: 'invalid_storm_beta', expectStatus: 400 },
                { action: 'right', expectStatus: 200 },
                { action: 'nod', expectStatus: 200 },
                { action: 'turn', expectStatus: 200 }
            ];
            const statuses = [];
            let resetResp = null;
            let afterReset1 = null;
            let afterReset2 = null;
            try {
                for (const step of burstPlan) {
                    const r = await httpJson(`${studio}/api/camera/gesture`, {
                        method: 'POST',
                        body: { profileId, action: step.action, ms: 900 }
                    });
                    statuses.push({ action: step.action, status: r.status, expect: step.expectStatus });
                    await sleep(100);
                }
                await sleep(150);
                resetResp = await httpJson(`${studio}/api/camera/gesture`, {
                    method: 'POST',
                    body: { profileId, action: 'reset', ms: 500 }
                });
                await sleep(500);
                afterReset1 = await evalInMainWorld(studio, profileId, probeIdx, `
                    const k = window.__CAMERA_KERNEL__;
                    return { ok: k?.ok, framesDrawn: k?.framesDrawn || 0, actionTriggerCount: k?.actionTriggerCount || 0, currentAction: k?.currentAction ?? null };
                `);
                await sleep(450);
                afterReset2 = await evalInMainWorld(studio, profileId, probeIdx, `
                    const k = window.__CAMERA_KERNEL__;
                    return { ok: k?.ok, framesDrawn: k?.framesDrawn || 0, actionTriggerCount: k?.actionTriggerCount || 0, currentAction: k?.currentAction ?? null };
                `);
            } finally {
                writeAtomic(actionPath, '');
                unregister();
            }

            const any500 = statuses.some((s) => s.status >= 500) || (resetResp?.status || 500) >= 500;
            const statusMismatch = statuses.filter((s) => s.status !== s.expect);
            const triggerDelta = (afterReset2?.actionTriggerCount || 0) - (before?.actionTriggerCount || 0);
            const pass = Boolean(
                !any500 &&
                statusMismatch.length === 0 &&
                resetResp?.status === 200 &&
                afterReset1?.ok === true &&
                afterReset2?.ok === true &&
                afterReset1.framesDrawn > before.framesDrawn &&
                afterReset2.framesDrawn > afterReset1.framesDrawn &&
                triggerDelta >= 4 &&
                afterReset1.currentAction === null &&
                afterReset2.currentAction === null
            );
            record(
                9,
                '9. 高频动作风暴与 reset 恢复 (100ms 间隔混非法动作)',
                '无 500、合法 200/非法 400、framesDrawn 持续增长、actionTriggerCount 递增、reset 后 currentAction=null',
                `storm=${statuses.map((s) => `${s.action}:${s.status}`).join(',')} reset:${resetResp?.status}; trigger +${triggerDelta}, frames ${before?.framesDrawn}->${afterReset1?.framesDrawn}->${afterReset2?.framesDrawn}, curAction=${afterReset2?.currentAction}`,
                pass
            );
        }

        // ---- 10. 极端 constraints 冲击 + 无 AudioContext 多轨生命周期 ----
        if (shouldRun(10)) {
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 10');
            const cfgPath = path.join(facecamDir, 'config.json');
            const defaultCfg = JSON.parse(fs.readFileSync(cfgPath, 'utf8'));
            const expectDefaultW = defaultCfg.width;
            const expectDefaultH = defaultCfg.height;

            const obs = await evalInMainWorld(studio, profileId, probeIdx, `
                const origAC = window.AudioContext;
                const origWAC = window.webkitAudioContext;
                let acCtorCount = 0;
                const makeSpyCtor = (Orig) => {
                    if (typeof Orig !== 'function') return Orig;
                    return function AudioContextSpy(...a) {
                        acCtorCount += 1;
                        return new Orig(...a);
                    };
                };
                if (origAC) window.AudioContext = makeSpyCtor(origAC);
                if (origWAC) window.webkitAudioContext = makeSpyCtor(origWAC);

                const out = { steps: {} };
                try {
                    // 1) exact 1280x720
                    const s1 = await navigator.mediaDevices.getUserMedia({ video: { width: { exact: 1280 }, height: { exact: 720 } } });
                    const t1 = s1.getVideoTracks()[0];
                    out.steps.exact1280 = { w: t1.getSettings().width, h: t1.getSettings().height };
                    s1.getTracks().forEach(t => t.stop());

                    // 2) exact 4000x4000 -> OverconstrainedError
                    try {
                        const sBad = await navigator.mediaDevices.getUserMedia({ video: { width: { exact: 4000 }, height: { exact: 4000 } } });
                        sBad.getTracks().forEach(t => t.stop());
                        out.steps.exact4000 = { threw: false };
                    } catch (e) {
                        out.steps.exact4000 = { threw: true, name: e?.name || '', constraint: e?.constraint || '' };
                    }

                    // 3) exact 160x120
                    const s2 = await navigator.mediaDevices.getUserMedia({ video: { width: { exact: 160 }, height: { exact: 120 } } });
                    const t2 = s2.getVideoTracks()[0];
                    out.steps.exact160 = { w: t2.getSettings().width, h: t2.getSettings().height };
                    s2.getTracks().forEach(t => t.stop());

                    // 4) { video: true, audio: true } -> zero AudioContext + synthetic audio clone/stop lifecycle
                    const sAv = await navigator.mediaDevices.getUserMedia({ video: true, audio: true });
                    const aTracks = sAv.getAudioTracks();
                    const a0 = aTracks[0] || null;
                    let cloneDistinct = false;
                    let cloneEndedOnly = false;
                    let origEndedEvent = false;
                    let origEndedState = null;
                    let audioLenAfterStop = null;
                    if (a0) {
                        const cloned = a0.clone();
                        cloneDistinct = Boolean(cloned && cloned.kind === 'audio' && cloned.readyState === 'live' && cloned.id !== a0.id);
                        cloned.stop();
                        cloneEndedOnly = Boolean(cloned.readyState === 'ended' && a0.readyState === 'live');
                        a0.addEventListener('ended', () => { origEndedEvent = true; });
                        a0.stop();
                        origEndedState = a0.readyState;
                        audioLenAfterStop = sAv.getAudioTracks().length;
                    }
                    out.steps.audioVideo = {
                        audioTrackCount: aTracks.length,
                        audioKind: a0?.kind || null,
                        cloneDistinct,
                        cloneEndedOnly,
                        origEndedEvent,
                        origEndedState,
                        audioLenAfterStop,
                        acCtorCount
                    };
                    sAv.getTracks().forEach(t => t.stop());

                    // 5) { video: true } -> restore default 960x720 with no residue & shadowCameraActive === true
                    const sFinal = await navigator.mediaDevices.getUserMedia({ video: true });
                    const tf = sFinal.getVideoTracks()[0];
                    const sf = tf.getSettings();
                    const kLive = window.__CAMERA_KERNEL__ ? JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)) : null;
                    out.steps.restoreDefault = {
                        w: sf.width,
                        h: sf.height,
                        kernelW: kLive?.w,
                        kernelH: kLive?.h,
                        shadowCameraActive: kLive?.shadowCameraActive
                    };
                    sFinal.getTracks().forEach(t => t.stop());
                } finally {
                    window.AudioContext = origAC;
                    window.webkitAudioContext = origWAC;
                }
                return out;
            `, 18000);

            const st = obs?.steps || {};
            const pass = Boolean(
                obs &&
                !obs.__threw &&
                !obs.__timeout &&
                st.exact1280?.w === 1280 &&
                st.exact1280?.h === 720 &&
                st.exact4000?.threw === true &&
                st.exact4000?.name === 'OverconstrainedError' &&
                st.exact160?.w === 160 &&
                st.exact160?.h === 120 &&
                st.audioVideo?.audioTrackCount === 1 &&
                st.audioVideo?.acCtorCount === 0 &&
                st.audioVideo?.cloneDistinct === true &&
                st.audioVideo?.cloneEndedOnly === true &&
                st.audioVideo?.origEndedEvent === true &&
                st.audioVideo?.origEndedState === 'ended' &&
                st.audioVideo?.audioLenAfterStop === 0 &&
                st.restoreDefault?.w === expectDefaultW &&
                st.restoreDefault?.h === expectDefaultH &&
                st.restoreDefault?.kernelW === expectDefaultW &&
                st.restoreDefault?.kernelH === expectDefaultH &&
                st.restoreDefault?.shadowCameraActive === true
            );
            record(
                10,
                '10. 极端 constraints 冲击 + 无 AudioContext 多轨生命周期',
                `1280x720 -> 4000x4000 OverconstrainedError -> 160x120 -> 音视频(AC=0,clone/stop) -> 恢复 ${expectDefaultW}x${expectDefaultH} 且 shadowCameraActive=true`,
                `1280=${st.exact1280?.w}x${st.exact1280?.h}, 4000=${st.exact4000?.name}, 160=${st.exact160?.w}x${st.exact160?.h}, AV(AC=${st.audioVideo?.acCtorCount},clone=${st.audioVideo?.cloneDistinct}/${st.audioVideo?.cloneEndedOnly},ended=${st.audioVideo?.origEndedEvent}/${st.audioVideo?.origEndedState}), 恢复=${st.restoreDefault?.w}x${st.restoreDefault?.h} shadow=${st.restoreDefault?.shadowCameraActive}`,
                pass
            );
        }

        // ---- 11. 截断/半写坏 JSON 防御 ----
        if (shouldRun(11)) {
            const cfgPath = path.join(facecamDir, 'config.json');
            const cfgBak = fs.readFileSync(cfgPath, 'utf8');
            const origCfg = JSON.parse(cfgBak);
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 11');
            const unregister = cleanup.registerContentBackup(cfgPath, cfgBak);

            const before = await evalInMainWorld(studio, profileId, probeIdx, `
                const k = window.__CAMERA_KERNEL__;
                return { ok: k?.ok, w: k?.w, h: k?.h, framesDrawn: k?.framesDrawn || 0, framesReady: k?.framesReady };
            `);

            let during1 = null;
            let during2 = null;
            let hotReloadObs = null;
            let restoredObs = null;
            const probeW = origCfg.width === 800 ? 640 : 800;
            const probeH = origCfg.height === 600 ? 480 : 600;
            try {
                // Simulate power-loss half-written JSON
                writeAtomic(cfgPath, '{"width":960');
                await sleep(750);
                during1 = await evalInMainWorld(studio, profileId, probeIdx, `
                    const k = window.__CAMERA_KERNEL__;
                    return { ok: k?.ok, w: k?.w, h: k?.h, framesDrawn: k?.framesDrawn || 0, framesReady: k?.framesReady };
                `);
                await sleep(550);
                during2 = await evalInMainWorld(studio, profileId, probeIdx, `
                    const k = window.__CAMERA_KERNEL__;
                    return { ok: k?.ok, w: k?.w, h: k?.h, framesDrawn: k?.framesDrawn || 0, framesReady: k?.framesReady };
                `);

                // Write a valid modified config.json to prove hot-reload still works after corrupt JSON
                const modified = { ...origCfg, width: probeW, height: probeH };
                writeAtomic(cfgPath, JSON.stringify(modified, null, 2));
                touchMtime(cfgPath);
                await sleep(900);
                hotReloadObs = await evalInMainWorld(studio, profileId, probeIdx, `
                    const st = await navigator.mediaDevices.getUserMedia({ video: true });
                    const s = st.getVideoTracks()[0].getSettings();
                    st.getTracks().forEach(t => t.stop());
                    return { w: s.width, h: s.height, ok: window.__CAMERA_KERNEL__?.ok };
                `);
            } finally {
                writeAtomic(cfgPath, cfgBak);
                touchMtime(cfgPath);
                unregister();
                await sleep(900);
                restoredObs = await evalInMainWorld(studio, profileId, probeIdx, `
                    const st = await navigator.mediaDevices.getUserMedia({ video: true });
                    const s = st.getVideoTracks()[0].getSettings();
                    st.getTracks().forEach(t => t.stop());
                    return { w: s.width, h: s.height, ok: window.__CAMERA_KERNEL__?.ok };
                `);
            }

            const pass = Boolean(
                during1?.ok === true &&
                during2?.ok === true &&
                during1.framesReady === true &&
                during2.framesReady === true &&
                during1.w === before.w &&
                during2.w === before.w &&
                during1.framesDrawn > before.framesDrawn &&
                during2.framesDrawn > during1.framesDrawn &&
                hotReloadObs?.w === probeW &&
                hotReloadObs?.h === probeH &&
                restoredObs?.w === origCfg.width &&
                restoredObs?.h === origCfg.height
            );
            record(
                11,
                '11. 截断/半写坏 JSON 防御 (config.json 写入 {"width":960)',
                `保留旧有效配置(${before?.w}x${before?.h})、framesDrawn 零中断；恢复合法 JSON 后热更新生效`,
                `坏JSON期间 ${during2?.w}x${during2?.h} frames ${before?.framesDrawn}->${during1?.framesDrawn}->${during2?.framesDrawn} → 热更新 ${hotReloadObs?.w}x${hotReloadObs?.h} → 还原 ${restoredObs?.w}x${restoredObs?.h}`,
                pass
            );
        }

        // ---- 12. 长稳节拍与 AE 约束核验 ----
        if (shouldRun(12)) {
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 12');
            // Let any prior scenario's resize/FPN rebuild settle out of the 90-frame presentedFps window
            await sleep(2500);

            const sampleObs = await evalInMainWorld(studio, profileId, probeIdx, `
                const samples = [];
                const tStart = performance.now();
                const take = () => {
                    const k = window.__CAMERA_KERNEL__;
                    return {
                        t: Number((performance.now() - tStart).toFixed(1)),
                        framesDrawn: k?.framesDrawn || 0,
                        timing: k?.timing ? JSON.parse(JSON.stringify(k.timing)) : null,
                        ae: k?.ae ? JSON.parse(JSON.stringify(k.ae)) : null
                    };
                };
                samples.push(take());
                for (let i = 0; i < 10; i += 1) {
                    await new Promise(r => setTimeout(r, 300));
                    samples.push(take());
                }
                return {
                    elapsedMs: Number((performance.now() - tStart).toFixed(1)),
                    samples
                };
            `, 12000);

            const list = Array.isArray(sampleObs?.samples) ? sampleObs.samples : [];
            const first = list[0] || null;
            const last = list[list.length - 1] || null;
            const timing = last?.timing || null;
            const aeGains = list
                .map((s) => s?.ae?.gain)
                .filter((g) => typeof g === 'number' && Number.isFinite(g));
            const minGain = aeGains.length ? Math.min(...aeGains) : null;
            const maxGain = aeGains.length ? Math.max(...aeGains) : null;
            const allGainsInRange = aeGains.length > 0 && aeGains.every((g) => g >= 0.978 && g <= 1.022);
            const dropRate = timing && timing.samples > 0 ? timing.drops / timing.samples : null;
            const pacingValid = timing && (timing.pacing === 'raf' || timing.pacing === 'timeout');
            const vsyncValid = timing && typeof timing.vsyncMs === 'number' && timing.vsyncMs >= 4 && timing.vsyncMs <= 40;
            const fpsValid = timing && typeof timing.presentedFps === 'number' && timing.presentedFps >= 28;
            const dropsValid = dropRate !== null && dropRate <= 0.01;
            const deltaFrames = first && last ? last.framesDrawn - first.framesDrawn : 0;

            const pass = Boolean(
                sampleObs &&
                !sampleObs.__timeout &&
                !sampleObs.__threw &&
                deltaFrames >= 75 &&
                pacingValid &&
                fpsValid &&
                dropsValid &&
                vsyncValid &&
                allGainsInRange
            );
            record(
                12,
                '12. 长稳节拍与 AE 约束核验 (3s 采样窗口)',
                'timing.pacing 有效、presentedFps>=28、drops/samples<=1%、vsyncMs∈[4,40]、ae.gain∈[0.978,1.022]',
                `3s Δframes=${deltaFrames}, pacing=${timing?.pacing}, fps=${timing?.presentedFps}, drops=${timing?.drops}/${timing?.samples}(${dropRate !== null ? (dropRate * 100).toFixed(2) : 'n/a'}%), vsyncMs=${timing?.vsyncMs}, ae.gain=[${minGain},${maxGain}] (n=${aeGains.length})`,
                pass
            );
        }

        // ---- 13. 模拟窗口失焦 (window.blur -> timeout 看门狗 -> window.focus 恢复 rAF) ----
        if (shouldRun(13)) {
            const probeIdx = await findProbePageIndex(studio, profileId);
            assert.ok(probeIdx >= 0, 'probe page not found for scenario 13');

            const readStateAndGreen = async () => evalInMainWorld(studio, profileId, probeIdx, `
                const k = window.__CAMERA_KERNEL__;
                const t = k?.timing || {};
                const v = document.querySelector('video');
                let greenRatioPct = null;
                let rgbMean = null;
                if (v && v.videoWidth > 0 && v.videoHeight > 0) {
                    const c = document.createElement('canvas');
                    c.width = v.videoWidth;
                    c.height = v.videoHeight;
                    const ctx = c.getContext('2d');
                    ctx.drawImage(v, 0, 0);
                    const d = ctx.getImageData(0, 0, c.width, c.height).data;
                    let r = 0, g = 0, b = 0, green = 0;
                    const total = c.width * c.height;
                    for (let i = 0; i < d.length; i += 4) {
                        r += d[i]; g += d[i + 1]; b += d[i + 2];
                        if (d[i + 1] > 120 && d[i] < 80 && d[i + 2] < 80) green += 1;
                    }
                    greenRatioPct = Number(((green * 100) / total).toFixed(4));
                    rgbMean = [Number((r / total).toFixed(2)), Number((g / total).toFixed(2)), Number((b / total).toFixed(2))];
                }
                return {
                    ok: k?.ok,
                    framesDrawn: k?.framesDrawn || 0,
                    pacing: t.pacing || k?.pacing || null,
                    pacingSwitches: typeof k?.pacingSwitches === 'number' ? k.pacingSwitches : (t.pacingSwitches || 0),
                    lastPacingSwitch: k?.lastPacingSwitch || t.lastPacingSwitch || null,
                    presentedFps: t.presentedFps || 0,
                    paintSkips: k?.paintSkips || 0,
                    greenRatioPct,
                    rgbMean
                };
            `, 10000);

            const before = await readStateAndGreen();
            let duringBlur = null;
            let afterFocus = null;
            try {
                await evalInMainWorld(studio, profileId, probeIdx, `
                    window.dispatchEvent(new Event('blur'));
                    return true;
                `, 5000);
                await sleep(2400);
                duringBlur = await readStateAndGreen();
            } finally {
                await evalInMainWorld(studio, profileId, probeIdx, `
                    window.dispatchEvent(new Event('focus'));
                    return true;
                `, 5000).catch(() => {});
            }
            await sleep(1600);
            afterFocus = await readStateAndGreen();

            const blurDeltaFrames = (duringBlur?.framesDrawn || 0) - (before?.framesDrawn || 0);
            const focusDeltaFrames = (afterFocus?.framesDrawn || 0) - (duringBlur?.framesDrawn || 0);
            const switchDelta = (afterFocus?.pacingSwitches || 0) - (before?.pacingSwitches || 0);
            const pass = Boolean(
                before && duringBlur && afterFocus &&
                !before.__threw && !duringBlur.__threw && !afterFocus.__threw &&
                duringBlur.pacing === 'timeout' &&
                blurDeltaFrames >= 45 &&
                duringBlur.greenRatioPct !== null && duringBlur.greenRatioPct < 1 &&
                afterFocus.pacing === 'raf' &&
                afterFocus.presentedFps >= 28 &&
                focusDeltaFrames >= 25 &&
                switchDelta >= 2
            );
            record(
                13,
                '13. 模拟窗口失焦看门狗 (window.blur >=2s -> focus 恢复)',
                'blur 后 pacing=timeout、framesDrawn 持续增长、绿屏<1%；focus 后恢复 pacing=raf、presentedFps>=28 且 pacingSwitches+2',
                `frames ${before?.framesDrawn}->${duringBlur?.framesDrawn}(+${blurDeltaFrames})->${afterFocus?.framesDrawn}(+${focusDeltaFrames}), pacing ${before?.pacing}->${duringBlur?.pacing}(${duringBlur?.lastPacingSwitch?.reason})->${afterFocus?.pacing}(${afterFocus?.lastPacingSwitch?.reason}), switches ${before?.pacingSwitches}->${afterFocus?.pacingSwitches}(+${switchDelta}), green=${duringBlur?.greenRatioPct}%, fps=${afterFocus?.presentedFps}`,
                pass
            );
        }
    } finally {
        cleanup.runAllSync('suite-finally');
        cleanup.uninstallSignalHandlers();
    }

    if (jsonOut) {
        const outPath = path.resolve(jsonOut);
        fs.mkdirSync(path.dirname(outPath), { recursive: true });
        const report = {
            generatedAt: new Date().toISOString(),
            studio,
            profileId,
            probeUrl,
            only: selected ? Array.from(selected).sort((a, b) => a - b) : null,
            summary: {
                total: results.length,
                passed: results.filter((r) => r.verdict === 'PASS').length,
                failed: results.filter((r) => r.verdict !== 'PASS').length
            },
            scenarios: results
        };
        writeAtomic(outPath, JSON.stringify(report, null, 2));
    }

    return results;
}

function printMarkdownTable(rows) {
    console.log('| 场景 | 预期 | 实测 | 结论 |');
    console.log('| :--- | :--- | :--- | :--- |');
    for (const r of rows) {
        console.log(`| ${r.scene} | ${r.expected} | ${r.actual} | ${r.verdict} |`);
    }
}

const isUnderNodeTest = Boolean(process.env.NODE_TEST_CONTEXT) || process.execArgv.some((a) => a === '--test' || a.startsWith('--test-'));
const isMain = !isUnderNodeTest && Boolean(process.argv[1]) && path.resolve(process.argv[1]) === path.resolve(__filename);

if (isMain) {
    const opts = parseCliArgs(process.argv.slice(2));
    const rows = await runLiveChaosSuite(opts);
    printMarkdownTable(rows);
    const failed = rows.filter((r) => r.verdict !== 'PASS');
    process.exit(failed.length === 0 ? 0 : 1);
} else {
    // Registered under `node --test`: run live suite when CAMOUFOX_CHAOS_LIVE=1, else offline chaos unit checks
    const withMockGeckoGlobals = async (fn) => {
        const prevActor = globalThis.JSWindowActorChild;
        const prevServices = globalThis.Services;
        const prevCu = globalThis.Cu;
        globalThis.JSWindowActorChild = class {};
        globalThis.Cu = {
            cloneInto: (v) => v,
            exportFunction: (f) => f,
            waiveXrays: (v) => v,
            unwaiveXrays: (v) => v
        };
        globalThis.Services = {
            prefs: {
                getBoolPref: (_k, d) => d,
                getIntPref: (_k, d) => d,
                getStringPref: (_k, d) => d
            }
        };
        try {
            const mod = await import(`../camera/kernel/child.sys.mjs?chaos=${Date.now()}-${Math.floor(Math.random() * 1e6)}`);
            return await fn(mod);
        } finally {
            globalThis.JSWindowActorChild = prevActor;
            globalThis.Services = prevServices;
            globalThis.Cu = prevCu;
        }
    };

    test('camera chaos fault-tolerance invariants (offline mode unless CAMOUFOX_CHAOS_LIVE=1)', async () => {
        if (process.env.CAMOUFOX_CHAOS_LIVE === '1') {
            const rows = await runLiveChaosSuite();
            printMarkdownTable(rows);
            assert.equal(rows.filter((r) => r.verdict !== 'PASS').length, 0);
            return;
        }

        await withMockGeckoGlobals(async ({ CamInjChild }) => {
            const child = new CamInjChild();
            child._xrayWin = {};
            child._pageWin = { Uint8Array };
            child._publishKernelDiag = () => {};

            // 1) Out-of-range config width=100000 must clamp <= CAP_MAX_WIDTH (1280)
            await child._applyPackPayload({ config: { width: 100000, height: 720, maxWidth: 1920, maxHeight: 1080 } });
            assert.equal(child._cfg.width, 1280);
            assert.equal(child._kernelDiag.configClamped?.requested?.[0], 100000);
            assert.deepEqual(child._kernelDiag.configClamped?.applied, [1280, 720]);

            // 2) Corrupt base64 idle frames set _kernelDiag.error without throwing
            await child._applyPackPayload({ idle: ['!!!not-valid-base64!!!'] });
            assert.equal(child._kernelDiag.framesReady, false);
            assert.match(String(child._kernelDiag.error || ''), /idle frame decode failed/);

            // 3) Missing action returns false without throwing
            assert.equal(child._triggerAction('turn', 1000), false);
            assert.equal(child._curAction, null);
        });
    });

    test('offline chaos: rapid action burst + invalid action + stale seq + reset state transitions', async () => {
        if (process.env.CAMOUFOX_CHAOS_LIVE === '1') return;

        await withMockGeckoGlobals(async ({ CamInjChild }) => {
            const child = new CamInjChild();
            child._xrayWin = {};
            child._pageWin = { Uint8Array };
            child._publishKernelDiag = () => {};
            child._actionsRaw = {
                blink: ['AAAA'],
                left: ['BBBB'],
                turn: ['CCCC']
            };
            child._ensureActionDecoded = async (name) => {
                const list = [{ width: 640, height: 480, tag: name }];
                child._actionBitmaps.set(name, list);
                return list;
            };
            child._paintCurrentFrame = () => true;

            // Fire rapid burst via receiveMessage
            child.receiveMessage({ name: 'CamInj:Action', data: { action: 'blink', ms: 900, seq: 1 } });
            assert.equal(child._curAction, 'blink');
            assert.equal(child._kernelDiag.actionTriggerCount, 1);

            // Invalid action must be rejected without clobbering active action or bumping count
            child.receiveMessage({ name: 'CamInj:Action', data: { action: '不存在', ms: 900, seq: 2 } });
            assert.equal(child._curAction, 'blink');
            assert.equal(child._kernelDiag.actionTriggerCount, 1);

            // Stale / duplicate seq must be ignored
            child.receiveMessage({ name: 'CamInj:Action', data: { action: 'left', ms: 900, seq: 2 } });
            assert.equal(child._curAction, 'blink');
            assert.equal(child._kernelDiag.actionTriggerCount, 1);

            // Rapid valid transitions
            child.receiveMessage({ name: 'CamInj:Action', data: { action: 'left', ms: 900, seq: 3 } });
            child.receiveMessage({ name: 'CamInj:Action', data: { action: 'turn', ms: 900, seq: 4 } });
            assert.equal(child._curAction, 'turn');
            assert.equal(child._kernelDiag.actionTriggerCount, 3);
            assert.equal(child._kernelDiag.lastAction, 'turn');

            // Reset clears _curAction cleanly
            child.receiveMessage({ name: 'CamInj:Action', data: { action: 'reset', ms: 500, seq: 5 } });
            assert.equal(child._curAction, null);
            assert.equal(child._actionUntil, 0);
            assert.equal(child._kernelDiag.actionTriggerCount, 3);
        });
    });

    test('offline chaos: OverconstrainedError + synthetic audio track lifecycle with zero AudioContext', async () => {
        if (process.env.CAMOUFOX_CHAOS_LIVE === '1') return;

        await withMockGeckoGlobals(async ({ CamInjChild }) => {
            let audioContextCtorCount = 0;

            class MockDOMException extends Error {
                constructor(message, name) {
                    super(message);
                    this.name = name || 'DOMException';
                }
            }
            class MockOverconstrainedError extends Error {
                constructor(constraint, message) {
                    super(message);
                    this.name = 'OverconstrainedError';
                    this.constraint = constraint || '';
                }
            }
            class MockMediaStream {
                constructor(tracks = []) {
                    this._tracks = [...tracks];
                }
                getVideoTracks() { return this._tracks.filter((t) => t.kind === 'video'); }
                getAudioTracks() { return this._tracks.filter((t) => t.kind === 'audio'); }
                getTracks() { return [...this._tracks]; }
                getTrackById(id) { return this._tracks.find((t) => t.id === id) || null; }
                removeTrack(tr) {
                    const idx = this._tracks.indexOf(tr);
                    if (idx >= 0) this._tracks.splice(idx, 1);
                }
            }
            const makeMockVideoTrack = () => ({
                kind: 'video',
                id: `vid-${Math.random().toString(16).slice(2)}`,
                readyState: 'live',
                enabled: true,
                muted: false,
                getSettings() { return {}; },
                getCapabilities() { return {}; },
                stop() { this.readyState = 'ended'; },
                addEventListener() {}
            });

            const mockCanvas = {
                width: 960,
                height: 720,
                isConnected: true,
                style: { cssText: '' },
                setAttribute() {},
                getContext() {
                    return {
                        globalCompositeOperation: 'source-over',
                        globalAlpha: 1,
                        drawImage() {},
                        save() {},
                        restore() {},
                        fillRect() {},
                        putImageData() {},
                        getImageData() { return { data: new Uint8ClampedArray(64) }; }
                    };
                },
                captureStream() {
                    return new MockMediaStream([makeMockVideoTrack()]);
                }
            };

            const pageWin = {
                Object,
                Array,
                Promise,
                Error,
                TypeError,
                Uint8Array,
                Uint8ClampedArray,
                Event: class MockEvent { constructor(type) { this.type = type; } },
                DOMException: MockDOMException,
                OverconstrainedError: MockOverconstrainedError,
                MediaStream: MockMediaStream,
                AudioContext: function SpyAudioContext() { audioContextCtorCount += 1; },
                webkitAudioContext: function SpyWebkitAudioContext() { audioContextCtorCount += 1; }
            };
            const xrayWin = {
                document: {
                    hidden: false,
                    documentElement: { appendChild() {} },
                    createElement() { return mockCanvas; },
                    addEventListener() {},
                    removeEventListener() {}
                },
                performance: { now: () => performance.now() },
                setTimeout: (fn, ms) => setTimeout(fn, ms),
                clearTimeout: (id) => clearTimeout(id),
                requestAnimationFrame: (cb) => setTimeout(() => cb(performance.now()), 16),
                cancelAnimationFrame: (id) => clearTimeout(id)
            };

            const child = new CamInjChild();
            child._xrayWin = xrayWin;
            child._pageWin = pageWin;
            child._cfg = {
                width: 960,
                height: 720,
                fps: 30,
                label: 'FaceTime HD Camera',
                deviceId: 'dev-offline-1',
                groupId: 'grp-offline-1',
                maxWidth: 1280,
                maxHeight: 720,
                maxFps: 30,
                videoInputCount: 1,
                realProbe: false,
                realProbeDone: false,
                realProbeResult: ''
            };
            child._outWidth = 960;
            child._outHeight = 720;
            child._outFps = 30;
            child._publishKernelDiag = () => {};
            child._paintCurrentFrame = () => true;
            child._markReady();

            try {
                // 1) exact 1280x720
                const s1280 = await child._handleGetUserMedia({ video: { width: { exact: 1280 }, height: { exact: 720 } } });
                assert.equal(s1280.getVideoTracks()[0].getSettings().width, 1280);
                assert.equal(s1280.getVideoTracks()[0].getSettings().height, 720);

                // 2) exact 4000x4000 -> OverconstrainedError
                await assert.rejects(
                    () => child._handleGetUserMedia({ video: { width: { exact: 4000 }, height: { exact: 4000 } } }),
                    (err) => err?.name === 'OverconstrainedError' && err?.constraint === 'width'
                );

                // 3) exact 160x120
                const s160 = await child._handleGetUserMedia({ video: { width: { exact: 160 }, height: { exact: 120 } } });
                assert.equal(s160.getVideoTracks()[0].getSettings().width, 160);
                assert.equal(s160.getVideoTracks()[0].getSettings().height, 120);

                // 4) { video: true, audio: true } -> synthetic audio lifecycle with 0 AudioContext calls
                const sAv = await child._handleGetUserMedia({ video: true, audio: true });
                assert.equal(audioContextCtorCount, 0, 'must never instantiate AudioContext');
                assert.equal(sAv.getVideoTracks()[0].getSettings().width, 960);
                assert.equal(sAv.getVideoTracks()[0].getSettings().height, 720);
                const audioTracks = sAv.getAudioTracks();
                assert.equal(audioTracks.length, 1);
                const a0 = audioTracks[0];
                assert.equal(a0.kind, 'audio');
                assert.equal(a0.readyState, 'live');
                assert.equal(a0.getSettings().sampleRate, 48000);
                assert.equal(sAv.getTrackById(a0.id), a0);

                const cloned = a0.clone();
                assert.notEqual(cloned.id, a0.id);
                assert.equal(cloned.readyState, 'live');
                cloned.stop();
                assert.equal(cloned.readyState, 'ended');
                assert.equal(a0.readyState, 'live');

                let endedFired = false;
                a0.addEventListener('ended', () => { endedFired = true; });
                a0.stop();
                assert.equal(endedFired, true);
                assert.equal(a0.readyState, 'ended');
                assert.equal(sAv.getAudioTracks().length, 0);

                // 5) Audio-only request also creates 0 AudioContext
                const sAudioOnly = await child._handleGetUserMedia({ video: false, audio: true });
                assert.equal(sAudioOnly.getAudioTracks().length, 1);
                assert.equal(sAudioOnly.getVideoTracks().length, 0);
                assert.equal(audioContextCtorCount, 0);

                // 6) { video: true } restores 960x720 with zero residue
                const sRestored = await child._handleGetUserMedia({ video: true });
                assert.equal(sRestored.getVideoTracks()[0].getSettings().width, 960);
                assert.equal(sRestored.getVideoTracks()[0].getSettings().height, 720);
                assert.equal(child._outWidth, 960);
                assert.equal(child._outHeight, 720);
            } finally {
                child._stopDrawLoop();
            }
        });
    });

    test('offline chaos: document.hidden raf <-> timeout fallback + AE hard clamp [0.978, 1.022]', async () => {
        if (process.env.CAMOUFOX_CHAOS_LIVE === '1') return;

        await withMockGeckoGlobals(async ({ CamInjChild }) => {
            const child = new CamInjChild();
            const listeners = new Map();
            const rafTimers = new Map();
            let nextRafId = 1;
            const doc = {
                hidden: false,
                addEventListener(ev, fn) { listeners.set(ev, fn); },
                removeEventListener(ev) { listeners.delete(ev); }
            };
            child._xrayWin = {
                document: doc,
                performance: { now: () => performance.now() },
                setTimeout: (fn, ms) => setTimeout(fn, ms),
                clearTimeout: (id) => clearTimeout(id),
                requestAnimationFrame: (cb) => {
                    const id = nextRafId++;
                    const t = setTimeout(() => {
                        rafTimers.delete(id);
                        cb(performance.now());
                    }, 16);
                    rafTimers.set(id, t);
                    return id;
                },
                cancelAnimationFrame: (id) => {
                    const t = rafTimers.get(id);
                    if (t) clearTimeout(t);
                    rafTimers.delete(id);
                }
            };
            child._pageWin = {};
            child._cfg.fps = 30;
            child._outFps = 30;
            let painted = 0;
            child._paintCurrentFrame = () => { painted += 1; return true; };
            child._publishKernelDiag = () => {};

            try {
                child._startDrawLoop();
                await sleep(300);
                assert.equal(child._timing.pacing, 'raf');
                assert.equal(child._timing.hiddenSwitches, 0);

                doc.hidden = true;
                listeners.get('visibilitychange')?.();
                assert.equal(child._timing.pacing, 'timeout');
                assert.equal(child._timing.hiddenSwitches, 1);

                const p0 = painted;
                const t0 = performance.now();
                await sleep(1050);
                const hiddenFps = (painted - p0) / ((performance.now() - t0) / 1000);
                assert.ok(hiddenFps >= 28, `expected hidden fps >= 28, got ${hiddenFps.toFixed(2)}`);

                doc.hidden = false;
                listeners.get('visibilitychange')?.();
                assert.equal(child._timing.pacing, 'raf');
                assert.equal(child._timing.hiddenSwitches, 2);

                // Verify AE hard clamp [0.978, 1.022] across extreme brightness shocks
                let now = 1000;
                for (const luma of [0.5, 0.01, 0.01, 0.01, 0.99, 0.99, 0.99, 0.48, 0.48, 0.48]) {
                    const g = child._nextExposureGain(luma, now);
                    now += 200;
                    assert.ok(g >= 0.978 && g <= 1.022, `AE gain ${g} escaped [0.978, 1.022]`);
                    assert.ok(child._kernelDiag.ae.gain >= 0.978 && child._kernelDiag.ae.gain <= 1.022);
                }
            } finally {
                child._stopDrawLoop();
            }
        });
    });

    test('offline chaos: CLI flag parser (--only, --json-out, --profile, --studio) and CleanupRegistry restore', () => {
        if (process.env.CAMOUFOX_CHAOS_LIVE === '1') return;

        const parsed = parseCliArgs(['--profile', 'prof-x', '--studio=http://127.0.0.1:9999', '--only', '1,8,11', '--json-out', '/tmp/out.json']);
        assert.equal(parsed.profileId, 'prof-x');
        assert.equal(parsed.studio, 'http://127.0.0.1:9999');
        assert.deepEqual(Array.from(parsed.only).sort((a, b) => a - b), [1, 8, 11]);
        assert.equal(parsed.jsonOut, '/tmp/out.json');
        assert.throws(() => parseOnlyList('0,99'), /Invalid scenario id/);

        const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cleanup-test-'));
        try {
            const cfgFile = path.join(tmpDir, 'config.json');
            const origFile = path.join(tmpDir, 'child.sys.mjs');
            const bakFile = `${origFile}.bak`;
            fs.writeFileSync(cfgFile, '{"width":960}', 'utf8');
            fs.writeFileSync(origFile, 'export const ok = 1;', 'utf8');

            const reg = new CleanupRegistry();
            reg.registerContentBackup(cfgFile, '{"width":960}');
            reg.registerRenameBackup(origFile, bakFile);
            fs.writeFileSync(cfgFile, '{"width":960', 'utf8');
            fs.renameSync(origFile, bakFile);

            reg.runAllSync('test-abort');
            assert.equal(fs.readFileSync(cfgFile, 'utf8'), '{"width":960}');
            assert.equal(fs.existsSync(origFile), true);
            assert.equal(fs.existsSync(bakFile), false);
            assert.equal(reg.size, 0);
        } finally {
            fs.rmSync(tmpDir, { recursive: true, force: true });
        }
    });
}
