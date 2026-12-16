// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Dec 15-16 Signup Tracking, Device Verification Quota,
// Exit-IP Creation Cap, Gmail Upleveling Routing/Fallback, 48h SMS Freshness,
// Sekiro Bridge & 150s Confirmation Timeout Chaos Test Suite.
//
// Targets commits: f98747e, 49b30bf, 49738d7, 41f9cce, 14be00c, 0f9749e
// and AGENTS.md §4, §7, §8, §11.
// 100% isolated on 127.0.0.1 loopback + os.tmpdir() (zero external network,
// zero browser spawns, zero real farm/state touches).

import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { spawn as realSpawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import Module, { createRequire, syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const require = createRequire(import.meta.url);
const { PNG } = require('pngjs');
const jsQR = require('jsqr');

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const REAL_FARM_STATE_DIR = path.join(REPO_ROOT, 'farm', 'state');

// ---------------------------------------------------------------------------
// 0. Pre-Import Snapshot, fs Farm-State Redirect Firewall & Loopback Fetch Guard
// ---------------------------------------------------------------------------
const ENV_KEYS_TO_RESTORE = [
    'NODE_ENV',
    'PING0_GATE',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'CAMOUFOX_FARM_STATE_DIR',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_VAULT_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_LOCK_DIR',
    'PHONE_USAGE_FILE',
    'SIGNUP_TRACKING',
    'SIGNUP_EVENT_SPOOL',
    'SIGNUP_RUNNER_ID',
    'SIGNUP_BATCH_ID',
    'SIGNUP_FLOW_TYPE',
    'SIGNUP_USAGE_HOURS',
    'PHONE_EDGE_BASE',
    'YTV_CTRL',
    'RECEIVE_FRESH_H',
    'RECEIVE_ALLOC_TRIES',
    'RECEIVE_MAX_USES',
    'RECEIVE_PHONE_COOLDOWN_DAYS',
    'IP_ACCOUNT_WINDOW_HOURS',
    'IP_ACCOUNT_LIMIT',
    'SMS_DEVICE_WINDOW_HOURS',
    'SMS_DEVICE_VERIFY_LIMIT',
    'SMS_MAX_USES',
    'SEND_CONFIRM_MS',
    'ALLOW_USED_EXIT',
    'EXIT_COUNTRY',
    'AG_PREFERRED_SIM',
    'QR_ANNOUNCE',
    'QR_DISPATCH_URL',
    'CAMOUFOX_VAULT_MODE',
    'CAMOUFOX_VAULT_URL',
    'ANTIGRAVITY_OAUTH_CLIENT_SECRET',
];

const savedEnv = new Map(
    ENV_KEYS_TO_RESTORE.map((k) => [
        k,
        Object.prototype.hasOwnProperty.call(process.env, k) ? process.env[k] : undefined,
    ])
);

function snapshotRealFarmState() {
    if (!fs.existsSync(REAL_FARM_STATE_DIR)) {
        return { exists: false, entries: [] };
    }
    const entries = fs.readdirSync(REAL_FARM_STATE_DIR)
        .sort()
        .map((name) => {
            const full = path.join(REAL_FARM_STATE_DIR, name);
            const st = fs.lstatSync(full);
            return `${name}:${st.isDirectory() ? 'd' : 'f'}:${st.size}:${Math.trunc(st.mtimeMs)}`;
        });
    return { exists: true, entries };
}

const realFarmStateBefore = snapshotRealFarmState();

const rawMkDirSync = fs.mkdirSync.bind(fs);
const rawWriteFileSync = fs.writeFileSync.bind(fs);
const rawAppendFileSync = fs.appendFileSync.bind(fs);
const rawReadFileSync = fs.readFileSync.bind(fs);
const rawExistsSync = fs.existsSync.bind(fs);
const rawChmodSync = fs.chmodSync.bind(fs);
const rawRmSync = fs.rmSync.bind(fs);
const rawRealpathSync = fs.realpathSync.bind(fs);

const tmpRoot = rawRealpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'dec17-signup-quota-chaos-')));
const isolatedFarmStateDir = path.join(tmpRoot, 'farm-state');
const isolatedVaultStateDir = path.join(tmpRoot, 'vault-state');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
const isolatedLocksDir = path.join(tmpRoot, 'locks');
const isolatedSpoolPath = path.join(tmpRoot, 'spool', 'verification-events.jsonl');

for (const dir of [isolatedFarmStateDir, isolatedVaultStateDir, isolatedProfilesDir, isolatedLocksDir, path.dirname(isolatedSpoolPath)]) {
    rawMkDirSync(dir, { recursive: true, mode: 0o700 });
}

// Intercept any hardcoded REPO_ROOT/farm/state/* accesses (e.g. recovery-phone.mjs,
// antigravity-oauth.mjs) and transparently redirect them into isolatedFarmStateDir
// so real farm/state is physically untouchable while recording hardcoded-path hits.
const hardcodedStateHits = [];
function redirectIfRealFarmState(target) {
    if (typeof target !== 'string' && !(target instanceof URL)) return target;
    const rawStr = target instanceof URL ? fileURLToPath(target) : String(target);
    const resolved = path.resolve(rawStr);
    const rel = path.relative(REAL_FARM_STATE_DIR, resolved);
    if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
        hardcodedStateHits.push(resolved);
        return rel === '' ? isolatedFarmStateDir : path.join(isolatedFarmStateDir, rel);
    }
    return target;
}

fs.mkdirSync = (p, opts) => rawMkDirSync(redirectIfRealFarmState(p), opts);
fs.writeFileSync = (p, data, opts) => rawWriteFileSync(redirectIfRealFarmState(p), data, opts);
fs.appendFileSync = (p, data, opts) => rawAppendFileSync(redirectIfRealFarmState(p), data, opts);
fs.readFileSync = (p, opts) => rawReadFileSync(redirectIfRealFarmState(p), opts);
fs.existsSync = (p) => rawExistsSync(redirectIfRealFarmState(p));
fs.chmodSync = (p, mode) => rawChmodSync(redirectIfRealFarmState(p), mode);
syncBuiltinESMExports();

// Global fetch firewall: strictly permit 127.0.0.1 / localhost loopback only.
const ORIGINAL_FETCH = globalThis.fetch;
const externalNetworkAttempts = [];
function isAllowedLoopbackUrl(rawUrl) {
    try {
        const u = new URL(String(rawUrl));
        return (u.protocol === 'http:' || u.protocol === 'https:')
            && (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]');
    } catch {
        return false;
    }
}

globalThis.fetch = async (input, init) => {
    const url = typeof input === 'string'
        ? input
        : (input instanceof URL ? input.href : String(input?.url || input));
    if (!isAllowedLoopbackUrl(url)) {
        externalNetworkAttempts.push(url);
        throw Object.assign(
            new Error(`EXTERNAL_NETWORK_FORBIDDEN: blocked non-loopback fetch to ${url}`),
            { code: 'EXTERNAL_NETWORK_FORBIDDEN' }
        );
    }
    return ORIGINAL_FETCH(input, init);
};

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG, Lifecycle Tracking & Loopback Mock Edge Server
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261217;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261217;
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

function shuffleInPlace(rng, arr) {
    for (let i = arr.length - 1; i > 0; i -= 1) {
        const j = Math.floor(rng() * (i + 1));
        const tmp = arr[i];
        arr[i] = arr[j];
        arr[j] = tmp;
    }
    return arr;
}

const cleanups = new Set();
function trackCleanup(fn) {
    cleanups.add(fn);
    return fn;
}

const unhandledRejections = [];
const onUnhandledRejection = (err) => { unhandledRejections.push(err); };
process.on('unhandledRejection', onUnhandledRejection);

async function startLoopbackServer(handler) {
    const sockets = new Set();
    const server = http.createServer(async (req, res) => {
        try {
            const chunks = [];
            for await (const chunk of req) chunks.push(chunk);
            const bodyText = Buffer.concat(chunks).toString('utf8');
            let bodyJson = null;
            if (bodyText) {
                try { bodyJson = JSON.parse(bodyText); } catch { bodyJson = null; }
            }
            const url = new URL(req.url || '/', 'http://127.0.0.1');
            await handler({ req, res, url, bodyText, bodyJson });
        } catch (err) {
            if (!res.headersSent) {
                res.writeHead(500, { 'content-type': 'application/json', connection: 'close' });
            }
            res.end(JSON.stringify({ ok: false, error: String(err?.message || err) }));
        }
    });
    server.on('connection', (sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
    });
    await new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(0, '127.0.0.1', resolve);
    });
    const port = server.address().port;
    const close = async () => {
        for (const s of sockets) {
            try { s.destroy(); } catch { /* ignore */ }
        }
        sockets.clear();
        await new Promise((resolve) => server.close(() => resolve()));
    };
    const cleanupFn = trackCleanup(close);
    return {
        port,
        baseUrl: `http://127.0.0.1:${port}`,
        close: async () => {
            cleanups.delete(cleanupFn);
            await close();
        },
    };
}

function sendJson(res, status, payload) {
    const body = JSON.stringify(payload);
    res.writeHead(status, {
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(body),
        connection: 'close',
    });
    res.end(body);
}

// Shared programmable loopback phone-edge server bound BEFORE importing modules
// that snapshot PHONE_EDGE_BASE at module evaluation time.
let activeEdgeRouteHandler = async ({ res, url }) => {
    if (url.pathname === '/healthz') {
        res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
        res.end('ok');
        return;
    }
    sendJson(res, 404, { ok: false, error: 'unhandled_edge_route', path: url.pathname });
};

const sharedEdgeServer = await startLoopbackServer(async (ctx) => {
    await activeEdgeRouteHandler(ctx);
});

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_FARM_STATE_DIR = isolatedFarmStateDir;
process.env.GMAIL_CREATOR_STATE_DIR = isolatedVaultStateDir;
process.env.CAMOUFOX_VAULT_STATE_DIR = isolatedVaultStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_LOCK_DIR = isolatedLocksDir;
process.env.PHONE_USAGE_FILE = path.join(isolatedFarmStateDir, 'phone-usage.jsonl');
process.env.SIGNUP_EVENT_SPOOL = isolatedSpoolPath;
process.env.PHONE_EDGE_BASE = sharedEdgeServer.baseUrl;
process.env.QR_ANNOUNCE = '0';
process.env.CAMOUFOX_VAULT_MODE = 'local';
delete process.env.CAMOUFOX_VAULT_URL;
delete process.env.QR_DISPATCH_URL;

// ---------------------------------------------------------------------------
// 2. Import Real Production Modules & Compile Live Harness for CLI Entrypoints
// ---------------------------------------------------------------------------
const signupTrackerMod = await import('../farm/core/signup-tracker.mjs');
const gmailUplevelingMod = await import('../farm/core/gmail-upleveling.mjs');
const gmailPhoneVerifyMod = await import('../farm/core/gmail-phone-verify.mjs');
const dpvSmsMod = await import('../farm/core/dpv-sms.mjs');
const phoneDedupeMod = await import('../farm/core/phone-dedupe.mjs');
const recoveryPhoneMod = await import('../farm/core/recovery-phone.mjs');
const antigravityOauthMod = await import('../farm/core/antigravity-oauth.mjs');
const resourceLockMod = await import('../farm/core/resource-lock.mjs');
const stateDirMod = await import('../farm/core/state-dir.mjs');
const qrSignupMod = await import('../farm/src/gmail/qr-signup.mjs');
const { encodeQrMatrix } = await import('../fingerprint/shared/proxy-qr.mjs');

// Dynamically compile an importable harness directly from the REAL live source of
// ops/scripts/batch_sms.mjs (lines 1..1411 before top-level `await provisionExits(N)`),
// injecting ONLY loopback spawn + virtual-clock poll hooks so zero external binaries
// or real browsers are ever invoked.
const batchSmsState = {
    probePortToEntry: new Map(),
    entryToIp: new Map(),
    ipToGeo: new Map(),
    onPollTick: null,
};

globalThis.__TEST_BATCH_SMS_SLEEP__ = async (_ms) => {};
globalThis.__TEST_BATCH_SMS_POLL_SLEEP__ = async (ms) => {
    if (typeof batchSmsState.onPollTick === 'function') {
        await batchSmsState.onPollTick(ms);
    }
};

function makeFakeChildProcess(runFn) {
    const proc = new EventEmitter();
    proc.stdout = new EventEmitter();
    proc.stderr = new EventEmitter();
    proc.killed = false;
    proc.kill = () => {
        proc.killed = true;
    };
    queueMicrotask(async () => {
        try {
            const res = await runFn(proc);
            if (res && typeof res.stdout === 'string' && res.stdout.length > 0) {
                proc.stdout.emit('data', Buffer.from(res.stdout, 'utf8'));
            }
            if (res && typeof res.stderr === 'string' && res.stderr.length > 0) {
                proc.stderr.emit('data', Buffer.from(res.stderr, 'utf8'));
            }
            const code = res && typeof res.code === 'number' ? res.code : 0;
            proc.emit('exit', code);
            proc.emit('close', code);
        } catch (err) {
            proc.emit('error', err);
        }
    });
    return proc;
}

globalThis.__TEST_BATCH_SMS_SPAWN__ = (cmd, args = []) => {
    const argv = Array.isArray(args) ? args.map(String) : [];
    if (cmd === 'node' && argv.some((a) => a.endsWith('http2socks.mjs'))) {
        const upIdx = argv.indexOf('--upstream');
        const portIdx = argv.indexOf('--port');
        const entry = upIdx >= 0 ? argv[upIdx + 1] : '';
        const port = portIdx >= 0 ? argv[portIdx + 1] : '';
        if (port) batchSmsState.probePortToEntry.set(String(port), entry);
        const proc = new EventEmitter();
        proc.kill = () => {
            if (port) batchSmsState.probePortToEntry.delete(String(port));
        };
        return proc;
    }
    if (cmd === 'lsof') {
        return makeFakeChildProcess(async () => ({ code: 0, stdout: '' }));
    }
    if (cmd === 'curl') {
        return makeFakeChildProcess(async () => {
            const targetUrl = argv[argv.length - 1] || '';
            const proxyIdx = argv.indexOf('-x');
            const proxyArg = proxyIdx >= 0 ? argv[proxyIdx + 1] : '';
            const writeCodeOnly = argv.includes('%{http_code}');

            if (targetUrl === 'https://ipinfo.io/ip') {
                const portMatch = /:(\d+)$/.exec(proxyArg);
                const port = portMatch ? portMatch[1] : '';
                const entry = batchSmsState.probePortToEntry.get(port) || '';
                const ip = batchSmsState.entryToIp.get(entry) || '';
                return { code: ip ? 0 : 28, stdout: ip };
            }
            const infoMatch = /^https:\/\/ipinfo\.io\/([^/]+)\/json$/.exec(targetUrl);
            if (infoMatch) {
                const ip = infoMatch[1];
                const geo = batchSmsState.ipToGeo.get(ip) || { ip, country: 'VN', city: 'Hanoi', region: 'Ha Noi', org: 'AS7552 Viettel Group' };
                return { code: 0, stdout: JSON.stringify(geo) };
            }
            if (!isAllowedLoopbackUrl(targetUrl)) {
                externalNetworkAttempts.push(targetUrl);
                return { code: 1, stdout: '', stderr: `Blocked external curl: ${targetUrl}` };
            }
            const resp = await ORIGINAL_FETCH(targetUrl);
            const text = await resp.text();
            if (writeCodeOnly) {
                return { code: 0, stdout: String(resp.status) };
            }
            return { code: 0, stdout: text };
        });
    }
    throw new Error(`Unexpected batch_sms spawn command in isolated test: ${cmd} ${argv.join(' ')}`);
};

async function loadLiveBatchSmsHarness() {
    const srcPath = path.join(REPO_ROOT, 'ops', 'scripts', 'batch_sms.mjs');
    const rawSource = rawReadFileSync(srcPath, 'utf8');
    const entryMarker = '\nconst exits = await provisionExits(N);';
    const cutIdx = rawSource.indexOf(entryMarker);
    assert.ok(cutIdx > 0, 'Expected to locate top-level provisionExits(N) marker in ops/scripts/batch_sms.mjs');

    const transformed = rawSource
        .slice(0, cutIdx)
        .replace(
            "import { spawn } from 'node:child_process';",
            'const spawn = globalThis.__TEST_BATCH_SMS_SPAWN__;'
        )
        .replace(
            "const ROOT = new URL('../../', import.meta.url).pathname.replace(/\\/$/, '');",
            `const ROOT = ${JSON.stringify(REPO_ROOT)};`
        )
        .replace(
            'const sleep = (ms) => new Promise((r) => setTimeout(r, ms));',
            'const sleep = (ms) => globalThis.__TEST_BATCH_SMS_SLEEP__(ms);'
        )
        .replace(
            'await new Promise((r) => setTimeout(r, 4500));',
            'await globalThis.__TEST_BATCH_SMS_SLEEP__(4500);'
        )
        .replace(
            'await new Promise((rr) => setTimeout(rr, 4000));',
            'await globalThis.__TEST_BATCH_SMS_POLL_SLEEP__(4000);'
        )
        .replace(
            'A = (await AP.openAccountBrowser({',
            'const __openAccountBrowser = globalThis.__TEST_BATCH_SMS_OPEN_BROWSER__ || AP.openAccountBrowser;\n    A = (await __openAccountBrowser({'
        )
        + `\nexport function __resetBatchSmsState() {
  serverSmsDeviceUsage = new Map();
  vaultSmsDeviceUsage = new Map();
  pendingPhoneUsageByEmail.clear();
  lastHeal = 0;
  activeTracker = null;
}
export function __setActiveSignupTracker(tr) {
  activeTracker = tr;
}
export {
  provisionExits,
  collectRollingExitIpAccountSets,
  guardAndAdoptExitIpDrift,
  switchProxy,
  runOne,
  passGateBySms,
  recordPhone,
  drainPendingPhoneUsage,
  appendLedgerRow,
  startActiveSignupTracker,
  finishActiveSignupTracker,
  pageQuota,
  pageAdvanced,
  SEND_CONFIRM_MS,
  MAX_SMS_DEVICES,
  LEDGER,
  PHONE_USAGE,
};\n`;

    const harnessFile = path.join(tmpRoot, 'batch_sms.live-harness.mjs');
    rawWriteFileSync(harnessFile, transformed, { mode: 0o600 });
    return import(pathToFileURL(harnessFile).href);
}

// Compile live cropQr + emitQrPageAdvanced helpers from ops/scripts/qr-only.mjs
async function loadLiveQrOnlyHelper() {
    const srcPath = path.join(REPO_ROOT, 'ops', 'scripts', 'qr-only.mjs');
    const rawSource = rawReadFileSync(srcPath, 'utf8');
    const startIdx = rawSource.indexOf('function cropQr(');
    const endIdx = rawSource.indexOf('\nconst stamp = Date.now();');
    assert.ok(startIdx > 0 && endIdx > startIdx, 'Expected to locate cropQr/emitQrPageAdvanced in ops/scripts/qr-only.mjs');
    assert.ok(
        rawSource.includes("emitQrPageAdvanced({ advancedPath: advanced, flowType: currentFlow"),
        'Expected ops/scripts/qr-only.mjs to invoke emitQrPageAdvanced when QR crossflow advances'
    );
    const fnSource = rawSource.slice(startIdx, endIdx);
    const stateDirHref = pathToFileURL(path.join(REPO_ROOT, 'farm', 'core', 'state-dir.mjs')).href;
    const harnessFile = path.join(tmpRoot, 'qr_only.live-harness.mjs');
    rawWriteFileSync(
        harnessFile,
        `import fs from 'node:fs';\nimport path from 'node:path';\nimport { createRequire } from 'node:module';\nimport { resolveFarmStateFile } from ${JSON.stringify(stateDirHref)};\nconst require = createRequire(${JSON.stringify(pathToFileURL(srcPath).href)});\nconst jsQR = require('jsqr');\nconst { PNG } = require('pngjs');\nlet tracker = null;\nlet lastSms = null;\nlet currentFlow = 'qr_outbound_sms';\nlet trackingScanSn = '';\nlet trackingExitIp = '';\n${fnSource}\nexport { cropQr, resolveQrSpoolFile, emitQrPageAdvanced };\n`,
        { mode: 0o600 }
    );
    return import(pathToFileURL(harnessFile).href);
}

// Compile live 168h device-usage + 7d 2-verification selector from ops/scripts/antigravity-validate-qr.mjs
async function loadLiveAntigravityQrHelper() {
    const srcPath = path.join(REPO_ROOT, 'ops', 'scripts', 'antigravity-validate-qr.mjs');
    const rawSource = rawReadFileSync(srcPath, 'utf8');
    const fnStart = rawSource.indexOf('function appendLocalVerificationEvent(');
    const fnEnd = rawSource.indexOf('\nfunction readLatestTokenFromStateDir(');
    assert.ok(fnStart > 0 && fnEnd > fnStart, 'Expected to locate selectAntigravitySmsDevices in antigravity-validate-qr.mjs');
    const fnBlock = rawSource.slice(fnStart, fnEnd);

    const liveStartMarker = 'const hours = Math.max(1, Math.min(2160, Number(process.env.SIGNUP_USAGE_HOURS || 168) || 168));';
    const liveEndMarker = "if (!ordered.length) throw new Error('没有可用发送设备');";
    const liveStart = rawSource.indexOf(liveStartMarker);
    const liveEnd = rawSource.indexOf(liveEndMarker, liveStart);
    assert.ok(liveStart > 0 && liveEnd > liveStart, 'Expected to locate live 168h device-usage fetch block in antigravity-validate-qr.mjs');
    const liveBlock = rawSource.slice(liveStart, liveEnd);

    const stateDirHref = pathToFileURL(path.join(REPO_ROOT, 'farm', 'core', 'state-dir.mjs')).href;
    const harnessFile = path.join(tmpRoot, 'antigravity_validate_qr.live-harness.mjs');
    rawWriteFileSync(
        harnessFile,
        `import fs from 'node:fs';\nimport path from 'node:path';\nimport { resolveFarmStateFile } from ${JSON.stringify(stateDirHref)};\n${fnBlock}\nexport async function runLiveDeviceSelection({ edgeBase, log = () => {} }) {\n  const EDGE = edgeBase;\n  const sleep = async () => {};\n  const jsonFetch = async (u) => { try { const r = await globalThis.fetch(u); return await r.json(); } catch { return null; } };\n  ${liveBlock}\n  return { hours, ordered, serverUsage, devVerifyLimit };\n}\nexport { appendLocalVerificationEvent, selectAntigravitySmsDevices };\n`,
        { mode: 0o600 }
    );
    return import(pathToFileURL(harnessFile).href);
}

// Compile live 168h device-usage + 7d 2-verification selector from ops/scripts/gmail-upleveling-qr.mjs
async function loadLiveGmailUplevelingQrHelper() {
    const srcPath = path.join(REPO_ROOT, 'ops', 'scripts', 'gmail-upleveling-qr.mjs');
    const rawSource = rawReadFileSync(srcPath, 'utf8');
    const fnStart = rawSource.indexOf('function appendLocalVerificationEvent(');
    const fnEnd = rawSource.indexOf('\nconst rec = {};');
    assert.ok(fnStart > 0 && fnEnd > fnStart, 'Expected to locate selectUplevelingSmsDevices in gmail-upleveling-qr.mjs');
    const fnBlock = rawSource.slice(fnStart, fnEnd);

    const liveStartMarker = 'const hours = Math.max(1, Math.min(2160, Number(process.env.SIGNUP_USAGE_HOURS || 168) || 168));';
    const liveEndMarker = "if (!ordered.length) throw new Error('没有可用发送设备');";
    const liveStart = rawSource.indexOf(liveStartMarker);
    const liveEnd = rawSource.indexOf(liveEndMarker, liveStart);
    assert.ok(liveStart > 0 && liveEnd > liveStart, 'Expected to locate live 168h device-usage fetch block in gmail-upleveling-qr.mjs');
    const liveBlock = rawSource.slice(liveStart, liveEnd);

    const stateDirHref = pathToFileURL(path.join(REPO_ROOT, 'farm', 'core', 'state-dir.mjs')).href;
    const harnessFile = path.join(tmpRoot, 'gmail_upleveling_qr.live-harness.mjs');
    rawWriteFileSync(
        harnessFile,
        `import fs from 'node:fs';\nimport * as nodePath from 'node:path';\nimport { resolveFarmStateFile } from ${JSON.stringify(stateDirHref)};\n${fnBlock}\nexport async function runLiveDeviceSelection({ edgeBase, log = () => {} }) {\n  const EDGE = edgeBase;\n  const sleep = async () => {};\n  const jsonFetch = async (u) => { try { const r = await globalThis.fetch(u); return await r.json(); } catch { return null; } };\n  ${liveBlock}\n  return { hours, ordered, devVerifyLimit };\n}\nexport { appendLocalVerificationEvent, selectUplevelingSmsDevices };\n`,
        { mode: 0o600 }
    );
    return import(pathToFileURL(harnessFile).href);
}

const batchSmsLive = await loadLiveBatchSmsHarness();
const qrOnlyLive = await loadLiveQrOnlyHelper();
const agQrLive = await loadLiveAntigravityQrHelper();
const gmailUpQrLive = await loadLiveGmailUplevelingQrHelper();

// ---------------------------------------------------------------------------
// 3. Shared Helpers: Real QR PNG Builder, Accelerated Sleep Scope & Sekiro Runner
// ---------------------------------------------------------------------------
function renderQrPngBuffer(payloadText, { scale = 6, quietZone = 4, offsetX = 0, offsetY = 0, padRight = 0, padBottom = 0 } = {}) {
    const { size, modules } = encodeQrMatrix(payloadText, 'M');
    const qrPixels = (size + quietZone * 2) * scale;
    const width = offsetX + qrPixels + padRight;
    const height = offsetY + qrPixels + padBottom;
    const png = new PNG({ width, height });
    // Fill white background
    for (let i = 0; i < png.data.length; i += 4) {
        png.data[i] = 255;
        png.data[i + 1] = 255;
        png.data[i + 2] = 255;
        png.data[i + 3] = 255;
    }
    for (let my = 0; my < size; my += 1) {
        for (let mx = 0; mx < size; mx += 1) {
            if (!modules[my][mx]) continue;
            const px0 = offsetX + (mx + quietZone) * scale;
            const py0 = offsetY + (my + quietZone) * scale;
            for (let dy = 0; dy < scale; dy += 1) {
                for (let dx = 0; dx < scale; dx += 1) {
                    const idx = ((py0 + dy) * width + (px0 + dx)) << 2;
                    png.data[idx] = 0;
                    png.data[idx + 1] = 0;
                    png.data[idx + 2] = 0;
                    png.data[idx + 3] = 255;
                }
            }
        }
    }
    return PNG.sync.write(png);
}

async function withFastPollingTimers(fastDurationsSet, fn) {
    const origSetTimeout = globalThis.setTimeout;
    globalThis.setTimeout = (cb, ms, ...rest) => {
        const delay = fastDurationsSet.has(Number(ms)) ? 2 : ms;
        return origSetTimeout(cb, delay, ...rest);
    };
    try {
        return await fn();
    } finally {
        globalThis.setTimeout = origSetTimeout;
    }
}

function createSyntheticPage({ initialPath = '/mail/u/0/', initialText = '', qrBuffer = null, onClick = null, onPoll = null } = {}) {
    const state = {
        pathname: initialPath,
        innerText: initialText,
        qrBuffer,
        gotoUrls: [],
        clicks: [],
        polls: 0,
        responseListeners: new Set(),
    };

    const page = {
        state,
        on(ev, fn) {
            if (ev === 'response') state.responseListeners.add(fn);
        },
        off(ev, fn) {
            if (ev === 'response') state.responseListeners.delete(fn);
        },
        async emitResponse(url, textBody) {
            const fakeRes = {
                url: () => url,
                text: async () => textBody,
            };
            for (const fn of [...state.responseListeners]) {
                await fn(fakeRes);
            }
        },
        async goto(url) {
            state.gotoUrls.push(url);
        },
        async waitForTimeout(_ms) {
            state.polls += 1;
            if (typeof onPoll === 'function') {
                await onPoll(state);
            }
        },
        async screenshot() {
            if (!state.qrBuffer) throw new Error('no screenshot buffer');
            return state.qrBuffer;
        },
        mouse: {
            async move() {},
            async wheel() {},
        },
        async evaluate(fn) {
            const src = Function.prototype.toString.call(fn);
            if (src.includes('location.pathname') && src.includes('innerText')) {
                return { href: `https://accounts.google.com${state.pathname}`, text: state.innerText };
            }
            if (src.includes('location.pathname')) {
                return state.pathname;
            }
            if (src.includes('innerText')) {
                return state.innerText;
            }
            if (src.includes('querySelectorAll(\'img\')') || src.includes('data:image/png')) {
                if (!state.qrBuffer) return [];
                const b64 = state.qrBuffer.toString('base64');
                return src.includes('.find(') ? b64 : [b64];
            }
            return '';
        },
        locator(_selector) {
            const makeChain = (matchedRe = null, matchedLabels = null) => ({
                filter({ hasText }) {
                    const labels = state.buttons || ['Scan QR code', 'Verify your phone number', 'Send SMS', 'Create account', 'I agree'];
                    const hits = labels.filter((lbl) => (hasText instanceof RegExp ? hasText.test(lbl) : String(lbl).includes(String(hasText))));
                    return makeChain(hasText, hits);
                },
                first() {
                    return this;
                },
                nth(idx) {
                    const items = state.chooserItems || [];
                    return {
                        async click() {
                            state.clicks.push(`nth:${idx}:${items[idx] || ''}`);
                            if (typeof onClick === 'function') await onClick(`nth:${idx}`, state);
                        },
                    };
                },
                async count() {
                    if (matchedLabels !== null) return matchedLabels.length;
                    if (_selector.includes('data-identifier')) return (state.chooserItems || []).length;
                    return 0;
                },
                async click() {
                    const label = matchedLabels && matchedLabels[0] ? matchedLabels[0] : String(matchedRe || _selector);
                    state.clicks.push(label);
                    if (typeof onClick === 'function') {
                        await onClick(label, state);
                    }
                },
            });
            return makeChain();
        },
    };
    return page;
}

async function allocateFreeLoopbackPort() {
    return new Promise((resolve, reject) => {
        const srv = http.createServer();
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const p = srv.address().port;
            srv.close(() => resolve(p));
        });
    });
}

async function spawnRealSekiroBridge({ mgmtUrl, group = 'youtube-iosguard', fixedClient = '', wantSn = '', waitMs = 600 }) {
    const port = await allocateFreeLoopbackPort();
    const bridgeScript = path.join(REPO_ROOT, 'ops', 'scripts', 'sekiro-bridge.mjs');
    const env = {
        ...process.env,
        SEKIRO_MGMT: mgmtUrl,
        SEKIRO_GROUP: group,
        SEKIRO_CLIENT: fixedClient,
        SEKIRO_SN: wantSn,
        SEKIRO_WAIT_MS: String(waitMs),
        SEKIRO_BRIDGE_PORT: String(port),
    };
    const child = realSpawn(process.execPath, [bridgeScript], {
        cwd: tmpRoot,
        env,
        stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    await new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`sekiro-bridge startup timeout; stderr=${stderr}`)), 8000);
        child.once('error', (err) => {
            clearTimeout(timer);
            reject(err);
        });
        child.once('exit', (code) => {
            clearTimeout(timer);
            reject(new Error(`sekiro-bridge exited prematurely (${code}): ${stderr}`));
        });
        child.stdout.on('data', (chunk) => {
            stdout += String(chunk);
            if (stdout.includes('[sekiro-bridge]')) {
                clearTimeout(timer);
                resolve();
            }
        });
        child.stderr.on('data', (chunk) => {
            stderr += String(chunk);
        });
    });

    const stop = async () => {
        if (child.exitCode !== null || child.killed) return;
        await new Promise((resolve) => {
            const killTimer = setTimeout(() => {
                try { child.kill('SIGKILL'); } catch { /* ignore */ }
                resolve();
            }, 2000);
            child.once('exit', () => {
                clearTimeout(killTimer);
                resolve();
            });
            try { child.kill('SIGTERM'); } catch { resolve(); }
        });
    };
    const cleanupFn = trackCleanup(stop);
    return {
        port,
        baseUrl: `http://127.0.0.1:${port}`,
        getLogs: () => ({ stdout, stderr }),
        stop: async () => {
            cleanups.delete(cleanupFn);
            await stop();
        },
    };
}

// ---------------------------------------------------------------------------
// Reference Oracles (AGENTS.md §4, §7, §8, §11)
// ---------------------------------------------------------------------------
function compareSemver(a, b) {
    const pa = String(a || '0.0.0').split('.').map((x) => Number.parseInt(x, 10) || 0);
    const pb = String(b || '0.0.0').split('.').map((x) => Number.parseInt(x, 10) || 0);
    const len = Math.max(pa.length, pb.length, 3);
    for (let i = 0; i < len; i += 1) {
        const diff = (pa[i] || 0) - (pb[i] || 0);
        if (diff !== 0) return diff;
    }
    return 0;
}

// AGENTS.md §4: silent YouTube verification requires iOS >= 16.0, YouTube >= 21.33.6
// carrying applinks:accounts.google.com, AASA claiming /devicephoneverification/begin
// for YouTube appID, and live YTVerify plugin; otherwise route to 2nd-tab dpv-sms.
function oracleSelectVerificationEntry({
    iosVersion,
    appName = 'YouTube',
    youtubeVersion = '0.0.0',
    associatedDomains = [],
    aasaPaths = ['/devicephoneverification/begin'],
    pluginAvailable = true,
}) {
    const iosMajor = Number.parseFloat(String(iosVersion || '0'));
    const hasAppLink = Array.isArray(associatedDomains)
        && associatedDomains.includes('applinks:accounts.google.com');
    const aasaMatchesDpv = appName === 'YouTube'
        && Array.isArray(aasaPaths)
        && aasaPaths.includes('/devicephoneverification/begin');
    if (
        pluginAvailable
        && appName === 'YouTube'
        && Number.isFinite(iosMajor)
        && iosMajor >= 16
        && compareSemver(youtubeVersion, '21.33.6') >= 0
        && hasAppLink
        && aasaMatchesDpv
    ) {
        return 'youtube-silent-sv2';
    }
    return 'browser-tab2-dpv-sms';
}

// AGENTS.md §8: rolling 7-day max 2 successful verifications per physical device_id,
// counted strictly by page_advanced (reason=verified) events across all flows
// (crossflow + gmail_upleveling + antigravity_validation), independent of account count
// or final run status.
function createDeviceQuotaOracle({ windowMs = 7 * 24 * 3600 * 1000, maxVerified = 2 } = {}) {
    const events = [];
    return {
        recordEvent(ev) {
            events.push(ev);
        },
        countVerified(deviceId, nowMs) {
            const cutoff = nowMs - windowMs;
            let count = 0;
            for (const ev of events) {
                if (String(ev.device_id || '') !== String(deviceId || '')) continue;
                if (ev.event_type !== 'page_advanced' || ev.reason !== 'verified') continue;
                const ts = Date.parse(ev.occurred_at || '');
                if (!Number.isFinite(ts) || ts < cutoff || ts > nowMs) continue;
                count += 1;
            }
            return count;
        },
        hasActiveQuotaFlag(deviceId, nowMs) {
            const cutoff = nowMs - windowMs;
            for (const ev of events) {
                if (String(ev.device_id || '') !== String(deviceId || '')) continue;
                if (ev.event_type !== 'quota') continue;
                const ts = Date.parse(ev.occurred_at || '');
                if (!Number.isFinite(ts) || ts < cutoff || ts > nowMs) continue;
                return true;
            }
            return false;
        },
        canVerify(deviceId, nowMs) {
            if (this.hasActiveQuotaFlag(deviceId, nowMs)) return false;
            return this.countVerified(deviceId, nowMs) < maxVerified;
        },
    };
}

// AGENTS.md §7: rolling 7-day max 2 final accounts per actual exitIp (deduped by email,
// ignoring non-final failures, never bypassed by ALLOW_USED_EXIT=1 or tunnel SN swap).
function oracleCountFinalAccountsPerExitIp(rows, nowMs, windowMs = 7 * 24 * 3600 * 1000) {
    const cutoff = nowMs - windowMs;
    const byIp = new Map();
    for (const r of rows) {
        if (!r || r.stage !== 'final') continue;
        const ip = String(r.exitIp || '').trim();
        const email = String(r.email || '').trim().toLowerCase();
        const ts = Date.parse(r.ts || '');
        if (!ip || !email || !Number.isFinite(ts) || ts < cutoff || ts > nowMs) continue;
        if (!byIp.has(ip)) byIp.set(ip, new Set());
        byIp.get(ip).add(email);
    }
    return byIp;
}

// ---------------------------------------------------------------------------
// Teardown & Zero-Side-Effect Invariant Verification
// ---------------------------------------------------------------------------
test.after(async () => {
    process.off('unhandledRejection', onUnhandledRejection);

    for (const fn of [...cleanups]) {
        cleanups.delete(fn);
        try { await fn(); } catch { /* best-effort */ }
    }

    globalThis.fetch = ORIGINAL_FETCH;
    delete globalThis.__TEST_BATCH_SMS_SPAWN__;
    delete globalThis.__TEST_BATCH_SMS_SLEEP__;
    delete globalThis.__TEST_BATCH_SMS_POLL_SLEEP__;
    delete globalThis.__TEST_BATCH_SMS_OPEN_BROWSER__;

    fs.mkdirSync = rawMkDirSync;
    fs.writeFileSync = rawWriteFileSync;
    fs.appendFileSync = rawAppendFileSync;
    fs.readFileSync = rawReadFileSync;
    fs.existsSync = rawExistsSync;
    fs.chmodSync = rawChmodSync;
    syncBuiltinESMExports();

    for (const [k, v] of savedEnv.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }

    try { rawRmSync(tmpRoot, { recursive: true, force: true }); } catch { /* ignore */ }

    const realFarmStateAfter = snapshotRealFarmState();
    assert.deepEqual(
        realFarmStateAfter,
        realFarmStateBefore,
        'Real farm/state directory MUST remain 100% untouched during chaos tests'
    );
    assert.equal(
        externalNetworkAttempts.length,
        0,
        `Expected 0 external network requests, got: ${externalNetworkAttempts.join(', ')}`
    );
    assert.equal(
        unhandledRejections.length,
        0,
        `Expected 0 unhandled rejections, got: ${unhandledRejections.map(String).join('; ')}`
    );
});

// ===========================================================================
// SUBTEST 1: Device Verification Quota Oracle & Fail-Fast Enforcement
//            (AGENTS.md §8 & commits 14be00c, 49738d7)
// ===========================================================================
test(`Dec17 Signup Chaos 1 (seed=${CHAOS_SEED}) [14be00c, 49738d7, AGENTS.md §8]: rolling 7-day 2-verification device quota via page_advanced (reason=verified) across crossflow + antigravity, mid-run device switch, failed-run persistence, >7d aging & fail-fast quota page`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x14be00c1);
    const ingestedRuns = new Map();
    const ingestedSms = [];
    const ingestedEvents = [];
    const finishRecords = [];

    const collector = await startLoopbackServer(async ({ req, res, url, bodyJson }) => {
        if (req.method === 'POST' && url.pathname === '/api/v1/frontend/signup-runs') {
            ingestedRuns.set(bodyJson.run_id, bodyJson);
            return sendJson(res, 200, { ok: true, run_id: bodyJson.run_id });
        }
        const m = /^\/api\/v1\/frontend\/signup-runs\/([^/]+)\/(stage|sms|events|finish)$/.exec(url.pathname);
        if (req.method === 'POST' && m) {
            const [, runId, kind] = m;
            if (kind === 'sms') ingestedSms.push({ run_id: runId, ...bodyJson });
            if (kind === 'events') ingestedEvents.push({ run_id: runId, ...bodyJson });
            if (kind === 'finish') finishRecords.push({ run_id: runId, ...bodyJson });
            return sendJson(res, 200, { ok: true });
        }
        return sendJson(res, 404, { ok: false });
    });

    try {
        process.env.SIGNUP_TRACKING = '1';
        const spool1 = path.join(tmpRoot, 'spool', 'subtest1-events.jsonl');
        process.env.SIGNUP_EVENT_SPOOL = spool1;

        const oracle = createDeviceQuotaOracle();
        const baseNow = Date.parse('2026-12-16T16:08:52Z');

        // 1A. Exact reproduction of AGENTS.md §8 F2MTV20PHG03 real-world calibration:
        //     Same account (bisn555623@gmail.com) uses F2MTV20PHG03 twice (crossflow + antigravity)
        //     -> 3rd attempt on ixiz774116@gmail.com MUST be blocked (counted by verified events, not distinct accounts!).
        const trCrossflow = signupTrackerMod.createSignupTracker({ edgeBase: collector.baseUrl, flowType: 'browser_sms' });
        assert.equal(trCrossflow.enabled, true);
        trCrossflow.start({ email: 'bisn555623@gmail.com', exitSn: 'SN_VN_01', exitIp: '116.97.109.204' });
        trCrossflow.event({
            eventType: 'page_advanced',
            deviceId: 'F2MTV20PHG03',
            flowType: 'browser_sms',
            reason: 'verified',
            occurredAt: new Date(baseNow - 26 * 60 * 1000).toISOString(),
        });
        trCrossflow.finish('succeeded');
        await trCrossflow.flush(1500);

        const trAntigravity = signupTrackerMod.createSignupTracker({ edgeBase: collector.baseUrl, flowType: 'antigravity_validation' });
        trAntigravity.start({ email: 'bisn555623@gmail.com', exitSn: 'SN_VN_01', exitIp: '116.97.109.204' });
        trAntigravity.event({
            eventType: 'page_advanced',
            deviceId: 'F2MTV20PHG03',
            flowType: 'antigravity_validation',
            reason: 'verified',
            occurredAt: new Date(baseNow - 18 * 60 * 1000).toISOString(),
        });
        trAntigravity.finish('succeeded');
        await trAntigravity.flush(1500);

        for (const ev of ingestedEvents) oracle.recordEvent(ev);
        assert.equal(oracle.countVerified('F2MTV20PHG03', baseNow), 2, 'Same account crossflow + antigravity must count as 2 verifications');
        assert.equal(oracle.canVerify('F2MTV20PHG03', baseNow), false, '3rd verification within 7 days on F2MTV20PHG03 must be blocked');

        // 1B. Mid-flight device switch + failed overall run attribution + >7d aging chaos (180 events)
        const devicePool = Array.from({ length: 14 }, (_, i) => `DEV_SIM_${String(i + 1).padStart(2, '0')}`);
        const flows = ['browser_sms', 'qr_outbound_sms', 'gmail_upleveling', 'antigravity_validation'];
        let simClock = baseNow;

        for (let step = 0; step < 180; step += 1) {
            // Advance clock between 30 minutes and 14 hours so >7d aging transitions occur repeatedly across all seeds
            simClock += randInt(rng, 30 * 60 * 1000, 14 * 3600 * 1000);
            const flowType = pick(rng, flows);
            const email = `chaos_u${step}_${randInt(rng, 100, 999)}@gmail.com`;
            const tr = signupTrackerMod.createSignupTracker({ edgeBase: collector.baseUrl, flowType });
            const runId = tr.start({ email, flowType, exitIp: `116.97.${randInt(rng, 1, 250)}.${randInt(rng, 1, 250)}` });

            const firstDev = pick(rng, devicePool);
            const beforeCountFirst = oracle.countVerified(firstDev, simClock);

            if (!oracle.canVerify(firstDev, simClock)) {
                // Verify exhausted device cannot advance; switch mid-run to an eligible fallback device
                tr.sms({ direction: 'sent', deviceId: firstDev, taskId: `t-${step}-a`, phoneNumber: '+84901234567', taskStatus: 'failed' });
                const eligibleDevs = devicePool.filter((d) => oracle.canVerify(d, simClock));
                if (eligibleDevs.length > 0) {
                    const switchedDev = pick(rng, eligibleDevs);
                    const occurredAt = new Date(simClock).toISOString();
                    tr.sms({ direction: 'sent', deviceId: switchedDev, taskId: `t-${step}-b`, phoneNumber: '+84901234567', taskStatus: 'delivered' });
                    const evId = tr.event({
                        eventType: 'page_advanced',
                        deviceId: switchedDev,
                        senderDeviceId: switchedDev,
                        flowType,
                        reason: 'verified',
                        occurredAt,
                    });
                    assert.ok(evId.length > 0);
                    // Even if the run subsequently fails (e.g. 2FA bind / terms timeout), page_advanced MUST still count!
                    const runFailedAfterVerify = rng() < 0.45;
                    tr.finish(runFailedAfterVerify ? 'failed' : 'succeeded', runFailedAfterVerify ? { errorCode: '2fa-timeout' } : {});
                    await tr.flush(1500);

                    const latestEv = ingestedEvents[ingestedEvents.length - 1];
                    assert.equal(latestEv.run_id, runId);
                    assert.equal(latestEv.device_id, switchedDev);
                    assert.equal(latestEv.event_type, 'page_advanced');
                    assert.equal(latestEv.reason, 'verified');
                    oracle.recordEvent(latestEv);

                    // First device that failed mid-run MUST NOT gain a verification count even when run succeeded!
                    assert.equal(oracle.countVerified(firstDev, simClock), beforeCountFirst);
                } else {
                    tr.finish('failed', { errorCode: 'no-eligible-device' });
                    await tr.flush(1500);
                }
            } else if (rng() < 0.15) {
                // Inject a quota rejection event: writes event_type='quota', does NOT increment verified count, but blocks device
                const occurredAt = new Date(simClock).toISOString();
                tr.quota({ deviceId: firstDev, flowType, reason: 'device_quota', occurredAt });
                tr.finish('failed', { errorCode: 'device-quota' });
                await tr.flush(1500);
                const qEv = ingestedEvents[ingestedEvents.length - 1];
                assert.equal(qEv.event_type, 'quota');
                assert.equal(qEv.reason, 'device_quota');
                oracle.recordEvent(qEv);
                assert.equal(oracle.countVerified(firstDev, simClock), beforeCountFirst, 'quota event must not count as verified');
                assert.equal(oracle.canVerify(firstDev, simClock), false, 'quota-flagged device must be blocked within 7d window');
            } else {
                const occurredAt = new Date(simClock).toISOString();
                tr.event({
                    eventType: 'page_advanced',
                    deviceId: firstDev,
                    flowType,
                    reason: 'verified',
                    occurredAt,
                });
                const endFailed = rng() < 0.35;
                tr.finish(endFailed ? 'failed' : 'succeeded', endFailed ? { errorCode: 'post-verify-abort' } : {});
                await tr.flush(1500);
                const vEv = ingestedEvents[ingestedEvents.length - 1];
                oracle.recordEvent(vEv);
                assert.equal(oracle.countVerified(firstDev, simClock), beforeCountFirst + 1);
                assert.ok(oracle.countVerified(firstDev, simClock) <= 2, 'No physical device may ever exceed 2 verified events in 7d');
            }
        }

        // Verify >7d aging restores every device once 7 days + 1 second pass with no new events
        const agedClock = simClock + 7 * 24 * 3600 * 1000 + 1000;
        for (const dev of [...devicePool, 'F2MTV20PHG03']) {
            assert.equal(oracle.countVerified(dev, agedClock), 0, `${dev} events >7d old must age out to 0`);
            assert.equal(oracle.canVerify(dev, agedClock), true, `${dev} must become usable again after >7d aging`);
        }

        // Verify local JSONL spool recorded every event with run_id + occurred_at + mode 0o600
        const spoolLines = rawReadFileSync(spool1, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
        const spoolAdv = spoolLines.filter((r) => r.kind === 'event' && r.event_type === 'page_advanced');
        assert.equal(spoolAdv.length, ingestedEvents.filter((e) => e.event_type === 'page_advanced').length);

        // 1C. Live batch_sms.mjs passGateBySms enforcement of 7-day 2-verification limit + fail-fast on unavailable quota
        batchSmsLive.__resetBatchSmsState();
        process.env.EXIT_COUNTRY = 'VN';
        const nowReal = Date.now();
        const phoneUsageRows = [
            // DEV_CAPPED_2X has 2 page_advanced verifications within 7 days -> MUST be excluded on 3rd attempt
            { ts: new Date(nowReal - 2 * 86400_000).toISOString(), kind: 'page_advanced', device: 'DEV_CAPPED_2X', device_id: 'DEV_CAPPED_2X', result: 'page-advanced' },
            { ts: new Date(nowReal - 1 * 86400_000).toISOString(), kind: 'page_advanced', device: 'DEV_CAPPED_2X', device_id: 'DEV_CAPPED_2X', result: 'page-advanced' },
            // DEV_QUOTA_HIT hit Google device-quota 3 days ago -> MUST be excluded
            { ts: new Date(nowReal - 3 * 86400_000).toISOString(), kind: 'quota', device: 'DEV_QUOTA_HIT', device_id: 'DEV_QUOTA_HIT', result: 'device-quota' },
            // DEV_AGED_8D had 2 verifications 8 days ago (>168h) -> aged out cleanly, MUST be eligible!
            { ts: new Date(nowReal - 8 * 86400_000).toISOString(), kind: 'page_advanced', device: 'DEV_AGED_8D', device_id: 'DEV_AGED_8D', result: 'page-advanced' },
            { ts: new Date(nowReal - 9 * 86400_000).toISOString(), kind: 'page_advanced', device: 'DEV_AGED_8D', device_id: 'DEV_AGED_8D', result: 'page-advanced' },
        ];
        rawWriteFileSync(
            batchSmsLive.PHONE_USAGE,
            phoneUsageRows.map((r) => JSON.stringify(r)).join('\n') + '\n',
            { mode: 0o600 }
        );

        const dispatchedDevices = [];
        let candidateDevices = [
            { device_id: 'DEV_CAPPED_2X', device_number: 'DEV_CAPPED_2X', sys_device_uid: 'uid-capped', sim_phone_number: '+84901110001', country_code: 'VN', online: true },
            { device_id: 'DEV_QUOTA_HIT', device_number: 'DEV_QUOTA_HIT', sys_device_uid: 'uid-quota', sim_phone_number: '+84901110002', country_code: 'VN', online: true },
        ];

        activeEdgeRouteHandler = async ({ req, res, url, bodyJson }) => {
            if (url.pathname === '/healthz') {
                res.writeHead(200);
                return res.end('ok');
            }
            if (url.pathname === '/api/v1/sms/tasks' && req.method === 'GET') {
                const latestId = `task-${dispatchedDevices.length || 1}`;
                return sendJson(res, 200, { tasks: [{ task_id: latestId, status: 'sent' }] });
            }
            if (url.pathname === '/api/v1/sms/sendable-devices') {
                return sendJson(res, 200, { devices: candidateDevices });
            }
            if (url.pathname === '/api/v1/sms/tasks' && req.method === 'POST') {
                dispatchedDevices.push(bodyJson.sys_device_uid);
                return sendJson(res, 201, { task_id: `task-${dispatchedDevices.length}` });
            }
            return sendJson(res, 404, { ok: false });
        };

        const makeDpvPageB = () => {
            const p = createSyntheticPage({ initialPath: '/devicephoneverification/consent', initialText: 'Send SMS' });
            p.state.buttons = ['Send SMS'];
            const origLocator = p.locator.bind(p);
            p.locator = (sel) => {
                const chain = origLocator(sel);
                return {
                    ...chain,
                    filter(f) {
                        const inner = chain.filter(f);
                        return {
                            ...inner,
                            first() {
                                return {
                                    async count() { return 1; },
                                    async click() {
                                        await p.emitResponse(
                                            'https://accounts.google.com/_/IdpIapDevicePhoneVerificationUi/data/batchexecute',
                                            ')]}\'\n[["wrb.fr","MTflnb","[\\"+84909998877\\",\\"Send this message without editing. (v0fKwNR)\\"]",null,null,null,"generic"]]'
                                        );
                                    },
                                };
                            },
                        };
                    },
                };
            };
            return p;
        };

        // Fail-fast when only 2x-verified and quota-flagged devices exist: 0 SMS tasks created!
        const noDevRes = await batchSmsLive.passGateBySms(
            makeDpvPageB(),
            'https://accounts.google.com/devicephoneverification/begin?t=1',
            { label: 'crossflow', exitIp: '116.97.109.204', account: 'ixiz774116@gmail.com' }
        );
        assert.equal(noDevRes.ok, false);
        assert.equal(noDevRes.reason, 'no-device');
        assert.equal(dispatchedDevices.length, 0, 'Exhausted 2x-verified & quota devices must never be dispatched');

        // Add aged-out (>7d) device DEV_AGED_8D: it MUST be selected and emit page_advanced (reason=verified)!
        candidateDevices.push({
            device_id: 'DEV_AGED_8D',
            device_number: 'DEV_AGED_8D',
            sys_device_uid: 'DEV_AGED_8D',
            sim_phone_number: '+84901110003',
            country_code: 'VN',
            online: true,
        });
        const liveTr = signupTrackerMod.createSignupTracker({ edgeBase: collector.baseUrl, flowType: 'browser_sms' });
        liveTr.start({ email: 'ixiz774116@gmail.com', exitIp: '116.97.109.204' });
        batchSmsLive.__setActiveSignupTracker(liveTr);

        const pageAAdvanced = createSyntheticPage({ initialPath: '/signup/v2/webgradsidvphone', initialText: 'Phone verified' });
        const agedRes = await batchSmsLive.passGateBySms(
            makeDpvPageB(),
            'https://accounts.google.com/devicephoneverification/begin?t=2',
            { label: 'crossflow', exitIp: '116.97.109.204', pageA: pageAAdvanced, advanceRe: /crossflowverification/, account: 'ixiz774116@gmail.com' }
        );
        await liveTr.flush(1500);
        assert.equal(agedRes.ok, true);
        assert.deepEqual(dispatchedDevices, ['DEV_AGED_8D'], 'Only the >7d aged-out device should be selected');
        assert.ok(
            ingestedEvents.some((e) => e.device_id === 'DEV_AGED_8D' && e.event_type === 'page_advanced' && e.reason === 'verified'),
            'passGateBySms must emit page_advanced (reason=verified) to signup-tracker on advance'
        );

        // Live passGateBySms pageQuota detection: Google quota banner emits quota event & poisons device in-process
        const pageAQuota = createSyntheticPage({
            initialPath: '/signup/v2/crossflowverification/error',
            initialText: 'This phone number has been used too many times for verification. Try using another device to verify.',
        });
        const quotaGateRes = await batchSmsLive.passGateBySms(
            makeDpvPageB(),
            'https://accounts.google.com/devicephoneverification/begin?t=3',
            { label: 'crossflow', exitIp: '116.97.109.204', pageA: pageAQuota, advanceRe: /crossflowverification/, account: 'ixiz774116@gmail.com' }
        );
        await liveTr.flush(1500);
        assert.equal(quotaGateRes.ok, false);
        assert.equal(quotaGateRes.quota, true);
        assert.equal(quotaGateRes.reason, 'device-quota');
        assert.ok(
            ingestedEvents.some((e) => e.device_id === 'DEV_AGED_8D' && e.event_type === 'quota' && e.reason === 'device_quota'),
            'passGateBySms must emit quota event (reason=device_quota) when pageA hits Google quota banner'
        );
        // Immediate next attempt must see DEV_AGED_8D poisoned in-process (even before external state refresh)
        const postQuotaRes = await batchSmsLive.passGateBySms(
            makeDpvPageB(),
            'https://accounts.google.com/devicephoneverification/begin?t=4',
            { label: 'crossflow', exitIp: '116.97.109.204', pageA: pageAAdvanced, advanceRe: /crossflowverification/, account: 'ixiz774116@gmail.com' }
        );
        assert.equal(postQuotaRes.ok, false);
        assert.equal(postQuotaRes.reason, 'no-device', 'In-process quota poisoning must immediately exclude DEV_AGED_8D');

        // 1D. Real verifyGmailUpleveling fail-fast on device-quota (commit 49738d7) & curly-quote verify-failed (14be00c)
        const qrUrl = 'https://accounts.google.com/devicephoneverification/begin?token=quota_fast_fail_test';
        const qrPng = renderQrPngBuffer(qrUrl);
        const fakeCtrl = await startLoopbackServer(async ({ res, url }) => {
            if (url.pathname === '/ping') return sendJson(res, 200, { ok: true, sn: 'F2MTV20PHG03' });
            if (url.pathname === '/sv2') return sendJson(res, 200, { ok: true });
            if (url.pathname === '/sv2/state') return sendJson(res, 200, { state: 'done' });
            return sendJson(res, 404, { ok: false });
        });

        try {
            await withFastPollingTimers(new Set([2500]), async () => {
                const quotaPage = createSyntheticPage({
                    initialPath: '/signin/v2/challenge/iap/qrcode',
                    initialText: 'Scan the QR code with your phone',
                    qrBuffer: qrPng,
                    onPoll: (st) => {
                        if (st.polls >= 2) {
                            st.pathname = '/signin/v2/challenge/iap/qrcode';
                            st.innerText = 'This phone number has been used too many times for verification. Try using another device to verify.';
                        }
                    },
                });
                const t0 = Date.now();
                const uplevelQuotaRes = await gmailUplevelingMod.verifyGmailUpleveling({
                    page: quotaPage,
                    ctrlBase: fakeCtrl.baseUrl,
                    edgeBase: sharedEdgeServer.baseUrl,
                });
                assert.equal(uplevelQuotaRes.ok, false);
                assert.equal(uplevelQuotaRes.reason, 'device-quota', 'verifyGmailUpleveling must fail fast with reason=device-quota (49738d7)');
                assert.ok(Date.now() - t0 < 5000, 'Fail-fast on device-quota must not wait for 180s inboxDeadline');

                const curlyFailPage = createSyntheticPage({
                    initialPath: '/signin/v2/challenge/iap/qrcode',
                    initialText: 'Scan the QR code with your phone',
                    qrBuffer: qrPng,
                    onPoll: (st) => {
                        if (st.polls >= 2) {
                            st.innerText = 'Something went wrong and we couldn’t verify your info';
                        }
                    },
                });
                const curlyRes = await gmailUplevelingMod.verifyGmailUpleveling({
                    page: curlyFailPage,
                    ctrlBase: fakeCtrl.baseUrl,
                    edgeBase: sharedEdgeServer.baseUrl,
                });
                assert.equal(curlyRes.ok, false);
                assert.equal(curlyRes.reason, 'verify-failed', 'Curly apostrophe couldn’t verify your info must fail fast (14be00c)');
            });
        } finally {
            await fakeCtrl.close();
        }

        // 1E. Live qr-only.mjs page_advanced emission + antigravity-validate-qr.mjs & gmail-upleveling-qr.mjs
        //     168h (7d) SMS_DEVICE_VERIFY_LIMIT=2 runtime enforcement (AGENTS.md §8)
        const spool1E = path.join(tmpRoot, 'spool', 'subtest1e-qr-events.jsonl');
        const usage1E = path.join(tmpRoot, 'spool', 'subtest1e-phone-usage.jsonl');
        rawWriteFileSync(spool1E, '', { mode: 0o600 });
        rawWriteFileSync(usage1E, '', { mode: 0o600 });
        process.env.SIGNUP_EVENT_SPOOL = spool1E;
        process.env.PHONE_USAGE_FILE = usage1E;
        delete process.env.SIGNUP_USAGE_HOURS;
        delete process.env.SMS_DEVICE_WINDOW_HOURS;
        delete process.env.SMS_DEVICE_VERIFY_LIMIT;

        try {

        // Step 1: qr-only.mjs advances crossflow verification on F2MTV20PHG03 (with SIGNUP_TRACKING=1)
        process.env.SIGNUP_TRACKING = '1';
        const qrTracker = signupTrackerMod.createSignupTracker({ edgeBase: collector.baseUrl, flowType: 'qr_outbound_sms' });
        qrTracker.start({ email: 'qr_user1@gmail.com', exitSn: 'SN_QR_1', exitIp: '116.97.109.204', scanSn: 'F2MTV20PHG03' });
        const t1Iso = new Date(Date.now() - 3 * 3600_000).toISOString();
        const qrEvId = qrOnlyLive.emitQrPageAdvanced({
            tracker: qrTracker,
            spoolFile: spool1E,
            lastSms: { deviceId: 'uuid-f2mtv', deviceNumber: 'F2MTV20PHG03', taskId: 'qr-sms-1', phoneNumber: '+84909990001' },
            scanSn: 'F2MTV20PHG03',
            exitIp: '116.97.109.204',
            flowType: 'qr_outbound_sms',
            advancedPath: '/signup/v2/webgradsidvphone',
            occurredAt: t1Iso,
        });
        assert.ok(qrEvId.length > 0, 'qr-only.mjs emitQrPageAdvanced must emit tracker event_id when SIGNUP_TRACKING=1');
        qrTracker.finish('succeeded');
        await qrTracker.flush(1500);

        const qrIngested = ingestedEvents.find((e) => e.event_id === qrEvId);
        assert.ok(qrIngested, 'qr-only.mjs page_advanced event must be ingested by signup-runs collector');
        assert.equal(qrIngested.event_type, 'page_advanced');
        assert.equal(qrIngested.reason, 'verified');
        assert.equal(qrIngested.flow_type, 'qr_outbound_sms');
        assert.equal(qrIngested.device_id, 'uuid-f2mtv');

        // Step 2: Second verification on the SAME physical device (keyed only by SN F2MTV20PHG03, SIGNUP_TRACKING=0 local spool)
        process.env.SIGNUP_TRACKING = '0';
        const t2Iso = new Date(Date.now() - 1 * 3600_000).toISOString();
        qrOnlyLive.emitQrPageAdvanced({
            tracker: null,
            spoolFile: spool1E,
            lastSms: null,
            scanSn: 'F2MTV20PHG03',
            exitIp: '116.97.109.204',
            flowType: 'gmail_upleveling',
            advancedPath: '/mail/u/0/',
            occurredAt: t2Iso,
        });

        // Also seed:
        // - DEV_ONE_SYNCED: 1 verification written simultaneously to BOTH spool1E & usage1E (as batch_sms.mjs does) -> must dedupe to 1 (<2, ALLOWED!)
        // - DEV_AGED_170H: 2 verifications 170h (>168h) ago -> aged out to 0 (ALLOWED!)
        // - DEV_SRV_2X: 2 verifications reported by server device-usage?hours=168 -> (>=2, EXCLUDED!)
        const syncTs = new Date(Date.now() - 2 * 3600_000).toISOString();
        agQrLive.appendLocalVerificationEvent(spool1E, {
            event_type: 'page_advanced',
            flow_type: 'browser_sms',
            device_id: 'DEV_ONE_SYNCED',
            sms_task_id: 'sync-task-77',
            target_number: '+84908887766',
            reason: 'verified',
            occurred_at: syncTs,
        });
        const aged1 = new Date(Date.now() - 170 * 3600_000).toISOString();
        const aged2 = new Date(Date.now() - 180 * 3600_000).toISOString();
        agQrLive.appendLocalVerificationEvent(spool1E, {
            event_type: 'page_advanced',
            flow_type: 'antigravity_validation',
            device_id: 'DEV_AGED_170H',
            reason: 'verified',
            occurred_at: aged1,
        });
        gmailUpQrLive.appendLocalVerificationEvent(spool1E, {
            event_type: 'page_advanced',
            flow_type: 'gmail_upleveling',
            device_id: 'DEV_AGED_170H',
            reason: 'verified',
            occurred_at: aged2,
        });
        rawWriteFileSync(
            usage1E,
            JSON.stringify({
                ts: syncTs,
                kind: 'send',
                device: 'DEV_ONE_SYNCED',
                device_id: 'DEV_ONE_SYNCED',
                task_id: 'sync-task-77',
                target: '+84908887766',
                result: 'page-advanced',
            }) + '\n',
            { mode: 0o600 }
        );

        const observedDeviceUsageHours = [];
        const liveQrCandidateDevs = [
            { device_id: 'uuid-f2mtv', device_number: 'F2MTV20PHG03', sys_device_uid: 'uid-f2mtv', sim_phone_number: '+84901119001', country_code: 'VN', online: true },
            { device_id: 'DEV_SRV_2X', device_number: 'DEV_SRV_2X', sys_device_uid: 'uid-srv2x', sim_phone_number: '+84901119002', country_code: 'VN', online: true },
            { device_id: 'DEV_ONE_SYNCED', device_number: 'DEV_ONE_SYNCED', sys_device_uid: 'uid-one', sim_phone_number: '+84901119003', country_code: 'VN', online: true },
            { device_id: 'DEV_AGED_170H', device_number: 'DEV_AGED_170H', sys_device_uid: 'uid-aged', sim_phone_number: '+84901119004', country_code: 'VN', online: true },
        ];

        activeEdgeRouteHandler = async ({ res, url }) => {
            if (url.pathname === '/api/v1/frontend/device-usage') {
                observedDeviceUsageHours.push(url.searchParams.get('hours'));
                return sendJson(res, 200, {
                    items: [
                        {
                            device_id: 'DEV_SRV_2X',
                            device_number: 'DEV_SRV_2X',
                            sent: 2,
                            received: 0,
                            quota: 0,
                            by_flow: [
                                { flow_type: 'browser_sms', sent: 1, verified: 1 },
                                { flow_type: 'antigravity_validation', sent: 1, verified: 1 },
                            ],
                        },
                    ],
                });
            }
            if (url.pathname === '/api/v1/sms/tasks') {
                return sendJson(res, 200, { items: [] });
            }
            if (url.pathname === '/api/v1/sms/sendable-devices') {
                return sendJson(res, 200, { devices: liveQrCandidateDevs });
            }
            return sendJson(res, 404, { ok: false });
        };

        // Even when AG_PREFERRED_SIM asks for capped F2MTV20PHG03 & DEV_SRV_2X, BOTH scripts must exclude them!
        process.env.AG_PREFERRED_SIM = 'F2MTV20PHG03,DEV_SRV_2X';
        try {
            const agSel = await agQrLive.runLiveDeviceSelection({ edgeBase: sharedEdgeServer.baseUrl });
            const upSel = await gmailUpQrLive.runLiveDeviceSelection({ edgeBase: sharedEdgeServer.baseUrl });

            assert.deepEqual(
                observedDeviceUsageHours,
                ['168', '168'],
                'antigravity-validate-qr.mjs & gmail-upleveling-qr.mjs must query device-usage?hours=168 by default'
            );
            assert.equal(agSel.devVerifyLimit, 2);
            assert.equal(upSel.devVerifyLimit, 2);
            assert.deepEqual(
                agSel.ordered.map((d) => d.device_number).sort(),
                ['DEV_AGED_170H', 'DEV_ONE_SYNCED'],
                'antigravity-validate-qr.mjs must exclude 2x-verified local & server devices while keeping 1x-deduped & >168h aged devices'
            );
            assert.deepEqual(
                upSel.ordered.map((d) => d.device_number).sort(),
                ['DEV_AGED_170H', 'DEV_ONE_SYNCED'],
                'gmail-upleveling-qr.mjs must exclude 2x-verified local & server devices while keeping 1x-deduped & >168h aged devices'
            );
            // 0-verified aged device must sort ahead of 1-verified device
            assert.equal(agSel.ordered[0].device_number, 'DEV_AGED_170H');
            assert.equal(upSel.ordered[0].device_number, 'DEV_AGED_170H');
        } finally {
            delete process.env.AG_PREFERRED_SIM;
        }

        // Seeded 45-round randomized chaos equivalence against createDeviceQuotaOracle() for BOTH QR scripts
        for (let round = 0; round < 45; round += 1) {
            const roundNow = Date.parse('2026-12-17T12:00:00Z') + round * 3600_000;
            const roundOracle = createDeviceQuotaOracle();
            const devs = Array.from({ length: 7 }, (_, i) => ({
                device_id: `QR_DEV_ID_${round}_${i}`,
                device_number: `QR_SN_${round}_${i}`,
                sys_device_uid: `QR_UID_${round}_${i}`,
                sim_phone_number: `+8490777${String(1000 + i)}`,
                country_code: 'VN',
                online: true,
            }));
            const spoolRows = [];
            const evCount = randInt(rng, 8, 22);
            for (let e = 0; e < evCount; e += 1) {
                const d = pick(rng, devs);
                const ageHours = rng() < 0.28 ? randInt(rng, 169, 320) : randInt(rng, 1, 167);
                const occurredAt = new Date(roundNow - ageHours * 3600_000).toISOString();
                const isQuota = rng() < 0.16;
                const isNonVerifiedAdvance = !isQuota && rng() < 0.12;
                const eventType = isQuota ? 'quota' : 'page_advanced';
                const reason = isQuota ? 'device_quota' : (isNonVerifiedAdvance ? 'manual_skip' : 'verified');
                const flowType = pick(rng, flows);
                // Randomly key the spool row by either device_id or device_number to exercise cross-key union
                const recordedKey = rng() < 0.5 ? d.device_id : d.device_number;
                spoolRows.push({
                    ts: occurredAt,
                    kind: 'event',
                    event_id: `ev-${round}-${e}`,
                    event_type: eventType,
                    flow_type: flowType,
                    device_id: recordedKey,
                    reason,
                    occurred_at: occurredAt,
                });
                roundOracle.recordEvent({
                    device_id: d.device_id,
                    event_type: eventType,
                    reason,
                    occurred_at: occurredAt,
                });
            }
            rawWriteFileSync(spool1E, spoolRows.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });
            rawWriteFileSync(usage1E, '', { mode: 0o600 });

            const expectedUsable = devs
                .filter((d) => roundOracle.canVerify(d.device_id, roundNow))
                .map((d) => d.device_id)
                .sort();
            const agRes = agQrLive.selectAntigravitySmsDevices({
                devs,
                duItems: [],
                recentItems: [],
                phoneUsageFile: usage1E,
                verifyEventsFile: spool1E,
                nowMs: roundNow,
            });
            const upRes = gmailUpQrLive.selectUplevelingSmsDevices({
                devs,
                duItems: [],
                recentItems: [],
                phoneUsageFile: usage1E,
                verifyEventsFile: spool1E,
                nowMs: roundNow,
            });
            assert.deepEqual(
                agRes.ordered.map((d) => d.device_id).sort(),
                expectedUsable,
                `Round ${round}: antigravity-validate-qr.mjs 7d device quota mismatch vs AGENTS.md §8 oracle`
            );
            assert.deepEqual(
                upRes.ordered.map((d) => d.device_id).sort(),
                expectedUsable,
                `Round ${round}: gmail-upleveling-qr.mjs 7d device quota mismatch vs AGENTS.md §8 oracle`
            );
        }
        } finally {
            process.env.PHONE_USAGE_FILE = path.join(isolatedFarmStateDir, 'phone-usage.jsonl');
            process.env.SIGNUP_EVENT_SPOOL = isolatedSpoolPath;
            delete process.env.AG_PREFERRED_SIM;
        }
    } finally {
        await collector.close();
    }
});

// ===========================================================================
// SUBTEST 2: Rolling 7-Day Exit-IP Creation Cap (Max 2 final Accounts / exitIp)
//            (AGENTS.md §7 & batch_sms.mjs provisionExits)
// ===========================================================================
test(`Dec17 Signup Chaos 2 (seed=${CHAOS_SEED}) [AGENTS.md §7]: rolling 7-day max 2 final accounts per actual exitIp — multi-row dedupe, non-final ignore, >7d aging, ALLOW_USED_EXIT=1 & tunnel-SN swap bypass resistance`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x0707a11c);

    // 2A. Deterministic boundary & adversarial bypass suite on REAL batch_sms.mjs provisionExits()
    batchSmsLive.__resetBatchSmsState();
    batchSmsState.probePortToEntry.clear();
    batchSmsState.entryToIp.clear();
    batchSmsState.ipToGeo.clear();

    const nowMs = Date.now();
    const IP_CAPPED = '116.97.109.204';     // 2 distinct final accounts within 7d -> MUST block even via new SN_SWAP!
    const IP_DEDUP_ONE = '116.97.110.55';   // 1 account with 4 duplicate final rows + 6 failed rows -> count=1 (<2) -> ALLOWED!
    const IP_AGED_OUT = '116.97.111.88';    // 2 final accounts 8 days ago + 1 final account 2 days ago -> count=1 (<2) -> ALLOWED!
    const IP_CROSS_SRC = '116.97.112.99';   // 1 final in local ledger + 1 succeeded in remote signup-runs -> count=2 -> BLOCKED!

    const ledgerRows = [
        // IP_CAPPED: 2 distinct final accounts within 7 days under old SNs
        { ts: new Date(nowMs - 2 * 86400_000).toISOString(), email: 'acctA@gmail.com', stage: 'final', exit: 'SN_OLD_1', exitIp: IP_CAPPED },
        { ts: new Date(nowMs - 1 * 86400_000).toISOString(), email: 'acctB@gmail.com', stage: 'final', exit: 'SN_OLD_2', exitIp: IP_CAPPED },
        // IP_DEDUP_ONE: same email (case-insensitive) written 4 times + non-final failures for other emails
        { ts: new Date(nowMs - 6 * 3600_000).toISOString(), email: 'SameUser@gmail.com', stage: 'exit-bound', exit: 'SN_D1', exitIp: IP_DEDUP_ONE },
        { ts: new Date(nowMs - 5 * 3600_000).toISOString(), email: 'sameuser@gmail.com', stage: 'form-filled', exit: 'SN_D1', exitIp: IP_DEDUP_ONE },
        { ts: new Date(nowMs - 4 * 3600_000).toISOString(), email: 'SAMEUSER@GMAIL.COM', stage: 'final', exit: 'SN_D1', exitIp: IP_DEDUP_ONE },
        { ts: new Date(nowMs - 3 * 3600_000).toISOString(), email: 'sameuser@gmail.com', stage: 'final', via: 'gmail-upleveling-silent', exit: 'SN_D1', exitIp: IP_DEDUP_ONE },
        { ts: new Date(nowMs - 2 * 3600_000).toISOString(), email: 'failedTry1@gmail.com', stage: 'exit-bound', exit: 'SN_D1', exitIp: IP_DEDUP_ONE },
        { ts: new Date(nowMs - 1 * 3600_000).toISOString(), email: 'failedTry2@gmail.com', stage: 'form-filled', exit: 'SN_D1', exitIp: IP_DEDUP_ONE },
        { ts: new Date(nowMs - 1 * 3600_000).toISOString(), email: 'failedTry3@gmail.com', stage: 'cred-persist-failed', exit: 'SN_D1', exitIp: IP_DEDUP_ONE },
        // IP_AGED_OUT: 2 final accounts >7 days ago (170h & 200h) + 1 fresh final account (12h)
        { ts: new Date(nowMs - 200 * 3600_000).toISOString(), email: 'old1@gmail.com', stage: 'final', exit: 'SN_A1', exitIp: IP_AGED_OUT },
        { ts: new Date(nowMs - 170 * 3600_000).toISOString(), email: 'old2@gmail.com', stage: 'final', exit: 'SN_A1', exitIp: IP_AGED_OUT },
        { ts: new Date(nowMs - 12 * 3600_000).toISOString(), email: 'fresh1@gmail.com', stage: 'final', exit: 'SN_A2', exitIp: IP_AGED_OUT },
        // IP_CROSS_SRC: 1 local final account (2nd will come from remote signup-runs)
        { ts: new Date(nowMs - 10 * 3600_000).toISOString(), email: 'local1@gmail.com', stage: 'final', exit: 'SN_C1', exitIp: IP_CROSS_SRC },
    ];
    rawWriteFileSync(batchSmsLive.LEDGER, ledgerRows.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });

    const tunnels = [
        // Brand-new tunnel SN_BRAND_NEW_SWAP that resolves to IP_CAPPED (tests tunnel-SN swap bypass rejection!)
        { sn: 'SN_BRAND_NEW_SWAP', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_BRAND_NEW_SWAP:pass@127.0.0.1:11001' },
        { sn: 'SN_CROSS_BLOCKED', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_CROSS_BLOCKED:pass@127.0.0.1:11002' },
        { sn: 'SN_DEDUP_OK', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_DEDUP_OK:pass@127.0.0.1:11003' },
        { sn: 'SN_AGED_OK', status: 'running', device_online: true, scanner_entry: 'socks5h://scanner+SN_AGED_OK:pass@127.0.0.1:11004' },
        { sn: 'SN_OFFLINE_DEV', status: 'running', device_online: false, scanner_entry: 'socks5h://scanner+SN_OFFLINE_DEV:pass@127.0.0.1:11005' },
    ];

    batchSmsState.entryToIp.set(tunnels[0].scanner_entry, IP_CAPPED);
    batchSmsState.entryToIp.set(tunnels[1].scanner_entry, IP_CROSS_SRC);
    batchSmsState.entryToIp.set(tunnels[2].scanner_entry, IP_DEDUP_ONE);
    batchSmsState.entryToIp.set(tunnels[3].scanner_entry, IP_AGED_OUT);
    batchSmsState.entryToIp.set(tunnels[4].scanner_entry, '116.97.120.1');

    activeEdgeRouteHandler = async ({ res, url }) => {
        if (url.pathname === '/healthz') {
            res.writeHead(200);
            return res.end('ok');
        }
        if (url.pathname === '/api/v1/frontend/tunnels') {
            return sendJson(res, 200, { items: tunnels });
        }
        if (url.pathname === '/api/v1/frontend/signup-runs') {
            return sendJson(res, 200, {
                items: [
                    // Remote runner created a 2nd distinct account on IP_CROSS_SRC -> pushes IP_CROSS_SRC to 2!
                    { exit_ip: IP_CROSS_SRC, account_email: 'remote2@gmail.com', started_at: new Date(nowMs - 5 * 3600_000).toISOString() },
                    // Duplicate of SameUser@gmail.com on IP_DEDUP_ONE -> must dedupe to 1, NOT bump to 2!
                    { exit_ip: IP_DEDUP_ONE, account_email: 'sameuser@gmail.com', started_at: new Date(nowMs - 4 * 3600_000).toISOString() },
                ],
            });
        }
        if (url.pathname === '/api/v1/frontend/device-usage') {
            return sendJson(res, 200, { items: [] });
        }
        return sendJson(res, 404, { ok: false });
    };

    // Explicitly set ALLOW_USED_EXIT=1 to prove it CANNOT bypass the 2-account exitIp cap!
    process.env.ALLOW_USED_EXIT = '1';
    process.env.SIGNUP_TRACKING = '1';

    const chosen = await batchSmsLive.provisionExits(5);
    try {
        const chosenIps = chosen.map((c) => c.ip).sort();
        const chosenSns = chosen.map((c) => c.sn).sort();
        assert.deepEqual(
            chosenIps,
            [IP_AGED_OUT, IP_DEDUP_ONE].sort(),
            'ALLOW_USED_EXIT=1 and tunnel-SN swap MUST NOT bypass 7-day 2-account exitIp cap'
        );
        assert.deepEqual(chosenSns, ['SN_AGED_OK', 'SN_DEDUP_OK']);
    } finally {
        for (const c of chosen) {
            await resourceLockMod.releaseResources(c.locks);
        }
        delete process.env.ALLOW_USED_EXIT;
    }

    // 2B. Seeded 60-round randomized ledger + tunnel-SN permutation chaos against AGENTS.md §7 oracle
    process.env.SIGNUP_TRACKING = '0';
    for (let round = 0; round < 60; round += 1) {
        batchSmsLive.__resetBatchSmsState();
        batchSmsState.probePortToEntry.clear();
        batchSmsState.entryToIp.clear();

        const roundNow = Date.now();
        const ipPool = Array.from({ length: 6 }, (_, i) => `42.118.${round}.${10 + i}`);
        const nonFinalStages = ['exit-bound', 'form-filled', 'cred-persist-failed', 'login-check'];
        const roundRows = [];

        const rowCount = randInt(rng, 10, 28);
        for (let r = 0; r < rowCount; r += 1) {
            const ip = pick(rng, ipPool);
            const emailIdx = randInt(rng, 1, 5);
            const rawEmail = `User${emailIdx}_R${round}@Gmail.com`;
            const isFinal = rng() < 0.55;
            const ageHours = rng() < 0.3 ? randInt(rng, 169, 360) : randInt(rng, 1, 166);
            roundRows.push({
                ts: new Date(roundNow - ageHours * 3600_000).toISOString(),
                email: rng() < 0.5 ? rawEmail.toLowerCase() : rawEmail.toUpperCase(),
                stage: isFinal ? 'final' : pick(rng, nonFinalStages),
                exit: `SN_HIST_${randInt(rng, 100, 999)}`,
                exitIp: ip,
            });
        }
        rawWriteFileSync(
            batchSmsLive.LEDGER,
            roundRows.map((r) => JSON.stringify(r)).join('\n') + '\n',
            { mode: 0o600 }
        );

        const oracleMap = oracleCountFinalAccountsPerExitIp(roundRows, roundNow, 168 * 3600_000);
        const roundTunnels = ipPool.map((ip, idx) => {
            const sn = `SN_SWAP_R${round}_${idx}_${randInt(rng, 1000, 9999)}`;
            const entry = `socks5h://scanner+${sn}:secret@127.0.0.1:${12000 + idx}`;
            batchSmsState.entryToIp.set(entry, ip);
            return { sn, status: 'running', device_online: true, scanner_entry: entry };
        });
        shuffleInPlace(rng, roundTunnels);

        activeEdgeRouteHandler = async ({ res, url }) => {
            if (url.pathname === '/healthz') {
                res.writeHead(200);
                return res.end('ok');
            }
            if (url.pathname === '/api/v1/frontend/tunnels') {
                return sendJson(res, 200, { items: roundTunnels });
            }
            return sendJson(res, 200, { items: [] });
        };

        if (rng() < 0.5) process.env.ALLOW_USED_EXIT = '1';
        else delete process.env.ALLOW_USED_EXIT;

        const picked = await batchSmsLive.provisionExits(ipPool.length);
        try {
            const expectedAllowedIps = ipPool.filter((ip) => (oracleMap.get(ip)?.size || 0) < 2).sort();
            const actualIps = picked.map((p) => p.ip).sort();
            assert.deepEqual(
                actualIps,
                expectedAllowedIps,
                `Round ${round}: provisionExits mismatch vs AGENTS.md §7 7-day <=2 final accounts oracle`
            );
        } finally {
            for (const p of picked) {
                await resourceLockMod.releaseResources(p.locks);
            }
            delete process.env.ALLOW_USED_EXIT;
        }
    }

    // 2C. Live batch_sms.mjs runOne() Dynamic Tunnel IP Drift Guard & Atomic exit-ip:<ip> Lock Swap
    //     (AGENTS.md §7 rolling 7d 2-account cap + AGENTS.md §10 exclusive resource-lock swap)
    {
        const driftNow = Date.now();
        const DRIFT_CAPPED_IP = '116.97.210.99';   // 2 distinct final accounts within 7d -> MUST reject on drift!
        const DRIFT_LOCKED_IP = '116.97.210.100';  // 0 accounts, but exit-ip lock held by sibling runner -> MUST reject on drift!
        const DRIFT_CLEAN_OLD = '116.97.210.10';   // Initial probe IP
        const DRIFT_CLEAN_NEW = '116.97.210.11';   // 1 final account within 7d (<2) and unlocked -> MUST swap lock & adopt!

        const driftLedger = [
            { ts: new Date(driftNow - 24 * 3600_000).toISOString(), email: 'cap1@gmail.com', stage: 'final', exit: 'SN_OLD_A', exitIp: DRIFT_CAPPED_IP },
            { ts: new Date(driftNow - 12 * 3600_000).toISOString(), email: 'cap2@gmail.com', stage: 'final', exit: 'SN_OLD_B', exitIp: DRIFT_CAPPED_IP },
            { ts: new Date(driftNow - 6 * 3600_000).toISOString(), email: 'one_ok@gmail.com', stage: 'final', exit: 'SN_OLD_C', exitIp: DRIFT_CLEAN_NEW },
        ];
        rawWriteFileSync(batchSmsLive.LEDGER, driftLedger.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });

        const driftEntry = 'socks5h://scanner+SN_DRIFT_LIVE:pass@127.0.0.1:13001';
        activeEdgeRouteHandler = async ({ res, url }) => {
            if (url.pathname === '/healthz') {
                res.writeHead(200);
                return res.end('ok');
            }
            if (url.pathname === '/api/v1/frontend/tunnels') {
                return sendJson(res, 200, {
                    items: [{ sn: 'SN_DRIFT_LIVE', status: 'running', device_online: true, scanner_entry: driftEntry }],
                });
            }
            return sendJson(res, 200, { items: [] });
        };

        let browserLaunchCalls = 0;
        process.env.ALLOW_USED_EXIT = '1'; // Even with ALLOW_USED_EXIT=1, drifted capped IP MUST be rejected!

        try {
            // Case 1: Tunnel initially probes DRIFT_CLEAN_OLD, then drifts to DRIFT_CAPPED_IP (>=2 final accounts in 7d)
            batchSmsState.entryToIp.set(driftEntry, DRIFT_CLEAN_OLD);
            const [exit1] = await batchSmsLive.provisionExits(1);
            assert.ok(exit1, 'Initial clean exit must be provisioned');
            assert.equal(exit1.ip, DRIFT_CLEAN_OLD);

            globalThis.__TEST_BATCH_SMS_OPEN_BROWSER__ = async () => {
                browserLaunchCalls += 1;
                throw new Error('UNEXPECTED_BROWSER_OPEN_ON_CAPPED_DRIFT');
            };
            batchSmsState.entryToIp.set(driftEntry, DRIFT_CAPPED_IP);
            const cappedDriftRes = await batchSmsLive.runOne(1, exit1);
            assert.equal(cappedDriftRes.ok, false);
            assert.equal(cappedDriftRes.reason, 'exit-ip-cap-exceeded');
            assert.equal(browserLaunchCalls, 0, 'runOne must never open browser or bind account when drifted exitIp hits 7d 2-account cap');
            assert.equal(exit1.ip, DRIFT_CLEAN_OLD, 'exit.ip must not silently adopt capped drifted IP');
            assert.equal(exit1.locks.length, 0, 'runOne finally must release initial tunnel + old exit-ip locks on drift cap rejection');

            // Verify both tunnel:SN_DRIFT_LIVE and exit-ip:DRIFT_CLEAN_OLD are completely free
            const verifyFree1 = await resourceLockMod.acquireResources([
                resourceLockMod.lockKeys.tunnel('SN_DRIFT_LIVE'),
                resourceLockMod.lockKeys.exitIp(DRIFT_CLEAN_OLD),
            ]);
            assert.ok(verifyFree1, 'Initial tunnel and old exit-ip locks must be free after drift cap rejection');
            await resourceLockMod.releaseResources(verifyFree1);

            // Case 2: Tunnel initially probes DRIFT_CLEAN_OLD, then drifts to DRIFT_LOCKED_IP held by another runner
            batchSmsState.entryToIp.set(driftEntry, DRIFT_CLEAN_OLD);
            const [exit2] = await batchSmsLive.provisionExits(1);
            assert.ok(exit2);
            const siblingIpLock = await resourceLockMod.acquireResource(
                resourceLockMod.lockKeys.exitIp(DRIFT_LOCKED_IP),
                { ttlMs: 60_000, meta: { role: 'sibling-runner' } }
            );
            assert.ok(siblingIpLock);
            try {
                batchSmsState.entryToIp.set(driftEntry, DRIFT_LOCKED_IP);
                const lockedDriftRes = await batchSmsLive.runOne(2, exit2);
                assert.equal(lockedDriftRes.ok, false);
                assert.equal(lockedDriftRes.reason, 'exit-ip-locked');
                assert.equal(browserLaunchCalls, 0, 'runOne must never open browser when drifted exitIp lock is held by another runner');
                assert.equal(exit2.locks.length, 0, 'runOne finally must release its own locks on drift lock conflict');

                // Sibling runner's lock on DRIFT_LOCKED_IP MUST still be held!
                const contendSibling = await resourceLockMod.acquireResource(resourceLockMod.lockKeys.exitIp(DRIFT_LOCKED_IP));
                assert.equal(contendSibling, null, 'Sibling runner lock on drifted exitIp must remain intact');

                // While our own tunnel + old exit-ip locks MUST be released!
                const verifyFree2 = await resourceLockMod.acquireResources([
                    resourceLockMod.lockKeys.tunnel('SN_DRIFT_LIVE'),
                    resourceLockMod.lockKeys.exitIp(DRIFT_CLEAN_OLD),
                ]);
                assert.ok(verifyFree2, 'Rejected runner tunnel and old exit-ip locks must be released');
                await resourceLockMod.releaseResources(verifyFree2);
            } finally {
                await siblingIpLock.release();
            }

            // Case 3: Tunnel initially probes DRIFT_CLEAN_OLD, then drifts to DRIFT_CLEAN_NEW (1 final account < 2, unlocked)
            //         -> Atomically acquires exit-ip:DRIFT_CLEAN_NEW, releases exit-ip:DRIFT_CLEAN_OLD mid-run, updates geo, and cleans up in finally!
            batchSmsState.entryToIp.set(driftEntry, DRIFT_CLEAN_OLD);
            batchSmsState.ipToGeo.set(DRIFT_CLEAN_NEW, {
                ip: DRIFT_CLEAN_NEW,
                country: 'VN',
                city: 'Da Nang',
                region: 'Da Nang',
                org: 'AS45899 VNPT Corp',
            });
            const [exit3] = await batchSmsLive.provisionExits(1);
            assert.ok(exit3);

            let midFlightChecked = false;
            globalThis.__TEST_BATCH_SMS_OPEN_BROWSER__ = async () => {
                browserLaunchCalls += 1;
                // Mid-flight lock assertions while runOne is actively executing!
                const oldIpFreeNow = await resourceLockMod.acquireResource(resourceLockMod.lockKeys.exitIp(DRIFT_CLEAN_OLD));
                assert.ok(oldIpFreeNow, 'Old exit-ip lock MUST be released immediately upon successful drift lock swap');
                await oldIpFreeNow.release();

                const newIpHeldNow = await resourceLockMod.acquireResource(resourceLockMod.lockKeys.exitIp(DRIFT_CLEAN_NEW));
                assert.equal(newIpHeldNow, null, 'Drifted new exit-ip lock MUST be held while runOne is active');

                const tunnelHeldNow = await resourceLockMod.acquireResource(resourceLockMod.lockKeys.tunnel('SN_DRIFT_LIVE'));
                assert.equal(tunnelHeldNow, null, 'Tunnel SN lock MUST remain held across exit-ip drift lock swap');

                assert.equal(exit3.ip, DRIFT_CLEAN_NEW);
                assert.equal(exit3.city, 'Da Nang');
                assert.equal(exit3.org, 'AS45899 VNPT Corp');
                midFlightChecked = true;
                throw new Error('STOP_AFTER_DRIFT_SWAP_VERIFIED');
            };

            batchSmsState.entryToIp.set(driftEntry, DRIFT_CLEAN_NEW);
            await assert.rejects(
                () => batchSmsLive.runOne(3, exit3),
                /STOP_AFTER_DRIFT_SWAP_VERIFIED/
            );
            assert.equal(midFlightChecked, true);
            assert.equal(browserLaunchCalls, 1);

            // Verify exit-bound ledger row recorded the actual drifted IP & geo
            const postDriftLedger = rawReadFileSync(batchSmsLive.LEDGER, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
            const exitBoundRow = postDriftLedger.find((r) => r.stage === 'exit-bound');
            assert.ok(exitBoundRow);
            assert.equal(exitBoundRow.exitIp, DRIFT_CLEAN_NEW);
            assert.equal(exitBoundRow.exitCity, 'Da Nang');

            // Verify runOne finally released BOTH tunnel:SN_DRIFT_LIVE and exit-ip:DRIFT_CLEAN_NEW
            const verifyFree3 = await resourceLockMod.acquireResources([
                resourceLockMod.lockKeys.tunnel('SN_DRIFT_LIVE'),
                resourceLockMod.lockKeys.exitIp(DRIFT_CLEAN_NEW),
            ]);
            assert.ok(verifyFree3, 'runOne finally must release tunnel and swapped new exit-ip locks even on mid-run error');
            await resourceLockMod.releaseResources(verifyFree3);

            // Case 4: Seeded 30-round chaos fuzzing of dynamic tunnel IP drift under randomized 7d counts & lock contention
            for (let dRound = 0; dRound < 30; dRound += 1) {
                const startIp = `116.98.${dRound}.1`;
                const driftedIp = `116.98.${dRound}.2`;
                const priorFinalAccounts = randInt(rng, 0, 3);
                const contendedByPeer = rng() < 0.35;
                const rNow = Date.now();

                const rows = Array.from({ length: priorFinalAccounts }, (_, k) => ({
                    ts: new Date(rNow - (k + 1) * 3600_000).toISOString(),
                    email: `drift_r${dRound}_u${k}@gmail.com`,
                    stage: 'final',
                    exit: `SN_HIST_${k}`,
                    exitIp: driftedIp,
                }));
                rawWriteFileSync(batchSmsLive.LEDGER, rows.map((r) => JSON.stringify(r)).join('\n') + (rows.length ? '\n' : ''), { mode: 0o600 });

                batchSmsState.entryToIp.set(driftEntry, startIp);
                const [ex] = await batchSmsLive.provisionExits(1);
                assert.ok(ex);

                const peerLock = contendedByPeer
                    ? await resourceLockMod.acquireResource(resourceLockMod.lockKeys.exitIp(driftedIp), { ttlMs: 60_000 })
                    : null;

                let opened = false;
                globalThis.__TEST_BATCH_SMS_OPEN_BROWSER__ = async () => {
                    opened = true;
                    throw new Error('DRIFT_CHAOS_SHORT_CIRCUIT');
                };
                batchSmsState.entryToIp.set(driftEntry, driftedIp);

                try {
                    if (priorFinalAccounts >= 2) {
                        const res = await batchSmsLive.runOne(dRound + 10, ex);
                        assert.equal(res.ok, false);
                        assert.equal(res.reason, 'exit-ip-cap-exceeded');
                        assert.equal(opened, false);
                    } else if (contendedByPeer) {
                        const res = await batchSmsLive.runOne(dRound + 10, ex);
                        assert.equal(res.ok, false);
                        assert.equal(res.reason, 'exit-ip-locked');
                        assert.equal(opened, false);
                    } else {
                        await assert.rejects(() => batchSmsLive.runOne(dRound + 10, ex), /DRIFT_CHAOS_SHORT_CIRCUIT/);
                        assert.equal(opened, true);
                        assert.equal(ex.ip, driftedIp);
                    }
                } finally {
                    if (peerLock) await peerLock.release();
                }

                // Zero lock leak invariant after every round
                const postLocks = await resourceLockMod.acquireResources([
                    resourceLockMod.lockKeys.tunnel('SN_DRIFT_LIVE'),
                    resourceLockMod.lockKeys.exitIp(startIp),
                    resourceLockMod.lockKeys.exitIp(driftedIp),
                ]);
                assert.ok(postLocks, `Drift round ${dRound} leaked a tunnel or exit-ip lock`);
                await resourceLockMod.releaseResources(postLocks);
            }
        } finally {
            delete globalThis.__TEST_BATCH_SMS_OPEN_BROWSER__;
            delete process.env.ALLOW_USED_EXIT;
        }
    }
});

// ===========================================================================
// SUBTEST 3: Gmail Upleveling Entry Routing (§4), US SMS Device Fallback (49b30bf),
//            and 48h Fresh Incoming SMS Filter without 30d Google OTP Ban (§11)
// ===========================================================================
test(`Dec17 Signup Chaos 3 (seed=${CHAOS_SEED}) [f98747e, 49b30bf, AGENTS.md §4 & §11]: iOS 16+ / YouTube >=21.33.6 silent routing vs 2nd-tab dpv-sms fallback, US fallback SMS UIDs on 502/empty pool, and 48h RECEIVE_FRESH_H filter preserving 30d Google OTP numbers`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x49b30bf3);

    // 3A. AGENTS.md §4 Device Entry Routing Matrix + One-Time URL Single-Consumption Invariant
    // Verified calibration cases from AGENTS.md §4:
    assert.equal(
        oracleSelectVerificationEntry({
            iosVersion: '16.7.2',
            appName: 'YouTube',
            youtubeVersion: '21.33.6',
            associatedDomains: ['applinks:accounts.google.com'],
            aasaPaths: ['/devicephoneverification/begin'],
            pluginAvailable: true,
        }),
        'youtube-silent-sv2',
        'iOS 16.7.2 + YouTube 21.33.6 with applinks:accounts.google.com must route to silent YouTube'
    );
    assert.equal(
        oracleSelectVerificationEntry({
            iosVersion: '15.8.3',
            appName: 'YouTube',
            youtubeVersion: '20.21.6',
            associatedDomains: [],
            aasaPaths: ['/devicephoneverification/begin'],
            pluginAvailable: true,
        }),
        'browser-tab2-dpv-sms',
        'iOS 15 + YouTube 20.21.6 lacks applinks and must route to 2nd-tab dpv-sms'
    );
    assert.equal(
        oracleSelectVerificationEntry({
            iosVersion: '17.4',
            appName: 'Gmail',
            youtubeVersion: '21.40.0',
            associatedDomains: [],
            aasaPaths: ['/devicephoneverification/begin'],
            pluginAvailable: true,
        }),
        'browser-tab2-dpv-sms',
        'Gmail app is excluded from AASA /devicephoneverification/begin and must route to 2nd-tab dpv-sms'
    );

    // Fuzz 120 device/app combinations + verify real QR decode, cropQr (qr-only.mjs), handleAccountChooser & finishSignup (f98747e)
    for (let i = 0; i < 120; i += 1) {
        const ios = `${randInt(rng, 14, 26)}.${randInt(rng, 0, 7)}.${randInt(rng, 0, 4)}`;
        const yt = `${randInt(rng, 19, 22)}.${randInt(rng, 0, 50)}.${randInt(rng, 0, 12)}`;
        const appName = rng() < 0.8 ? 'YouTube' : 'Gmail';
        const hasApplinks = compareSemver(yt, '21.33.6') >= 0 && appName === 'YouTube' && rng() < 0.9;
        const pluginUp = rng() < 0.75;
        const route = oracleSelectVerificationEntry({
            iosVersion: ios,
            appName,
            youtubeVersion: yt,
            associatedDomains: hasApplinks ? ['applinks:accounts.google.com'] : [],
            aasaPaths: ['/devicephoneverification/begin'],
            pluginAvailable: pluginUp,
        });
        if (route === 'youtube-silent-sv2') {
            assert.ok(Number.parseFloat(ios) >= 16 && compareSemver(yt, '21.33.6') >= 0 && appName === 'YouTube' && hasApplinks && pluginUp);
        }
    }

    // Real QR pipeline (f98747e): qr-only cropQr + qr-signup decodeQrFromPage + handleAccountChooser + finishSignup Waiting-for-verification
    const sampleDpvUrl = `https://accounts.google.com/devicephoneverification/begin?c=${CHAOS_SEED}&hl=en`;
    const fullPagePng = renderQrPngBuffer(sampleDpvUrl, { scale: 4, quietZone: 4, offsetX: 120, offsetY: 90, padRight: 160, padBottom: 140 });
    const croppedPath = path.join(tmpRoot, 'qr-cropped.png');
    const cropDim = qrOnlyLive.cropQr(fullPagePng, croppedPath, 6);
    assert.ok(cropDim && cropDim.width > 100 && cropDim.height > 100, 'cropQr must locate and upscale QR region');
    const croppedPng = PNG.sync.read(rawReadFileSync(croppedPath));
    const redecoded = jsQR(new Uint8ClampedArray(croppedPng.data), croppedPng.width, croppedPng.height);
    assert.equal(redecoded?.data, sampleDpvUrl, 'Upscaled QR PNG from cropQr must decode back to exact DPV URL');

    const chooserPage = createSyntheticPage({
        initialPath: '/signin/v2/AccountChooser',
        initialText: 'Choose an account or Use another account',
        qrBuffer: fullPagePng,
    });
    chooserPage.state.buttons = ['Create account', 'For my personal use'];
    const chooserHandled = await qrSignupMod.handleAccountChooser(chooserPage, {});
    assert.equal(chooserHandled, true, 'handleAccountChooser (f98747e) must click Create account + personal sub-option');
    assert.equal(await qrSignupMod.decodeQrFromPage(chooserPage), sampleDpvUrl);

    // finishSignup (f98747e): "Waiting for verification" polling recovery -> /myaccount
    const waitingPage = createSyntheticPage({
        initialPath: '/signup/v2/crossflowverification',
        initialText: 'Waiting for verification...',
        onPoll: (st) => {
            if (st.polls >= 3) {
                st.pathname = '/myaccount/welcome';
                st.innerText = 'Welcome to your Google Account';
            }
        },
    });
    const finRes = await gmailPhoneVerifyMod.finishSignup(waitingPage, {});
    assert.equal(finRes.done, true, 'finishSignup (f98747e) must poll through Waiting for verification until welcome');

    // 2nd-tab dpv-sms fallback (AGENTS.md §4): one-time DPV URL consumed ONLY by browser B in same context/exitIp
    const consumedTokens = new Set();
    for (let trial = 0; trial < 20; trial += 1) {
        const oneTimeUrl = `https://accounts.google.com/devicephoneverification/begin?onetime=${CHAOS_SEED}_${trial}`;
        const targetPhone = `+1202555${String(1000 + trial)}`;
        const targetBody = `Send this message without editing. (tok_${trial}_${randInt(rng, 1000, 9999)})`;

        const tabB = createSyntheticPage({ initialPath: '/devicephoneverification/consent', initialText: 'Send SMS' });
        tabB.state.buttons = ['Send SMS'];
        const baseLoc = tabB.locator.bind(tabB);
        tabB.locator = (sel) => {
            const c = baseLoc(sel);
            return {
                ...c,
                filter(f) {
                    const inner = c.filter(f);
                    return {
                        ...inner,
                        first() {
                            return {
                                async count() { return consumedTokens.has(oneTimeUrl) ? 0 : 1; },
                                async click() {
                                    consumedTokens.add(oneTimeUrl);
                                    const escapedInner = JSON.stringify([targetPhone, targetBody]).replace(/\\/g, '\\\\').replace(/"/g, '\\"');
                                    await tabB.emitResponse(
                                        'https://accounts.google.com/_/IdpIapDevicePhoneVerificationUi/data/batchexecute',
                                        `)]}'\n[["wrb.fr","MTflnb","${escapedInner}",null,null,null,"generic"]]`
                                    );
                                },
                            };
                        },
                    };
                },
            };
        };

        const captured1 = await dpvSmsMod.captureSmsTarget(tabB, oneTimeUrl, { timeoutMs: 2000 });
        assert.deepEqual(captured1, { number: targetPhone, body: targetBody });
        // Second open on an already-consumed one-time verification URL must fail (AGENTS.md §4 invariant)
        const captured2 = await dpvSmsMod.captureSmsTarget(tabB, oneTimeUrl, { timeoutMs: 100 });
        assert.equal(captured2, null, 'Pre-consumed one-time DPV URL cannot yield a second SMS target');
    }

    // 3B. Fallback to Known US SMS Devices when sendable-devices 502s or returns empty/offline (commit 49b30bf)
    const KNOWN_FIRST_FALLBACK_UID = '8f5b793b4c4f980a7ea50566dbcb5b5cc36babc0';
    const KNOWN_SECOND_FALLBACK_UID = '301d3747c50a1a3c3c456213139942b418df981a';

    for (let trial = 0; trial < 12; trial += 1) {
        let sv2Polls = 0;
        let smsDispatched = false;
        const attemptedUids = [];
        const failFirstK = randInt(rng, 0, 3); // Force first K fallback US devices to fail task creation

        const sv2Server = await startLoopbackServer(async ({ res, url }) => {
            if (url.pathname === '/ping') return sendJson(res, 200, { ok: true });
            if (url.pathname === '/sv2') return sendJson(res, 200, { ok: true });
            if (url.pathname === '/sv2/state') {
                sv2Polls += 1;
                if (!smsDispatched) {
                    return sendJson(res, 200, {
                        state: 'sms_required',
                        phone: '+12025550177',
                        sms_text: `Verify code (${trial})`,
                    });
                }
                return sendJson(res, 200, { state: sv2Polls >= 2 ? 'done' : 'verifying' });
            }
            return sendJson(res, 404, { ok: false });
        });

        activeEdgeRouteHandler = async ({ req, res, url, bodyJson }) => {
            if (url.pathname === '/api/v1/sms/sendable-devices') {
                // Alternate between empty list, all-offline/frozen list, and 502 JSON error response
                const mode = trial % 3;
                if (mode === 0) return sendJson(res, 502, { ok: false, error: 'upstream_502_sendable_devices' });
                if (mode === 1) return sendJson(res, 200, { devices: [] });
                return sendJson(res, 200, {
                    devices: [
                        { sys_device_uid: 'offline-uid-1', country_code: 'US', online: false },
                        { sys_device_uid: 'frozen-uid-2', country_code: 'US', online: true, frozen: true },
                    ],
                });
            }
            if (url.pathname === '/api/v1/sms/tasks' && req.method === 'POST') {
                attemptedUids.push(bodyJson.sys_device_uid);
                assert.equal(bodyJson.service_center, 'SMS', 'sendSmsViaPool must enforce service_center=SMS');
                if (attemptedUids.length <= failFirstK) {
                    return sendJson(res, 422, { ok: false, error: 'device_busy' });
                }
                smsDispatched = true;
                return sendJson(res, 201, { task_id: `us-fb-task-${trial}` });
            }
            return sendJson(res, 404, { ok: false });
        };

        try {
            const onSmsEvents = [];
            const res = await withFastPollingTimers(new Set([2500, 5000]), () =>
                gmailUplevelingMod.verifyQrWithPlugin({
                    qrUrl: `https://accounts.google.com/devicephoneverification/begin?fb=${trial}`,
                    ctrlBase: sv2Server.baseUrl,
                    edgeBase: sharedEdgeServer.baseUrl,
                    onSms: (ev) => onSmsEvents.push(ev),
                })
            );
            assert.equal(res.ok, true, `Trial ${trial}: verifyQrWithPlugin must succeed via fallback US SMS UIDs`);
            assert.equal(attemptedUids[0], KNOWN_FIRST_FALLBACK_UID, 'First fallback UID must match 49b30bf US list');
            if (failFirstK >= 1) {
                assert.equal(attemptedUids[1], KNOWN_SECOND_FALLBACK_UID);
            }
            assert.equal(attemptedUids.length, failFirstK + 1);
            assert.equal(onSmsEvents.length, 1);
            assert.equal(onSmsEvents[0].taskId, `us-fb-task-${trial}`);
            assert.equal(onSmsEvents[0].deviceUid, attemptedUids[failFirstK]);
        } finally {
            await sv2Server.close();
        }
    }

    // 3C. 48h Fresh Incoming SMS Filter WITHOUT 30-Day Google OTP Disqualification (AGENTS.md §11)
    //     Exercise BOTH real recoveryPhoneMod.allocateFreshNumber() AND gmailPhoneVerifyMod.pickReceiveCapableDevice()
    process.env.RECEIVE_FRESH_H = '48';
    process.env.RECEIVE_ALLOC_TRIES = '5';
    const redirectedUsageFile = path.join(isolatedFarmStateDir, 'phone-usage.jsonl');

    for (let trial = 0; trial < 35; trial += 1) {
        const trialNow = Date.now();
        const reservedPhone = `+8491900${String(1000 + trial)}`;
        const stalePhone = `+8492900${String(1000 + trial)}`;
        const freshWithGoogleOtpPhone = `+8496900${String(1000 + trial)}`;

        // Seed dedicated recovery-phone record + historical Google OTP record (< maxUses)
        const preUsage = [
            { ts: new Date(trialNow - 5 * 86400_000).toISOString(), kind: 'recovery-phone', ok: true, phone: reservedPhone },
            { ts: new Date(trialNow - 4 * 86400_000).toISOString(), kind: 'receive', result: 'code', phone: freshWithGoogleOtpPhone },
        ];
        rawWriteFileSync(redirectedUsageFile, preUsage.map((r) => JSON.stringify(r)).join('\n') + '\n', { mode: 0o600 });

        const staleHoursAgo = randInt(rng, 49, 240);
        const freshHoursAgo = randInt(rng, 1, 47);
        const googleOtpDaysAgo = randInt(rng, 1, 28); // Within 30 days! Must be RECORDED, NEVER disqualified!

        const allocQueue = [
            { lease_id: `L-stale-${trial}`, device_id: `D-stale-${trial}`, phone: stalePhone, country: 'VN' },
            { lease_id: `L-rsv-${trial}`, device_id: `D-rsv-${trial}`, phone: reservedPhone, country: 'VN' },
            { lease_id: `L-fresh-${trial}`, device_id: `D-fresh-${trial}`, phone: freshWithGoogleOtpPhone, country: 'VN' },
        ];
        // Randomize order of the first two rejected candidates (stale vs reserved) before the fresh+GoogleOTP candidate
        if (rng() < 0.5) {
            const tmp = allocQueue[0];
            allocQueue[0] = allocQueue[1];
            allocQueue[1] = tmp;
        }
        const releasedLeases = [];

        const messagesByPhone = new Map([
            [
                stalePhone,
                [
                    {
                        id: `m-stale-${trial}`,
                        message_type: 'received',
                        phone_number: stalePhone,
                        contact_number: '+8498000111',
                        message_text: 'Viettel promotion info',
                        created_at: new Date(trialNow - staleHoursAgo * 3600_000).toISOString(),
                    },
                ],
            ],
            [
                reservedPhone,
                [
                    {
                        id: `m-rsv-${trial}`,
                        message_type: 'received',
                        phone_number: reservedPhone,
                        contact_number: '+8498000222',
                        message_text: 'Fresh inbound message',
                        created_at: new Date(trialNow - 2 * 3600_000).toISOString(),
                    },
                ],
            ],
            [
                freshWithGoogleOtpPhone,
                [
                    {
                        id: `m-fresh-1-${trial}`,
                        message_type: 'received',
                        phone_number: freshWithGoogleOtpPhone,
                        contact_number: 'Google',
                        message_text: `G-${randInt(rng, 100000, 999999)} is your Google verification code.`,
                        created_at: new Date(trialNow - googleOtpDaysAgo * 86400_000).toISOString(),
                    },
                    {
                        id: `m-fresh-2-${trial}`,
                        message_type: 'received',
                        phone_number: freshWithGoogleOtpPhone,
                        contact_number: '+8498000333',
                        message_text: 'Carrier balance notification',
                        created_at: new Date(trialNow - freshHoursAgo * 3600_000).toISOString(),
                    },
                ],
            ],
        ]);

        activeEdgeRouteHandler = async ({ req, res, url, bodyJson }) => {
            if (url.pathname === '/api/v1/sms/pool/allocate' && req.method === 'POST') {
                const next = allocQueue.shift() || { lease_id: 'L-extra', device_id: 'D-extra', phone: freshWithGoogleOtpPhone };
                return sendJson(res, 200, next);
            }
            if (url.pathname === '/api/v1/sms/pool/release' && req.method === 'POST') {
                releasedLeases.push(bodyJson);
                return sendJson(res, 200, { ok: true });
            }
            if (url.pathname === '/api/v1/sms/messages' && req.method === 'GET') {
                const devId = url.searchParams.get('device_id') || '';
                if (devId) {
                    return sendJson(res, 200, { messages: messagesByPhone.get(devId) || [] });
                }
                return sendJson(res, 200, {
                    messages: [
                        ...messagesByPhone.get(stalePhone).map((m) => ({ ...m, sys_device_uid: 'uid-stale' })),
                        ...messagesByPhone.get(freshWithGoogleOtpPhone).map((m) => ({ ...m, sys_device_uid: 'uid-fresh' })),
                    ],
                });
            }
            return sendJson(res, 404, { ok: false });
        };

        const lease = await recoveryPhoneMod.allocateFreshNumber(() => {});
        assert.ok(lease, `Trial ${trial}: allocateFreshNumber must return fresh number`);
        assert.equal(
            lease.phone,
            freshWithGoogleOtpPhone,
            'Number with <=48h inbound SMS MUST be accepted even with 30-day Google OTP history (AGENTS.md §11)'
        );
        assert.equal(releasedLeases.length, 2, 'Stale (>48h) and reserved recovery-phone leases must be released');

        const recorded = rawReadFileSync(redirectedUsageFile, 'utf8')
            .trim()
            .split('\n')
            .map((l) => JSON.parse(l));
        const okAlloc = recorded.find((r) => r.stage === 'allocate' && r.phone === freshWithGoogleOtpPhone && r.result === 'ok');
        assert.ok(okAlloc, 'allocateFreshNumber must log result=ok for <=48h fresh phone');
        assert.equal(
            typeof okAlloc.googleCodeDaysAgo,
            'number',
            'Google OTP history within 30d must be recorded in googleCodeDaysAgo without disqualifying the phone'
        );
        assert.ok(recorded.some((r) => r.phone === stalePhone && r.result === 'skipped-stale'));
        assert.ok(recorded.some((r) => r.phone === reservedPhone && r.result === 'skipped-recovery-phone'));

        // Verify pickReceiveCapableDevice (gmail-phone-verify.mjs) also selects uid-fresh (48h window, >=2 msgs, not blocked by 30d Google OTP)
        const fakePeer = {
            async request(p) {
                const r = await globalThis.fetch(sharedEdgeServer.baseUrl + p);
                return r.json();
            },
        };
        const cands = await gmailPhoneVerifyMod.pickReceiveCapableDevice(fakePeer, { maxAgeHours: 48, retries: 1, minMessages: 2 });
        assert.equal(cands.length, 1);
        assert.equal(cands[0].phone, freshWithGoogleOtpPhone);
    }

    // 3D. Dynamic state-dir resolution (zero hardcoded farm/state hits!) & fail-closed exhaustion in allocateFreshNumber / bindRecoveryPhone
    assert.equal(
        hardcodedStateHits.filter((p) => p.endsWith('phone-usage.jsonl')).length,
        0,
        'recovery-phone.mjs must resolve phone-usage.jsonl via PHONE_USAGE_FILE / resolveFarmStateFile with 0 hardcoded farm/state hits'
    );
    assert.equal(
        hardcodedStateHits.length,
        0,
        `Expected 0 hardcoded farm/state accesses across signup/phone modules, got: ${hardcodedStateHits.join(', ')}`
    );

    // Verify dynamic CAMOUFOX_FARM_STATE_DIR fallback when PHONE_USAGE_FILE is unset at runtime
    const savedPhoneUsageEnv = process.env.PHONE_USAGE_FILE;
    const savedFarmStateEnv = process.env.CAMOUFOX_FARM_STATE_DIR;
    const altFarmStateDir = path.join(tmpRoot, 'alt-farm-state-dynamic');
    try {
        delete process.env.PHONE_USAGE_FILE;
        process.env.CAMOUFOX_FARM_STATE_DIR = altFarmStateDir;
        const expectedAltUsage = path.join(altFarmStateDir, 'phone-usage.jsonl');
        assert.equal(recoveryPhoneMod.resolvePhoneUsageFile(), expectedAltUsage);

        recoveryPhoneMod.recordPhone({ kind: 'recovery-phone', ok: true, phone: '+84905559999' });
        assert.equal(rawExistsSync(expectedAltUsage), true, 'recordPhone must dynamically write to CAMOUFOX_FARM_STATE_DIR/phone-usage.jsonl');
        assert.equal(recoveryPhoneMod.recoveryPhones().has('+84905559999'), true);
        assert.equal(hardcodedStateHits.length, 0, 'Dynamic CAMOUFOX_FARM_STATE_DIR lookup must produce 0 hardcoded firewall hits');

        // Exhaustion fail-closed test: all RECEIVE_ALLOC_TRIES candidates violate 48h freshness or recovery-phone dedupe
        process.env.RECEIVE_ALLOC_TRIES = '4';
        let exhaustedAllocCalls = 0;
        const exhaustedReleased = [];
        const badCandidates = [
            { lease_id: 'L-bad-1', device_id: 'D-bad-1', phone: '+84905559999', country: 'VN' }, // reserved recovery-phone!
            { lease_id: 'L-bad-2', device_id: 'D-bad-2', phone: '+84905550002', country: 'VN' }, // stale (72h old)
            { lease_id: 'L-bad-3', device_id: 'D-bad-3', phone: '+84905550003', country: 'VN' }, // 0 inbound messages (Infinity age)
            { lease_id: 'L-bad-4', device_id: 'D-bad-4', phone: '+84905559999', country: 'VN' }, // reserved recovery-phone again!
            { lease_id: 'L-UNSAFE-5', device_id: 'D-UNSAFE-5', phone: '+84905559999', country: 'VN' }, // trap if extra blind allocate existed!
        ];

        activeEdgeRouteHandler = async ({ req, res, url, bodyJson }) => {
            if (url.pathname === '/api/v1/sms/pool/allocate' && req.method === 'POST') {
                const pickNext = badCandidates[exhaustedAllocCalls] || badCandidates[0];
                exhaustedAllocCalls += 1;
                return sendJson(res, 200, pickNext);
            }
            if (url.pathname === '/api/v1/sms/pool/release' && req.method === 'POST') {
                exhaustedReleased.push(bodyJson);
                return sendJson(res, 200, { ok: true });
            }
            if (url.pathname === '/api/v1/sms/messages' && req.method === 'GET') {
                const devId = url.searchParams.get('device_id') || '';
                if (devId === '+84905559999') {
                    return sendJson(res, 200, {
                        messages: [{ id: 'm1', created_at: new Date(Date.now() - 3600_000).toISOString(), message_text: 'fresh but reserved' }],
                    });
                }
                if (devId === '+84905550002') {
                    return sendJson(res, 200, {
                        messages: [{ id: 'm2', created_at: new Date(Date.now() - 72 * 3600_000).toISOString(), message_text: 'stale >48h' }],
                    });
                }
                return sendJson(res, 200, { messages: [] });
            }
            return sendJson(res, 404, { ok: false });
        };

        const exhaustedLease = await recoveryPhoneMod.allocateFreshNumber(() => {});
        assert.equal(exhaustedLease, null, 'allocateFreshNumber MUST fail closed (null) instead of returning unvalidated fallback lease');
        assert.equal(exhaustedAllocCalls, 4, 'allocateFreshNumber must stop after RECEIVE_ALLOC_TRIES without an unvalidated (tries+1)th allocate call');
        assert.equal(exhaustedReleased.length, 4, 'Every rejected stale/reserved lease across RECEIVE_ALLOC_TRIES must be released');

        // Verify bindRecoveryPhone cleanly propagates fail-closed allocate-failed without touching browser navigation
        exhaustedAllocCalls = 0;
        let navigatedOnFailClosed = false;
        const untouchedPage = {
            async goto() { navigatedOnFailClosed = true; },
        };
        const bindFailClosed = await recoveryPhoneMod.bindRecoveryPhone(untouchedPage, () => {}, {
            account: 'failclosed@gmail.com',
            exit: { org: 'Viettel Group' },
        });
        assert.equal(bindFailClosed.ok, false);
        assert.equal(bindFailClosed.result, 'allocate-failed');
        assert.equal(bindFailClosed.phone, '');
        assert.equal(navigatedOnFailClosed, false, 'bindRecoveryPhone must halt before navigating when allocateFreshNumber fails closed');
    } finally {
        process.env.CAMOUFOX_FARM_STATE_DIR = savedFarmStateEnv;
        process.env.PHONE_USAGE_FILE = savedPhoneUsageEnv;
        process.env.RECEIVE_ALLOC_TRIES = '5';
    }
});

// ===========================================================================
// SUBTEST 4: signup-tracker.mjs & sekiro-bridge.mjs Chaos, 150s SMS Confirmation
//            Timeout Boundary (0f9749e), and Zero Secret/Token Canary Leakage
// ===========================================================================
test(`Dec17 Signup Chaos 4 (seed=${CHAOS_SEED}) [41f9cce, 0f9749e]: signup-tracker & sekiro-bridge HTTP 500/429/timeout/malformed-JSON/out-of-order attribution chaos, 150s SEND_CONFIRM_MS boundary, and zero secret canary leakage`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x0f9749e4);

    // 4A. signup-tracker.mjs disabled mode invariant: zero network, zero spool writes
    process.env.SIGNUP_TRACKING = '0';
    const disabledSpool = path.join(tmpRoot, 'spool', 'disabled-never-created.jsonl');
    process.env.SIGNUP_EVENT_SPOOL = disabledSpool;
    const noop = signupTrackerMod.createSignupTracker({ edgeBase: sharedEdgeServer.baseUrl });
    assert.equal(noop.enabled, false);
    assert.equal(noop.start({ email: 'noop@gmail.com' }), '');
    noop.stage('qr_ready');
    noop.sms({ direction: 'sent', taskId: 'noop-1' });
    noop.event({ eventType: 'page_advanced', reason: 'verified' });
    noop.quota({ deviceId: 'DEV_NOOP' });
    noop.finish('succeeded');
    await noop.flush(200);
    assert.equal(rawExistsSync(disabledSpool), false, 'Disabled signup-tracker must never create spool files');

    // 4B. signup-tracker.mjs concurrent out-of-order / fault-injection storm (HTTP 500, 429, 404, malformed body, timeout)
    process.env.SIGNUP_TRACKING = '1';
    const chaosSpool = path.join(tmpRoot, 'spool', 'chaos-fault-spool.jsonl');
    process.env.SIGNUP_EVENT_SPOOL = chaosSpool;

    const receivedByRun = new Map();
    const transientFailuresInjected = { http500: 0, http429: 0, timeout: 0, http404Dropped: 0 };
    const faultPlanByKey = new Map();

    const faultEdge = await startLoopbackServer(async ({ req, res, url, bodyJson }) => {
        const runMatch = /^\/api\/v1\/frontend\/signup-runs(?:\/([^/]+)\/(stage|sms|events|finish))?$/.exec(url.pathname);
        if (!runMatch || req.method !== 'POST') {
            return sendJson(res, 404, { ok: false });
        }
        const runId = runMatch[1] || bodyJson?.run_id || 'unknown';
        const stepKind = runMatch[2] || 'start';
        const dedupKey = `${runId}:${stepKind}:${bodyJson?.stage || bodyJson?.sms_task_id || bodyJson?.sms_message_id || bodyJson?.event_id || bodyJson?.status || '0'}`;

        const remainingFault = faultPlanByKey.get(dedupKey);
        if (remainingFault) {
            faultPlanByKey.delete(dedupKey);
            if (remainingFault === '500') {
                transientFailuresInjected.http500 += 1;
                res.writeHead(500, { 'content-type': 'text/html', connection: 'close' });
                return res.end('<html><body>500 Internal Server Error {{malformed</body></html>');
            }
            if (remainingFault === '429') {
                transientFailuresInjected.http429 += 1;
                return sendJson(res, 429, { error: 'rate_limited' });
            }
            if (remainingFault === 'timeout') {
                transientFailuresInjected.timeout += 1;
                // Exceed signup-tracker's 2500ms AbortSignal.timeout once so client aborts & retries!
                await new Promise((r) => setTimeout(r, 2700));
                if (!res.writableEnded) res.end();
                return;
            }
            if (remainingFault === '404') {
                transientFailuresInjected.http404Dropped += 1;
                return sendJson(res, 404, { error: 'undeployed_optional_endpoint' });
            }
        }

        if (!receivedByRun.has(runId)) receivedByRun.set(runId, []);
        receivedByRun.get(runId).push({ stepKind, body: bodyJson });
        // Return malformed non-JSON body with HTTP 200 half the time to verify resp.ok resilience
        if (rng() < 0.4) {
            res.writeHead(200, { 'content-type': 'text/plain', connection: 'close' });
            return res.end('OK_NON_JSON_BODY');
        }
        return sendJson(res, 200, { ok: true });
    });

    const trackerLogs = [];
    const CANARY_PROXY_PASS = 'CANARY_PROXY_PASS_x9K2vQ8m';
    const CANARY_REFRESH_TOK = '1//0gCANARY_REFRESH_TOKEN_SECRET_99887766';
    const CANARY_ACCESS_TOK = 'ya29.a0CANARY_ACCESS_TOKEN_SECRET_55443322';
    const CANARY_CLIENT_SECRET = 'GOCSPX-CANARY_CLIENT_SECRET_112233';
    const CANARY_TOTP_B32 = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';

    try {
        const trackers = Array.from({ length: 8 }, (_, idx) =>
            signupTrackerMod.createSignupTracker({
                edgeBase: faultEdge.baseUrl,
                runnerId: `chaos-runner-${idx}`,
                flowType: idx % 2 === 0 ? 'browser_sms' : 'antigravity_validation',
                log: (m) => trackerLogs.push(m),
            })
        );

        // Pre-seed deterministic transient faults across the 8 concurrent runs (including 1 real 2.5s timeout)
        faultPlanByKey.set(`${trackers[0].runId}:start:0`, '500');
        faultPlanByKey.set(`${trackers[1].runId}:sms:task-out-of-order-1`, '429');
        faultPlanByKey.set(`${trackers[2].runId}:stage:unimplemented_stage`, '404');
        faultPlanByKey.set(`${trackers[3].runId}:start:0`, 'timeout');

        await Promise.all(
            trackers.map(async (tr, idx) => {
                // Intentionally emit out-of-order attribution (e.g. received SMS before sent SMS ack, or sms before stage)
                if (idx % 2 === 1) {
                    tr.sms({
                        direction: 'received',
                        deviceId: `DEV_${idx}`,
                        messageId: `msg-early-${idx}`,
                        phoneNumber: `+849000000${idx}`,
                        matchMethod: 'explicit_claim',
                    });
                }
                tr.start({
                    email: `run${idx}@gmail.com`,
                    profileId: `acct-run-${idx}`,
                    exitSn: `SN_${idx}`,
                    exitIp: `116.97.50.${10 + idx}`,
                });
                if (idx === 2) {
                    tr.stage('unimplemented_stage'); // Will receive 404 and be dropped without blocking finish!
                } else {
                    tr.stage('qr_ready');
                }
                tr.sms({
                    direction: 'sent',
                    deviceId: `DEV_${idx}`,
                    taskId: `task-out-of-order-${idx}`,
                    phoneNumber: `+849000000${idx}`,
                    taskStatus: 'pending',
                    matchMethod: 'task_id',
                });
                tr.event({
                    eventType: 'page_advanced',
                    deviceId: `DEV_${idx}`,
                    reason: 'verified',
                    exitIp: `116.97.50.${10 + idx}`,
                });
                tr.finish('succeeded', { quotaCounted: true });
                await tr.flush(6500);
            })
        );

        assert.ok(transientFailuresInjected.http500 >= 1, 'Expected HTTP 500 fault injection');
        assert.ok(transientFailuresInjected.http429 >= 1, 'Expected HTTP 429 fault injection');
        assert.ok(transientFailuresInjected.timeout >= 1, 'Expected AbortSignal timeout fault injection');
        assert.equal(transientFailuresInjected.http404Dropped, 1, 'Expected HTTP 404 non-retry drop');

        for (let idx = 0; idx < trackers.length; idx += 1) {
            const tr = trackers[idx];
            const seq = receivedByRun.get(tr.runId) || [];
            const kinds = seq.map((x) => x.stepKind);
            // Every tracker MUST preserve strict per-run FIFO ordering across 500/429/timeout retries,
            // and tracker[2]'s 404 stage MUST NOT block subsequent sms -> events -> finish!
            if (idx === 2) {
                assert.deepEqual(kinds, ['start', 'sms', 'events', 'finish']);
            } else if (idx % 2 === 1) {
                assert.deepEqual(kinds, ['sms', 'start', 'stage', 'sms', 'events', 'finish']);
            } else {
                assert.deepEqual(kinds, ['start', 'stage', 'sms', 'events', 'finish']);
            }
        }
    } finally {
        await faultEdge.close();
    }

    // 4C. Real ops/scripts/sekiro-bridge.mjs subprocess chaos:
    //     SN binding lookup, idle ~5s disconnect/reconnect wait, ambiguous multi-client 503,
    //     upstream 500, malformed HTML, literal JSON `null` / non-object JSON reconnect recovery, and end-to-end verifyQrWithPlugin!
    let sekiroMode = 'online_binding';
    let sekiroClientChecks = 0;
    let sekiroInvokeChecks = 0;
    const mockSekiroMgmt = await startLoopbackServer(async ({ res, url }) => {
        if (url.pathname === '/clients') {
            sekiroClientChecks += 1;
            if (sekiroMode === 'reconnect_window') {
                // Offline on check 1, back online on check >= 2
                if (sekiroClientChecks < 2) {
                    return sendJson(res, 200, { clients: [], bindings: {} });
                }
                return sendJson(res, 200, {
                    clients: [{ client_id: 'ios-custom-bind-01', group: 'youtube-iosguard' }],
                    bindings: { b1: { sn: 'F2MTV20PHG03', client_id: 'ios-custom-bind-01' } },
                });
            }
            if (sekiroMode === 'json_null_reconnect') {
                // Return literal JSON `null` on check 1 and non-object JSON `[]` on check 2, then reconnect on check >= 3!
                if (sekiroClientChecks === 1) {
                    res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
                    return res.end('null');
                }
                if (sekiroClientChecks === 2) {
                    res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
                    return res.end('[]');
                }
                return sendJson(res, 200, {
                    clients: [null, { client_id: 'ios-null-recovered-01', group: 'youtube-iosguard' }],
                    bindings: { broken: null, b1: { sn: 'F2MTV20PHG03', client_id: 'ios-null-recovered-01' } },
                });
            }
            if (sekiroMode === 'json_null_persistent') {
                res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
                return res.end('null');
            }
            if (sekiroMode === 'malformed_html') {
                res.writeHead(502, { 'content-type': 'text/html', connection: 'close' });
                return res.end('<html>502 Bad Gateway</html>');
            }
            if (sekiroMode === 'ambiguous') {
                return sendJson(res, 200, {
                    clients: [
                        { client_id: 'ios-A', group: 'youtube-iosguard' },
                        { client_id: 'ios-B', group: 'youtube-iosguard' },
                    ],
                });
            }
            return sendJson(res, 200, {
                clients: [{ client_id: 'ios-F2MTV20PHG03', group: 'youtube-iosguard' }],
                bindings: {},
            });
        }
        if (url.pathname === '/business/invoke') {
            sekiroInvokeChecks += 1;
            const action = url.searchParams.get('action');
            if (sekiroMode === 'invoke_500') {
                return sendJson(res, 500, { ok: false, error: 'sekiro_upstream_500' });
            }
            if (sekiroMode === 'invoke_json_null_reconnect' && sekiroInvokeChecks === 1) {
                res.writeHead(200, { 'content-type': 'application/json', connection: 'close' });
                return res.end('null');
            }
            if (action === 'sv2') {
                return sendJson(res, 200, { ok: true, started: true, bind: url.searchParams.get('bind_client') });
            }
            if (action === 'sv2state') {
                return sendJson(res, 200, { ok: true, state: 'done' });
            }
            return sendJson(res, 200, { ok: true, action });
        }
        return sendJson(res, 404, { ok: false });
    });

    const bridgeSn = await spawnRealSekiroBridge({
        mgmtUrl: mockSekiroMgmt.baseUrl,
        wantSn: 'F2MTV20PHG03',
        waitMs: 2600,
    });
    const bridgeUnpinned = await spawnRealSekiroBridge({
        mgmtUrl: mockSekiroMgmt.baseUrl,
        wantSn: '',
        waitMs: 300,
    });

    try {
        // Reconnect window recovery: offline on first poll -> reconnects after 1s -> /ping succeeds!
        sekiroMode = 'reconnect_window';
        sekiroClientChecks = 0;
        const pingResp = await (await globalThis.fetch(`${bridgeSn.baseUrl}/ping`)).json();
        assert.equal(pingResp.ok, true);
        assert.equal(pingResp.client_id, 'ios-custom-bind-01', 'sekiro-bridge must resolve SN via bindings after reconnect');

        // Literal JSON `null` & array `[]` during SEKIRO_WAIT_MS polling on /clients:
        // MUST keep retrying without TypeError and recover cleanly when client reconnects on check 3!
        sekiroMode = 'json_null_reconnect';
        sekiroClientChecks = 0;
        const nullReconnectResp = await globalThis.fetch(`${bridgeSn.baseUrl}/ping`);
        assert.equal(nullReconnectResp.status, 200, 'sekiro-bridge must survive literal JSON null/[] during SEKIRO_WAIT_MS and succeed on reconnect');
        const nullReconnectJson = await nullReconnectResp.json();
        assert.equal(nullReconnectJson.ok, true);
        assert.equal(nullReconnectJson.client_id, 'ios-null-recovered-01');
        assert.ok(sekiroClientChecks >= 3, `Expected >=3 /clients polls across null/[] reconnect window, got ${sekiroClientChecks}`);

        // Literal JSON `null` on /business/invoke transient reconnect -> retries within SEKIRO_WAIT_MS and completes sv2!
        sekiroMode = 'invoke_json_null_reconnect';
        sekiroInvokeChecks = 0;
        const pluginNullRecovered = await withFastPollingTimers(new Set([2500]), () =>
            gmailUplevelingMod.verifyQrWithPlugin({
                qrUrl: 'https://accounts.google.com/devicephoneverification/begin?sekiro=invoke_null_recover',
                ctrlBase: bridgeSn.baseUrl,
                edgeBase: sharedEdgeServer.baseUrl,
            })
        );
        assert.deepEqual(pluginNullRecovered, { ok: true, state: 'done' });
        assert.ok(sekiroInvokeChecks >= 2, 'sekiro-bridge invoke() must retry transient JSON null response within SEKIRO_WAIT_MS');

        // End-to-end verifyQrWithPlugin -> real sekiro-bridge.mjs -> mock Sekiro /business/invoke
        sekiroMode = 'online_binding';
        const pluginOk = await withFastPollingTimers(new Set([2500]), () =>
            gmailUplevelingMod.verifyQrWithPlugin({
                qrUrl: 'https://accounts.google.com/devicephoneverification/begin?sekiro=ok',
                ctrlBase: bridgeSn.baseUrl,
                edgeBase: sharedEdgeServer.baseUrl,
            })
        );
        assert.deepEqual(pluginOk, { ok: true, state: 'done' });

        // Upstream HTTP 500 on /business/invoke -> verifyQrWithPlugin cleanly reports sv2-start-failed
        sekiroMode = 'invoke_500';
        const plugin500 = await gmailUplevelingMod.verifyQrWithPlugin({
            qrUrl: 'https://accounts.google.com/devicephoneverification/begin?sekiro=500',
            ctrlBase: bridgeSn.baseUrl,
            edgeBase: sharedEdgeServer.baseUrl,
        });
        assert.equal(plugin500.ok, false);
        assert.equal(plugin500.reason, 'sv2-start-failed');

        // Ambiguous multiple clients when unpinned -> HTTP 503
        sekiroMode = 'ambiguous';
        const ambRes = await globalThis.fetch(`${bridgeUnpinned.baseUrl}/ping`);
        assert.equal(ambRes.status, 503);
        const ambJson = await ambRes.json();
        assert.equal(ambJson.ok, false);
        assert.match(ambJson.error, /multiple clients online/);

        // Persistent literal JSON `null` past SEKIRO_WAIT_MS (300ms on bridgeUnpinned):
        // polls until deadline and fails cleanly with 'no client online' (never TypeError: Cannot read properties of null)
        sekiroMode = 'json_null_persistent';
        sekiroClientChecks = 0;
        const persistentNullRes = await globalThis.fetch(`${bridgeUnpinned.baseUrl}/ping`);
        assert.equal(persistentNullRes.status, 503);
        const persistentNullJson = await persistentNullRes.json();
        assert.equal(persistentNullJson.ok, false);
        assert.match(persistentNullJson.error, /no client online/);
        assert.equal(/Cannot read properties of null/i.test(persistentNullJson.error), false);

        // Bridge daemon MUST still be alive and recover immediately when Sekiro returns valid JSON again!
        sekiroMode = 'online_binding';
        const recoveredPing = await (await globalThis.fetch(`${bridgeSn.baseUrl}/ping`)).json();
        assert.equal(recoveredPing.ok, true);
        assert.equal(recoveredPing.client_id, 'ios-F2MTV20PHG03');

        // Unknown route -> 404
        const res404 = await globalThis.fetch(`${bridgeSn.baseUrl}/unknown-route`);
        assert.equal(res404.status, 404);
    } finally {
        await bridgeSn.stop();
        await bridgeUnpinned.stop();
        await mockSekiroMgmt.close();
    }

    // 4D. Exact 150s (150000ms) SMS Confirmation Timeout Boundary (commit 0f9749e)
    assert.equal(batchSmsLive.SEND_CONFIRM_MS, 150000, 'batch_sms.mjs SEND_CONFIRM_MS default must be 150000ms (0f9749e)');
    assert.equal(gmailPhoneVerifyMod.TERMS_SETTLE_MS, 150000, 'gmail-phone-verify.mjs TERMS_SETTLE_MS must be 150000ms');
    const agQrSrc = rawReadFileSync(path.join(REPO_ROOT, 'ops', 'scripts', 'antigravity-validate-qr.mjs'), 'utf8');
    assert.ok(
        agQrSrc.includes('process.env.SEND_CONFIRM_MS || 150000'),
        'antigravity-validate-qr.mjs must enforce 150000ms SEND_CONFIRM_MS (0f9749e)'
    );

    // Drive REAL batch_sms.mjs passGateBySms across virtual-clock arrival times spanning [12s .. 190s]:
    // - Arrival at 148s (< 150s) MUST succeed on device 1!
    // - No arrival by 150s (>= 150s, e.g. would have arrived at 160s under old 180s/300s cap) MUST time out at 150s and fail over to device 2!
    const boundaryCases = [
        { advanceAtMs: 148_000, expectFirstDeviceSuccess: true },
        { advanceAtMs: 152_000, expectFirstDeviceSuccess: false },
        ...Array.from({ length: 10 }, () => {
            const ms = randInt(rng, 20_000, 190_000);
            // Align away from 4s quantization ambiguity: multiples of 4000ms
            const aligned = Math.floor(ms / 4000) * 4000;
            return { advanceAtMs: aligned, expectFirstDeviceSuccess: aligned < 150_000 };
        }),
    ];

    const origDateNow = Date.now;
    try {
        for (const tc of boundaryCases) {
            batchSmsLive.__resetBatchSmsState();
            rawWriteFileSync(batchSmsLive.PHONE_USAGE, '', { mode: 0o600 });
            process.env.EXIT_COUNTRY = 'VN';
            process.env.AG_PREFERRED_SIM = 'SIM_BOUNDARY_1,SIM_BOUNDARY_2';

            let virtualNow = origDateNow();
            let currentDeviceAttempt = 0;
            let elapsedForCurrentDevice = 0;
            Date.now = () => virtualNow;

            const sentOrder = [];
            activeEdgeRouteHandler = async ({ req, res, url, bodyJson }) => {
                if (url.pathname === '/healthz') {
                    res.writeHead(200);
                    return res.end('ok');
                }
                if (url.pathname === '/api/v1/sms/tasks' && req.method === 'GET') {
                    return sendJson(res, 200, { tasks: [{ task_id: `b-${currentDeviceAttempt}`, status: 'sent' }] });
                }
                if (url.pathname === '/api/v1/sms/sendable-devices') {
                    return sendJson(res, 200, {
                        devices: [
                            { device_id: 'SIM_BOUNDARY_1', device_number: 'SIM_BOUNDARY_1', sys_device_uid: 'SIM_BOUNDARY_1', sim_phone_number: '+84905550001', country_code: 'VN', online: true },
                            { device_id: 'SIM_BOUNDARY_2', device_number: 'SIM_BOUNDARY_2', sys_device_uid: 'SIM_BOUNDARY_2', sim_phone_number: '+84905550002', country_code: 'VN', online: true },
                        ],
                    });
                }
                if (url.pathname === '/api/v1/sms/tasks' && req.method === 'POST') {
                    currentDeviceAttempt += 1;
                    elapsedForCurrentDevice = 0;
                    sentOrder.push(bodyJson.sys_device_uid);
                    return sendJson(res, 201, { task_id: `b-${currentDeviceAttempt}` });
                }
                return sendJson(res, 404, { ok: false });
            };

            const pageA = createSyntheticPage({ initialPath: '/signup/v2/crossflowverification', initialText: 'Verify' });
            batchSmsState.onPollTick = async (stepMs) => {
                virtualNow += stepMs;
                elapsedForCurrentDevice += stepMs;
                if (currentDeviceAttempt === 1 && elapsedForCurrentDevice >= tc.advanceAtMs && tc.advanceAtMs < 150_000) {
                    pageA.state.pathname = '/signup/v2/webgradsidvphone';
                } else if (currentDeviceAttempt === 2 && elapsedForCurrentDevice >= 8_000) {
                    pageA.state.pathname = '/signup/v2/webgradsidvphone';
                }
            };

            const pageB = createSyntheticPage({ initialPath: '/devicephoneverification/consent', initialText: 'Send SMS' });
            pageB.state.buttons = ['Send SMS'];
            const origLoc = pageB.locator.bind(pageB);
            pageB.locator = (sel) => {
                const ch = origLoc(sel);
                return {
                    ...ch,
                    filter(f) {
                        const inner = ch.filter(f);
                        return {
                            ...inner,
                            first() {
                                return {
                                    async count() { return 1; },
                                    async click() {
                                        await pageB.emitResponse(
                                            'https://accounts.google.com/_/IdpIapDevicePhoneVerificationUi/data/batchexecute',
                                            ')]}\'\n[["wrb.fr","MTflnb","[\\"+84907776655\\",\\"Send without editing (b)\\"]",null,null,null,"generic"]]'
                                        );
                                    },
                                };
                            },
                        };
                    },
                };
            };

            const gateRes = await batchSmsLive.passGateBySms(
                pageB,
                'https://accounts.google.com/devicephoneverification/begin?boundary=1',
                { label: 'crossflow', exitIp: '116.97.80.1', pageA, advanceRe: /crossflowverification/, account: 'boundary@gmail.com' }
            );

            assert.equal(gateRes.ok, true);
            if (tc.expectFirstDeviceSuccess) {
                assert.deepEqual(sentOrder, ['SIM_BOUNDARY_1'], `advanceAtMs=${tc.advanceAtMs} (<150s) must succeed on device 1`);
                assert.equal(gateRes.sn, 'SIM_BOUNDARY_1');
            } else {
                assert.deepEqual(
                    sentOrder,
                    ['SIM_BOUNDARY_1', 'SIM_BOUNDARY_2'],
                    `advanceAtMs=${tc.advanceAtMs} (>=150s) must time out at 150s and fail over to device 2`
                );
                assert.equal(gateRes.sn, 'SIM_BOUNDARY_2');
            }
        }
    } finally {
        Date.now = origDateNow;
        batchSmsState.onPollTick = null;
        delete process.env.AG_PREFERRED_SIM;
    }

    // 4E. Zero Secret / Token Canary Leakage across signup-tracker, antigravity-oauth & callback server
    //     1) probeSocksExitIp failure on dead loopback SOCKS port with canary proxy password:
    const capturedStderr = [];
    const origConsoleError = console.error;
    console.error = (...args) => { capturedStderr.push(args.map(String).join(' ')); };
    try {
        const deadPort = await allocateFreeLoopbackPort();
        const probedIp = await signupTrackerMod.probeSocksExitIp(
            `socks5h://scanner+SN999:${CANARY_PROXY_PASS}@127.0.0.1:${deadPort}`,
            400
        );
        assert.equal(probedIp, '');
    } finally {
        console.error = origConsoleError;
    }

    //     2) antigravity-oauth callback server state-mismatch (403), valid code (200), replay (409),
    //        sanitizeValidationUrl SSRF/credential stripping, and token storage via redirected tmpdir
    const state = antigravityOauthMod.newState();
    assert.equal(state.length, 64);
    const authUrl = antigravityOauthMod.buildAuthUrl({
        redirectUri: 'http://localhost:51111/oauth-callback',
        state,
        loginHint: 'bisn555623@gmail.com',
    });
    assert.ok(authUrl.startsWith('https://accounts.google.com/o/oauth2/v2/auth?'));

    assert.equal(antigravityOauthMod.sanitizeValidationUrl('https://accounts.google.com/signin/continue?x=1'), 'https://accounts.google.com/signin/continue?x=1');
    assert.equal(antigravityOauthMod.sanitizeValidationUrl('https://evil.example.com/phish'), '');
    assert.equal(antigravityOauthMod.sanitizeValidationUrl(`https://user:${CANARY_PROXY_PASS}@accounts.google.com/x`), '');
    assert.equal(antigravityOauthMod.sanitizeValidationUrl('http://accounts.google.com/insecure'), '');

    const cbServer = await antigravityOauthMod.startCallbackServer({ state, timeoutMs: 5000 });
    try {
        // Tampered state -> 403, server continues waiting for genuine callback
        const badStateRes = await globalThis.fetch(`http://127.0.0.1:${cbServer.port}/oauth-callback?state=wrong_state&code=fake`);
        assert.equal(badStateRes.status, 403);

        // Genuine state + code -> 200 and resolves waitForCode
        const okRes = await globalThis.fetch(`http://127.0.0.1:${cbServer.port}/oauth-callback?state=${state}&code=AUTH_CODE_OK`);
        assert.equal(okRes.status, 200);
        const settled = await cbServer.waitForCode();
        assert.deepEqual(settled, { ok: true, code: 'AUTH_CODE_OK' });
    } finally {
        cbServer.close();
    }

    // Save & read back tokens (redirected to isolatedFarmStateDir) and verify gatewayAuthJson + 0o600 permissions
    antigravityOauthMod.saveTokens({
        email: 'bisn555623@gmail.com',
        access_token: CANARY_ACCESS_TOK,
        refresh_token: CANARY_REFRESH_TOK,
        eligibility: 'ready',
        project_id: 'ag-proj-123',
        models_count: 7,
    });
    const latestTok = antigravityOauthMod.latestTokens('BISN555623@gmail.com');
    assert.equal(latestTok?.eligibility, 'ready');
    assert.equal(latestTok?.models_count, 7);

    const gwDir = path.join(tmpRoot, 'gw-auth');
    const gwFile = antigravityOauthMod.writeGatewayAuthFile({
        dir: gwDir,
        email: 'bisn555623@gmail.com',
        auth: antigravityOauthMod.gatewayAuthJson({
            email: 'bisn555623@gmail.com',
            tokens: { access_token: CANARY_ACCESS_TOK, refresh_token: CANARY_REFRESH_TOK, expires_in: 3600 },
            expiresAt: Math.floor(Date.now() / 1000) + 3600,
            projectId: 'ag-proj-123',
        }),
    });
    assert.equal(fs.statSync(gwFile).mode & 0o777, 0o600);

    // Verify ZERO canary leakage in all captured logs & stderr
    const allLogsJoined = [...trackerLogs, ...capturedStderr].join('\n');
    for (const secretCanary of [
        CANARY_PROXY_PASS,
        CANARY_REFRESH_TOK,
        CANARY_ACCESS_TOK,
        CANARY_CLIENT_SECRET,
        CANARY_TOTP_B32,
    ]) {
        assert.equal(
            allLogsJoined.includes(secretCanary),
            false,
            `Secret canary leaked into logs/stderr: ${secretCanary.slice(0, 14)}...`
        );
    }
});
