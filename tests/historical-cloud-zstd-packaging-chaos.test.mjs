// SPDX-License-Identifier: AGPL-3.0-or-later
// Historical Deep Chaos Regression Suite:
//   1. 12Mbps NIC/Gateway Watermark Meter & Adaptive Bidirectional Rate Limiting (eaca5c9)
//   2. Zstd-LDM Bidirectional Profile Sync, Non-Blocking Reopen, Load-Aware Async Upload,
//      Corrupt/Truncated Zstd & Dictionary Telemetry Resilience, Single-Window Tab Restore
//      & Admin-Only Cloud Controls (c889169, f3ce6ad, ba501a5)
//   3. 5s Stealth Port Knocking (Knockd), Cloud RBAC Admin Gate, Registry cookieAccept
//      & Monorepo 1+3 Distribution Packaging Gate (8fcf147, 1b872b1, 3843b0f, e385e03, 8f7ec74)

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import dgram from 'node:dgram';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const REPO_ROOT = path.resolve(path.dirname(__filename), '..');

// Snapshot and isolate environment BEFORE dynamically importing any production modules
const ISOLATED_ENV_KEYS = [
    'PING0_GATE',
    'NODE_ENV',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'CAMOUFOX_ADMIN_GATE_ENFORCE',
    'CAMOUFOX_TELEMETRY_DISABLED',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_CLOUD_CLIENT_STATE_DIR'
];
const savedEnv = new Map(ISOLATED_ENV_KEYS.map((k) => [k, process.env[k]]));

const suiteTmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-hist-cloud-zstd-chaos-'));
process.env.PING0_GATE = 'off';
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = '1';
process.env.CAMOUFOX_TELEMETRY_DISABLED = '1';
process.env.GMAIL_CREATOR_STATE_DIR = path.join(suiteTmpRoot, 'studio-state');
process.env.CAMOUFOX_STORAGE_DIR = path.join(suiteTmpRoot, 'studio-storage');
process.env.CAMOUFOX_PROFILES_DIR = path.join(suiteTmpRoot, 'studio-profiles');
process.env.CAMOUFOX_CLOUD_CLIENT_STATE_DIR = path.join(suiteTmpRoot, 'client-bridge-state');

for (const dir of [
    process.env.GMAIL_CREATOR_STATE_DIR,
    process.env.CAMOUFOX_STORAGE_DIR,
    process.env.CAMOUFOX_PROFILES_DIR,
    process.env.CAMOUFOX_CLOUD_CLIENT_STATE_DIR
]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
}

// Dynamically import production modules AFTER environment isolation is locked in
const {
    computeBandwidthWatermarkPolicy,
    createCloudGateway
} = await import('../ops/cloud-server/gateway.mjs');

const {
    MAX_PACKET_BYTES,
    MIN_ALLOW_TTL_SEC,
    MAX_ALLOW_TTL_SEC,
    buildKnockPacket,
    computeKnockHmac,
    createKnockServer,
    encodeKnockToken,
    normalizeAndValidateIp
} = await import('../ops/cloud-server/knockd.mjs');

const {
    decodeKnockToken: decodeCliKnockToken,
    sendKnockSequence
} = await import('../ops/scripts/knock-client.mjs');

const {
    extractCloudSessionCookieFromHeaders,
    requestCloudGatewayBinary,
    requestCloudGatewayJson
} = await import('../fingerprint/desktop/cloud-bridge.mjs');

const {
    createLocalCloudSyncManager
} = await import('../fingerprint/desktop/local-cloud-sync.mjs');

const {
    ProfileSyncError,
    detectArchiveCodecFromMagic,
    exportProfileSyncBundle,
    importProfileSyncBundle
} = await import('../fingerprint/desktop/profile-sync.mjs');

const {
    createDesktopTelemetry
} = await import('../fingerprint/desktop/telemetry.mjs');

const {
    AUTO_DICT_MAX_BYTES,
    AUTO_DICT_META_BYTES,
    SYNC_FRAME_CONTENT_TYPE,
    SYNC_FRAME_FLAG_META_ZSTD_DICT,
    SYNC_FRAME_MAGIC,
    createZstdDuplexManager,
    decodeSyncBinaryFrame,
    decodeXfrpcAutoDictMeta,
    encodeSyncBinaryFrame,
    encodeXfrpcAutoDictMeta,
    loadXfrpcAutoDict,
    persistXfrpcAutoDict,
    sha256HexBuffer
} = await import('../fingerprint/shared/zstd-duplex-dict.mjs');

const {
    __serverTestHooks: ServerHooks,
    createSessionTabTracker,
    decompressMozLz4Buffer,
    readSavedSessionTabs
} = await import('../fingerprint/desktop/server.mjs');

const {
    SELECTORS,
    TARGETS
} = await import('../farm/core/registry.js');

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG & Resource Cleanup Registry
// ---------------------------------------------------------------------------
function createSeededRng(seed = 0x20261213) {
    let s = (Number(seed) >>> 0) || 0x9e3779b9;
    const next = () => {
        s = (s + 0x6d2b79f5) | 0;
        let t = Math.imul(s ^ (s >>> 15), 1 | s);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return {
        next,
        int(min, max) {
            return min + Math.floor(next() * (max - min + 1));
        },
        pick(arr) {
            return arr[Math.floor(next() * arr.length)];
        },
        shuffle(arr) {
            const out = [...arr];
            for (let i = out.length - 1; i > 0; i -= 1) {
                const j = Math.floor(next() * (i + 1));
                [out[i], out[j]] = [out[j], out[i]];
            }
            return out;
        },
        hex(len) {
            const chars = '0123456789abcdef';
            let res = '';
            for (let i = 0; i < len; i += 1) {
                res += chars[Math.floor(next() * 16)];
            }
            return res;
        }
    };
}

function makeSubTmp(prefix) {
    return fs.mkdtempSync(path.join(suiteTmpRoot, `${prefix}-`));
}

function sleep(ms) {
    return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitFor(predicate, timeoutMs = 2500, intervalMs = 15) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        if (await predicate()) return true;
        await sleep(intervalMs);
    }
    return Boolean(await predicate());
}

function makeMockStreamManager(activeSessions = new Map()) {
    return {
        getSession: (pid) => activeSessions.get(pid) || null,
        listSessions: () => [...activeSessions.values()],
        registerWsClient: () => true,
        disconnectUserSockets: () => {},
        startStreamSession: async ({ profileId, user }) => {
            const sess = {
                profileId,
                userId: user.id,
                username: user.username,
                display: ':99',
                width: 1440,
                height: 900,
                wsClients: new Set(),
                startedAt: new Date().toISOString()
            };
            activeSessions.set(profileId, sess);
            return sess;
        },
        stopStreamSession: async (pid) => {
            activeSessions.delete(pid);
            return { stopped: true };
        },
        terminateUserSessions: async () => [],
        shutdownAll: async () => { activeSessions.clear(); }
    };
}

async function createIsolatedCloudStack(tmpDir, gatewayOpts = {}) {
    const serverStateDir = path.join(tmpDir, 'srv-state');
    const serverProfilesRoot = path.join(serverStateDir, 'profiles');
    fs.mkdirSync(serverProfilesRoot, { recursive: true });

    const serverState = {
        projects: [{ id: 'proj-chaos', name: 'ChaosGroup' }],
        proxies: [
            {
                id: 'px-chaos-1',
                name: 'Chaos-Socks5',
                kind: 'socks5',
                host: '203.0.113.77',
                port: 1080,
                username: 'px-user',
                password: 'px-secret-password'
            }
        ],
        profiles: [
            {
                id: 'prof-chaos-01',
                serial_number: 1,
                name: 'ChaosProfile01',
                project_id: 'proj-chaos',
                proxy_id: 'px-chaos-1',
                persona_id: 'win11-desktop-rtx3060',
                fp_seed: 777111,
                notes: 'authoritative-note',
                status: 'ready',
                tags: ['chaos'],
                account_email: 'owner@chaos.invalid',
                account_password: 'TopSecretVaultPassword!88',
                account_totp: 'JBSWY3DPEHPK3PXP',
                allow_no_proxy: false,
                overrides: {},
                start_urls: ['https://mail.google.com'],
                blocklists: [],
                network: { engine: 'xfrpc-netd', dnsMode: 'doh' },
                created_at: '2026-12-09T00:00:00.000Z',
                updated_at: '2026-12-09T00:00:00.000Z'
            }
        ]
    };

    const pDir = path.join(serverProfilesRoot, 'prof-chaos-01');
    fs.mkdirSync(path.join(pDir, 'storage'), { recursive: true });
    const repeatedBlock = Array.from(
        { length: 900 },
        (_, idx) => `SQLITE_ROW_${idx}_SID=${(idx * 2654435761 >>> 0).toString(16)}_COOKIE_PAYLOAD`
    ).join('\n');
    fs.writeFileSync(path.join(pDir, 'cookies.sqlite'), repeatedBlock, 'utf8');
    fs.writeFileSync(path.join(pDir, 'prefs.js'), 'user_pref("intl.locale.requested", "en-US");\n', 'utf8');

    const activeStreams = new Map();
    const resolveServerProfileDir = (p) => path.join(serverProfilesRoot, p.id);

    const gw = createCloudGateway({
        dbPath: path.join(tmpDir, 'cloud.sqlite'),
        credentialsFile: path.join(tmpDir, 'initial-admin.json'),
        dataDir: path.join(tmpDir, 'gw-data'),
        host: '127.0.0.1',
        port: 0,
        httpsEnabled: false,
        useTls: false,
        disableDirectEgress: true,
        enableHostNicMeter: false,
        streamManager: makeMockStreamManager(activeStreams),
        backendRpc: async (method, params) => {
            if (method === 'profiles') {
                return serverState.profiles.map((p) => ({
                    ...p,
                    proxy: serverState.proxies.find((px) => px.id === p.proxy_id) || null,
                    project_name: serverState.projects.find((pr) => pr.id === p.project_id)?.name || null
                }));
            }
            if (method === 'projects') return serverState.projects;
            if (method === 'proxies') return serverState.proxies;
            if (method === 'export_profile_sync_bundle') {
                return await exportProfileSyncBundle({
                    state: serverState,
                    profileId: params.profileId,
                    resolveProfileDir: resolveServerProfileDir,
                    isProfileRunning: (id) => activeStreams.has(id),
                    archiveCodec: 'tar.zst',
                    ...(params.clientContentDigest ? { clientContentDigest: params.clientContentDigest } : {}),
                    ...(params.metadataOnly ? { metadataOnly: true } : {})
                });
            }
            if (method === 'import_profile_sync_bundle') {
                return await importProfileSyncBundle({
                    state: serverState,
                    saveState: () => {},
                    bundle: params.bundle,
                    resolveProfileDir: resolveServerProfileDir,
                    isProfileRunning: (id) => activeStreams.has(id),
                    mode: params.mode || 'upsert',
                    targetProjectId: params.targetProjectId ?? null,
                    allowCreateProject: params.allowCreateProject !== false,
                    allowCreateProxy: params.allowCreateProxy !== false,
                    dataOnly: Boolean(params.dataOnly)
                });
            }
            throw new Error(`Unhandled mock backendRpc: ${method}`);
        },
        ...gatewayOpts
    });

    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const port = gw.server.address().port;
    const serverUrl = `http://127.0.0.1:${port}`;
    const adminCreds = JSON.parse(fs.readFileSync(path.join(tmpDir, 'initial-admin.json'), 'utf8'));

    async function login(username, password) {
        const res = await requestCloudGatewayJson(serverUrl, {
            path: '/api/auth/login',
            method: 'POST',
            body: { username, password }
        });
        assert.equal(res.status, 200, `Login failed for ${username}: ${res.text}`);
        const cookie = extractCloudSessionCookieFromHeaders(res.headers);
        assert.ok(cookie, 'Expected cfx_cloud_token session cookie');
        return cookie;
    }

    const adminCookie = await login(adminCreds.username, adminCreds.password);

    async function createSubUser(username, password, perms = ['view', 'launch']) {
        const uRes = await requestCloudGatewayJson(serverUrl, {
            path: '/api/admin/users',
            method: 'POST',
            cookie: adminCookie,
            body: { username, password, display_name: username, role: 'member' }
        });
        assert.equal(uRes.status, 201, uRes.text);
        const userId = uRes.json.user.id;
        if (perms.length > 0) {
            const gRes = await requestCloudGatewayJson(serverUrl, {
                path: `/api/admin/users/${encodeURIComponent(userId)}/project-grants`,
                method: 'PUT',
                cookie: adminCookie,
                body: { project_id: 'proj-chaos', perms }
            });
            assert.equal(gRes.status, 200, gRes.text);
        }
        return { userId, username, cookie: await login(username, password) };
    }

    return {
        gw,
        port,
        serverUrl,
        serverState,
        serverProfilesRoot,
        activeStreams,
        adminCreds,
        adminCookie,
        login,
        createSubUser
    };
}

test.after(() => {
    try { ServerHooks.flushPendingStateSync(); } catch {}
    try { fs.rmSync(suiteTmpRoot, { recursive: true, force: true }); } catch {}
    for (const [k, v] of savedEnv.entries()) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
    }
});

// ===========================================================================
// SECTION 1: 12Mbps Watermark Meter & Adaptive Bidirectional Rate Limiter (eaca5c9)
// ===========================================================================

test('[eaca5c9] 12Mbps watermark allocator invariants under chaos sweeps, directional asymmetry, and >=20% control-plane headroom', () => {
    const rng = createSeededRng(0xeaca5c91);

    const malformedCases = [
        { upMbps: -5, downMbps: 0, rxBps: -999, txBps: Number.NaN, activeUploads: -3, activeDownloads: -1 },
        { upMbps: 12, downMbps: 12, rxBps: 0, txBps: 0, activeUploads: 0, activeDownloads: 0 },
        { upMbps: 12, downMbps: 12, rxBps: 50_000_000, txBps: 50_000_000, activeUploads: 25, activeDownloads: 25, activeStreams: 12 }
    ];
    for (const input of malformedCases) {
        const p = computeBandwidthWatermarkPolicy(input);
        assert.ok(['idle', 'moderate', 'high', 'critical'].includes(p.level));
        assert.ok(Number.isFinite(p.recommendedUploadBps) && p.recommendedUploadBps >= 32 * 1024);
        assert.ok(Number.isFinite(p.recommendedDownloadBps) && p.recommendedDownloadBps >= 48 * 1024);
        assert.ok(Number.isFinite(p.recommendedDelayMs) && p.recommendedDelayMs >= 0 && p.recommendedDelayMs <= 15_000);
    }

    const lowTraffic = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 100_000, txBps: 100_000 });
    const approachingHigh = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 1_185_000, txBps: 100_000 }); // 79% < 80%
    const crossedHigh = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 1_215_000, txBps: 100_000 }); // 81% >= 80%
    const crossedCritical = computeBandwidthWatermarkPolicy({ upMbps: 12, downMbps: 12, rxBps: 1_425_000, txBps: 100_000 }); // 95% >= 92%

    assert.equal(lowTraffic.level, 'idle');
    assert.equal(approachingHigh.level, 'moderate', '79% watermark must stay moderate below 80% high threshold');
    assert.equal(approachingHigh.busy, false);
    assert.equal(crossedHigh.level, 'high', '81% watermark must enter high (busy) state');
    assert.equal(crossedHigh.busy, true);
    assert.equal(crossedCritical.level, 'critical', '95% watermark must enter critical state');
    assert.equal(crossedCritical.busy, true);

    assert.ok(
        lowTraffic.recommendedUploadBps > approachingHigh.recommendedUploadBps &&
        approachingHigh.recommendedUploadBps > crossedHigh.recommendedUploadBps &&
        crossedHigh.recommendedUploadBps > crossedCritical.recommendedUploadBps,
        'Upload rate allocation must step down monotonically across idle -> moderate -> high -> critical'
    );

    for (let i = 0; i < 300; i += 1) {
        const upMbps = rng.pick([1, 5, 12, 24, 50]);
        const downMbps = rng.pick([1, 5, 12, 24, 50]);
        const upCap = Math.round((upMbps * 1_000_000) / 8);
        const downCap = Math.round((downMbps * 1_000_000) / 8);
        const uploads = rng.int(0, 8);
        const downloads = rng.int(0, 8);
        const streams = rng.int(0, 4);
        const rxBps = rng.int(0, downCap * 2);
        const txBps = rng.int(0, upCap * 2);
        const ewmaUploadMs = rng.int(0, 25_000);

        const p = computeBandwidthWatermarkPolicy({
            upMbps,
            downMbps,
            rxBps,
            txBps,
            activeUploads: uploads,
            activeDownloads: downloads,
            activeStreams: streams,
            maxConcurrentUploads: 2,
            ewmaUploadMs
        });

        assert.ok(p.recommendedUploadBps >= 32 * 1024, `Upload starved at iter ${i}: ${p.recommendedUploadBps}`);
        assert.ok(p.recommendedDownloadBps >= 48 * 1024, `Download starved at iter ${i}: ${p.recommendedDownloadBps}`);

        if (upMbps >= 12 && downloads <= 1) {
            assert.ok(p.recommendedDownloadBps <= Math.round(upCap * 0.76), 'Must reserve >=24% uplink headroom');
        }
        if (downMbps >= 12 && uploads <= 1) {
            assert.ok(p.recommendedUploadBps <= Math.round(downCap * 0.66), 'Must reserve >=34% downlink headroom');
        }
    }
});

test('[eaca5c9] bidirectional pacing chaos: clock jumps/rollback, 0-byte/oversized concurrent chunks, abort timer cleanup & recovery from 503 backpressure', async () => {
    const tmpDir = makeSubTmp('bw-chaos');
    const stack = await createIsolatedCloudStack(tmpDir, {
        bandwidthUpMbps: 1,   // 125,000 B/s cap (375,000 B across 3s WATERMARK_WINDOW_MS)
        bandwidthDownMbps: 1
    });

    const realDateNow = Date.now;
    let clockOffsetMs = 0;

    try {
        const op = await stack.createSubUser('bw_op', 'BwChaosPass!123', ['view', 'launch']);

        // 1. Zero-byte GET and mid-flight AbortSignal on slow paced large upload (zero leaked timers)
        const zeroRes = await requestCloudGatewayBinary(stack.serverUrl, {
            path: '/api/sync/load',
            method: 'GET',
            cookie: op.cookie,
            maxBytesPerSec: 64 * 1024,
            timeoutMs: 5000
        });
        assert.equal(zeroRes.status, 200);
        assert.equal(zeroRes.json?.ok, true);

        const abortCtrl = new AbortController();
        const hugePayload = Buffer.alloc(256 * 1024, 0x5a);
        const abortStart = realDateNow();
        setTimeout(() => abortCtrl.abort(new Error('chaos_preempt_abort')), 45);

        await assert.rejects(
            () => requestCloudGatewayBinary(stack.serverUrl, {
                path: '/api/sync/push-profile',
                method: 'POST',
                cookie: op.cookie,
                contentType: SYNC_FRAME_CONTENT_TYPE,
                body: hugePayload,
                maxBytesPerSec: 48 * 1024,
                signal: abortCtrl.signal,
                timeoutMs: 10_000
            }),
            (err) => err?.name === 'AbortError' || /abort|preempt/i.test(String(err?.message || ''))
        );
        const abortElapsed = realDateNow() - abortStart;
        assert.ok(abortElapsed < 1500, `Aborted paced upload must settle promptly without leaked wait timers (took ${abortElapsed}ms)`);

        // 2. Clock jump forward (+5500ms) and clock rollback (-3500ms) during active paced upload & gateway sliding window
        Date.now = () => realDateNow() + clockOffsetMs;
        try {
            const pullInitial = await requestCloudGatewayBinary(stack.serverUrl, {
                path: '/api/sync/pull-profile',
                method: 'POST',
                cookie: op.cookie,
                contentType: 'application/json; charset=utf-8',
                accept: `${SYNC_FRAME_CONTENT_TYPE}, application/json`,
                body: Buffer.from(JSON.stringify({
                    profileId: 'prof-chaos-01',
                    acquireLease: false
                }), 'utf8')
            });
            assert.equal(pullInitial.status, 200);
            const pulledDecoded = decodeSyncBinaryFrame(pullInitial.rawBody);
            assert.ok(pulledDecoded.archiveBuffer && pulledDecoded.archiveBuffer.length > 0);

            const validFrame = encodeSyncBinaryFrame({
                meta: {
                    bundle: { ...pulledDecoded.meta.bundle, dataArchiveBase64: null },
                    mode: 'upsert',
                    dataOnly: true,
                    releaseLease: false
                },
                archiveBuffer: pulledDecoded.archiveBuffer,
                allowDict: false,
                feedToTrainer: false
            }).frame;

            let dynamicRateCall = 0;
            const clockChaosRes = await requestCloudGatewayBinary(stack.serverUrl, {
                path: '/api/sync/push-profile',
                method: 'POST',
                cookie: stack.adminCookie,
                contentType: SYNC_FRAME_CONTENT_TYPE,
                headers: { 'X-Camoufox-Sync-Priority': 'user' },
                body: validFrame,
                maxBytesPerSec: () => {
                    dynamicRateCall += 1;
                    if (dynamicRateCall === 2) clockOffsetMs = 5_500;
                    if (dynamicRateCall === 3) clockOffsetMs = -3_500;
                    if (dynamicRateCall === 4) clockOffsetMs = 0;
                    return 512 * 1024;
                },
                timeoutMs: 15_000
            });
            assert.equal(clockChaosRes.status, 200, `Push under clock jump/rollback failed: ${clockChaosRes.text}`);
            assert.equal(clockChaosRes.json?.ok, true);
        } finally {
            Date.now = realDateNow;
            clockOffsetMs = 0;
        }

        // 3. Concurrent multi-client burst flood (4 concurrent streams x 160 KB = 640 KB within <1.5s)
        //    overcoming per-stream pacing to push aggregate rxWatermarkPct >= 80% on 1Mbps link (125 KB/s cap):
        //    background priority receives 503 server_busy + Retry-After, then recovers cleanly after 3s window decays!
        const floodChunk = crypto.randomBytes(160 * 1024);
        const badFrameFlood = Buffer.concat([
            SYNC_FRAME_MAGIC,
            Buffer.from([0x00, 0x02, 0, 0, 0, 0x7b, 0x7d, 0, 0, 0, 0]),
            floodChunk
        ]);
        await Promise.all(
            Array.from({ length: 4 }, () =>
                requestCloudGatewayBinary(stack.serverUrl, {
                    path: '/api/sync/push-profile',
                    method: 'POST',
                    cookie: stack.adminCookie,
                    contentType: SYNC_FRAME_CONTENT_TYPE,
                    headers: { 'X-Camoufox-Sync-Priority': 'user' },
                    body: badFrameFlood,
                    timeoutMs: 15_000
                })
            )
        );

        const loadDuringBurst = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/load',
            method: 'GET',
            cookie: op.cookie
        });
        assert.equal(loadDuringBurst.status, 200);
        assert.ok(
            loadDuringBurst.json.bandwidth.rxWatermarkPct >= 80,
            `Expected burst rxWatermarkPct >= 80%, got ${loadDuringBurst.json.bandwidth.rxWatermarkPct}%`
        );
        assert.equal(loadDuringBurst.json.busy, true);

        const bgThrottled = await requestCloudGatewayJson(stack.serverUrl, {
            path: '/api/sync/push-profile',
            method: 'POST',
            cookie: op.cookie,
            headers: { 'X-Camoufox-Sync-Priority': 'background' },
            body: { bundle: { format: 'camoufox-profile-sync-v1' } }
        });
        assert.equal(bgThrottled.status, 503);
        assert.equal(bgThrottled.json?.code, 'server_busy');
        assert.ok(Number(bgThrottled.headers['retry-after']) >= 3);
        assert.ok(Number(bgThrottled.headers['x-sync-recommended-upload-bps']) >= 32 * 1024);

        // Advance virtual clock past 3,000ms WATERMARK_WINDOW_MS and verify immediate recovery to idle (no starvation)
        Date.now = () => realDateNow() + 3_500;
        try {
            const loadRecovered = await requestCloudGatewayJson(stack.serverUrl, {
                path: '/api/sync/load',
                method: 'GET',
                cookie: op.cookie
            });
            assert.equal(loadRecovered.status, 200);
            assert.equal(loadRecovered.json.level, 'idle');
            assert.equal(loadRecovered.json.busy, false);
            assert.equal(loadRecovered.json.bandwidth.rxWatermarkPct, 0);
        } finally {
            Date.now = realDateNow;
        }
    } finally {
        Date.now = realDateNow;
        await stack.gw.close();
    }
});

// ===========================================================================
// SECTION 2: Zstd-LDM Sync, Non-Blocking Reopen, Load-Aware Async Upload,
//            Corrupt Frame/Telemetry Fault Tolerance & RBAC Isolation
//            (c889169, f3ce6ad, ba501a5)
// ===========================================================================

test('[c889169 + f3ce6ad] non-blocking instant reopen preempts slow in-flight background upload, handles 503 load backoff, and enforces sub-account RBAC fail-closed', async () => {
    const tmpDir = makeSubTmp('sync-reopen-chaos');
    const stack = await createIsolatedCloudStack(tmpDir);

    let stallBackgroundUploads = false;
    let backgroundPushEntered = null;
    const stalledReqSockets = new Set();

    const slowProxy = http.createServer((clientReq, clientRes) => {
        const isBgPush =
            clientReq.url === '/api/sync/push-profile' &&
            String(clientReq.headers['x-camoufox-sync-priority'] || '').toLowerCase() === 'background';

        if (isBgPush && stallBackgroundUploads) {
            stalledReqSockets.add(clientReq);
            // Stall BEFORE forwarding to upstream gateway so cloud revision is NOT mutated while client aborts!
            clientReq.resume();
            clientReq.on('close', () => stalledReqSockets.delete(clientReq));
            if (backgroundPushEntered) {
                const cb = backgroundPushEntered;
                backgroundPushEntered = null;
                cb();
            }
            return;
        }

        const forwardedHeaders = {
            ...clientReq.headers,
            host: `127.0.0.1:${stack.port}`
        };
        if (forwardedHeaders.origin) {
            forwardedHeaders.origin = stack.serverUrl;
        }
        if (forwardedHeaders.referer) {
            forwardedHeaders.referer = `${stack.serverUrl}/`;
        }

        const upstreamReq = http.request(
            {
                hostname: '127.0.0.1',
                port: stack.port,
                method: clientReq.method,
                path: clientReq.url,
                headers: forwardedHeaders
            },
            (upstreamRes) => {
                clientRes.writeHead(upstreamRes.statusCode || 502, upstreamRes.headers);
                upstreamRes.pipe(clientRes);
            }
        );
        upstreamReq.on('error', () => {
            if (!clientRes.headersSent) clientRes.writeHead(502);
            clientRes.end();
        });
        clientReq.pipe(upstreamReq);
    });

    await new Promise((resolve) => slowProxy.listen(0, '127.0.0.1', resolve));
    const proxyUrl = `http://127.0.0.1:${slowProxy.address().port}`;

    let mgr = null;
    try {
        const subMember = await stack.createSubUser('sub_operator', 'SubOpPass!2026', ['view', 'launch']);
        const viewOnlyMember = await stack.createSubUser('sub_viewer', 'SubViewPass!2026', ['view']);

        // 1. Sub-account privilege escalation checks (fail-closed 403 on all admin cloud endpoints & unauthorized sync)
        const forbiddenChecks = [
            { path: '/api/admin/users', method: 'GET', cookie: subMember.cookie },
            { path: '/api/admin/streams', method: 'GET', cookie: subMember.cookie },
            { path: '/api/admin/audit', method: 'GET', cookie: subMember.cookie },
            { path: '/api/admin/telemetry/logs', method: 'GET', cookie: subMember.cookie },
            { path: '/api/admin/telemetry/logs', method: 'DELETE', cookie: subMember.cookie },
            { path: '/api/admin/telemetry/compression', method: 'GET', cookie: subMember.cookie },
            { path: '/api/admin/telemetry/events', method: 'GET', cookie: subMember.cookie },
            { path: '/api/sync/pull-profile', method: 'POST', cookie: viewOnlyMember.cookie, body: { profileId: 'prof-chaos-01' } },
            {
                path: '/api/sync/push-profile',
                method: 'POST',
                cookie: viewOnlyMember.cookie,
                body: {
                    bundle: {
                        format: 'camoufox-profile-sync-v1',
                        profile: { id: 'prof-chaos-01', name: 'HijackAttempt' }
                    }
                }
            }
        ];
        for (const chk of forbiddenChecks) {
            const res = await requestCloudGatewayJson(stack.serverUrl, {
                path: chk.path,
                method: chk.method,
                cookie: chk.cookie,
                ...(chk.body ? { body: chk.body } : {})
            });
            assert.equal(res.status, 403, `Expected 403 fail-closed on ${chk.method} ${chk.path}, got ${res.status}`);
        }

        // 2. Pull profile, edit locally, close with asyncUpload -> stall background upload -> instant reopen MUST preempt & succeed!
        const clientStateDir = path.join(tmpDir, 'client-state');
        const clientProfilesDir = path.join(tmpDir, 'client-profiles');
        fs.mkdirSync(clientProfilesDir, { recursive: true });
        let studioState = { projects: [], proxies: [], profiles: [] };
        let simulatedLoad = { level: 'idle', busy: false, rttMs: 40, recommendedDelayMs: 0, recommendedUploadBps: 512 * 1024 };

        mgr = createLocalCloudSyncManager({
            stateDir: clientStateDir,
            getCloudConfig: () => ({ serverUrl: proxyUrl, tlsFingerprintSha256: '', knockToken: '' }),
            getSessionCookie: () => subMember.cookie,
            loadStudioState: () => studioState,
            saveStudioState: (next) => { studioState = next; },
            resolveProfileDir: (p) => path.join(clientProfilesDir, p.id),
            isProfileRunning: () => false,
            machineName: 'Chaos-MacBook',
            sleep: async () => {},
            lockWaitMaxMs: 40,
            sqliteSettleDelayMs: 0,
            busyBaseDelayMs: 120,
            busyMaxDelayMs: 600,
            serverLoadProber: async () => simulatedLoad
        });

        const pull1 = await mgr.pullAndPrepareProfile({ profileId: 'prof-chaos-01', profileName: 'ChaosProfile01' });
        assert.equal(pull1.ok, true);
        assert.equal(pull1.codec, 'tar.zst');

        mgr.markSessionLaunched('prof-chaos-01', {
            profileName: 'ChaosProfile01',
            autoSync: true,
            leaseToken: pull1.leaseToken,
            baseArchiveSha256: pull1.baseArchiveSha256,
            accountUser: pull1.accountUser
        });

        const localCookieFile = path.join(clientProfilesDir, 'prof-chaos-01', 'cookies.sqlite');
        fs.writeFileSync(localCookieFile, 'CLOSE-1-UNFINISHED-UPLOAD-DATA='.repeat(800), 'utf8');

        stallBackgroundUploads = true;
        const enteredPromise = new Promise((resolve) => { backgroundPushEntered = resolve; });

        const close1 = await mgr.handleProfileSessionEnded('prof-chaos-01', { asyncUpload: true });
        assert.equal(close1.ok, true);
        assert.equal(close1.queuedAsync, true);

        const bgDrainInFlight = mgr.drainBackgroundUploads();
        await enteredPromise;
        assert.equal(mgr.getStatus().inFlight[0]?.phase, 'pushing', 'Background upload must be actively in-flight');

        // Arm critical server load right before aborting so if drainBackgroundUploads loops before markSessionLaunched,
        // it politely defers instead of re-entering stalled HTTP push!
        simulatedLoad = {
            level: 'critical',
            busy: true,
            rttMs: 2600,
            watermarkPct: 93.5,
            recommendedDelayMs: 150,
            recommendedUploadBps: 96 * 1024
        };

        // Instant second reopen while upload is mid-flight: MUST abort slow background push and return promptly!
        const reopenT0 = Date.now();
        const reopenRes = await mgr.pullAndPrepareProfile({ profileId: 'prof-chaos-01', profileName: 'ChaosProfile01' });
        const reopenElapsed = Date.now() - reopenT0;

        assert.equal(reopenRes.ok, true);
        assert.equal(reopenRes.reusedLocalPending, true, 'Reopen must reuse local pending edits via 0-byte metadataOnly check');
        assert.equal(reopenRes.compressedBytes, 0);
        assert.ok(reopenElapsed < 1500, `Non-blocking reopen took too long: ${reopenElapsed}ms`);
        assert.ok(fs.readFileSync(localCookieFile, 'utf8').startsWith('CLOSE-1-UNFINISHED-UPLOAD-DATA='));

        mgr.markSessionLaunched('prof-chaos-01', {
            profileName: 'ChaosProfile01',
            autoSync: true,
            leaseToken: reopenRes.leaseToken,
            baseArchiveSha256: reopenRes.baseArchiveSha256,
            accountUser: reopenRes.accountUser,
            reusedLocalPending: true
        });
        await bgDrainInFlight;
        stallBackgroundUploads = false;

        // Append new edits + attempt metadata tampering, then close under simulated high server load
        fs.writeFileSync(localCookieFile, 'CLOSE-2-FINAL-MERGED-COOKIE='.repeat(600), 'utf8');
        studioState.profiles[0].name = 'EVIL-SUBUSER-RENAME';
        studioState.profiles[0].account_password = 'EVIL-OVERWRITE-PASSWORD';
        await mgr.handleProfileSessionEnded('prof-chaos-01', { asyncUpload: true });
        await mgr.drainBackgroundUploads();

        const deferredItem = mgr.getStatus().pendingQueue[0];
        assert.ok(deferredItem, 'Expected upload to stay queued under critical server load');
        assert.equal(deferredItem.deferred, true);
        assert.equal(deferredItem.serverBusy, true);
        assert.equal(deferredItem.busyDeferCount, 1);
        assert.match(deferredItem.lastError, /93\.5%/);

        // Recover server load -> resumePendingSync + drainBackgroundUploads flushes Zstd-LDM bundle cleanly
        simulatedLoad = {
            level: 'idle',
            busy: false,
            rttMs: 35,
            watermarkPct: 12,
            recommendedDelayMs: 0,
            recommendedUploadBps: 960 * 1024
        };
        mgr.resumePendingSync('prof-chaos-01');
        const flushed = await mgr.drainBackgroundUploads();
        assert.equal(flushed.ok, true);
        assert.equal(
            mgr.getStatus().pendingQueue.length,
            0,
            `Unexpected remaining pendingQueue: ${JSON.stringify(mgr.getStatus().pendingQueue)}`
        );

        const srvCookie = fs.readFileSync(path.join(stack.serverProfilesRoot, 'prof-chaos-01', 'cookies.sqlite'), 'utf8');
        assert.ok(srvCookie.startsWith('CLOSE-2-FINAL-MERGED-COOKIE='));
        const srvProf = stack.serverState.profiles[0];
        assert.equal(srvProf.name, 'ChaosProfile01');
        assert.equal(srvProf.account_password, 'TopSecretVaultPassword!88');
        assert.equal(srvProf.account_totp, 'JBSWY3DPEHPK3PXP');
    } finally {
        if (mgr) mgr.dispose();
        for (const req of stalledReqSockets) {
            try { req.destroy(); } catch {}
        }
        await new Promise((resolve) => slowProxy.close(resolve));
        await stack.gw.close();
    }
});

test('[ba501a5 + c889169] corrupted/truncated Zstd frames, NDAD0001 dictionary fuzzing, tar.zst truncation & single-window session-tab mozLz4 resilience', async () => {
    const tmpDir = makeSubTmp('zstd-corrupt-chaos');
    const rng = createSeededRng(0xba501a55);
    const stack = await createIsolatedCloudStack(tmpDir);

    let telemetry = null;
    try {
        // 1. CFXS binary frame fuzzing: truncations, reserved flag bits, missing dictionary (428), and corrupted Zstd metadata
        const duplex = createZstdDuplexManager({
            role: 'server',
            persistDir: path.join(tmpDir, 'duplex-persist'),
            minSampleBytes: 512,
            refreshMs: 0
        });
        const corpus = Array.from(
            { length: 40 },
            (_, i) => `{"profileId":"prof-${i}","project":"proj-chaos","engine":"xfrpc-netd","status":"ready","line":${i}}`
        ).join('\n');
        duplex.feedSample(Buffer.from(corpus, 'utf8'));
        const trained = duplex.forceTrain({ bypassNovelty: true });
        assert.ok(trained && trained.sha256);

        const validDictFrame = encodeSyncBinaryFrame({
            meta: { hello: 'zstd-dict-meta', items: [1, 2, 3, 4], text: corpus.slice(0, 400) },
            archiveBuffer: zlib.zstdCompressSync(Buffer.from('ARCHIVE-PAYLOAD-'.repeat(40), 'utf8')),
            duplex,
            forceDict: true
        });
        assert.equal(validDictFrame.metaEncoding, 'zstd-dict');

        for (let cut = 0; cut < validDictFrame.frame.length; cut += Math.max(1, Math.floor(validDictFrame.frame.length / 35))) {
            assert.throws(
                () => decodeSyncBinaryFrame(validDictFrame.frame.subarray(0, cut), { duplex }),
                (err) => err?.status === 400
            );
        }

        for (const badFlag of [0x08, 0x10, 0x80, SYNC_FRAME_FLAG_META_ZSTD_DICT]) {
            const mutated = Buffer.from(validDictFrame.frame);
            mutated[4] = badFlag;
            assert.throws(
                () => decodeSyncBinaryFrame(mutated, { duplex }),
                (err) => err?.status === 400 && err?.code === 'ERR_SYNC_FRAME_FLAGS'
            );
        }

        const emptyPeerDuplex = createZstdDuplexManager({ role: 'server' });
        assert.throws(
            () => decodeSyncBinaryFrame(validDictFrame.frame, { duplex: emptyPeerDuplex }),
            (err) => err?.status === 428 && err?.code === 'ERR_ZSTD_DICT_MISSING'
        );

        const corruptMetaFrame = Buffer.from(validDictFrame.frame);
        const metaStartOffset = 4 + 1 + 32 + 4;
        for (let k = 0; k < 12 && metaStartOffset + k < corruptMetaFrame.length - 8; k += 1) {
            corruptMetaFrame[metaStartOffset + k] ^= 0xff;
        }
        assert.throws(
            () => decodeSyncBinaryFrame(corruptMetaFrame, { duplex }),
            (err) => err?.status === 400 && err?.code === 'ERR_ZSTD_DECOMPRESS_FAILED'
        );

        // 2. NDAD0001 dictionary persistence corruption tolerance
        const dictDir = path.join(tmpDir, 'corrupt-ndad');
        assert.equal(persistXfrpcAutoDict(dictDir, { gen: 5, dict: trained.dict, trainer: 'chaos' }), true);
        assert.equal(loadXfrpcAutoDict(dictDir)?.sha256, trained.sha256);

        fs.writeFileSync(path.join(dictDir, 'tx.dict'), trained.dict.subarray(0, trained.dict.length - 3));
        assert.equal(loadXfrpcAutoDict(dictDir), null);

        const badMeta = encodeXfrpcAutoDictMeta({ gen: 1, dict: trained.dict });
        badMeta.writeUInt32LE(AUTO_DICT_MAX_BYTES + 1, 12);
        assert.throws(() => decodeXfrpcAutoDictMeta(badMeta), /Invalid NDAD0001 metadata fields/);
        assert.equal(AUTO_DICT_META_BYTES, 48);

        // 3. Truncated / corrupted tar.zst archive sent to importProfileSyncBundle preserves existing files intact
        assert.throws(() => detectArchiveCodecFromMagic(Buffer.from([0x28])), (e) => e instanceof ProfileSyncError && e.status === 400);
        assert.throws(() => detectArchiveCodecFromMagic(Buffer.from('NOT_ZSTD_OR_GZIP')), (e) => e instanceof ProfileSyncError && e.status === 400);

        const realExport = await exportProfileSyncBundle({
            state: stack.serverState,
            profileId: 'prof-chaos-01',
            resolveProfileDir: (p) => path.join(stack.serverProfilesRoot, p.id),
            returnBinaryBuffer: true
        });
        const truncatedTarZst = realExport.archiveBuffer.subarray(0, Math.floor(realExport.archiveBuffer.length / 2));

        const targetState = structuredClone(stack.serverState);
        const beforeCookie = fs.readFileSync(path.join(stack.serverProfilesRoot, 'prof-chaos-01', 'cookies.sqlite'), 'utf8');
        await assert.rejects(
            () => importProfileSyncBundle({
                state: targetState,
                saveState: () => {},
                bundle: {
                    ...realExport,
                    dataArchiveSha256: sha256HexBuffer(truncatedTarZst),
                    dataArchiveBytes: truncatedTarZst.length,
                    dataArchiveBase64: null
                },
                archiveBuffer: truncatedTarZst,
                resolveProfileDir: (p) => path.join(stack.serverProfilesRoot, p.id),
                mode: 'upsert'
            }),
            (err) => err instanceof ProfileSyncError
        );
        const afterFailedImportCookie = fs.readFileSync(path.join(stack.serverProfilesRoot, 'prof-chaos-01', 'cookies.sqlite'), 'utf8');
        assert.equal(afterFailedImportCookie, beforeCookie, 'Failed/truncated tar.zst import must never corrupt existing profile directory');

        const corruptZstdTelemetryRes = await fetch(`${stack.serverUrl}/api/telemetry/logs`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Encoding': 'zstd'
            },
            body: Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0xff, 0x00, 0x11, 0x22])
        });
        assert.equal(corruptZstdTelemetryRes.status, 400);

        const unsupportedEncRes = await fetch(`${stack.serverUrl}/api/telemetry/events`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                'Content-Encoding': 'brotli-custom-bogus'
            },
            body: Buffer.from('{}')
        });
        assert.equal(unsupportedEncRes.status, 415);

        telemetry = createDesktopTelemetry({
            edition: 'client',
            appVersion: '1.1.19',
            stateDir: path.join(tmpDir, 'tele-client'),
            getCloudConfig: () => ({ serverUrl: stack.serverUrl, tlsFingerprintSha256: '', knockToken: '' }),
            flushIntervalMs: 60_000,
            logFlushIntervalMs: 60_000,
            dictMinSampleBytes: 1024,
            dictRefreshMs: 0
        });
        telemetry.captureLogs({
            source: 'netd',
            filename: 'netd-chaos.log',
            lineCount: 25,
            content: Array.from({ length: 25 }, (_, i) => `[2026-12-09T02:00:${String(i).padStart(2, '0')}Z] xmux stripe=${i % 4} ok`).join('\n')
        });
        const flushOk = await telemetry.flushLogs();
        assert.equal(flushOk.ok, true);
        assert.equal(flushOk.sent, 1);

        // 4. Single-window tab restore & mozLz4 fuzzing (c889169)
        for (let i = 0; i < 60; i += 1) {
            const randomBody = Buffer.from(Array.from({ length: rng.int(1, 48) }, () => rng.int(0, 255)));
            const fakeLz4 = Buffer.concat([Buffer.from('mozLz40\0', 'ascii'), Buffer.alloc(4), randomBody]);
            fakeLz4.writeUInt32LE(rng.int(0, 4096), 8);
            const res = decompressMozLz4Buffer(fakeLz4);
            assert.ok(res === null || Buffer.isBuffer(res));
        }

        const tabDataDir = path.join(tmpDir, 'tab-browser-data');
        const tabRootDir = path.join(tmpDir, 'tab-profile-root');
        fs.mkdirSync(tabDataDir, { recursive: true });
        fs.mkdirSync(tabRootDir, { recursive: true });

        const mkPage = (u) => ({ _u: u, url() { return this._u; } });
        const pStart = mkPage('file:///tmp/camoufox-p1/start.html#ready');
        const pAbout = mkPage('about:blank');
        const pJs = mkPage('javascript:alert(1)');
        const pTab1 = mkPage('https://mail.google.com/mail/u/0/#inbox');
        const pTab2 = mkPage('https://claude.ai/chat/single-window-restore');
        let openPages = [pStart, pAbout, pJs, pTab1, pTab2];
        let isClosing = false;

        const tabTracker = createSessionTabTracker({
            browserDataDir: tabDataDir,
            profileRoot: tabRootDir,
            initialSavedTabs: [],
            hasAuthoritativeSyncedFile: false,
            getPages: () => openPages,
            isClosing: () => isClosing,
            saveDebounceMs: 15,
            closeConfirmMs: 90
        });
        try {
            tabTracker.onPageNavigated(pTab1, pTab1.url());
            tabTracker.onPageNavigated(pTab2, pTab2.url());
            tabTracker.onPageNavigated(pJs, pJs.url());
            await sleep(45);

            assert.deepEqual(readSavedSessionTabs(tabDataDir, tabRootDir), [
                'https://mail.google.com/mail/u/0/#inbox',
                'https://claude.ai/chat/single-window-restore'
            ]);

            openPages = [pStart];
            tabTracker.onPageClosed(pTab2);
            tabTracker.onPageClosed(pTab1);
            openPages = [];
            tabTracker.onPageClosed(pStart);
            tabTracker.flushNow({ fromCloseEvent: true });
            isClosing = true;
            await sleep(110);

            assert.deepEqual(readSavedSessionTabs(tabDataDir, tabRootDir), [
                'https://mail.google.com/mail/u/0/#inbox',
                'https://claude.ai/chat/single-window-restore'
            ]);
        } finally {
            tabTracker.dispose();
        }
    } finally {
        if (telemetry) telemetry.dispose();
        await stack.gw.close();
    }
});

// ===========================================================================
// SECTION 3: 5s Stealth Port Knocking (Knockd), Cloud RBAC Admin Gate &
//            Monorepo 1+3 Distribution Integrity (8fcf147, 1b872b1, 3843b0f, 8f7ec74)
// ===========================================================================

test('[8fcf147 + 8f7ec74] Knockd stealth chaos: forged HMAC flood, out-of-order storms, replay across ±clockSkew, ttl_sec=600 lease expiry & re-knock renewal', async () => {
    const secret = crypto.randomBytes(32).toString('hex');
    const badSecret = crypto.randomBytes(32).toString('hex');
    let virtualNowMs = 1_765_400_000_000;

    const allowedEvents = [];
    const rejectEvents = [];
    const nftCalls = [];

    const knockServer = createKnockServer({
        bindHost: '127.0.0.1',
        ports: [0, 0, 0],
        protocol: 'both',
        secret,
        windowMs: 5000,
        clockSkewMs: 60_000,
        allowTtlSec: 600,
        maxPacketsPerWindow: 25,
        now: () => virtualNowMs,
        execFileFn: async (bin, args) => {
            nftCalls.push({ bin, args });
            if (nftCalls.filter((c) => c.args[0] === 'add').length === 2) {
                const err = new Error('Error: Could not process rule: File exists');
                err.stderr = 'File exists';
                throw err;
            }
            return { stdout: '', stderr: '' };
        },
        onEvent: (ev) => {
            if (ev.type === 'allow') allowedEvents.push(ev);
            if (ev.type === 'reject') rejectEvents.push(ev);
        }
    });

    async function sendUdp(port, payload) {
        const sock = dgram.createSocket('udp4');
        let gotReply = false;
        sock.on('message', () => { gotReply = true; });
        const buf = Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), 'utf8');
        await new Promise((resolve, reject) => {
            sock.send(buf, port, '127.0.0.1', (err) => (err ? reject(err) : resolve()));
        });
        await sleep(12);
        await new Promise((resolve) => sock.close(() => resolve()));
        assert.equal(gotReply, false, 'Knockd must maintain 100% zero-byte UDP stealth under all conditions');
    }

    await knockServer.start();
    try {
        const [p1, p2, p3] = knockServer.ports;

        assert.deepEqual(normalizeAndValidateIp('::ffff:127.0.0.1'), { ip: '127.0.0.1', family: 4 });
        assert.equal(normalizeAndValidateIp('127.0.0.1; nft flush ruleset'), null);
        await assert.rejects(() => knockServer.allowIp('198.51.100.9', MIN_ALLOW_TTL_SEC - 1), /Invalid allowTtlSec/);
        await assert.rejects(() => knockServer.allowIp('198.51.100.9', MAX_ALLOW_TTL_SEC + 1), /Invalid allowTtlSec/);

        // Forged HMAC & malformed packets MUST NOT pollute seenNonces cache
        const victimNonce1 = 'a1b2c3d4e5f60718';
        const forgedWithVictimNonce = `v1:1:${virtualNowMs}:${victimNonce1}:${computeKnockHmac(badSecret, 1, p1, virtualNowMs, victimNonce1)}`;
        await sendUdp(p1, forgedWithVictimNonce);
        await sendUdp(p2, 'v1:2:invalid:packet:format');
        await sendUdp(p3, Buffer.alloc(MAX_PACKET_BYTES + 20, 0x42));
        await sleep(25);
        assert.equal(knockServer._getStats().cachedNonces, 0, 'Forged/invalid packets must NEVER enter seenNonces cache');

        const legitPkt1 = buildKnockPacket({ step: 1, port: p1, secret, timestampMs: virtualNowMs, nonce: victimNonce1 });
        const legitPkt2 = buildKnockPacket({ step: 2, port: p2, secret, timestampMs: virtualNowMs + 20, nonce: 'b1b2c3d4e5f60719' });
        const legitPkt3 = buildKnockPacket({ step: 3, port: p3, secret, timestampMs: virtualNowMs + 40, nonce: 'c1b2c3d4e5f60720' });
        await sendUdp(p1, legitPkt1);
        await sendUdp(p2, legitPkt2);
        await sendUdp(p3, legitPkt3);

        assert.equal(await waitFor(() => allowedEvents.length === 1), true);
        assert.equal(knockServer.listAllowedIps().length, 1);
        assert.equal(knockServer.listAllowedIps()[0].ttlSec, 600);
        assert.equal(knockServer.listAllowedIps()[0].remainingSec, 600);

        // Replay attack at +30s (within ±60s clockSkew) MUST be rejected as replay
        virtualNowMs += 30_000;
        await sendUdp(p1, legitPkt1);
        await sendUdp(p2, legitPkt2);
        await sendUdp(p3, legitPkt3);
        await sleep(30);
        assert.equal(allowedEvents.length, 1, 'Replay within ±60s skew window must never trigger allowIp');
        assert.ok(rejectEvents.some((e) => e.reason === 'replay'));

        // Wrong port binding & window_expired (5001ms > 5000ms windowMs)
        await sendUdp(p2, buildKnockPacket({ step: 1, port: p2, secret, timestampMs: virtualNowMs }));
        await sleep(20);
        assert.ok(rejectEvents.some((e) => e.reason === 'wrong_step_for_port'));

        await sendUdp(p1, buildKnockPacket({ step: 1, port: p1, secret, timestampMs: virtualNowMs }));
        await sleep(20);
        virtualNowMs += 5_001;
        await sendUdp(p2, buildKnockPacket({ step: 2, port: p2, secret, timestampMs: virtualNowMs }));
        await sendUdp(p3, buildKnockPacket({ step: 3, port: p3, secret, timestampMs: virtualNowMs }));
        await sleep(25);
        assert.equal(allowedEvents.length, 1);
        assert.ok(rejectEvents.some((e) => e.reason === 'window_expired'));

        // [8f7ec74] Periodic re-knock renewal at ~245s (< 600s) resets TTL back to 600s
        virtualNowMs += 210_000;
        assert.equal(knockServer.listAllowedIps().length, 1);
        assert.ok(knockServer.listAllowedIps()[0].remainingSec <= 360 && knockServer.listAllowedIps()[0].remainingSec > 340);

        const token = encodeKnockToken({ host: '127.0.0.1', ports: [p1, p2, p3], secret });
        const decodedToken = decodeCliKnockToken(token);
        await sendKnockSequence({
            host: decodedToken.host,
            ports: decodedToken.ports,
            secret: decodedToken.secret,
            delayMs: 5,
            protocol: 'tcp',
            now: () => virtualNowMs
        });
        assert.equal(await waitFor(() => allowedEvents.length === 2), true, 'TCP re-knock at +245s must renew lease');
        assert.equal(knockServer.listAllowedIps()[0].remainingSec, 600, 'Lease TTL must reset back to full 600s after re-knock');
        assert.ok(
            nftCalls.some((c) => c.args[0] === 'delete') && nftCalls.filter((c) => c.args[0] === 'add').length >= 3,
            'nftables "File exists" on renewal must trigger atomic delete + re-add'
        );

        // Exact ttl_sec=600 boundary eviction
        virtualNowMs += 599_000;
        assert.equal(knockServer.listAllowedIps().length, 1, '1s before 600s TTL expiry IP must still be allowed');
        assert.equal(knockServer.listAllowedIps()[0].remainingSec, 1);

        virtualNowMs += 1_000;
        knockServer.sweepExpired(virtualNowMs);
        assert.equal(knockServer.listAllowedIps().length, 0, 'At exact 600s TTL boundary IP must be automatically evicted');
        assert.equal(knockServer._getStats().allowedIps, 0);

        // Packet flood exceeding maxPacketsPerWindow (25) -> rate_limit, then clean recovery after 5s window
        for (let f = 0; f < 30; f += 1) {
            await sendUdp(p1, `forged-flood-${f}`);
        }
        await sleep(30);
        assert.ok(rejectEvents.some((e) => e.reason === 'rate_limit'), 'Flood past maxPacketsPerWindow must trigger rate_limit');

        virtualNowMs += 5_500;
        knockServer.sweepExpired(virtualNowMs);
        await sendKnockSequence({
            host: '127.0.0.1',
            ports: [p1, p2, p3],
            secret,
            delayMs: 5,
            protocol: 'udp',
            now: () => virtualNowMs
        });
        assert.equal(await waitFor(() => allowedEvents.length === 3), true, 'Legitimate client must recover after flood window expires');
    } finally {
        await knockServer.stop();
        assert.equal(knockServer.running, false);
    }
});

test('[1b872b1] Desktop Cloud RBAC Admin Gate fail-closed chaos: locked RPC matrix, sub-account rejection, brute-force 429 lockout, HMAC tamper & role downgrade revocation', async () => {
    const gateDir = makeSubTmp('admin-gate-chaos');
    const keyPath = path.join(gateDir, 'key.pem');
    const certPath = path.join(gateDir, 'cert.pem');
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath, '-out', certPath, '-days', '1', '-subj', '/CN=127.0.0.1'
    ], { stdio: 'pipe' });
    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const certPem = fs.readFileSync(certPath, 'utf8');
    const fingerprint256 = new crypto.X509Certificate(certPem).fingerprint256;

    const sessions = new Map();
    const downgraded = new Set();
    let logoutRevocations = 0;
    const users = {
        rootadmin: { password: 'RootAdmin#2026', role: 'owner', isAdmin: true },
        member01: { password: 'MemberUser#2026', role: 'member', isAdmin: false }
    };

    const mockAuthSrv = https.createServer({ key: keyPem, cert: certPem }, (req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            let body = {};
            try { body = JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch {}
            if (req.url === '/api/auth/login' && req.method === 'POST') {
                const u = users[String(body.username || '')];
                if (!u || u.password !== String(body.password || '')) {
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false, error: 'invalid_credentials' }));
                    return;
                }
                const tok = crypto.randomBytes(16).toString('hex');
                sessions.set(tok, { username: body.username, role: u.role, isAdmin: u.isAdmin });
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Set-Cookie': `cfx_cloud_token=${tok}; Path=/; HttpOnly; Secure`
                });
                res.end(JSON.stringify({ ok: true, user: { username: body.username, role: u.role }, isAdmin: u.isAdmin }));
                return;
            }
            const m = /cfx_cloud_token=([a-f0-9]+)/i.exec(String(req.headers.cookie || ''));
            const sess = m ? sessions.get(m[1]) : null;
            if (req.url === '/api/auth/me' && req.method === 'GET') {
                if (!sess) {
                    res.writeHead(401, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ ok: false }));
                    return;
                }
                const isDown = downgraded.has(sess.username);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    ok: true,
                    user: { username: sess.username, role: isDown ? 'member' : sess.role },
                    isAdmin: isDown ? false : sess.isAdmin
                }));
                return;
            }
            if (req.url === '/api/auth/logout' && req.method === 'POST') {
                logoutRevocations += 1;
                if (m) sessions.delete(m[1]);
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true }));
                return;
            }
            res.writeHead(404);
            res.end();
        });
    });

    await new Promise((resolve) => mockAuthSrv.listen(0, '127.0.0.1', resolve));
    const authUrl = `https://127.0.0.1:${mockAuthSrv.address().port}`;

    try {
        const st = ServerHooks.loadState();
        st.cloudConfig = {
            serverUrl: authUrl,
            tlsFingerprintSha256: fingerprint256,
            knockToken: '',
            lastUsername: '',
            lastKnockedAt: null
        };
        st.adminGateSession = null;
        ServerHooks.saveState(st);
        ServerHooks.flushPendingStateSync();
        ServerHooks.resetAdminGateRateLimitForTests();

        // 1. Admin-only local RPCs (cloud_sync_pull / cloud_sync_push) MUST fail closed (401 admin_gate_locked) while locked
        assert.equal(ServerHooks.isAdminGateEnabled(), true);
        assert.equal(ServerHooks.CLIENT_EDITION_ALLOWED_RPC_METHODS.has('cloud_sync_pull'), false, 'Client edition must forbid admin-only cloud_sync_pull');
        assert.equal(ServerHooks.ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS.has('cloud_sync_pull'), false, 'Locked Admin Gate must forbid admin-only cloud_sync_pull');

        for (const protectedRpc of ['profiles', 'projects', 'proxies', 'cloud_save_config', 'cloud_sync_pull', 'cloud_sync_push']) {
            await assert.rejects(
                () => ServerHooks.handleRpc(protectedRpc, { profileId: 'prof-1' }),
                (err) => err?.status === 401 && err?.code === 'admin_gate_locked'
            );
        }

        // 2. Sub-account login without allowUserMode is rejected 403 admin_role_required & revokes gateway session
        await assert.rejects(
            () => ServerHooks.handleRpc('admin_gate_login', { username: 'member01', password: 'MemberUser#2026' }),
            (err) => err?.status === 403 && err?.code === 'admin_role_required'
        );
        await waitFor(() => logoutRevocations >= 1, 1000);
        assert.ok(logoutRevocations >= 1);

        // 3. Sub-account dual-role User Mode keeps Admin Gate strictly locked for admin RPCs
        const dualLogin = await ServerHooks.handleRpc('admin_gate_login', {
            username: 'member01',
            password: 'MemberUser#2026',
            allowUserMode: true
        });
        assert.equal(dualLogin.unlocked, false);
        assert.equal(dualLogin.workspaceMode, 'user');
        await assert.rejects(
            () => ServerHooks.handleRpc('cloud_sync_pull', { profileIds: ['prof-1'] }),
            (err) => err?.status === 401 && err?.code === 'admin_gate_locked'
        );

        // 4. 5 consecutive wrong passwords trigger 429 brute-force lockout even when valid password is supplied on 6th try
        ServerHooks.resetAdminGateRateLimitForTests();
        for (let i = 0; i < 5; i += 1) {
            await assert.rejects(
                () => ServerHooks.handleRpc('admin_gate_login', { username: 'rootadmin', password: `bad-${i}` }),
                (err) => err?.status === 401
            );
        }
        await assert.rejects(
            () => ServerHooks.handleRpc('admin_gate_login', { username: 'rootadmin', password: 'RootAdmin#2026' }),
            (err) => err?.status === 429 && err?.code === 'admin_gate_rate_limited'
        );
        ServerHooks.resetAdminGateRateLimitForTests();

        // 5. Valid admin unlock -> HMAC tamper detection across username/role/serverUrl/expiresAt/mac
        const adminLogin = await ServerHooks.handleRpc('admin_gate_login', {
            username: 'rootadmin',
            password: 'RootAdmin#2026',
            serverUrl: authUrl
        });
        assert.equal(adminLogin.unlocked, true);

        const liveState = ServerHooks.loadState();
        const baseSession = structuredClone(liveState.adminGateSession);
        assert.ok(ServerHooks.getValidAdminGateSession(liveState));

        for (const tamperPatch of [
            { username: 'escalated' },
            { role: 'owner', expiresAt: baseSession.expiresAt + 60_000 },
            { serverUrl: 'https://evil.example:8443' },
            { mac: '0'.repeat(64) }
        ]) {
            // Use an isolated synthetic cookie on copy so clearAdminGateSession revokes only the synthetic token
            const copy = {
                ...liveState,
                adminGateSession: { ...baseSession, cookie: 'cfx_cloud_token=tampered_token', ...tamperPatch }
            };
            assert.equal(ServerHooks.getValidAdminGateSession(copy, { hydrateCookie: false }), null, 'Tampered HMAC field must fail closed');
        }

        // Re-login cleanly to get a fresh untampered session, downgrade role on cloud gateway, and verify online re-verification locks immediately
        const freshAdminLogin = await ServerHooks.handleRpc('admin_gate_login', {
            username: 'rootadmin',
            password: 'RootAdmin#2026'
        });
        assert.equal(freshAdminLogin.unlocked, true);

        const freshState = ServerHooks.loadState();
        assert.ok(ServerHooks.getValidAdminGateSession(freshState));
        downgraded.add('rootadmin');
        const reverify = await ServerHooks.reverifyAdminGateSessionOnline(freshState, { force: true });
        assert.equal(reverify.valid, false);
        assert.equal(reverify.revoked, true);
        assert.equal((await ServerHooks.handleRpc('admin_gate_status', {})).unlocked, false);
    } finally {
        ServerHooks.resetAdminGateRateLimitForTests();
        await new Promise((resolve) => mockAuthSrv.close(() => resolve()));
    }
});

test('[3843b0f + e385e03] Monorepo 1+3 check-distribution.mjs packaging gate chaos (missing files, symlinks, path traversal, stray README, private leaks) & farm zero-root-symlink + cookieAccept contract', () => {
    const checkScript = path.join(REPO_ROOT, 'ops', 'scripts', 'check-distribution.mjs');
    const rootPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf8'));

    // 1. Live repository `check-distribution.mjs pack` MUST pass cleanly on current 1+3 monorepo layout
    const livePack = spawnSync(process.execPath, [checkScript, 'pack'], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        env: { ...process.env, PING0_GATE: 'off' }
    });
    assert.equal(livePack.status, 0, `Live repo check-distribution pack failed: ${livePack.stderr || livePack.stdout}`);

    // 2. Verify every file in root package.json `files` resolves to its exact realpath (zero symlinks in npm pack whitelist)
    assert.equal(rootPkg.main, 'farm/src/index.js');
    assert.equal(rootPkg.bin?.['gmail-account-creator'], 'farm/bin/gmail-account-creator.js');
    for (const rawEntry of rootPkg.files) {
        const rel = rawEntry.replace(/^\//, '');
        const abs = path.join(REPO_ROOT, rel);
        const st = fs.lstatSync(abs);
        assert.equal(st.isSymbolicLink(), false, `Packaged file must not be a symlink: ${rawEntry}`);
        assert.equal(st.isFile(), true, `Packaged entry must be a regular file: ${rawEntry}`);
        assert.equal(fs.realpathSync.native(abs), abs, `Packaged file realpath must match repo path: ${rawEntry}`);
    }

    // 3. Verify `farm/` code modules have ZERO residual `../../src/` root-symlink imports (commit 3843b0f)
    const walkJsFiles = (dir, acc = []) => {
        for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
            if (ent.name === 'node_modules' || ent.name === 'docs') continue;
            const full = path.join(dir, ent.name);
            if (ent.isDirectory()) walkJsFiles(full, acc);
            else if (/\.(?:m?js|cjs)$/.test(ent.name)) acc.push(full);
        }
        return acc;
    };
    const farmCodeFiles = walkJsFiles(path.join(REPO_ROOT, 'farm'));
    assert.ok(farmCodeFiles.length >= 10);
    for (const file of farmCodeFiles) {
        const src = fs.readFileSync(file, 'utf8');
        assert.equal(
            /(?:from|import)\s*\(?['"]\.\.\/\.\.\/src\//.test(src),
            false,
            `Residual root-symlink import ../../src/ found in ${path.relative(REPO_ROOT, file)}`
        );
    }

    // 4. Verify commit e385e03 contract: `SELECTORS.cookieAccept` is defined & non-empty,
    //    all 3 shared OTP templates declare `{ kind: 'click', to: 'cookieAccept', optional: true }` right after `goto`,
    //    and every target flow referencing `cookieAccept` resolves against `SELECTORS.cookieAccept` without SELECTOR_MISS!
    assert.ok(Array.isArray(SELECTORS.cookieAccept) && SELECTORS.cookieAccept.length >= 5, 'SELECTORS.cookieAccept must be defined');
    const registrySrc = fs.readFileSync(path.join(REPO_ROOT, 'farm', 'core', 'registry.js'), 'utf8');
    for (const tplName of ['EMAIL_FIRST_THEN_OTP', 'EMAIL_PASS_OTP', 'PASSWORDLESS_EMAIL_OTP']) {
        const tplBlock = new RegExp(`const\\s+${tplName}\\s*=\\s*\\[([\\s\\S]*?)\\];`).exec(registrySrc);
        assert.ok(tplBlock && tplBlock[1].includes("to: 'cookieAccept'"), `Template ${tplName} must retain cookieAccept click step`);
    }
    const targetsUsingCookieAccept = Object.values(TARGETS).filter(
        (t) => Array.isArray(t.flow) && t.flow.some((step) => step?.to === 'cookieAccept')
    );
    assert.ok(targetsUsingCookieAccept.length >= 1, `Expected >=1 target using cookieAccept templates, got ${targetsUsingCookieAccept.length}`);
    for (const t of targetsUsingCookieAccept) {
        const mergedSelectors = { ...SELECTORS, ...(t.selectors && !Array.isArray(t.selectors) ? t.selectors : {}) };
        assert.ok(Array.isArray(mergedSelectors.cookieAccept) && mergedSelectors.cookieAccept.length > 0);
    }

    // 5. Adversarial fixture workspaces against real `ops/scripts/check-distribution.mjs` subprocess
    function runFixtureCheck(setupFn, args = ['pack'], stdinText = '') {
        const ws = makeSubTmp('dist-gate-ws');
        const isolatedStateDir = path.join(suiteTmpRoot, 'dist-outside-state');
        const isolatedProfilesDir = path.join(suiteTmpRoot, 'dist-outside-profiles');
        fs.mkdirSync(isolatedStateDir, { recursive: true });
        fs.mkdirSync(isolatedProfilesDir, { recursive: true });

        fs.mkdirSync(path.join(ws, 'farm', 'src'), { recursive: true });
        fs.writeFileSync(path.join(ws, 'farm', 'src', 'index.js'), 'export const ok = true;\n', 'utf8');
        fs.writeFileSync(
            path.join(ws, 'package.json'),
            JSON.stringify({
                name: '@chaos/pkg-test',
                version: '1.0.9',
                type: 'module',
                main: 'farm/src/index.js',
                files: ['farm/src/index.js']
            }, null, 2),
            'utf8'
        );

        setupFn(ws);

        return spawnSync(process.execPath, [checkScript, ...args], {
            cwd: ws,
            input: stdinText,
            encoding: 'utf8',
            env: {
                ...process.env,
                PING0_GATE: 'off',
                GMAIL_CREATOR_STATE_DIR: isolatedStateDir,
                CAMOUFOX_STORAGE_DIR: isolatedStateDir,
                CAMOUFOX_PROFILES_DIR: isolatedProfilesDir
            }
        });
    }

    const cleanRes = runFixtureCheck(() => {});
    assert.equal(cleanRes.status, 0, `Baseline fixture should pass: ${cleanRes.stderr}`);

    // (a) Missing file in `files` -> blocked
    const missingRes = runFixtureCheck((ws) => {
        fs.unlinkSync(path.join(ws, 'farm', 'src', 'index.js'));
    });
    assert.notEqual(missingRes.status, 0);
    assert.match(missingRes.stderr, /Expected an allowed public file for packaging/);

    // (b1) Symlink pointing to valid file inside repo (exact 3843b0f root-symlink bug!) -> blocked
    const symlinkRes = runFixtureCheck((ws) => {
        fs.mkdirSync(path.join(ws, 'src'), { recursive: true });
        fs.symlinkSync(path.join(ws, 'farm', 'src', 'index.js'), path.join(ws, 'src', 'index.js'));
        const pkg = JSON.parse(fs.readFileSync(path.join(ws, 'package.json'), 'utf8'));
        pkg.files.push('src/index.js');
        fs.writeFileSync(path.join(ws, 'package.json'), JSON.stringify(pkg));
    });
    assert.notEqual(symlinkRes.status, 0);
    assert.match(symlinkRes.stderr, /Expected an allowed public file for packaging: "src\/index\.js"/);

    // (b2) Broken symlink -> blocked
    const brokenSymlinkRes = runFixtureCheck((ws) => {
        fs.mkdirSync(path.join(ws, 'bin'), { recursive: true });
        fs.symlinkSync(path.join(ws, 'nonexistent-target.js'), path.join(ws, 'bin', 'cli.js'));
        const pkg = JSON.parse(fs.readFileSync(path.join(ws, 'package.json'), 'utf8'));
        pkg.files.push('bin/cli.js');
        fs.writeFileSync(path.join(ws, 'package.json'), JSON.stringify(pkg));
    });
    assert.notEqual(brokenSymlinkRes.status, 0);
    assert.match(brokenSymlinkRes.stderr, /Expected an allowed public file for packaging: "bin\/cli\.js"/);

    // (c) Path traversal / dot-segment / missing-slash / duplicate entries -> blocked
    for (const badEntry of ['../outside.js', 'farm/../farm/src/index.js', './farm/src/a.js', 'TOPLEVEL.txt', 'farm/src/index.js']) {
        const badPathRes = runFixtureCheck((ws) => {
            const pkg = JSON.parse(fs.readFileSync(path.join(ws, 'package.json'), 'utf8'));
            pkg.files.push(badEntry);
            fs.writeFileSync(path.join(ws, 'package.json'), JSON.stringify(pkg));
        });
        assert.notEqual(badPathRes.status, 0, `Expected bad path ${badEntry} to be rejected`);
        assert.match(badPathRes.stderr, /Expected an exact package path/);
    }

    // (d) Unlisted top-level README.md that npm would implicitly bundle -> blocked
    const strayReadmeRes = runFixtureCheck((ws) => {
        fs.writeFileSync(path.join(ws, 'README.md'), '# Unlisted implicit file\n');
    });
    assert.notEqual(strayReadmeRes.status, 0);
    assert.match(strayReadmeRes.stderr, /Review the additional file that npm would include: "README\.md"/);

    // (e) Sensitive / private path accidentally whitelisted -> blocked
    for (const leakRel of ['config/proxies.txt', 'logs/runtime.log', 'capture/traffic.ndjson']) {
        const leakRes = runFixtureCheck((ws) => {
            const full = path.join(ws, leakRel);
            fs.mkdirSync(path.dirname(full), { recursive: true });
            fs.writeFileSync(full, 'secret-data\n');
            const pkg = JSON.parse(fs.readFileSync(path.join(ws, 'package.json'), 'utf8'));
            pkg.files.push(leakRel);
            fs.writeFileSync(path.join(ws, 'package.json'), JSON.stringify(pkg));
        });
        assert.notEqual(leakRes.status, 0, `Expected private path ${leakRel} to be rejected`);
        assert.match(leakRes.stderr, /Expected an allowed public file for packaging/);
    }

    // (f) Incomplete `fingerprint/desktop` missing required runtime module -> blocked
    const missingDesktopModRes = runFixtureCheck((ws) => {
        fs.mkdirSync(path.join(ws, 'fingerprint', 'desktop'), { recursive: true });
        fs.writeFileSync(path.join(ws, 'fingerprint', 'desktop', 'telemetry.mjs'), 'export {};\n');
    });
    assert.notEqual(missingDesktopModRes.status, 0);
    assert.match(missingDesktopModRes.stderr, /Missing required desktop runtime module for distribution/);

    // (g) `archive` pack report verification: rejects tampered archive SHA-512
    const archiveTamperRes = runFixtureCheck((ws) => {
        const tgzName = 'chaos-pkg-test-1.0.9.tgz';
        fs.writeFileSync(path.join(ws, tgzName), 'fake-tarball-bytes');
    }, ['archive'], JSON.stringify([{
        name: '@chaos/pkg-test',
        version: '1.0.9',
        filename: 'chaos-pkg-test-1.0.9.tgz',
        integrity: 'sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==',
        files: [{ path: 'package.json' }, { path: 'farm/src/index.js' }]
    }]));
    assert.notEqual(archiveTamperRes.status, 0);
    assert.match(archiveTamperRes.stderr, /npm archive does not match its pack report/);
});
