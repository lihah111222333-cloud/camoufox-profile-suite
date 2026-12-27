// SPDX-License-Identifier: AGPL-3.0-or-later
// Cloud BaaS Persistent Environment Storage, Ephemeral-to-Persistent Promote & Ledger/Stats E2E Tests.
//
// Coverage:
//   1. CloudBaasStore unit & security invariants:
//      - assertSafeId path-traversal / control-char rejection
//      - Tenant directory isolation (0o700 profiles dir, 0o600 SQLite, collision-free hashes)
//      - Symlink-escape rejection during promoteProfileDir, atomic swap & rollback preservation
//      - Metadata sanitization & 4KB size cap
//   2. Persistent session lifecycle:
//      - Create persistent env -> write storage-state -> stop -> dir retained on disk -> reopen reuses same dir
//   3. Ephemeral session lifecycle & conditional/dynamic promotion:
//      - Ephemeral without promoteOnClose destroys tmpdir and creates no persistent env
//      - Ephemeral with promoteOnClose { onlyOnCallback: true }:
//          * Close without callback -> NOT promoted, tmpdir destroyed
//          * Trigger OAuth callback then close -> atomically promoted, tmpdir destroyed, signed webhook carries promoted fields
//      - Runtime dynamic POST /api/cloud/v1/sessions/:id/promote -> close -> immediate persistent reopen via openPoolAccount
//      - DELETE /api/cloud/v1/sessions/:id with JSON body { promoteOnClose } -> immediate atomic promote on close
//      - 409 guards (session_not_promotable on persistent/stopped session; environment_in_use conflict on promote/delete)
//   4. Gateway restart self-healing & SQLite history/stats recovery:
//      - Abrupt crash simulation (stale running/stopping rows in SQLite) -> restart marks stopped/gateway_restarted
//      - GET /api/cloud/v1/sessions/:id falls back to SQLite (with cross-tenant 403 tenant_mismatch)
//      - GET /api/cloud/v1/sessions, /environments, /environments/:subjectId, /stats (byOperator, byDay, time window)
//      - Reopen persisted env after gateway restart still reads original on-disk storage-state
//   5. Security redlines:
//      - Direct SQLite DB inspection: raw OAuth code/token/full query URL NEVER persisted on disk
//      - All REST API responses NEVER leak host filesystem paths (dataDir, tmpRoot, cloud-baas-profiles)
//      - DELETE /api/cloud/v1/environments/:subjectId returns 409 environment_in_use while active; succeeds after stop
//      - Cross-tenant read/write/promote/delete isolation (403 tenant_mismatch / tenant-scoped 404)
//   6. Project SDK loopback E2E (@camoufox-suite/sdk-pool-platform & @camoufox-suite/sdk-promo):
//      - Real createPublicBaasServer + createLocalStreamNodeAdapter + createCamoufoxEphemeralLauncher (mock engine/spawn)
//      - openOAuthOnboarding (persistent with accountId; ephemeral without accountId -> promoteSession -> openPoolAccount)
//      - listSessions / listEnvironments / getEnvironment / deleteEnvironment / getStats / verifyOAuthWebhook
//      - Product manifest & dep-boundary-guard --strict alignment
//
// SAFETY GUARANTEES (AGENTS.md):
//   - All HTTP servers bind strictly to 127.0.0.1 ephemeral ports (port 0) and close in finally blocks.
//   - All temporary files live under os.tmpdir() and are cleaned up in test.after().
//   - NEVER spawns real Camoufox/Xvnc/openbox or touches /opt/camoufox-cloud or production databases.

import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
    MAX_METADATA_BYTES,
    assertSafeId,
    createCloudBaasStore,
    resolveProfileKey,
    resolveTenantDir,
    sanitizeCallbackSummaryForLedger,
    sanitizeMetadata
} from '../ops/cloud-server/core/cloud-baas-store.mjs';
import { createPublicBaasServer } from '../ops/cloud-server/core/cloud-baas-sessions.mjs';
import {
    createCamoufoxEphemeralLauncher,
    createLocalStreamNodeAdapter
} from '../ops/cloud-server/core/cloud-browser-runtime.mjs';
import {
    createCloudBrowserClient,
    signWebhookPayload
} from '../fingerprint/shared/sdk-core/index.mjs';
import * as poolSdkMod from '../extensions/pool-platform/sdk/index.mjs';
import * as promoSdkMod from '../extensions/promo-channel/sdk/index.mjs';
import { loadProductManifest, validateAllProducts } from '../ops/scripts/product-manifest.mjs';
import { evaluateDepBoundaries } from '../ops/scripts/dep-boundary-guard.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

const trackedTempDirs = new Set();

function makeTempDir(prefix = 'cfx-baas-persist-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    trackedTempDirs.add(dir);
    return dir;
}

test.after(() => {
    for (const dir of [...trackedTempDirs]) {
        try {
            fs.rmSync(dir, { recursive: true, force: true });
        } catch {
            // best-effort cleanup
        }
        trackedTempDirs.delete(dir);
    }
});

function createFakeChildProcess() {
    const proc = new EventEmitter();
    proc.exitCode = null;
    proc.signalCode = null;
    proc.stderr = new EventEmitter();
    proc.kill = () => {
        if (proc.exitCode === null) {
            proc.exitCode = 0;
            proc.emit('exit', 0, null);
            proc.emit('close', 0, null);
        }
    };
    return proc;
}

function createDiskBackedFakeEngine({ markerPrefix = 'env-state' } = {}) {
    const launches = [];
    const stopCalls = [];

    const sessionEngine = {
        async launch(spec, opts) {
            const profileId = spec.profileId || spec.id;
            const profilesDir = opts?.profilesDir;
            assert.ok(profilesDir, 'fakeEngine expected non-empty opts.profilesDir');
            const profileDir = path.join(profilesDir, profileId);
            fs.mkdirSync(profileDir, { recursive: true, mode: 0o700 });

            const stateFile = path.join(profileDir, 'storage-state.json');
            let existingState = null;
            if (fs.existsSync(stateFile)) {
                existingState = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
            }

            const page = new EventEmitter();
            let currentUrl = 'about:blank';
            const gotoHistory = [];
            page.url = () => currentUrl;
            page.goto = async (url) => {
                currentUrl = url;
                gotoHistory.push(url);
            };
            const pwCtx = new EventEmitter();
            pwCtx.pages = () => [page];

            const launchIndex = launches.length + 1;
            const nextState = {
                marker: existingState?.marker || `${markerPrefix}:${profileId}:${launchIndex}`,
                visits: (existingState?.visits || 0) + 1,
                cookies: existingState?.cookies || [{ name: 'auth_sid', value: `cookie-${launchIndex}` }],
                lastLaunchIndex: launchIndex
            };
            fs.writeFileSync(stateFile, JSON.stringify(nextState, null, 2), { mode: 0o600 });

            const launchRec = {
                launchIndex,
                spec,
                opts,
                profileId,
                profilesDir,
                profileDir,
                stateFile,
                existingState,
                writtenState: nextState,
                page,
                gotoHistory,
                getCurrentUrl: () => currentUrl
            };
            launches.push(launchRec);

            return {
                profileId,
                specHash: `sha256-spec-${profileId.slice(0, 16)}`,
                getPlaywrightContext: () => pwCtx,
                async gracefulStop(reason) {
                    stopCalls.push({ profileId, profileDir, reason });
                    if (fs.existsSync(profileDir)) {
                        const finalState = {
                            ...nextState,
                            savedOnStop: true,
                            lastStopReason: reason
                        };
                        fs.writeFileSync(stateFile, JSON.stringify(finalState, null, 2), { mode: 0o600 });
                    }
                    return { stateSaved: true, revision: nextState.visits };
                }
            };
        }
    };

    return { sessionEngine, launches, stopCalls };
}

function createFakeLocalAdapter({ sessionEngine, tmpRoot, nowImpl = () => Date.now() }) {
    const ephemeralLauncher = createCamoufoxEphemeralLauncher({
        sessionEngine,
        tmpRoot,
        nowImpl
    });
    return createLocalStreamNodeAdapter({
        nodeId: 'test-baas-node',
        usedDisplays: new Set(),
        useUnixSocket: false,
        openboxSettleMs: 0,
        waitTimeoutMs: 1000,
        terminateTimeoutMs: 500,
        spawnImpl: () => createFakeChildProcess(),
        waitForEndpointImpl: async () => true,
        checkPortFreeImpl: async () => true,
        pathExistsImpl: () => false,
        launchBrowserImpl: ephemeralLauncher,
        nowImpl
    });
}

async function startMockWebhookServer() {
    const received = [];
    const server = http.createServer((req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            const rawBody = Buffer.concat(chunks).toString('utf8');
            let json = null;
            try {
                json = JSON.parse(rawBody);
            } catch {}
            received.push({
                method: req.method,
                url: req.url,
                headers: req.headers,
                rawBody,
                json
            });
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
        });
    });
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    return {
        url: `http://127.0.0.1:${server.address().port}/webhooks/cloud-baas`,
        received,
        async close() {
            try { server.closeAllConnections?.(); } catch {}
            await new Promise((resolve) => server.close(() => resolve()));
        }
    };
}

function assertNoHostPathLeak(payload, forbiddenSegments, label = 'API response') {
    const serialized = typeof payload === 'string' ? payload : JSON.stringify(payload);
    for (const seg of forbiddenSegments) {
        if (!seg) continue;
        assert.equal(
            serialized.includes(seg),
            false,
            `${label} MUST NOT leak host path segment "${seg}"`
        );
    }
}

async function apiJson(baseUrl, apiPath, { method = 'GET', token = '', body = undefined } = {}) {
    const headers = { Accept: 'application/json' };
    if (token) headers.Authorization = `Bearer ${token}`;
    const init = { method, headers };
    if (body !== undefined) {
        headers['Content-Type'] = 'application/json';
        init.body = JSON.stringify(body);
    }
    const res = await fetch(`${baseUrl}${apiPath}`, init);
    const text = await res.text();
    let json = null;
    try {
        json = text ? JSON.parse(text) : null;
    } catch {
        json = { rawText: text };
    }
    return { status: res.status, ok: res.ok, json, text };
}

// ============================================================================
// 1. CloudBaasStore: Tenant Isolation, Path Traversal, Symlink Escape & Atomic Swap
// ============================================================================
test('CloudBaasStore enforces tenant isolation, blocks path traversal & symlink escape, and performs atomic promote swap', () => {
    // 1a. Identifier validation & traversal blocking
    for (const badId of ['', '   ', '.', '..', '../etc', 'a/../b', 'a/b', 'a\\b', 'acct\x00evil', 'acct\nid', 'x'.repeat(161), 123, null]) {
        assert.throws(
            () => assertSafeId(badId, 'subjectId'),
            (err) => err?.status === 400 && err?.code === 'invalid_identifier',
            `Expected invalid_identifier for ${JSON.stringify(badId)}`
        );
    }
    assert.equal(assertSafeId('  acct_pool-01.us  ', 'subjectId'), 'acct_pool-01.us');

    // Collision-free hashing for punctuation-similar identifiers
    assert.notEqual(resolveTenantDir('tenant-a'), resolveTenantDir('tenant_a'));
    assert.notEqual(resolveProfileKey('acct-1'), resolveProfileKey('acct_1'));

    // Metadata sanitization & 4KB limit
    const sanitized = sanitizeMetadata({
        ok: true,
        nested: { tag: 'vip' },
        __proto__: { polluted: true },
        constructor: 'bad',
        prototype: 'bad'
    });
    assert.deepEqual(sanitized, { ok: true, nested: { tag: 'vip' } });
    assert.equal(Object.prototype.hasOwnProperty.call(sanitized, 'constructor'), false);
    assert.throws(
        () => sanitizeMetadata(['not-plain']),
        (err) => err?.status === 400 && err?.code === 'invalid_metadata'
    );
    assert.throws(
        () => sanitizeMetadata({ big: 'a'.repeat(MAX_METADATA_BYTES + 100) }),
        (err) => err?.status === 400 && err?.code === 'metadata_too_large'
    );

    // Callback ledger redaction never retains raw code/token/url
    const redactedCb = sanitizeCallbackSummaryForLedger({
        url: 'https://cb.example.com/oauth/done?code=RAW_CODE&access_token=RAW_TOK',
        origin: 'https://cb.example.com',
        pathname: '/oauth/done',
        code: 'RAW_CODE',
        state: 'RAW_STATE',
        params: { code: 'RAW_CODE', token: 'RAW_TOK' },
        capturedAt: '2026-12-27T01:02:03.000Z'
    });
    assert.deepEqual(redactedCb, {
        origin: 'https://cb.example.com',
        pathname: '/oauth/done',
        hasCode: true,
        hasError: false,
        error: null,
        capturedAt: '2026-12-27T01:02:03.000Z'
    });
    assert.equal(JSON.stringify(redactedCb).includes('RAW_CODE'), false);
    assert.equal(JSON.stringify(redactedCb).includes('RAW_TOK'), false);

    // 1b. File permissions, tenant isolation, symlink escape rejection, atomic swap & rollback
    const dataDir = makeTempDir('cfx-store-unit-');
    const outsideDir = makeTempDir('cfx-store-outside-');
    const outsideSecret = path.join(outsideDir, 'host-secret.txt');
    fs.writeFileSync(outsideSecret, 'TOP_SECRET_HOST_FILE');

    const store = createCloudBaasStore({ dataDir });
    try {
        assert.equal(store.isInMemory, false);
        const dbFile = path.join(dataDir, 'cloud-baas-ledger.sqlite');
        const profilesRoot = path.join(dataDir, 'cloud-baas-profiles');
        assert.equal(fs.existsSync(dbFile), true);
        assert.equal(fs.existsSync(profilesRoot), true);
        assert.equal(fs.statSync(dbFile).mode & 0o777, 0o600);
        assert.equal(fs.statSync(profilesRoot).mode & 0o777, 0o700);

        const dirA = store.ensureTenantProfilesDir('tenant-alpha', 'same-subject');
        const dirB = store.ensureTenantProfilesDir('tenant-beta', 'same-subject');
        assert.notEqual(dirA.tenantProfilesDir, dirB.tenantProfilesDir);
        assert.equal(fs.statSync(dirA.tenantProfilesDir).mode & 0o777, 0o700);

        // Promote v1 into tenant-alpha
        const srcV1 = makeTempDir('cfx-src-v1-');
        const srcV1Nested = path.join(srcV1, 'eph-src-1');
        fs.mkdirSync(srcV1Nested, { recursive: true });
        fs.writeFileSync(path.join(srcV1Nested, 'storage-state.json'), '{"version":1,"cookie":"v1"}');

        const promV1 = store.promoteProfileDir({
            tenantId: 'tenant-alpha',
            subjectId: 'same-subject',
            sourceDir: srcV1,
            sourceProfileId: 'eph-src-1',
            subjectLabel: 'Alpha V1',
            operatorId: 'op-a',
            sessionId: 'sess-v1'
        });
        assert.equal(promV1.promoted, true);
        assert.equal(promV1.subjectId, 'same-subject');
        assert.ok(promV1.sizeBytes > 0);
        assertNoHostPathLeak(promV1, [dataDir, srcV1, 'cloud-baas-profiles'], 'promoteProfileDir result');

        // Tenant B still has no storage or record for same-subject
        assert.deepEqual(store.inspectEnvironmentStorage('tenant-beta', 'same-subject'), { exists: false, sizeBytes: 0 });
        assert.equal(store.getEnvironment('tenant-beta', 'same-subject'), null);

        // Symlink escape attempt MUST fail AND preserve v1 intact
        const evilSrc = makeTempDir('cfx-src-evil-');
        fs.writeFileSync(path.join(evilSrc, 'storage-state.json'), '{"version":"evil"}');
        fs.symlinkSync(outsideSecret, path.join(evilSrc, 'escape-link.txt'));
        assert.throws(
            () => store.promoteProfileDir({
                tenantId: 'tenant-alpha',
                subjectId: 'same-subject',
                sourceDir: evilSrc,
                operatorId: 'op-a',
                sessionId: 'sess-evil'
            }),
            (err) => err?.code === 'symlink_escape_rejected'
        );

        const targetFile = path.join(dirA.tenantProfilesDir, dirA.profileId, 'storage-state.json');
        assert.equal(JSON.parse(fs.readFileSync(targetFile, 'utf8')).version, 1, 'v1 MUST survive failed symlink promote');

        // Atomic swap v1 -> v2 leaves zero .promote-* or .backup-* remnants
        const srcV2 = makeTempDir('cfx-src-v2-');
        fs.writeFileSync(path.join(srcV2, 'storage-state.json'), '{"version":2,"cookie":"v2-fresh"}');
        const promV2 = store.promoteProfileDir({
            tenantId: 'tenant-alpha',
            subjectId: 'same-subject',
            sourceDir: srcV2,
            subjectLabel: 'Alpha V2',
            operatorId: 'op-a',
            sessionId: 'sess-v2'
        });
        assert.equal(promV2.promoted, true);
        assert.equal(JSON.parse(fs.readFileSync(targetFile, 'utf8')).version, 2);
        const leftovers = fs.readdirSync(dirA.tenantProfilesDir).filter((n) => n.startsWith('.promote-') || n.startsWith('.backup-'));
        assert.deepEqual(leftovers, [], 'atomic swap must leave zero staging/backup dirs');

        // Deleting tenant-beta does not touch tenant-alpha
        const delB = store.deleteEnvironmentStorage('tenant-beta', 'same-subject');
        assert.equal(delB.deleted, false);
        assert.equal(store.inspectEnvironmentStorage('tenant-alpha', 'same-subject').exists, true);
    } finally {
        store.close();
    }
});

// ============================================================================
// 2. Full Cloud BaaS Lifecycle: Persistent, Ephemeral, Promote (onlyOnCallback,
//    POST /promote, DELETE body), 409 Guards, Cross-Tenant & Security Redlines
// ============================================================================
test('Cloud BaaS server enforces persistent reuse, ephemeral burn/promote, webhooks, 409 locks, SQLite redaction & zero host path leakage', async () => {
    const dataDir = makeTempDir('cfx-baas-e2e-data-');
    const tmpRoot = makeTempDir('cfx-baas-e2e-tmp-');
    const webhookMock = await startMockWebhookServer();
    const fakeEngine = createDiskBackedFakeEngine({ markerPrefix: 'cloud-e2e' });

    const tokenA = 'cfx_s2s_tenant_alpha_001';
    const tokenB = 'cfx_s2s_tenant_beta_002';
    const webhookSecret = 'whsec_cloud_baas_persist_test_secret';

    const adapter = createFakeLocalAdapter({ sessionEngine: fakeEngine.sessionEngine, tmpRoot });
    const gw = createPublicBaasServer({
        productId: 'cloud-baas',
        dataDir,
        streamNodeAdapter: adapter,
        allowPrivateWebhookHosts: true,
        webhookSecret,
        callbackAutoCloseDelayMs: 5000,
        s2sTokens: {
            [tokenA]: { tenantId: 'tenant-alpha', webhookSecret },
            [tokenB]: { tenantId: 'tenant-beta', webhookSecret: 'whsec_beta_other' }
        }
    });

    await gw.ensurePluginsReady();
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${gw.server.address().port}`;
    const forbiddenPathSegments = [dataDir, tmpRoot, 'cloud-baas-profiles', 'cloud-baas-ledger.sqlite'];
    const allApiResponses = [];

    const reqA = async (apiPath, opts = {}) => {
        const res = await apiJson(baseUrl, apiPath, { ...opts, token: tokenA });
        allApiResponses.push({ apiPath, method: opts.method || 'GET', body: res.json });
        return res;
    };
    const reqB = async (apiPath, opts = {}) => {
        const res = await apiJson(baseUrl, apiPath, { ...opts, token: tokenB });
        allApiResponses.push({ apiPath, method: opts.method || 'GET', body: res.json });
        return res;
    };

    try {
        // 2a. Path-traversal rejection via REST API
        const badCreate = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: { sessionMode: 'persistent', subjectId: '../escape-acct', operatorId: 'op-1' }
        });
        assert.equal(badCreate.status, 400);
        assert.equal(badCreate.json.code, 'invalid_identifier');

        const badEnvGet = await reqA('/api/cloud/v1/environments/..%2Fescape-acct');
        assert.equal(badEnvGet.status, 400);
        assert.equal(badEnvGet.json.code, 'invalid_identifier');

        // 2b. Persistent session lifecycle: create -> stop -> dir retained -> reopen reuses exact dir & state
        const p1 = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: {
                sessionMode: 'persistent',
                subjectId: 'acct-persist-01',
                subjectLabel: 'Persistent Account 01',
                operatorId: 'op-alice',
                startUrl: 'https://accounts.example.com/login',
                metadata: { pool: 'us-west', tier: 'pro' }
            }
        });
        assert.equal(p1.status, 201);
        assert.equal(p1.json.sessionMode, 'persistent');
        assert.equal(p1.json.environmentPersisted, true);
        assert.ok(p1.json.profileId);

        const launchP1 = fakeEngine.launches.at(-1);
        assert.equal(launchP1.existingState, null);
        assert.ok(launchP1.profilesDir.startsWith(path.join(dataDir, 'cloud-baas-profiles')));
        const persistedMarker = launchP1.writtenState.marker;

        // Promoting a persistent session MUST fail with 409 session_not_promotable
        const badPromPersist = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(p1.json.sessionId)}/promote`, {
            method: 'POST',
            body: { subjectId: 'acct-other' }
        });
        assert.equal(badPromPersist.status, 409);
        assert.equal(badPromPersist.json.code, 'session_not_promotable');

        // Deleting environment while active session holds it MUST return 409 environment_in_use
        const delWhileRunning = await reqA('/api/cloud/v1/environments/acct-persist-01', { method: 'DELETE' });
        assert.equal(delWhileRunning.status, 409);
        assert.equal(delWhileRunning.json.code, 'environment_in_use');
        assert.equal(delWhileRunning.json.activeSessionId, p1.json.sessionId);

        // Cross-tenant access checks while running
        const crossSessGet = await reqB(`/api/cloud/v1/sessions/${encodeURIComponent(p1.json.sessionId)}`);
        assert.equal(crossSessGet.status, 403);
        assert.equal(crossSessGet.json.code, 'tenant_mismatch');
        const crossQuery = await reqB('/api/cloud/v1/sessions?tenantId=tenant-alpha');
        assert.equal(crossQuery.status, 403);
        assert.equal(crossQuery.json.code, 'tenant_mismatch');
        const crossEnvInspect = await reqB('/api/cloud/v1/environments/acct-persist-01');
        assert.equal(crossEnvInspect.status, 404);
        assert.equal(crossEnvInspect.json.code, 'environment_not_found');

        // Stop p1 -> disk dir stays intact
        const stopP1 = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(p1.json.sessionId)}?reason=done_p1`, {
            method: 'DELETE'
        });
        assert.equal(stopP1.status, 200);
        assert.equal(stopP1.json.stopped, true);
        assert.equal(stopP1.json.promoted, false);
        assert.equal(fs.existsSync(launchP1.stateFile), true, 'persistent profile MUST remain on disk after stop');

        // Reopen persistent session -> MUST reuse exact same profileDir & read saved storage-state
        const p2 = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: {
                sessionMode: 'persistent',
                subjectId: 'acct-persist-01',
                operatorId: 'op-alice'
            }
        });
        assert.equal(p2.status, 201);
        const launchP2 = fakeEngine.launches.at(-1);
        assert.equal(launchP2.profileDir, launchP1.profileDir);
        assert.equal(launchP2.existingState?.marker, persistedMarker);
        assert.equal(launchP2.existingState?.savedOnStop, true);
        assert.equal(launchP2.existingState?.visits, 1);

        // 2c. Conflict guard: ephemeral session cannot promote into an actively running persistent subjectId
        const ephConflict = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: {
                sessionMode: 'ephemeral',
                operatorId: 'op-bob',
                promoteOnClose: { subjectId: 'acct-persist-01' }
            }
        });
        assert.equal(ephConflict.status, 409);
        assert.equal(ephConflict.json.code, 'environment_in_use');

        const ephNoProm = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: { sessionMode: 'ephemeral', operatorId: 'op-bob' }
        });
        assert.equal(ephNoProm.status, 201);
        assert.equal(ephNoProm.json.environmentPersisted, false);
        const launchEphBurn = fakeEngine.launches.at(-1);
        assert.ok(launchEphBurn.profilesDir.startsWith(tmpRoot));

        // Attempting POST /promote or DELETE { promoteOnClose } into busy acct-persist-01 -> 409 environment_in_use
        const promConflict = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(ephNoProm.json.sessionId)}/promote`, {
            method: 'POST',
            body: { subjectId: 'acct-persist-01' }
        });
        assert.equal(promConflict.status, 409);
        assert.equal(promConflict.json.code, 'environment_in_use');

        const delPromConflict = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(ephNoProm.json.sessionId)}`, {
            method: 'DELETE',
            body: { promoteOnClose: { subjectId: 'acct-persist-01' } }
        });
        assert.equal(delPromConflict.status, 409);
        assert.equal(delPromConflict.json.code, 'environment_in_use');

        // Ephemeral without promoteOnClose: stop destroys tmpdir and creates no environment
        const stopEphBurn = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(ephNoProm.json.sessionId)}`, {
            method: 'DELETE'
        });
        assert.equal(stopEphBurn.status, 200);
        assert.equal(stopEphBurn.json.promoted, false);
        assert.equal(fs.existsSync(launchEphBurn.profilesDir), false, 'ephemeral tmpdir MUST be burned on stop');

        // Stop p2 now so acct-persist-01 becomes idle
        await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(p2.json.sessionId)}`, { method: 'DELETE' });

        // 2d. Ephemeral + promoteOnClose { onlyOnCallback: true } WITHOUT callback -> NOT promoted
        const ephNoCb = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: {
                sessionMode: 'ephemeral',
                operatorId: 'op-carol',
                startUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
                captureCallback: { urlPattern: 'https://pool.example.com/oauth/cb*', autoCloseOnCallback: false },
                promoteOnClose: { targetSubjectId: 'acct-never-promoted', onlyOnCallback: true },
                webhookUrl: webhookMock.url
            }
        });
        assert.equal(ephNoCb.status, 201);
        const launchNoCb = fakeEngine.launches.at(-1);

        // While ephNoCb targets acct-never-promoted, DELETE environment MUST return 409 environment_in_use
        const delReservedEnv = await reqA('/api/cloud/v1/environments/acct-never-promoted', { method: 'DELETE' });
        assert.equal(delReservedEnv.status, 409);
        assert.equal(delReservedEnv.json.code, 'environment_in_use');

        const stopNoCb = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(ephNoCb.json.sessionId)}`, {
            method: 'DELETE'
        });
        assert.equal(stopNoCb.status, 200);
        assert.equal(stopNoCb.json.promoted, false);
        assert.equal(stopNoCb.json.promotedSubjectId, null);
        assert.equal(fs.existsSync(launchNoCb.profilesDir), false);
        const envNever = await reqA('/api/cloud/v1/environments/acct-never-promoted');
        assert.equal(envNever.status, 404);

        await gw.sessionManager.waitForPendingWebhooks();
        const noCbHook = webhookMock.received.find((w) => w.json?.event === 'session.stopped' && w.json?.sessionId === ephNoCb.json.sessionId);
        assert.ok(noCbHook, 'session.stopped webhook expected for unpromoted ephemeral session');
        assert.equal(noCbHook.json.promoted, false);
        assert.equal(noCbHook.json.promotedSubjectId, null);

        // 2e. Ephemeral + promoteOnClose { onlyOnCallback: true } WITH callback -> promoted + signed webhook + SQLite redacted
        const ephWithCb = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: {
                sessionMode: 'ephemeral',
                operatorId: 'op-carol',
                startUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=demo',
                captureCallback: { urlPattern: 'https://pool.example.com/oauth/cb*', autoCloseOnCallback: false },
                promoteOnClose: {
                    targetSubjectId: 'acct-cb-promoted',
                    subjectLabel: 'OAuth Promoted Account',
                    onlyOnCallback: true,
                    metadata: { source: 'oauth-cb' }
                },
                webhookUrl: webhookMock.url
            }
        });
        assert.equal(ephWithCb.status, 201);
        const launchWithCb = fakeEngine.launches.at(-1);
        const cbMarker = launchWithCb.writtenState.marker;

        // Emit real Playwright framenavigated callback containing sensitive OAuth code & access_token
        const sensitiveCallbackUrl = 'https://pool.example.com/oauth/cb?code=SUPER_SECRET_OAUTH_CODE_999&access_token=SECRET_TOK_888&state=st-cb-01';
        launchWithCb.page.emit('framenavigated', { url: () => sensitiveCallbackUrl });

        const stopWithCb = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(ephWithCb.json.sessionId)}`, {
            method: 'DELETE',
            body: { reason: 'oauth_done' }
        });
        assert.equal(stopWithCb.status, 200);
        assert.equal(stopWithCb.json.promoted, true);
        assert.equal(stopWithCb.json.promotedSubjectId, 'acct-cb-promoted');
        assert.ok(stopWithCb.json.promotedProfileId);
        assert.equal(fs.existsSync(launchWithCb.profilesDir), false, 'source ephemeral tmpdir MUST be removed after promote');

        await gw.sessionManager.waitForPendingWebhooks();
        const cbHook = webhookMock.received.find((w) => w.json?.event === 'callback.captured' && w.json?.sessionId === ephWithCb.json.sessionId);
        const stoppedCbHook = webhookMock.received.find((w) => w.json?.event === 'session.stopped' && w.json?.sessionId === ephWithCb.json.sessionId);
        assert.ok(cbHook, 'callback.captured webhook must be delivered');
        assert.equal(cbHook.json.callback.code, 'SUPER_SECRET_OAUTH_CODE_999');
        assert.ok(stoppedCbHook, 'session.stopped webhook must be delivered');
        assert.equal(stoppedCbHook.json.promoted, true);
        assert.equal(stoppedCbHook.json.promotedSubjectId, 'acct-cb-promoted');
        assert.equal(stoppedCbHook.json.promotedProfileId, stopWithCb.json.promotedProfileId);
        assert.equal(typeof stoppedCbHook.json.durationSec, 'number');

        // Verify HMAC-SHA256 webhook signatures using SDK verifier
        const verifierSdk = poolSdkMod.createPoolPlatformBrowserSdk({
            baseUrl,
            s2sToken: tokenA,
            tenantId: 'tenant-alpha',
            webhookSecret
        });
        assert.equal(
            verifierSdk.verifyOAuthWebhook({ rawBody: cbHook.rawBody, headers: cbHook.headers, toleranceSec: 300 }),
            true
        );
        assert.equal(
            verifierSdk.verifyOAuthWebhook({ rawBody: stoppedCbHook.rawBody, headers: stoppedCbHook.headers, toleranceSec: 300 }),
            true
        );

        // Verify promoted environment exists on disk & carries the exact ephemeral storage-state
        const reopenPromoted = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: { sessionMode: 'persistent', subjectId: 'acct-cb-promoted', operatorId: 'op-carol' }
        });
        assert.equal(reopenPromoted.status, 201);
        const launchReopen = fakeEngine.launches.at(-1);
        assert.equal(launchReopen.existingState?.marker, cbMarker);
        assert.equal(launchReopen.existingState?.savedOnStop, true);
        await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(reopenPromoted.json.sessionId)}`, { method: 'DELETE' });

        // 2f. Dynamic DELETE body { promoteOnClose } promotes an ephemeral session that started without promoteOnClose
        const ephDelProm = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: { sessionMode: 'ephemeral', operatorId: 'op-dave', metadata: { batch: 'del-prom' } }
        });
        assert.equal(ephDelProm.status, 201);
        const launchDelProm = fakeEngine.launches.at(-1);
        const delPromMarker = launchDelProm.writtenState.marker;

        const stopDelProm = await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(ephDelProm.json.sessionId)}`, {
            method: 'DELETE',
            body: {
                reason: 'save_on_close',
                promoteOnClose: {
                    subjectId: 'acct-delete-body-promoted',
                    subjectLabel: 'Saved Via DELETE Body',
                    metadata: { promotedVia: 'delete_body' }
                }
            }
        });
        assert.equal(stopDelProm.status, 200);
        assert.equal(stopDelProm.json.promoted, true);
        assert.equal(stopDelProm.json.promotedSubjectId, 'acct-delete-body-promoted');
        assert.equal(fs.existsSync(launchDelProm.profilesDir), false);

        const delPromEnv = await reqA('/api/cloud/v1/environments/acct-delete-body-promoted');
        assert.equal(delPromEnv.status, 200);
        assert.equal(delPromEnv.json.environment.sourceMode, 'promoted_from_ephemeral');
        assert.equal(delPromEnv.json.environment.storage.exists, true);
        assert.ok(delPromEnv.json.environment.storage.sizeBytes > 0);
        assert.equal(delPromEnv.json.environment.metadata.promotedVia, 'delete_body');

        // Reopen acct-delete-body-promoted -> verify marker preserved
        const reopenDelProm = await reqA('/api/cloud/v1/sessions', {
            method: 'POST',
            body: { sessionMode: 'persistent', subjectId: 'acct-delete-body-promoted', operatorId: 'op-dave' }
        });
        assert.equal(fakeEngine.launches.at(-1).existingState?.marker, delPromMarker);
        await reqA(`/api/cloud/v1/sessions/${encodeURIComponent(reopenDelProm.json.sessionId)}`, { method: 'DELETE' });

        // 2g. Idle environment deletion removes disk dir and marks deleted
        const delIdle = await reqA('/api/cloud/v1/environments/acct-delete-body-promoted', { method: 'DELETE' });
        assert.equal(delIdle.status, 200);
        assert.equal(delIdle.json.deleted, true);
        assert.equal(delIdle.json.removedStorage, true);
        const envAfterDel = await reqA('/api/cloud/v1/environments/acct-delete-body-promoted');
        assert.equal(envAfterDel.status, 200);
        assert.equal(envAfterDel.json.environment.status, 'deleted');
        assert.equal(envAfterDel.json.environment.storage.exists, false);

        // Fetch list/stats endpoints to also validate zero path leakage across every route
        const listSessRes = await reqA('/api/cloud/v1/sessions?limit=50');
        assert.equal(listSessRes.status, 200);
        assert.ok(listSessRes.json.total >= 6);
        const listEnvRes = await reqA('/api/cloud/v1/environments?includeDeleted=true');
        assert.equal(listEnvRes.status, 200);
        const statsRes = await reqA('/api/cloud/v1/stats');
        assert.equal(statsRes.status, 200);
        assert.ok(statsRes.json.stats.sessions.promoted >= 2);

        // 2h. SECURITY REDLINE #1: Inspect SQLite DB directly — ZERO raw OAuth code/token/full query URL on disk
        const dbPath = path.join(dataDir, 'cloud-baas-ledger.sqlite');
        const inspectDb = new DatabaseSync(dbPath, { readOnly: true });
        try {
            const sessionRows = inspectDb.prepare('SELECT * FROM cloud_sessions').all();
            const envRows = inspectDb.prepare('SELECT * FROM cloud_environments').all();
            const fullDump = JSON.stringify({ sessionRows, envRows });
            assert.equal(fullDump.includes('SUPER_SECRET_OAUTH_CODE_999'), false, 'raw OAuth code MUST NEVER be stored in SQLite');
            assert.equal(fullDump.includes('SECRET_TOK_888'), false, 'raw OAuth token MUST NEVER be stored in SQLite');
            assert.equal(fullDump.includes('?code='), false, 'full OAuth query URL MUST NEVER be stored in SQLite');

            const cbRow = sessionRows.find((r) => r.session_id === ephWithCb.json.sessionId);
            assert.ok(cbRow);
            assert.equal(cbRow.callback_captured, 1);
            const parsedSummary = JSON.parse(cbRow.callback_summary_json);
            assert.deepEqual(Object.keys(parsedSummary).sort(), ['capturedAt', 'error', 'hasCode', 'hasError', 'origin', 'pathname']);
            assert.equal(parsedSummary.origin, 'https://pool.example.com');
            assert.equal(parsedSummary.pathname, '/oauth/cb');
            assert.equal(parsedSummary.hasCode, true);
            assert.equal(parsedSummary.hasError, false);
        } finally {
            inspectDb.close();
        }

        // 2i. SECURITY REDLINE #2: ZERO host filesystem path leakage across ALL REST API responses
        for (const item of allApiResponses) {
            assertNoHostPathLeak(item.body, forbiddenPathSegments, `${item.method} ${item.apiPath}`);
        }
    } finally {
        await gw.close();
        await webhookMock.close();
    }
});

// ============================================================================
// 3. Gateway Restart Recovery, SQLite History Fallback & Multi-Day Stats
// ============================================================================
test('Gateway restart self-heals stale running/stopping rows, restores SQLite history fallback, stats & persisted profiles', async () => {
    const dataDir = makeTempDir('cfx-baas-restart-data-');
    const tmpRoot = makeTempDir('cfx-baas-restart-tmp-');
    const tokenA = 'cfx_s2s_restart_alpha';
    const tokenB = 'cfx_s2s_restart_beta';

    let clockMs = Date.parse('2026-12-20T09:00:00.000Z');
    const nowImpl = () => clockMs;

    const fakeEngine1 = createDiskBackedFakeEngine({ markerPrefix: 'restart-persist' });
    const adapter1 = createFakeLocalAdapter({ sessionEngine: fakeEngine1.sessionEngine, tmpRoot, nowImpl });
    const gw1 = createPublicBaasServer({
        productId: 'cloud-baas',
        dataDir,
        streamNodeAdapter: adapter1,
        nowImpl,
        s2sTokens: {
            [tokenA]: { tenantId: 'tenant-restart' },
            [tokenB]: { tenantId: 'tenant-intruder' }
        }
    });

    await gw1.ensurePluginsReady();
    await new Promise((resolve) => gw1.server.listen(0, '127.0.0.1', resolve));
    const base1 = `http://127.0.0.1:${gw1.server.address().port}`;

    let persistedSessionId;
    let promotedSessionId;
    let persistedMarker;
    const staleRunningId = 'sess-crashed-running-001';
    const staleStoppingId = 'sess-crashed-stopping-002';

    try {
        // Day 1 (2026-12-20): persistent session running 60s
        const s1 = await apiJson(base1, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: tokenA,
            body: {
                sessionMode: 'persistent',
                subjectId: 'acct-restart-01',
                subjectLabel: 'Restart Persistent 01',
                operatorId: 'op-day1'
            }
        });
        assert.equal(s1.status, 201);
        persistedSessionId = s1.json.sessionId;
        persistedMarker = fakeEngine1.launches.at(-1).writtenState.marker;

        clockMs += 60_000;
        const s1Stop = await apiJson(base1, `/api/cloud/v1/sessions/${encodeURIComponent(persistedSessionId)}`, {
            method: 'DELETE',
            token: tokenA
        });
        assert.equal(s1Stop.status, 200);
        assert.equal(s1Stop.json.durationSec, 60);

        // Day 2 (2026-12-21): ephemeral session with callback + promote, running 120s
        clockMs = Date.parse('2026-12-21T14:00:00.000Z');
        const s2 = await apiJson(base1, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: tokenA,
            body: {
                sessionMode: 'ephemeral',
                operatorId: 'op-day2',
                captureCallback: { urlPattern: 'https://cb.restart.example/done*', autoCloseOnCallback: false },
                promoteOnClose: { subjectId: 'acct-restart-promoted', onlyOnCallback: true }
            }
        });
        assert.equal(s2.status, 201);
        promotedSessionId = s2.json.sessionId;
        fakeEngine1.launches.at(-1).page.emit('framenavigated', {
            url: () => 'https://cb.restart.example/done?code=RESTART_SECRET_CODE_123'
        });

        clockMs += 120_000;
        const s2Stop = await apiJson(base1, `/api/cloud/v1/sessions/${encodeURIComponent(promotedSessionId)}`, {
            method: 'DELETE',
            token: tokenA
        });
        assert.equal(s2Stop.status, 200);
        assert.equal(s2Stop.json.promoted, true);
        assert.equal(s2Stop.json.durationSec, 120);
    } finally {
        await gw1.close();
    }

    // Simulate an abrupt process crash by injecting stale 'running' and 'stopping' rows directly into SQLite
    const crashCreatedMs = Date.parse('2026-12-21T15:00:00.000Z');
    const crashCreatedIso = new Date(crashCreatedMs).toISOString();
    const crashExpiresIso = new Date(crashCreatedMs + 1800_000).toISOString();
    const db = new DatabaseSync(path.join(dataDir, 'cloud-baas-ledger.sqlite'));
    try {
        const insertStmt = db.prepare(`
            INSERT INTO cloud_sessions (
                session_id, tenant_id, product_id, session_mode, subject_id, subject_label,
                profile_id, operator_id, execution_policy, status, created_at, created_at_ms,
                expires_at, updated_at
            ) VALUES (?, 'tenant-restart', 'cloud-baas', 'ephemeral', ?, ?, NULL, 'op-crash', 'cloud_only', ?, ?, ?, ?, ?)
        `);
        insertStmt.run(staleRunningId, 'eph_crash_1', 'Crashed 1', 'running', crashCreatedIso, crashCreatedMs, crashExpiresIso, crashCreatedIso);
        insertStmt.run(staleStoppingId, 'eph_crash_2', 'Crashed 2', 'stopping', crashCreatedIso, crashCreatedMs, crashExpiresIso, crashCreatedIso);
    } finally {
        db.close();
    }

    // Advance clock 30s and boot brand-new gateway instance gw2 on the SAME dataDir
    clockMs = crashCreatedMs + 30_000;
    const fakeEngine2 = createDiskBackedFakeEngine({ markerPrefix: 'after-restart' });
    const adapter2 = createFakeLocalAdapter({ sessionEngine: fakeEngine2.sessionEngine, tmpRoot, nowImpl });
    const gw2 = createPublicBaasServer({
        productId: 'cloud-baas',
        dataDir,
        streamNodeAdapter: adapter2,
        nowImpl,
        s2sTokens: {
            [tokenA]: { tenantId: 'tenant-restart' },
            [tokenB]: { tenantId: 'tenant-intruder' }
        }
    });

    await gw2.ensurePluginsReady();
    await new Promise((resolve) => gw2.server.listen(0, '127.0.0.1', resolve));
    const base2 = `http://127.0.0.1:${gw2.server.address().port}`;

    try {
        // 3a. Stale running & stopping sessions self-healed to stopped / gateway_restarted
        for (const staleId of [staleRunningId, staleStoppingId]) {
            const healed = await apiJson(base2, `/api/cloud/v1/sessions/${encodeURIComponent(staleId)}`, { token: tokenA });
            assert.equal(healed.status, 200);
            assert.equal(healed.json.session.status, 'stopped');
            assert.equal(healed.json.session.stopReason, 'gateway_restarted');
            assert.equal(healed.json.session.durationSec, 30);
            assert.ok(healed.json.session.stoppedAt);
        }

        // 3b. Historical session GET falls back to SQLite (redacted callback, cross-tenant 403)
        const histPromoted = await apiJson(base2, `/api/cloud/v1/sessions/${encodeURIComponent(promotedSessionId)}`, {
            token: tokenA
        });
        assert.equal(histPromoted.status, 200);
        assert.equal(histPromoted.json.session.promoted, true);
        assert.equal(histPromoted.json.session.promotedSubjectId, 'acct-restart-promoted');
        assert.equal(histPromoted.json.session.callbackEvent.hasCode, true);
        assert.equal(JSON.stringify(histPromoted.json).includes('RESTART_SECRET_CODE_123'), false);

        const crossHist = await apiJson(base2, `/api/cloud/v1/sessions/${encodeURIComponent(promotedSessionId)}`, {
            token: tokenB
        });
        assert.equal(crossHist.status, 403);
        assert.equal(crossHist.json.code, 'tenant_mismatch');

        // 3c. Paginated & filtered GET /api/cloud/v1/sessions
        const allList = await apiJson(base2, '/api/cloud/v1/sessions?limit=2&offset=0', { token: tokenA });
        assert.equal(allList.status, 200);
        assert.equal(allList.json.total, 4);
        assert.equal(allList.json.items.length, 2);

        const promotedOnly = await apiJson(base2, '/api/cloud/v1/sessions?promoted=true&callbackCaptured=true', {
            token: tokenA
        });
        assert.equal(promotedOnly.status, 200);
        assert.equal(promotedOnly.json.total, 1);
        assert.equal(promotedOnly.json.items[0].sessionId, promotedSessionId);

        // 3d. Environments list & inspect after restart
        const envs = await apiJson(base2, '/api/cloud/v1/environments', { token: tokenA });
        assert.equal(envs.status, 200);
        assert.equal(envs.json.total, 2);
        assert.deepEqual(
            envs.json.items.map((e) => e.subjectId).sort(),
            ['acct-restart-01', 'acct-restart-promoted']
        );
        for (const item of envs.json.items) {
            assert.equal(item.isRunning, false);
            assert.equal(item.activeSessionId, null);
        }

        const envDetail = await apiJson(base2, '/api/cloud/v1/environments/acct-restart-01', { token: tokenA });
        assert.equal(envDetail.status, 200);
        assert.equal(envDetail.json.environment.storage.exists, true);
        assert.ok(envDetail.json.environment.storage.sizeBytes > 0);
        assert.equal(envDetail.json.environment.totalDurationSec, 60);

        // 3e. Stats aggregation: sessions, environments, byOperator, byDay, and time-window filtering
        const statsAll = await apiJson(base2, '/api/cloud/v1/stats', { token: tokenA });
        assert.equal(statsAll.status, 200);
        const st = statsAll.json.stats;
        assert.equal(st.sessions.total, 4);
        assert.equal(st.sessions.running, 0);
        assert.equal(st.sessions.stopped, 4);
        assert.equal(st.sessions.persistent, 1);
        assert.equal(st.sessions.ephemeral, 3);
        assert.equal(st.sessions.callbackCaptured, 1);
        assert.equal(st.sessions.promoted, 1);
        assert.equal(st.sessions.totalDurationSec, 60 + 120 + 30 + 30);
        assert.equal(st.sessions.avgDurationSec, 60);
        assert.equal(st.environments.totalActive, 2);
        assert.equal(st.environments.deletedTotal, 0);
        assert.equal(st.byDay.length, 2);
        assert.equal(st.byDay[0].day, '2026-12-20');
        assert.equal(st.byDay[0].persistent, 1);
        assert.equal(st.byDay[1].day, '2026-12-21');
        assert.equal(st.byDay[1].promoted, 1);
        assert.ok(st.byOperator.some((r) => r.operatorId === 'op-day1' && r.total === 1));
        assert.ok(st.byOperator.some((r) => r.operatorId === 'op-day2' && r.promoted === 1));

        // Time-range filter restricted to Day 1 only
        const statsDay1 = await apiJson(
            base2,
            '/api/cloud/v1/stats?from=2026-12-20T00:00:00.000Z&to=2026-12-20T23:59:59.999Z',
            { token: tokenA }
        );
        assert.equal(statsDay1.status, 200);
        assert.equal(statsDay1.json.stats.sessions.total, 1);
        assert.equal(statsDay1.json.stats.byDay.length, 1);
        assert.equal(statsDay1.json.stats.byDay[0].day, '2026-12-20');

        // 3f. Reopening acct-restart-01 on gw2 reuses on-disk storage-state written by gw1
        const reopenAfterRestart = await apiJson(base2, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: tokenA,
            body: { sessionMode: 'persistent', subjectId: 'acct-restart-01', operatorId: 'op-after' }
        });
        assert.equal(reopenAfterRestart.status, 201);
        assert.equal(fakeEngine2.launches.at(-1).existingState?.marker, persistedMarker);
        await apiJson(base2, `/api/cloud/v1/sessions/${encodeURIComponent(reopenAfterRestart.json.sessionId)}`, {
            method: 'DELETE',
            token: tokenA
        });
    } finally {
        await gw2.close();
    }
});

// ============================================================================
// 4. Loopback E2E Integration: @camoufox-suite/sdk-pool-platform & sdk-promo
// ============================================================================
test('sdk-pool-platform and sdk-promo E2E against loopback Cloud BaaS server cover onboarding, promote, reuse, ledger, stats & manifest guard', async () => {
    const dataDir = makeTempDir('cfx-sdk-e2e-data-');
    const tmpRoot = makeTempDir('cfx-sdk-e2e-tmp-');
    const webhookMock = await startMockWebhookServer();
    const fakeEngine = createDiskBackedFakeEngine({ markerPrefix: 'sdk-e2e' });

    const poolToken = 'cfx_s2s_pool_sdk_e2e_001';
    const promoToken = 'cfx_s2s_promo_sdk_e2e_002';
    const poolSecret = 'whsec_pool_sdk_e2e';

    const adapter = createFakeLocalAdapter({ sessionEngine: fakeEngine.sessionEngine, tmpRoot });
    const gw = createPublicBaasServer({
        productId: 'cloud-baas',
        dataDir,
        streamNodeAdapter: adapter,
        allowPrivateWebhookHosts: true,
        s2sTokens: {
            [poolToken]: { tenantId: 'pool-taizi-e2e', webhookSecret: poolSecret },
            [promoToken]: { tenantId: 'promo-channel-e2e' }
        }
    });

    await gw.ensurePluginsReady();
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${gw.server.address().port}`;
    const forbiddenPathSegments = [dataDir, tmpRoot, 'cloud-baas-profiles', 'cloud-baas-ledger.sqlite'];

    try {
        const poolSdk = poolSdkMod.createPoolPlatformBrowserSdk({
            baseUrl,
            s2sToken: poolToken,
            tenantId: 'pool-taizi-e2e',
            webhookSecret: poolSecret
        });

        // 4a. openOAuthOnboarding WITH accountId defaults to persistent & persists environment directly
        const directPersist = await poolSdk.openOAuthOnboarding({
            oauthUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=pool1',
            accountId: 'pool-acct-direct-01',
            subjectLabel: 'Direct Persistent Pool Account',
            operatorId: 'op-pool-1',
            metadata: { channel: 'direct-onboard' }
        });
        assert.equal(directPersist.sessionMode, 'persistent');
        assert.equal(directPersist.environmentPersisted, true);
        assert.equal(directPersist.subjectId, 'pool-acct-direct-01');
        assert.ok(directPersist.viewerUrl.startsWith(`${baseUrl}/viewer.html?ticket=`));
        const directMarker = fakeEngine.launches.at(-1).writtenState.marker;

        // Environment shows isRunning=true while open
        const directEnvRunning = await poolSdk.getEnvironment('pool-acct-direct-01');
        assert.equal(directEnvRunning.environment.isRunning, true);
        assert.equal(directEnvRunning.environment.activeSessionId, directPersist.sessionId);

        await poolSdk.stopSession(directPersist.sessionId, { reason: 'onboard_complete' });
        const directEnvIdle = await poolSdk.getEnvironment('pool-acct-direct-01');
        assert.equal(directEnvIdle.environment.isRunning, false);
        assert.equal(directEnvIdle.environment.storage.exists, true);
        assert.ok(directEnvIdle.environment.storage.sizeBytes > 0);
        assertNoHostPathLeak(directEnvIdle, forbiddenPathSegments, 'poolSdk.getEnvironment');

        // 4b. openOAuthOnboarding WITHOUT accountId starts ephemeral -> runtime promoteSession({ accountId }) -> stopSession -> openPoolAccount({ startUrl }) reuses it
        const ephOnboard = await poolSdk.openOAuthOnboarding({
            oauthUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=pool2',
            operatorId: 'op-pool-2',
            callbackPattern: 'https://taizi.example.com/oauth/done*',
            autoCloseOnCallback: false,
            webhookUrl: webhookMock.url
        });
        assert.equal(ephOnboard.sessionMode, 'ephemeral');
        assert.equal(ephOnboard.environmentPersisted, false);
        const ephLaunch = fakeEngine.launches.at(-1);
        const ephMarker = ephLaunch.writtenState.marker;

        // Simulate user completing OAuth callback inside browser
        ephLaunch.page.emit('framenavigated', {
            url: () => 'https://taizi.example.com/oauth/done?code=POOL_SDK_CODE_42&state=pool-st-1'
        });

        // Platform backend binds newly created accountId at runtime via promoteSession (using accountId alias)
        const promRes = await poolSdk.promoteSession(ephOnboard.sessionId, {
            accountId: 'pool-acct-promoted-02',
            subjectLabel: 'Promoted Pool Account 02',
            metadata: { tier: 'gold' },
            onlyOnCallback: true
        });
        assert.equal(promRes.ok, true);
        assert.equal(promRes.promoteTarget.subjectId, 'pool-acct-promoted-02');
        assert.equal(promRes.promoteTarget.onlyOnCallback, true);

        const stopPromRes = await poolSdk.stopSession(ephOnboard.sessionId, { reason: 'promote_and_close' });
        assert.equal(stopPromRes.stopped, true);
        assert.equal(stopPromRes.promoted, true);
        assert.equal(stopPromRes.promotedSubjectId, 'pool-acct-promoted-02');
        assert.equal(fs.existsSync(ephLaunch.profilesDir), false);

        // Immediately reopen promoted environment via openPoolAccount with custom startUrl
        const reopened = await poolSdk.openPoolAccount({
            accountId: 'pool-acct-promoted-02',
            operatorId: 'op-pool-2',
            startUrl: 'https://dashboard.example.com/account',
            metadata: { action: 'verify-reopen' }
        });
        assert.equal(reopened.sessionMode, 'persistent');
        assert.equal(reopened.environmentPersisted, true);
        const reopenLaunch = fakeEngine.launches.at(-1);
        assert.equal(reopenLaunch.existingState?.marker, ephMarker, 'openPoolAccount MUST reuse promoted ephemeral profile');
        assert.ok(reopenLaunch.gotoHistory.includes('https://dashboard.example.com/account'));

        // Reopen direct-01 as well and verify original marker persisted
        await poolSdk.stopSession(reopened.sessionId, { reason: 'reopen_done' });
        const directReopen = await poolSdk.openPoolAccount({ accountId: 'pool-acct-direct-01', operatorId: 'op-pool-1' });
        assert.equal(fakeEngine.launches.at(-1).existingState?.marker, directMarker);
        await poolSdk.stopSession(directReopen.sessionId, { reason: 'done' });

        // 4c. SDK ledger, environments, stats & deletion methods
        const sessList = await poolSdk.listSessions({ operatorId: 'op-pool-2', limit: 10 });
        assert.equal(sessList.ok, true);
        assert.equal(sessList.total, 2);

        const envList = await poolSdk.listEnvironments({ search: 'Promoted' });
        assert.equal(envList.ok, true);
        assert.equal(envList.total, 1);
        assert.equal(envList.items[0].subjectId, 'pool-acct-promoted-02');

        const poolStats = await poolSdk.getStats();
        assert.equal(poolStats.ok, true);
        assert.equal(poolStats.stats.sessions.total, 4);
        assert.equal(poolStats.stats.sessions.promoted, 1);
        assert.equal(poolStats.stats.environments.totalActive, 2);
        assertNoHostPathLeak(poolStats, forbiddenPathSegments, 'poolSdk.getStats');

        const delRes = await poolSdk.deleteEnvironment('pool-acct-promoted-02');
        assert.equal(delRes.ok, true);
        assert.equal(delRes.deleted, true);
        assert.equal(delRes.removedStorage, true);

        await gw.sessionManager.waitForPendingWebhooks();
        const poolStoppedHook = webhookMock.received.find(
            (w) => w.json?.event === 'session.stopped' && w.json?.sessionId === ephOnboard.sessionId
        );
        assert.ok(poolStoppedHook);
        assert.equal(poolStoppedHook.json.promoted, true);
        assert.equal(poolStoppedHook.json.promotedSubjectId, 'pool-acct-promoted-02');
        assert.equal(
            poolSdk.verifyOAuthWebhook({ rawBody: poolStoppedHook.rawBody, headers: poolStoppedHook.headers, toleranceSec: 300 }),
            true
        );

        // 4d. sdk-promo passthrough methods work cleanly against isolated promo tenant
        const promoSdk = promoSdkMod.createPromoBrowserSdk({
            baseUrl,
            s2sToken: promoToken,
            tenantId: 'promo-channel-e2e'
        });
        const promoSess = await promoSdk.openPromoBrowser({
            startUrl: 'https://promo.example.com/campaign',
            operatorId: 'op-promo-1',
            sessionMode: 'ephemeral'
        });
        await promoSdk.promoteSession(promoSess.sessionId, { subjectId: 'promo-env-01' });
        const promoStop = await promoSdk.stopSession(promoSess.sessionId, { reason: 'promo_saved' });
        assert.equal(promoStop.promoted, true);
        assert.equal(promoStop.promotedSubjectId, 'promo-env-01');

        const promoEnvs = await promoSdk.listEnvironments();
        assert.equal(promoEnvs.total, 1);
        assert.equal(promoEnvs.items[0].subjectId, 'promo-env-01');
        const promoSessions = await promoSdk.listSessions();
        assert.equal(promoSessions.total, 1);
        const promoEnvDetail = await promoSdk.getEnvironment('promo-env-01');
        assert.equal(promoEnvDetail.environment.storage.exists, true);
        const promoStats = await promoSdk.getStats();
        assert.equal(promoStats.stats.sessions.promoted, 1);
        const promoDel = await promoSdk.deleteEnvironment('promo-env-01');
        assert.equal(promoDel.deleted, true);
    } finally {
        await gw.close();
        await webhookMock.close();
    }

    // 4e. Manifest & strict dependency-boundary alignment
    const allProducts = validateAllProducts({ repoRoot: REPO_ROOT });
    assert.equal(allProducts.ok, true, `validateAllProducts errors: ${allProducts.errors?.join('; ')}`);
    const poolManifest = loadProductManifest('sdk-pool-platform', { repoRoot: REPO_ROOT });
    assert.deepEqual(
        Object.keys(poolSdkMod).sort(),
        [...poolManifest.securityGate.expectedExports].sort(),
        'sdk-pool-platform expectedExports must match actual module exports'
    );
    const depReport = evaluateDepBoundaries({ repoRoot: REPO_ROOT, strict: true });
    assert.equal(depReport.ok, true, `dep-boundary-guard --strict failed: ${JSON.stringify(depReport.newViolations)}`);
});

// ============================================================================
// 5. Security Audit Regressions (#143 / #146 / #147): P0-1, P0-2, P1-1, P1-3, P2-2, P2-3
// ============================================================================
test('Audit regressions P0-1 & P0-2: promoteProfileDir rewrites profile.json, strips transient locks, and memory store fails closed on sourceDir', () => {
    // P0-1: Real Camoufox profile.json metadata rewrite + transient lock/symlink filtering
    const dataDir = makeTempDir('cfx-audit-p01-data-');
    const srcRoot = makeTempDir('cfx-audit-p01-src-');
    const oldProfileId = 'eph_audit_old__111111111111';
    const srcNested = path.join(srcRoot, oldProfileId);
    fs.mkdirSync(srcNested, { recursive: true, mode: 0o700 });

    const originalMeta = {
        id: oldProfileId,
        profileId: oldProfileId,
        profileDir: `/tmp/cfx-ephemeral-old/${oldProfileId}`,
        storageStatePath: `/tmp/cfx-ephemeral-old/${oldProfileId}/storage-state.json`,
        identitySha256: 'sha256-immutable-identity-keep-exact',
        _storageGeneration: 'gen-old-0001',
        os: 'windows',
        locale: 'en-US'
    };
    fs.writeFileSync(path.join(srcNested, 'profile.json'), JSON.stringify(originalMeta, null, 2));
    fs.writeFileSync(path.join(srcNested, 'storage-state.json'), JSON.stringify({ cookies: [{ name: 'sid', value: 'ok' }] }));
    fs.writeFileSync(path.join(srcNested, '.camoufox-leases~'), 'stale-lease');
    fs.writeFileSync(path.join(srcNested, '.parentlock'), '');
    fs.writeFileSync(path.join(srcNested, 'parent.lock'), '');
    // Firefox creates a dangling symlink lock -> 127.0.1.1:+<pid>
    fs.symlinkSync('127.0.1.1:+9999', path.join(srcNested, 'lock'));

    const store = createCloudBaasStore({ dataDir });
    try {
        const prom = store.promoteProfileDir({
            tenantId: 'tenant-p01',
            subjectId: 'acct-camoufox-promoted',
            sourceDir: srcRoot,
            sourceProfileId: oldProfileId,
            operatorId: 'op-audit',
            sessionId: 'sess-p01'
        });
        assert.equal(prom.promoted, true);
        assert.equal(prom.subjectId, 'acct-camoufox-promoted');
        const expectedTargetProfileId = resolveProfileKey('acct-camoufox-promoted');
        assert.equal(prom.profileId, expectedTargetProfileId);

        const { tenantProfilesDir } = store.ensureTenantProfilesDir('tenant-p01', 'acct-camoufox-promoted');
        const targetDir = path.join(tenantProfilesDir, expectedTargetProfileId);

        // Transient lock files & dangling Firefox lock symlink MUST be stripped
        for (const lockName of ['.camoufox-leases~', 'lock', '.parentlock', 'parent.lock']) {
            assert.throws(
                () => fs.lstatSync(path.join(targetDir, lockName)),
                { code: 'ENOENT' },
                `Transient lock entry "${lockName}" MUST be filtered out on promote`
            );
        }

        // profile.json identity/paths MUST be rewritten while immutable identitySha256 is untouched
        const rewrittenMetaPath = path.join(targetDir, 'profile.json');
        assert.equal(fs.existsSync(rewrittenMetaPath), true);
        assert.equal(fs.statSync(rewrittenMetaPath).mode & 0o777, 0o600);
        const rewrittenMeta = JSON.parse(fs.readFileSync(rewrittenMetaPath, 'utf8'));
        assert.equal(rewrittenMeta.id, expectedTargetProfileId);
        assert.equal(rewrittenMeta.profileId, expectedTargetProfileId);
        assert.equal(rewrittenMeta.profileDir, targetDir);
        assert.equal(rewrittenMeta.storageStatePath, path.join(targetDir, 'storage-state.json'));
        assert.equal(rewrittenMeta.identitySha256, 'sha256-immutable-identity-keep-exact');
        assert.equal(rewrittenMeta.os, 'windows');
        assert.equal(rewrittenMeta.locale, 'en-US');
        assert.ok(rewrittenMeta._storageGeneration && rewrittenMeta._storageGeneration !== 'gen-old-0001');

        // storage-state.json copied cleanly
        const copiedState = JSON.parse(fs.readFileSync(path.join(targetDir, 'storage-state.json'), 'utf8'));
        assert.equal(copiedState.cookies[0].value, 'ok');
    } finally {
        store.close();
    }

    // P0-2: In-memory store (:memory:, effectiveProfilesRoot === null) MUST fail-closed when given non-empty sourceDir
    const memStore = createCloudBaasStore();
    try {
        assert.equal(memStore.isInMemory, true);
        assert.throws(
            () => memStore.promoteProfileDir({
                tenantId: 'tenant-mem',
                subjectId: 'acct-mem-fail',
                sourceDir: srcRoot,
                sourceProfileId: oldProfileId
            }),
            (err) => err?.status === 500 && err?.code === 'persistence_storage_unconfigured',
            'In-memory store with non-empty sourceDir MUST fail closed with persistence_storage_unconfigured'
        );

        // Pure mock call without sourceDir still works cleanly
        const mockOnly = memStore.promoteProfileDir({
            tenantId: 'tenant-mem',
            subjectId: 'acct-mem-mock'
        });
        assert.equal(mockOnly.promoted, true);
    } finally {
        memStore.close();
    }
});

test('Audit regressions P1-1, P1-3, P2-2 & P2-3: wildcard tenant scoping, delete scope guard, external callback promote, TOCTOU lock, promote error surfacing, LIKE escaping & SDK aliases', async () => {
    const dataDir = makeTempDir('cfx-audit-reg-data-');
    const tmpRoot = makeTempDir('cfx-audit-reg-tmp-');
    const outsideDir = makeTempDir('cfx-audit-reg-outside-');
    const outsideSecret = path.join(outsideDir, 'outside-secret.txt');
    fs.writeFileSync(outsideSecret, 'OUTSIDE_SECRET_DO_NOT_COPY');

    const wildcardToken = 'cfx_s2s_wildcard_admin_001';
    const fullToken = 'cfx_s2s_scope_full_002';
    const deleteOnlyToken = 'cfx_s2s_scope_delete_only_003';
    const promoWebhookSecret = 'whsec_promo_p23_verify';

    const auditEvents = [];
    const baseFakeEngine = createDiskBackedFakeEngine({ markerPrefix: 'audit-reg' });

    // Gate hook so P1-3 concurrency test can pause inside launch() while pendingEnvironments is held
    let launchGateSubjectProfile = null;
    let notifyGateEntered = null;
    let releaseLaunchGate = null;
    const gatedEngine = {
        async launch(spec, opts) {
            if (launchGateSubjectProfile && spec.profileId === launchGateSubjectProfile) {
                if (typeof notifyGateEntered === 'function') notifyGateEntered();
                await new Promise((resolve) => {
                    releaseLaunchGate = resolve;
                });
            }
            return baseFakeEngine.sessionEngine.launch(spec, opts);
        }
    };

    const adapter = createFakeLocalAdapter({ sessionEngine: gatedEngine, tmpRoot });
    const gw = createPublicBaasServer({
        productId: 'cloud-baas',
        dataDir,
        streamNodeAdapter: adapter,
        allowPrivateWebhookHosts: true,
        onAudit: (evt) => auditEvents.push(evt),
        s2sTokens: {
            [wildcardToken]: { tenantId: '*' },
            [fullToken]: { tenantId: 'tenant-scope' },
            [deleteOnlyToken]: {
                tenantId: 'tenant-scope',
                scopes: ['sessions:read', 'sessions:delete']
            }
        }
    });

    await gw.ensurePluginsReady();
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const baseUrl = `http://127.0.0.1:${gw.server.address().port}`;

    try {
        // ------------------------------------------------------------------
        // P1-1: Wildcard S2S token rejects literal '*', defaults omitted to 'default',
        //       and createCloudBrowserClient({ tenantId }) scopes all ledger/env/stats calls
        // ------------------------------------------------------------------
        const badWildcard = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: wildcardToken,
            body: { tenantId: '*', sessionMode: 'ephemeral', operatorId: 'op-wc' }
        });
        assert.equal(badWildcard.status, 400);
        assert.equal(badWildcard.json.code, 'invalid_tenant_id');

        const omittedTenant = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: wildcardToken,
            body: { sessionMode: 'persistent', subjectId: 'shared-wc-env', operatorId: 'op-default' }
        });
        assert.equal(omittedTenant.status, 201);
        assert.equal(omittedTenant.json.tenantId, 'default');
        await apiJson(baseUrl, `/api/cloud/v1/sessions/${encodeURIComponent(omittedTenant.json.sessionId)}`, {
            method: 'DELETE',
            token: wildcardToken
        });

        const clientA = createCloudBrowserClient({ baseUrl, s2sToken: wildcardToken, tenantId: 'tenant-a' });
        const clientB = createCloudBrowserClient({ baseUrl, s2sToken: wildcardToken, tenantId: 'tenant-b' });

        const sA = await clientA.openPersistent({ subjectId: 'shared-wc-env', operatorId: 'op-a' });
        assert.equal(sA.tenantId, 'tenant-a');
        await clientA.stopSession(sA.sessionId, { reason: 'done_a' });

        const sB1 = await clientB.openPersistent({ subjectId: 'shared-wc-env', operatorId: 'op-b' });
        await clientB.stopSession(sB1.sessionId, { reason: 'done_b1' });
        const sB2 = await clientB.openPersistent({ subjectId: 'beta-only-env', operatorId: 'op-b' });
        await clientB.stopSession(sB2.sessionId, { reason: 'done_b2' });

        const sessA = await clientA.listSessions();
        assert.equal(sessA.total, 1);
        assert.equal(sessA.items[0].tenantId, 'tenant-a');

        const envsA = await clientA.listEnvironments();
        assert.equal(envsA.total, 1);
        assert.equal(envsA.items[0].tenantId, 'tenant-a');
        assert.equal(envsA.items[0].subjectId, 'shared-wc-env');

        const envA = await clientA.getEnvironment('shared-wc-env');
        assert.equal(envA.environment.tenantId, 'tenant-a');
        await assert.rejects(
            () => clientA.getEnvironment('beta-only-env'),
            (err) => err?.status === 404
        );

        const statsA = await clientA.getStats();
        assert.equal(statsA.tenantId, 'tenant-a');
        assert.equal(statsA.stats.sessions.total, 1);
        assert.equal(statsA.stats.environments.totalActive, 1);

        const delA = await clientA.deleteEnvironment('shared-wc-env');
        assert.equal(delA.deleted, true);
        assert.equal(delA.tenantId, 'tenant-a');

        // Deleting in tenant-a MUST NOT affect tenant-b or default tenant's same-named environment
        const envBStillAlive = await clientB.getEnvironment('shared-wc-env');
        assert.equal(envBStillAlive.environment.status, 'active');
        assert.equal(envBStillAlive.environment.storage.exists, true);

        const defaultEnvStillAlive = await apiJson(baseUrl, '/api/cloud/v1/environments/shared-wc-env?tenantId=default', {
            token: wildcardToken
        });
        assert.equal(defaultEnvStillAlive.status, 200);
        assert.equal(defaultEnvStillAlive.json.environment.status, 'active');

        // ------------------------------------------------------------------
        // P1-3a: DELETE /sessions/:id with promoteOnClose requires sessions:write (403)
        // ------------------------------------------------------------------
        const scopedEph = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: fullToken,
            body: { sessionMode: 'ephemeral', operatorId: 'op-scope' }
        });
        assert.equal(scopedEph.status, 201);

        const deniedPromOnDel = await apiJson(
            baseUrl,
            `/api/cloud/v1/sessions/${encodeURIComponent(scopedEph.json.sessionId)}`,
            {
                method: 'DELETE',
                token: deleteOnlyToken,
                body: { promoteOnClose: { subjectId: 'acct-unauth-promote' } }
            }
        );
        assert.equal(deniedPromOnDel.status, 403);
        assert.equal(deniedPromOnDel.json.code, 's2s_scope_denied');

        // Without promoteOnClose, sessions:delete token CAN stop the session cleanly
        const allowedPlainDel = await apiJson(
            baseUrl,
            `/api/cloud/v1/sessions/${encodeURIComponent(scopedEph.json.sessionId)}`,
            { method: 'DELETE', token: deleteOnlyToken }
        );
        assert.equal(allowedPlainDel.status, 200);
        assert.equal(allowedPlainDel.json.stopped, true);
        assert.equal(allowedPlainDel.json.promoted, false);

        // ------------------------------------------------------------------
        // P1-3b: External gw.sessionManager.recordSessionCallback + onlyOnCallback: true
        // ------------------------------------------------------------------
        const extCbEph = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: fullToken,
            body: {
                sessionMode: 'ephemeral',
                operatorId: 'op-extcb',
                captureCallback: { urlPattern: 'https://extcb.example.com/done*', autoCloseOnCallback: false },
                promoteOnClose: { subjectId: 'acct-ext-cb-promoted', onlyOnCallback: true }
            }
        });
        assert.equal(extCbEph.status, 201);

        // Record callback externally (not via Playwright page event) — bridges via launchSpec.getCallbackCaptured
        const recOut = gw.sessionManager.recordSessionCallback(extCbEph.json.sessionId, {
            url: 'https://extcb.example.com/done?code=EXT_CALLBACK_CODE',
            origin: 'https://extcb.example.com',
            pathname: '/done',
            code: 'EXT_CALLBACK_CODE'
        });
        assert.equal(recOut.recorded, true);

        const extCbStop = await apiJson(
            baseUrl,
            `/api/cloud/v1/sessions/${encodeURIComponent(extCbEph.json.sessionId)}`,
            { method: 'DELETE', token: fullToken }
        );
        assert.equal(extCbStop.status, 200);
        assert.equal(extCbStop.json.promoted, true);
        assert.equal(extCbStop.json.promotedSubjectId, 'acct-ext-cb-promoted');

        // ------------------------------------------------------------------
        // P1-3c: Concurrent startup / delete race (pendingEnvironments) returns 409
        // ------------------------------------------------------------------
        launchGateSubjectProfile = resolveProfileKey('acct-race-01');
        const gateEnteredPromise = new Promise((resolve) => {
            notifyGateEntered = resolve;
        });

        const slowCreatePromise = apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: fullToken,
            body: { sessionMode: 'persistent', subjectId: 'acct-race-01', operatorId: 'op-race-1' }
        });
        await gateEnteredPromise;

        // While first launch is suspended inside startSession, concurrent create & delete MUST fail 409
        const raceCreate = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: fullToken,
            body: { sessionMode: 'persistent', subjectId: 'acct-race-01', operatorId: 'op-race-2' }
        });
        assert.equal(raceCreate.status, 409);
        assert.equal(raceCreate.json.code, 'environment_in_use');

        const raceDelete = await apiJson(baseUrl, '/api/cloud/v1/environments/acct-race-01', {
            method: 'DELETE',
            token: fullToken
        });
        assert.equal(raceDelete.status, 409);
        assert.equal(raceDelete.json.code, 'environment_in_use');

        launchGateSubjectProfile = null;
        releaseLaunchGate();
        const slowCreateRes = await slowCreatePromise;
        assert.equal(slowCreateRes.status, 201);
        await apiJson(baseUrl, `/api/cloud/v1/sessions/${encodeURIComponent(slowCreateRes.json.sessionId)}`, {
            method: 'DELETE',
            token: fullToken
        });

        // ------------------------------------------------------------------
        // P1-3d: Promote failure surfaces promoted: false + promoteError + audit + cleans tmpdir
        // ------------------------------------------------------------------
        const failPromEph = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: fullToken,
            body: {
                sessionMode: 'ephemeral',
                operatorId: 'op-prom-fail',
                promoteOnClose: { subjectId: 'acct-prom-will-fail' }
            }
        });
        assert.equal(failPromEph.status, 201);
        const failLaunch = baseFakeEngine.launches.at(-1);
        // Inject escaping symlink inside ephemeral profile dir to trigger symlink_escape_rejected during promote
        fs.symlinkSync(outsideSecret, path.join(failLaunch.profileDir, 'evil-escape.txt'));

        const failStop = await apiJson(
            baseUrl,
            `/api/cloud/v1/sessions/${encodeURIComponent(failPromEph.json.sessionId)}`,
            { method: 'DELETE', token: fullToken }
        );
        assert.equal(failStop.status, 200);
        assert.equal(failStop.json.stopped, true);
        assert.equal(failStop.json.promoted, false);
        assert.equal(failStop.json.promotedSubjectId, null);
        assert.equal(typeof failStop.json.promoteError, 'string');
        assert.ok(failStop.json.promoteError.length > 0);
        assert.equal(failStop.json.promoteErrorCode, 'symlink_escape_rejected');
        assert.equal(fs.existsSync(failLaunch.profilesDir), false, 'ephemeralRoot MUST still be cleaned up on promote error');
        assert.ok(
            auditEvents.some(
                (e) => e.action === 'cloud_baas.session.promote_failed' && e.sessionId === failPromEph.json.sessionId
            ),
            'cloud_baas.session.promote_failed audit event MUST be emitted'
        );

        // ------------------------------------------------------------------
        // P2-2: listEnvironments({ search }) escapes '%' and '_' literally
        // ------------------------------------------------------------------
        const sLikeMatch = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: fullToken,
            body: { sessionMode: 'persistent', subjectId: 'acct-100%_raw-ok', operatorId: 'op-like' }
        });
        await apiJson(baseUrl, `/api/cloud/v1/sessions/${encodeURIComponent(sLikeMatch.json.sessionId)}`, {
            method: 'DELETE',
            token: fullToken
        });
        const sLikeDecoy = await apiJson(baseUrl, '/api/cloud/v1/sessions', {
            method: 'POST',
            token: fullToken,
            body: { sessionMode: 'persistent', subjectId: 'acct-1000Xraw-other', operatorId: 'op-like' }
        });
        await apiJson(baseUrl, `/api/cloud/v1/sessions/${encodeURIComponent(sLikeDecoy.json.sessionId)}`, {
            method: 'DELETE',
            token: fullToken
        });

        const likeSearch = await apiJson(
            baseUrl,
            `/api/cloud/v1/environments?search=${encodeURIComponent('100%_raw')}`,
            { token: fullToken }
        );
        assert.equal(likeSearch.status, 200);
        assert.equal(likeSearch.json.total, 1);
        assert.equal(likeSearch.json.items[0].subjectId, 'acct-100%_raw-ok');

        // ------------------------------------------------------------------
        // P2-3: sdk-pool-platform promoteOnClose.accountId alias & sdk-promo verifyPromoWebhook headers/toleranceSec
        // ------------------------------------------------------------------
        const poolSdk = poolSdkMod.createPoolPlatformBrowserSdk({
            baseUrl,
            s2sToken: fullToken,
            tenantId: 'tenant-scope'
        });

        const aliasOnboard = await poolSdk.openOAuthOnboarding({
            oauthUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=alias1',
            operatorId: 'op-alias',
            promoteOnClose: { accountId: 'pool-alias-onboard-01' }
        });
        const aliasOnboardStop = await poolSdk.stopSession(aliasOnboard.sessionId, { reason: 'done' });
        assert.equal(aliasOnboardStop.promoted, true);
        assert.equal(aliasOnboardStop.promotedSubjectId, 'pool-alias-onboard-01');

        const aliasStopSess = await poolSdk.openOAuthOnboarding({
            oauthUrl: 'https://accounts.google.com/o/oauth2/v2/auth?client_id=alias2',
            operatorId: 'op-alias'
        });
        const aliasStopRes = await poolSdk.stopSession(aliasStopSess.sessionId, {
            reason: 'promote_via_alias',
            promoteOnClose: { accountId: 'pool-alias-stop-02' }
        });
        assert.equal(aliasStopRes.promoted, true);
        assert.equal(aliasStopRes.promotedSubjectId, 'pool-alias-stop-02');

        const promoSdk = promoSdkMod.createPromoBrowserSdk({
            baseUrl,
            s2sToken: fullToken,
            tenantId: 'tenant-scope',
            webhookSecret: promoWebhookSecret
        });
        const rawPromoBody = JSON.stringify({ event: 'session.stopped', sessionId: 'promo-sess-99' });
        const tsSec = 1735300000;
        const promoSig = signWebhookPayload({ rawBody: rawPromoBody, secret: promoWebhookSecret, timestamp: String(tsSec) });
        const promoHeaders = {
            'X-Camoufox-Signature-256': promoSig,
            'X-Camoufox-Timestamp': String(tsSec)
        };
        assert.equal(
            promoSdk.verifyPromoWebhook({
                rawBody: rawPromoBody,
                headers: promoHeaders,
                toleranceSec: 300,
                nowSec: tsSec + 120
            }),
            true
        );
        assert.equal(
            promoSdk.verifyPromoWebhook({
                rawBody: rawPromoBody,
                headers: promoHeaders,
                toleranceSec: 60,
                nowSec: tsSec + 120
            }),
            false,
            'verifyPromoWebhook MUST reject timestamps exceeding toleranceSec'
        );
    } finally {
        if (typeof releaseLaunchGate === 'function') releaseLaunchGate();
        await gw.close();
    }
});
