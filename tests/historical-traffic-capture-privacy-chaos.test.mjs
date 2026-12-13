// SPDX-License-Identifier: AGPL-3.0-or-later
// High-Intensity Historical Chaos Suite for Traffic Forensic Hash-Chain Continuity,
// Cookie/Token Causal Lineage, HAR 1.2 Safe Export Gates, Crash Self-Healing,
// C++ Necko MOZ_LOG / Pre-TLS Wire Parsing, and 7-Round Capture Privacy & Profile Ownership Hardening
// (Historical Commits: 44621eb, 6bc1d75, e069920, 82e5d0f, e93c19d, c113825, 714c23a, 00114f6, c2c21de, ec611c5, 8961c58, 081ccc1, e5f53cf).
// 100% isolated: zero external network requests, zero real Xvfb / Camoufox launches, 100% env & tmp cleanup.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { execFile, execFileSync, spawnSync } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

// ---------------------------------------------------------------------------
// 0. Environment Snapshot & Strict Isolation Gate BEFORE Production Imports
// ---------------------------------------------------------------------------
const ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'LOG_LEVEL',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'GMAIL_CREATOR_STATE_DIR',
    'GMAIL_CREATOR_LEGACY_DIR',
    'CAMOUFOX_STORAGE_DIR',
    'CAMOUFOX_PROFILES_DIR',
    'CAMOUFOX_RECORD_TRAFFIC',
    'CAMOUFOX_RECORD_BODIES',
    'CAMOUFOX_RECORD_WIRE_LOG',
    'CAMOUFOX_SSLKEYLOG',
    'CAMOUFOX_NECKO_MOZ_LOG',
    'CAMOUFOX_RECORD_HAR',
    'CAMOUFOX_TRAFFIC_MAX_BODY_BYTES',
    'DOTENV_KEY'
];
const savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));

function restoreEnvSnapshot() {
    for (const key of ENV_KEYS) {
        if (savedEnv[key] === undefined) {
            delete process.env[key];
        } else {
            process.env[key] = savedEnv[key];
        }
    }
}

const tmpRoot = fs.realpathSync.native(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-historical-traffic-privacy-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedLegacyDir = path.join(tmpRoot, 'legacy');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedLegacyDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.LOG_LEVEL = 'SILENT';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.GMAIL_CREATOR_LEGACY_DIR = isolatedLegacyDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedProfilesDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

// Real Production Module Imports
const {
    CamoufoxTrafficRecorder,
    verifyTrafficIntegrity,
    exportTrafficToHar,
    readCaptureExportBody,
    parseNeckoMozLog,
    redactNeckoMozLogSummary,
    parseSslKeyLog,
    extractPlatformSignatures,
    detectRiskSignals,
    detectWireHeaderAnomalies,
    getCaptureWireLogFileName,
    inspectHarScratch,
    selectProfileNativeLogPaths
} = await import('../fingerprint/src/camoufox/traffic-recorder.js');

const {
    SENSITIVE_HEADER_REGEX,
    SENSITIVE_URL_PARAM_REGEX,
    redactUrlSecrets,
    redactDiagnosticText,
    redactDiagnosticMetadata,
    redactSensitiveHeaders,
    redactTriggerAction,
    redactPressKeys,
    redactProxyUrl,
    redactProfileId,
    isAnonymousProfileId,
    createCorrelationIdProjection,
    createDiagnosticKeyProjector
} = await import('../fingerprint/src/camoufox/traffic-redaction.js');

const {
    allowsTrafficBody,
    redirectDropsUpload,
    isBodylessHttpResponse,
    sampleTrafficBody,
    shareableBodyFormat,
    projectTrafficBody
} = await import('../fingerprint/src/camoufox/traffic-body.js');

const {
    ANTI_BOT_COOKIE_REGEX,
    PRIMARY_COOKIE_JAR,
    parseSetCookieHeader,
    parseCookieHeader,
    deriveCookieObservations,
    CookieLineage
} = await import('../fingerprint/src/camoufox/cookie-lineage.js');

const {
    readCaptureExportIndex,
    captureBodyPolicy,
    capturePolicyAllowsBody,
    observedProfileIdentity,
    sameRecordedProfile,
    createCaptureProfileContinuityCheck,
    createCaptureRedirectBodyCheck
} = await import('../fingerprint/src/camoufox/capture-export-policy.js');

const {
    readCaptureFile,
    readCapturePayload,
    hashCaptureFile,
    hashCapturePayload,
    listCaptureDirectory,
    listCapturePayloads,
    truncateCaptureFile,
    captureExportTargetVersion,
    writeCaptureExport
} = await import('../fingerprint/src/camoufox/capture-io.js');

const {
    captureTransactionPhase,
    captureEventAccountId,
    createCaptureTransactionIndex
} = await import('../fingerprint/src/camoufox/capture-transaction-identity.js');

const {
    PROFILE_LEASE_DIRECTORY,
    validateProfileId,
    locateProfile,
    acquireProfileLease,
    assertProfileLease,
    assertProfileLeaseIdle,
    retainProfileLeaseForNativeExit,
    confirmProfileLeaseNativeExit,
    releaseProfileLease,
    acquireTrafficDirectoryLease,
    acquireProfileTrafficDeletionLease,
    captureWriterLeaseDirectory,
    initializeProfileStorageAt,
    ensureProfileStorageAt,
    writeProfileMetadata,
    writeStorageState,
    readStorageState,
    archiveLegacyNativeLogs,
    assertExternalNativePath
} = await import('../fingerprint/src/camoufox/profile-storage.js');

const {
    decodePrivateUtf8,
    ensurePrivateDirectory,
    restrictPrivateFile,
    readPrivateFile,
    writePrivateFile,
    appendPrivateFile,
    removeCreatedPrivateFile
} = await import('../fingerprint/src/utils/private-storage.js');

const {
    loadApplicationEnvironment,
    resolveRecordingOptions
} = await import('../fingerprint/src/utils/private-env.js');

const {
    describeProcessOwner,
    isSameProcessScope,
    readProcessOwner,
    processOwnerStatus
} = await import('../fingerprint/src/utils/process-owner.js');

const {
    default: ManagedProfile,
    rollbackNewManagedProfile
} = await import('../fingerprint/src/utils/managed-profile.js');

const {
    ControllerRequestError,
    sendControllerRequest
} = await import('../fingerprint/src/utils/controller-request.js');

const {
    withAccountOutputLock,
    withAccountOutputLockAsync
} = await import('../fingerprint/src/utils/account-output-lock.js');

const {
    queryProfileTraffic,
    listTrafficProfiles,
    reconstructTransactionWireDump
} = await import('../fingerprint/scripts/query-traffic-attribution.js');

const {
    createProfile,
    deleteProfile,
    ensureProfileStorage,
    setCamoufoxModule,
    startProfile,
    stopProfile,
    stopAllActiveProfiles,
    unregisterProcessCleanupHooks
} = await import('../fingerprint/src/camoufox/client.js');

// ---------------------------------------------------------------------------
// Global Cleanup Guarantee
// ---------------------------------------------------------------------------
test.after(async () => {
    try {
        await stopAllActiveProfiles();
    } catch {}
    try {
        unregisterProcessCleanupHooks();
        setCamoufoxModule();
    } catch {}
    restoreEnvSnapshot();
    fs.rmSync(tmpRoot, { recursive: true, force: true });
});

function makeCaseDir(t, prefix) {
    const dir = fs.realpathSync.native(
        fs.mkdtempSync(path.join(tmpRoot, `${prefix}-`))
    );
    t.after(() => {
        fs.rmSync(dir, { recursive: true, force: true });
    });
    return dir;
}

function makeMockPlaywrightContext() {
    const page = new EventEmitter();
    const mainFrame = { url: () => 'https://app.example.test/dashboard', page: () => page };
    page.mainFrame = () => mainFrame;
    page.frames = () => [mainFrame];
    const context = Object.assign(new EventEmitter(), {
        pages: () => [page]
    });
    page.context = () => context;
    return { context, page, mainFrame };
}

function makeMockRequest({
    url,
    method = 'GET',
    headers = {},
    headersArray = null,
    postDataBuffer = null,
    resourceType = 'fetch',
    isNavigationRequest = false,
    redirectedFrom = null,
    frame = null,
    timing = null,
    sizes = null,
    failureText = null
}) {
    const hdrArr = headersArray ?? Object.entries(headers).map(([name, value]) => ({ name, value }));
    return {
        url: () => url,
        method: () => method,
        headers: () => headers,
        headersArray: async () => hdrArr,
        postDataBuffer: () => postDataBuffer,
        postData: () => (postDataBuffer ? postDataBuffer.toString('utf8') : null),
        resourceType: () => resourceType,
        isNavigationRequest: () => isNavigationRequest,
        redirectedFrom: () => redirectedFrom,
        frame: () => frame,
        timing: () => timing,
        sizes: async () => sizes,
        failure: () => (failureText ? { errorText: failureText } : null)
    };
}

function makeMockResponse({
    request,
    url = null,
    status = 200,
    statusText = 'OK',
    headers = {},
    headersArray = null,
    serverAddr = { ipAddress: '93.184.216.34', port: 443 },
    securityDetails = { protocol: 'TLS 1.3' }
}) {
    const hdrArr = headersArray ?? Object.entries(headers).map(([name, value]) => ({ name, value }));
    return {
        request: () => request,
        url: () => url ?? request.url(),
        status: () => status,
        statusText: () => statusText,
        ok: () => status >= 200 && status < 300,
        headers: () => headers,
        headersArray: async () => hdrArr,
        serverAddr: async () => serverAddr,
        securityDetails: async () => securityDetails
    };
}

// ===========================================================================
// SECTION 1: 7-Round Capture Privacy & Profile Ownership Hard Isolation
// (Commits: 714c23a, 00114f6, c2c21de, ec611c5, 8961c58, 081ccc1, e5f53cf)
// ===========================================================================

test('1.1 Cross-process profile & capture lease ownership rejects unauthorized access, forged owner markers, and native-exit-unconfirmed reuse', async (t) => {
    const caseDir = makeCaseDir(t, 'ownership-isolation');
    const profilesDir = path.join(caseDir, 'profiles');
    ensurePrivateDirectory(profilesDir);

    // 1. Validate profileId path traversal & control byte rejections
    for (const badId of [
        '', '.', '..', '../escape', 'a/b', 'a\\b', 'id\x00null', 'id with space', 'id:colon', '~bad'
    ]) {
        assert.throws(() => validateProfileId(badId), /Invalid Camoufox profile ID/);
    }
    assert.equal(validateProfileId('valid_profile-01.test'), 'valid_profile-01.test');

    // 2. Active lease held in parent process blocks cross-process start/delete/recorder/storage access
    const loc = locateProfile('alpha-owner', profilesDir, true);
    const activeLease = acquireProfileLease(loc);
    initializeProfileStorageAt(loc, { id: 'alpha-owner', os: 'linux' });

    const profileStorageHref = new URL('../fingerprint/src/camoufox/profile-storage.js', import.meta.url).href;
    const trafficRecorderHref = new URL('../fingerprint/src/camoufox/traffic-recorder.js', import.meta.url).href;
    const clientHref = new URL('../fingerprint/src/camoufox/client.js', import.meta.url).href;

    const childCheckActiveScript = `
        import assert from 'node:assert/strict';
        const { locateProfile, acquireProfileLease, assertProfileLeaseIdle } = await import(${JSON.stringify(profileStorageHref)});
        const { deleteProfile, stopProfile, ensureProfileStorage } = await import(${JSON.stringify(clientHref)});
        const profilesDir = process.argv[1];
        const loc = locateProfile('alpha-owner', profilesDir);
        assert.throws(() => assertProfileLeaseIdle(loc), { code: 'ERR_CAMOUFOX_PROFILE_BUSY' });
        assert.throws(() => acquireProfileLease(loc), { code: 'ERR_CAMOUFOX_PROFILE_BUSY' });
        assert.throws(() => ensureProfileStorage('alpha-owner', profilesDir), { code: 'ERR_CAMOUFOX_PROFILE_BUSY' });
        assert.equal(await stopProfile('alpha-owner', { profilesDir }), false);
        await assert.rejects(deleteProfile('alpha-owner', { profilesDir }), { code: 'ERR_CAMOUFOX_PROFILE_BUSY' });
    `;
    const activeChild = spawnSync(process.execPath, [
        '--input-type=module', '-e', childCheckActiveScript, profilesDir
    ], { encoding: 'utf8', timeout: 10_000, env: { ...process.env, PING0_GATE: 'off' } });
    assert.equal(activeChild.status, 0, activeChild.stderr);

    // 3. Retain native exit unconfirmed guard: release must throw ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED until confirmed
    retainProfileLeaseForNativeExit(activeLease);
    assert.throws(() => releaseProfileLease(activeLease), {
        code: 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
    });
    confirmProfileLeaseNativeExit(activeLease);
    releaseProfileLease(activeLease);

    // 4. Dead owner with ~native-exit-unconfirmed still blocks takeover (fail-closed against orphaned browser)
    const exitedProc = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
    const deadPid = Number(exitedProc.stdout.trim());
    assert.ok(Number.isInteger(deadPid) && deadPid > 0);

    const leaseDir = path.join(profilesDir, PROFILE_LEASE_DIRECTORY, 'alpha-owner');
    fs.mkdirSync(leaseDir, { recursive: true, mode: 0o700 });
    const deadMarkerName = `${deadPid}-${crypto.randomUUID()}`;
    fs.writeFileSync(path.join(leaseDir, deadMarkerName), describeProcessOwner(), { mode: 0o600 });
    fs.writeFileSync(path.join(leaseDir, '~native-exit-unconfirmed'), '', { mode: 0o600 });

    assert.throws(() => acquireProfileLease(loc), {
        code: 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
    });

    // Removing unconfirmed exit marker allows reclaiming the dead PID lease cleanly
    fs.unlinkSync(path.join(leaseDir, '~native-exit-unconfirmed'));
    const reclaimed = acquireProfileLease(loc);
    assertProfileLease(reclaimed);

    // 5. Forged / unverified host digest in lease marker blocks takeover with ERR_CAMOUFOX_PROFILE_BUSY
    releaseProfileLease(reclaimed);
    fs.mkdirSync(leaseDir, { recursive: true, mode: 0o700 });
    const forgedHostMarker = `${'a'.repeat(64)} ${'b'.repeat(64)}\n`;
    fs.writeFileSync(path.join(leaseDir, `${process.pid}-${crypto.randomUUID()}`), forgedHostMarker, { mode: 0o600 });
    assert.throws(() => acquireProfileLease(loc), (err) => {
        return err.code === 'ERR_CAMOUFOX_PROFILE_BUSY' && /could not be verified/.test(err.message);
    });

    // 6. Malformed lease content (corrupted marker) fails closed with Invalid Camoufox profile lease
    fs.rmSync(leaseDir, { recursive: true, force: true });
    fs.mkdirSync(leaseDir, { mode: 0o700 });
    fs.writeFileSync(path.join(leaseDir, `${process.pid}-${crypto.randomUUID()}`), 'CORRUPTED_OWNER_PAYLOAD\n', { mode: 0o600 });
    assert.throws(() => acquireProfileLease(loc), /Invalid Camoufox profile lease/);
    fs.rmSync(leaseDir, { recursive: true, force: true });

    // 7. Capture directory writer lease blocks cross-process recorder and profile traffic deletion lease
    const recorder = new CamoufoxTrafficRecorder({
        profilesDir,
        profileId: 'alpha-owner',
        recordWireLog: true
    });
    t.after(async () => {
        if (!recorder.stopped) await recorder.stop();
    });

    assert.throws(() => acquireProfileTrafficDeletionLease(loc.profileDir), {
        code: 'ERR_CAMOUFOX_PROFILE_BUSY'
    });

    const childRecorderBlocked = spawnSync(process.execPath, [
        '--input-type=module', '-e',
        `
        import assert from 'node:assert/strict';
        const { CamoufoxTrafficRecorder } = await import(${JSON.stringify(trafficRecorderHref)});
        assert.throws(() => new CamoufoxTrafficRecorder({
            profilesDir: process.argv[1],
            profileId: 'alpha-owner'
        }), { code: 'ERR_CAMOUFOX_PROFILE_BUSY' });
        `,
        profilesDir
    ], { encoding: 'utf8', timeout: 10_000, env: { ...process.env, PING0_GATE: 'off' } });
    assert.equal(childRecorderBlocked.status, 0, childRecorderBlocked.stderr);

    await recorder.stop();
});

test('1.2 ManagedProfile state machine enforces borrowed vs controller ownership, unconfirmed launch/stop/delete fail-closed guards, and rollback cleanup', async () => {
    // 1. Invalid controller profile IDs (path traversal / injection) are rejected immediately
    for (const invalid of ['', '../admin', 'profile/../../root', 'id?token=1', 'a b', -1, NaN]) {
        assert.throws(() => new ManagedProfile(invalid, {}, 'wsEndpoint', null, async () => {}));
    }

    // 2. Borrowed debugger address strips REST controller authority: stop returns false, delete/recycle throw
    const borrowedPages = [];
    let borrowedConnected = true;
    const fakeBorrowedBrowser = {
        isConnected: () => borrowedConnected,
        pages: async () => [],
        newPage: async () => {
            const p = {
                closed: false,
                isClosed() { return this.closed; },
                async close() { this.closed = true; },
                target: () => ({ _targetId: '0123456789abcdef0123456789abcdef' })
            };
            borrowedPages.push(p);
            return p;
        },
        disconnect: async () => { borrowedConnected = false; }
    };

    const injectedControllerThatMustNotBeCalled = {
        startProfile: async () => assert.fail('Borrowed profile must not call controller.startProfile'),
        stopProfile: async () => assert.fail('Borrowed profile must not call controller.stopProfile'),
        deleteProfile: async () => assert.fail('Borrowed profile must not call controller.deleteProfile'),
        recycleProfile: async () => assert.fail('Borrowed profile must not call controller.recycleProfile')
    };

    const borrowed = new ManagedProfile(
        'borrowed_01',
        injectedControllerThatMustNotBeCalled,
        'wsEndpoint',
        'ws://127.0.0.1:9222/devtools/browser/fake',
        async (_startProfile, address) => {
            assert.equal(_startProfile, null);
            assert.equal(address, 'ws://127.0.0.1:9222/devtools/browser/fake');
            borrowed.browser = fakeBorrowedBrowser;
            return borrowed;
        }
    );

    const page = await borrowed.getPage();
    assert.equal(borrowedPages.length, 1);
    assert.equal(page.isClosed(), false);
    await assert.rejects(borrowed.delete(), /Profile deletion requires a bound REST controller/);
    await assert.rejects(borrowed.recycle(), /Profile recycling requires a bound REST controller/);
    assert.equal(await borrowed.stop(), false);
    assert.equal(page.isClosed(), true);

    // 3. Borrowed browser disconnect with open owned pages -> fail-closed stop-unconfirmed with targetIds
    let disconnectMidFlight = false;
    const flakyBorrowedBrowser = {
        isConnected: () => !disconnectMidFlight,
        pages: async () => [],
        newPage: async () => ({
            isClosed: () => false,
            close: async () => {},
            target: () => ({ _targetId: 'fedcba9876543210fedcba9876543210' })
        }),
        disconnect: async () => {}
    };
    const flakyBorrowed = new ManagedProfile(
        'borrowed_flaky',
        null,
        'wsEndpoint',
        'ws://127.0.0.1:9222/devtools/browser/flaky',
        async () => {
            flakyBorrowed.browser = flakyBorrowedBrowser;
            return flakyBorrowed;
        }
    );
    await flakyBorrowed.getPage();
    disconnectMidFlight = true;
    await assert.rejects(flakyBorrowed.stop(), (err) => {
        assert.equal(err.profileId, 'borrowed_flaky');
        assert.equal(err.profileCleanup, 'stop-unconfirmed');
        assert.deepEqual(err.targetIds, ['fedcba9876543210fedcba9876543210']);
        assert.equal(err.unresolvedPageCount, 1);
        return true;
    });
    await assert.rejects(flakyBorrowed.start(), (err) => err.profileCleanup === 'stop-unconfirmed');

    // 4. Controller-bound profile: ECONNRESET during launch marks stop-unconfirmed and blocks restart/delete until stop succeeds
    let stopConfirmed = false;
    let deleteConfirmed = false;
    const controllerClient = {
        async startProfile() {
            return sendControllerRequest('Start profile', async () => {
                throw Object.assign(new Error('Socket hang up'), { code: 'ECONNRESET', request: {} });
            });
        },
        async stopProfile() {
            return stopConfirmed;
        },
        async deleteProfile() {
            return deleteConfirmed;
        }
    };

    const managed = new ManagedProfile(
        'ctrl_profile_99',
        controllerClient,
        'wsEndpoint',
        null,
        async (startFn) => {
            await startFn();
            return managed;
        }
    );

    await assert.rejects(managed.start(), (err) => {
        assert.equal(err.profileId, 'ctrl_profile_99');
        assert.equal(err.profileCleanup, 'stop-unconfirmed');
        assert.ok(err.cause instanceof ControllerRequestError);
        assert.equal(err.cause.outcomeUnconfirmed, true);
        return true;
    });

    // Restart & delete must fail-closed while shutdown is unconfirmed
    await assert.rejects(managed.start(), (err) => err.profileCleanup === 'stop-unconfirmed');
    await assert.rejects(managed.delete(), (err) => err.profileCleanup === 'stop-unconfirmed');

    // Now controller confirms stop, then test delete unconfirmed -> permanent delete-unconfirmed guard
    stopConfirmed = true;
    deleteConfirmed = false;
    await assert.rejects(managed.delete(), (err) => err.profileCleanup === 'delete-unconfirmed');
    await assert.rejects(managed.start(), (err) => err.profileCleanup === 'delete-unconfirmed');
    await assert.rejects(managed.delete(), (err) => err.profileCleanup === 'delete-unconfirmed');

    // 5. rollbackNewManagedProfile preserves original cause and reports accurate cleanup status
    const freshManaged = new ManagedProfile(
        'rollback_01',
        {
            startProfile: async () => ({ ok: true }),
            stopProfile: async () => true,
            deleteProfile: async () => true
        },
        'wsEndpoint',
        null,
        async () => freshManaged
    );
    const rootCause = new Error('Proxy handshake rejected');
    const rolled = await rollbackNewManagedProfile(freshManaged, rootCause, 'delete');
    assert.equal(rolled.profileId, 'rollback_01');
    assert.equal(rolled.profileCleanup, 'deleted');
    assert.equal(rolled.cause, rootCause);
});

test('1.3 Capture I/O path traversal, symlink escape, null-byte, hardlink, and export archive preservation under concurrent target race', (t) => {
    const caseDir = makeCaseDir(t, 'capture-io-chaos');
    const trafficDir = path.join(caseDir, 'profile-a', 'traffic');
    const payloadsDir = path.join(trafficDir, 'payloads');
    const outsideDir = path.join(caseDir, 'outside-secrets');
    ensurePrivateDirectory(trafficDir);
    ensurePrivateDirectory(payloadsDir);
    ensurePrivateDirectory(outsideDir);

    const secretFile = path.join(outsideDir, 'master.key');
    writePrivateFile(secretFile, 'TOP_SECRET_MASTER_KEY_ MATERIAL');
    const legitPayload = path.join(payloadsDir, 'req-1-abcdef012345.json');
    writePrivateFile(legitPayload, '{"ok":true,"count":42}');

    // Symlink inside payloads pointing outside
    fs.symlinkSync(secretFile, path.join(payloadsDir, 'req-2-symlink00000.json'));
    // Symlinked directory inside payloads
    fs.symlinkSync(outsideDir, path.join(payloadsDir, 'escaped-dir'));
    // Symlink in trafficDir pointing outside
    fs.symlinkSync(secretFile, path.join(trafficDir, 'attribution-index.json'));

    // 1. Reject traversal, null byte, backslash, colon, double-slash, symlink file, and symlink directory
    const illegalPayloadRefs = [
        '../outside-secrets/master.key',
        'payloads/../../outside-secrets/master.key',
        'payloads/./req-1-abcdef012345.json',
        'payloads//req-1-abcdef012345.json',
        'payloads\\req-1-abcdef012345.json',
        'payloads/req-1:stream.json',
        'payloads/req-1\x00.json',
        'req-1-abcdef012345.json',
        'payloads/req-2-symlink00000.json',
        'payloads/escaped-dir/master.key'
    ];
    for (const badRef of illegalPayloadRefs) {
        assert.throws(() => readCapturePayload(trafficDir, badRef), (err) => {
            return err.code === 'ERR_CAPTURE_UNSAFE' || err.code === 'ELOOP' || err.code === 'ENOENT' || err instanceof Error;
        }, `Expected rejection for ${JSON.stringify(badRef)}`);
    }

    // 2. Reject symlinked capture artifact & illegal artifact paths
    assert.throws(() => readCaptureFile(trafficDir, 'attribution-index.json'));
    for (const badArtifact of ['../master.key', 'sub/file.json', 'traffic.ndjson\x00', 'bad:name']) {
        assert.throws(() => readCaptureFile(trafficDir, badArtifact), { code: 'ERR_CAPTURE_UNSAFE' });
    }
    fs.unlinkSync(path.join(trafficDir, 'attribution-index.json'));

    // 3. listCapturePayloads rejects non-regular symlink entries inside payloads/
    assert.throws(() => listCapturePayloads(trafficDir), /Expected regular payload file or directory|Capture directory/);
    fs.unlinkSync(path.join(payloadsDir, 'req-2-symlink00000.json'));
    fs.unlinkSync(path.join(payloadsDir, 'escaped-dir'));
    assert.deepEqual(listCapturePayloads(trafficDir), ['payloads/req-1-abcdef012345.json']);

    // 4. Hardlink rejection (nlink > 1 must fail closed with ERR_CAPTURE_UNSAFE)
    const hardlinkAlias = path.join(payloadsDir, 'req-1-hardlink.json');
    fs.linkSync(legitPayload, hardlinkAlias);
    assert.throws(() => readCapturePayload(trafficDir, 'payloads/req-1-abcdef012345.json'), {
        code: 'ERR_CAPTURE_UNSAFE'
    });
    fs.unlinkSync(hardlinkAlias);
    assert.equal(readCapturePayload(trafficDir, 'payloads/req-1-abcdef012345.json').toString('utf8'), '{"ok":true,"count":42}');

    // 5. writeCaptureExport archive preservation:
    //    - Rejects overwriting protected input capture artifacts (traffic.ndjson, payloads, wire log, hardlinked target)
    //    - Rejects stale expectedTargetVersion (concurrent writer changed target before atomic publication)
    //    - Enforces 0o600 permissions on published export
    const ledgerPath = path.join(trafficDir, 'traffic.ndjson');
    writePrivateFile(ledgerPath, '');
    assert.throws(() => writeCaptureExport(ledgerPath, '{"har":1}', {
        protectedPaths: [ledgerPath, payloadsDir]
    }), /overlaps the input capture/);

    const exportPath = path.join(caseDir, 'exports', 'archive.har');
    writeCaptureExport(exportPath, '{"initial":true}\n', { replace: true });
    assert.equal(fs.statSync(exportPath).mode & 0o777, 0o600);

    const versionBeforeRace = captureExportTargetVersion(exportPath);
    assert.ok(typeof versionBeforeRace === 'string' && versionBeforeRace.length > 0);

    // Simulate a concurrent writer updating archive.har before our export publishes
    writePrivateFile(exportPath, '{"concurrentWriter":"won"}\n');
    assert.throws(() => writeCaptureExport(exportPath, '{"staleWriter":"must-not-clobber"}\n', {
        replace: true,
        expectedTargetVersion: versionBeforeRace
    }), { code: 'ERR_CAPTURE_OUTPUT_CHANGED' });
    assert.equal(fs.readFileSync(exportPath, 'utf8'), '{"concurrentWriter":"won"}\n');

    // No leftover .capture-export-*.tmp files in destination directory
    assert.deepEqual(fs.readdirSync(path.dirname(exportPath)), ['archive.har']);

    // replace:false refuses to clobber existing archive
    assert.throws(() => writeCaptureExport(exportPath, '{"noReplace":true}\n', { replace: false }), {
        code: 'EEXIST'
    });
    assert.equal(fs.readFileSync(exportPath, 'utf8'), '{"concurrentWriter":"won"}\n');
});

test('1.4 Private storage 0o600/0o700 enforcement, malformed UTF-8 / vault config rejection, and account-output-lock multi-process deadlock recovery & contention', async (t) => {
    const caseDir = makeCaseDir(t, 'private-lock-chaos');

    // 1. ensurePrivateDirectory & writePrivateFile / appendPrivateFile auto-restrict overly permissive modes
    const looseDir = path.join(caseDir, 'loose-dir');
    fs.mkdirSync(looseDir, { mode: 0o755 });
    fs.chmodSync(looseDir, 0o755);
    ensurePrivateDirectory(looseDir, { requireOwner: true, restrict: true });
    assert.equal(fs.statSync(looseDir).mode & 0o777, 0o700);

    const looseFile = path.join(looseDir, 'secrets.json');
    fs.writeFileSync(looseFile, '{"v":1}', { mode: 0o644 });
    fs.chmodSync(looseFile, 0o644);
    assert.equal(readPrivateFile(looseFile, 'utf8', { requireOwner: true, restrict: true }), '{"v":1}');
    assert.equal(fs.statSync(looseFile).mode & 0o777, 0o600);

    appendPrivateFile(looseFile, '\n', { requireOwner: true, singleWrite: true });
    assert.equal(fs.statSync(looseFile).mode & 0o777, 0o600);

    // Reject symlinks & hardlinks on private storage read/write
    const symlinkTarget = path.join(looseDir, 'symlink.json');
    fs.symlinkSync(looseFile, symlinkTarget);
    assert.throws(() => readPrivateFile(symlinkTarget, 'utf8', { requireOwner: true }));
    assert.throws(() => writePrivateFile(symlinkTarget, 'clobber', { requireOwner: true }));
    fs.unlinkSync(symlinkTarget);

    // 2. decodePrivateUtf8 & loadApplicationEnvironment reject invalid UTF-8 and unauthenticated/tampered AES-256-GCM vaults
    assert.throws(() => decodePrivateUtf8(Buffer.from([0xff, 0xfe, 0x80])), {
        code: 'ERR_ENCODING_INVALID_ENCODED_DATA'
    });

    const badEnvFile = path.join(isolatedStateDir, '.env');
    const vaultEnvFile = path.join(isolatedStateDir, '.env.vault');
    writePrivateFile(badEnvFile, Buffer.from([0x46, 0x4f, 0x4f, 0x3d, 0xc3, 0x28]), { requireOwner: true });

    try {
        assert.throws(() => loadApplicationEnvironment({ env: {}, readOnly: true }), /Invalid UTF-8 in private configuration file \.env/);

        fs.unlinkSync(badEnvFile);
        // Write AES-256-GCM .env.vault and test missing key, wrong key, tampered authTag, and valid decryption
        const rawKey = crypto.randomBytes(32);
        const nonce = crypto.randomBytes(12);
        const cipher = crypto.createCipheriv('aes-256-gcm', rawKey, nonce);
        const encrypted = Buffer.concat([cipher.update('CAMOUFOX_RECORD_BODIES=true\nPROFILE_SERVICE=camoufox\n', 'utf8'), cipher.final()]);
        const tag = cipher.getAuthTag();
        const vaultPayload = Buffer.concat([nonce, encrypted, tag]).toString('base64');
        writePrivateFile(vaultEnvFile, `DOTENV_VAULT_PRODUCTION="${vaultPayload}"\n`, { requireOwner: true });

        // Missing DOTENV_KEY fails closed
        assert.throws(() => loadApplicationEnvironment({ env: {}, readOnly: true }), /DOTENV_KEY is required/);

        // Wrong key fails closed
        const wrongKeyHex = crypto.randomBytes(32).toString('hex');
        assert.throws(() => loadApplicationEnvironment({
            env: { DOTENV_KEY: `dotenv://:key_${wrongKeyHex}@dotenv.org/vault/.env.vault?environment=production` },
            readOnly: true
        }), /Could not parse environment configuration in \.env\.vault/);

        // Tampered authTag fails closed
        const tamperedTag = Buffer.from(tag);
        tamperedTag[0] ^= 0xff;
        const tamperedVaultPayload = Buffer.concat([nonce, encrypted, tamperedTag]).toString('base64');
        writePrivateFile(vaultEnvFile, `DOTENV_VAULT_PRODUCTION="${tamperedVaultPayload}"\n`, { requireOwner: true });
        assert.throws(() => loadApplicationEnvironment({
            env: { DOTENV_KEY: `dotenv://:key_${rawKey.toString('hex')}@dotenv.org/vault/.env.vault?environment=production` },
            readOnly: true
        }), /Could not parse environment configuration in \.env\.vault/);

        // Restore valid vault: valid key succeeds and resolves recording options strictly
        writePrivateFile(vaultEnvFile, `DOTENV_VAULT_PRODUCTION="${vaultPayload}"\n`, { requireOwner: true });
        const loadedEnv = loadApplicationEnvironment({
            env: { DOTENV_KEY: `dotenv://:key_${rawKey.toString('hex')}@dotenv.org/vault/.env.vault?environment=production` },
            readOnly: true
        });
        assert.equal(loadedEnv.CAMOUFOX_RECORD_BODIES, 'true');
        assert.equal(resolveRecordingOptions({}, loadedEnv).recordBodies, true);
        assert.throws(() => resolveRecordingOptions({}, { CAMOUFOX_RECORD_TRAFFIC: 'yes' }), /must be true or false/);
        assert.throws(() => resolveRecordingOptions({}, { CAMOUFOX_TRAFFIC_MAX_BODY_BYTES: '0' }), /positive safe integer/);
    } finally {
        fs.rmSync(badEnvFile, { force: true });
        fs.rmSync(vaultEnvFile, { force: true });
    }

    // 3. account-output-lock chaos:
    //    (a) Dead process owner + leftover .snapshot is automatically reclaimed
    const ledgerFile = path.join(caseDir, 'accounts.json');
    const lockDir = `${ledgerFile}.lock`;
    const deadChild = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' });
    const deadPid = Number(deadChild.stdout.trim());
    const deadOwnerName = `owner-${deadPid}-${crypto.randomUUID()}`;
    fs.mkdirSync(lockDir, { mode: 0o700 });
    fs.writeFileSync(path.join(lockDir, deadOwnerName), describeProcessOwner(), { mode: 0o600 });
    fs.writeFileSync(path.join(lockDir, `${deadOwnerName}.snapshot`), 'stale-snapshot', { mode: 0o600 });

    const recoveredResult = withAccountOutputLock(ledgerFile, (snapshotPath) => {
        assert.ok(snapshotPath.endsWith('.snapshot'));
        writePrivateFile(ledgerFile, JSON.stringify(['recovered-after-dead-lock']));
        return 'ok';
    });
    assert.equal(recoveredResult, 'ok');
    assert.equal(fs.existsSync(lockDir), false);

    //    (b) Poisoned lock directory (unexpected foreign file or symlink snapshot) fails closed without deleting evidence
    fs.mkdirSync(lockDir, { mode: 0o700 });
    fs.writeFileSync(path.join(lockDir, 'rogue-marker'), 'foreign-state', { mode: 0o600 });
    assert.throws(() => withAccountOutputLock(ledgerFile, () => {}), {
        code: 'ACCOUNT_OUTPUT_LOCK_FAILED'
    });
    assert.equal(fs.readFileSync(path.join(lockDir, 'rogue-marker'), 'utf8'), 'foreign-state');
    fs.rmSync(lockDir, { recursive: true, force: true });

    //    (c) AbortSignal cancellation on async waiter while lock is held by a live incumbent
    //    (Note: runLocked is synchronous in `finally`, so test live incumbent via active owner marker!)
    const abortCtrl = new AbortController();
    const activeOwnerName = `owner-${process.pid}-${crypto.randomUUID()}`;
    fs.mkdirSync(lockDir, { mode: 0o700 });
    fs.writeFileSync(path.join(lockDir, activeOwnerName), describeProcessOwner(), { mode: 0o600 });
    const abortTimer = setTimeout(() => abortCtrl.abort(new Error('chaos-abort-lock-wait')), 60);
    try {
        await assert.rejects(
            withAccountOutputLockAsync(ledgerFile, () => 'unreachable', { signal: abortCtrl.signal }),
            /chaos-abort-lock-wait/
        );
    } finally {
        clearTimeout(abortTimer);
        fs.rmSync(lockDir, { recursive: true, force: true });
    }

    //    (d) Multi-process high-contention storm: 6 concurrent child processes x 8 locked read-modify-write increments = 48 exact commits
    writePrivateFile(ledgerFile, JSON.stringify({ seq: 0, entries: [] }));
    const lockModuleHref = new URL('../fingerprint/src/utils/account-output-lock.js', import.meta.url).href;
    const storageModuleHref = new URL('../fingerprint/src/utils/private-storage.js', import.meta.url).href;
    const workerScript = `
        import fs from 'node:fs';
        const { withAccountOutputLockAsync } = await import(${JSON.stringify(lockModuleHref)});
        const { writePrivateFile } = await import(${JSON.stringify(storageModuleHref)});
        const [targetFile, workerId] = process.argv.slice(1);
        for (let i = 0; i < 8; i++) {
            await withAccountOutputLockAsync(targetFile, async () => {
                const state = JSON.parse(fs.readFileSync(targetFile, 'utf8'));
                state.seq += 1;
                state.entries.push(workerId + ':' + i);
                writePrivateFile(targetFile, JSON.stringify(state));
            });
        }
    `;
    await Promise.all(
        Array.from({ length: 6 }, (_, idx) =>
            execFileAsync(process.execPath, [
                '--input-type=module', '-e', workerScript, ledgerFile, `w${idx}`
            ], { timeout: 15_000, env: { ...process.env, PING0_GATE: 'off' } })
        )
    );

    const finalLedger = JSON.parse(fs.readFileSync(ledgerFile, 'utf8'));
    assert.equal(finalLedger.seq, 48);
    assert.equal(finalLedger.entries.length, 48);
    assert.equal(new Set(finalLedger.entries).size, 48);
    assert.equal(fs.existsSync(lockDir), false);
    assert.equal(fs.statSync(ledgerFile).mode & 0o777, 0o600);
});

// ===========================================================================
// SECTION 2: SHA-256 Tamper-Evident Hash Chain, Crash Self-Healing & HAR 1.2 Gate
// (Commits: 44621eb, e069920, e93c19d, c113825)
// ===========================================================================

test('2.1 Multi-session SHA-256 hash-chain continuity, power-loss crash self-healing, orphan pending payload cleanup, and byte/order tamper detection', async (t) => {
    const caseDir = makeCaseDir(t, 'hash-chain-self-heal');
    const trafficDir = path.join(caseDir, 'profile-chain', 'traffic');

    // Session 1: Record step, trigger, POST with JSON body, response, finish
    const rec1 = new CamoufoxTrafficRecorder({
        trafficDir,
        profileId: 'chain-guard-01',
        traceId: 'trace-session-1',
        recordBodies: true,
        recordWireLog: true,
        trustedLocal: true
    });

    const { context, page, mainFrame } = makeMockPlaywrightContext();
    rec1.attachContext(context);
    rec1.setStep('signup_init');
    rec1.recordTriggerAction('page.click', 'button#submit', { attempt: 1 }, page);

    // Clean endpoint for allowed body storage, PLUS separate sensitive query-param endpoint verifying body withholding!
    const req1Body = Buffer.from(JSON.stringify({ ok: true, count: 3, secretToken: 'MUST_NOT_LEAK_IN_PREVIEW' }), 'utf8');
    const req1 = makeMockRequest({
        url: 'https://api.example.test/v1/items?page=1',
        method: 'POST',
        headers: {
            'user-agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0',
            'content-type': 'application/json',
            'authorization': 'Bearer SUPER_SECRET_JWT_123'
        },
        postDataBuffer: req1Body,
        frame: mainFrame,
        timing: { requestStart: 5, responseStart: 25, responseEnd: 40 },
        sizes: { requestHeadersSize: 180, requestBodySize: req1Body.length, responseHeadersSize: 120, responseBodySize: 24 }
    });
    const res1 = makeMockResponse({
        request: req1,
        status: 200,
        headers: { 'content-type': 'application/json' }
    });

    context.emit('request', req1);
    context.emit('response', res1);
    context.emit('requestfinished', req1);
    const summary1 = await rec1.stop();

    assert.equal(summary1.integrity.algorithm, 'sha256-chain');
    assert.equal(summary1.integrity.genesisHash, '0'.repeat(64));
    assert.equal(summary1.integrity.eventCount, 5); // step-transition, trigger-action, egress, ingress, request-finished
    assert.equal(summary1.integrity.payloadCount, 1);

    const verify1 = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
    assert.equal(verify1.valid, true, verify1.errors.join('; '));
    assert.equal(verify1.eventCount, 5);
    assert.equal(verify1.verifiedPayloads, 1);
    assert.equal(verify1.payloadManifestVerified, true);

    // Simulate a power-loss crash during Session 2:
    // 1. A half-written trailing JSON line at the end of traffic.ndjson
    // 2. An abandoned 0-byte `.pending-req-99-deadbeefcafe.json` marker + orphan payload file from an interrupted write
    const ledgerPath = path.join(trafficDir, 'traffic.ndjson');
    const preCrashBytes = fs.readFileSync(ledgerPath);
    fs.appendFileSync(ledgerPath, '{"type":"egress","seq":6,"correlationId":"corr-crashed-half-line","url":"https://api.example.test/half');

    const orphanPayloadRel = 'payloads/req-99-deadbeefcafe.json';
    const orphanPendingRel = 'payloads/.pending-req-99-deadbeefcafe.json';
    writePrivateFile(path.join(trafficDir, orphanPendingRel), '');
    writePrivateFile(path.join(trafficDir, orphanPayloadRel), '{"orphan":"uncommitted"}');

    // Before self-healing resume, standalone verifyTrafficIntegrity MUST detect the corruption & orphan file
    const brokenVerify = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
    assert.equal(brokenVerify.valid, false);
    assert.ok(brokenVerify.errors.some((e) => /Invalid JSON/.test(e)));

    // Session 2: Resume recorder -> must self-heal truncated tail, purge uncommitted pending payload, and chain seamlessly from event 5!
    const rec2 = new CamoufoxTrafficRecorder({
        trafficDir,
        profileId: 'chain-guard-01',
        traceId: 'trace-session-2',
        recordBodies: true,
        recordWireLog: true,
        trustedLocal: true
    });
    assert.equal(rec2.chainedEventCount, 5);
    assert.equal(rec2.chainHeadHash, summary1.integrity.chainHeadHash);
    assert.equal(fs.existsSync(path.join(trafficDir, orphanPayloadRel)), false);
    assert.equal(fs.existsSync(path.join(trafficDir, orphanPendingRel)), false);
    assert.deepEqual(fs.readFileSync(ledgerPath), preCrashBytes);

    rec2.setStep('resumed_checkout');
    const req2Payload = Buffer.from(JSON.stringify({ completed: true, total: 99 }), 'utf8');
    const { context: ctx2, mainFrame: frame2 } = makeMockPlaywrightContext();
    rec2.attachContext(ctx2);
    const req2 = makeMockRequest({
        url: 'https://api.example.test/v1/checkout',
        method: 'POST',
        headers: {
            'user-agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0',
            'content-type': 'application/json'
        },
        postDataBuffer: req2Payload,
        frame: frame2
    });
    ctx2.emit('request', req2);
    ctx2.emit('response', makeMockResponse({ request: req2, status: 201 }));
    ctx2.emit('requestfinished', req2);
    const summary2 = await rec2.stop();

    assert.equal(summary2.integrity.eventCount, 9);
    assert.equal(summary2.integrity.payloadCount, 2);
    assert.equal(summary2.totals.totalRequests, 2);
    assert.equal(summary2.totals.totalResponses, 2);

    const healedVerify = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
    assert.equal(healedVerify.valid, true, healedVerify.errors.join('; '));
    assert.equal(healedVerify.eventCount, 9);
    assert.equal(healedVerify.verifiedPayloads, 2);

    // Verify full chain link continuity across session boundary (events 0..8)
    const lines = fs.readFileSync(ledgerPath, 'utf8').trimEnd().split('\n').map((l) => JSON.parse(l));
    assert.equal(lines.length, 9);
    assert.equal(lines[0].prevEventHash, '0'.repeat(64));
    for (let i = 1; i < lines.length; i++) {
        assert.equal(lines[i].prevEventHash, lines[i - 1].eventHash, `Broken chain link at event index ${i}`);
        assert.ok(lines[i].seq > lines[i - 1].seq, `Non-monotonic seq at index ${i}`);
    }

    // Tamper Chaos Matrix:
    // (A) Single-byte mutation in middle NDJSON record -> eventHash & prevEventHash mismatch
    const goodLedgerBuf = fs.readFileSync(ledgerPath);
    const mutatedLines = lines.map((ev, idx) =>
        idx === 2 ? JSON.stringify({ ...ev, method: 'PUT' }) : JSON.stringify(ev)
    );
    writePrivateFile(ledgerPath, `${mutatedLines.join('\n')}\n`);
    const byteTamper = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
    assert.equal(byteTamper.valid, false);
    assert.ok(byteTamper.errors.some((e) => /eventHash mismatch/.test(e)));
    assert.throws(() => new CamoufoxTrafficRecorder({ trafficDir, profileId: 'chain-guard-01', trustedLocal: true }), /eventHash mismatch/);

    // (B) Out-of-order replay / swapped events -> prevEventHash mismatch
    const reorderedLines = [...lines];
    [reorderedLines[3], reorderedLines[4]] = [reorderedLines[4], reorderedLines[3]];
    writePrivateFile(ledgerPath, `${reorderedLines.map((e) => JSON.stringify(e)).join('\n')}\n`);
    const replayTamper = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
    assert.equal(replayTamper.valid, false);
    assert.ok(replayTamper.errors.some((e) => /prevEventHash mismatch/.test(e)));

    // Restore valid ledger, then test (C) Payload file byte tampering on active session2 payload & cross-session body isolation
    writePrivateFile(ledgerPath, goodLedgerBuf);
    const payloadRelList = Object.keys(summary2.integrity.payloadManifest);
    assert.equal(payloadRelList.length, 2);
    // payloadRelList[0] belongs to trace-session-1 (withheld from session-2 HAR body export by trace/namespace isolation!)
    // payloadRelList[1] belongs to current trace-session-2 -> tampering it must fail both verifyTrafficIntegrity and exportTrafficToHar!
    const activeSessionPayloadRel = payloadRelList[1];
    const activeSessionPayloadAbs = path.join(trafficDir, activeSessionPayloadRel);
    const goodPayloadBuf = fs.readFileSync(activeSessionPayloadAbs);

    // Confirm prior-session payload body is withheld in session-2 HAR export (session boundary privacy)
    const crossSessionHar = exportTrafficToHar(trafficDir, path.join(caseDir, 'cross-session.har'), {}, {
        recordBodies: true,
        trustedLocal: true
    });
    const session1Entry = crossSessionHar.log.entries.find((e) => e.request.url.includes('/v1/items'));
    const session2Entry = crossSessionHar.log.entries.find((e) => e.request.url.includes('/v1/checkout'));
    assert.equal(session1Entry.request.postData.text, '');
    assert.deepEqual(JSON.parse(session2Entry.request.postData.text), { completed: true, total: 99 });

    // Now tamper active session-2 payload file on disk -> both verifyTrafficIntegrity and exportTrafficToHar fail closed!
    writePrivateFile(activeSessionPayloadAbs, Buffer.from('{"completed":false,"total":999}'));
    const payloadTamper = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
    assert.equal(payloadTamper.valid, false);
    assert.ok(payloadTamper.errors.some((e) => /Payload (SHA-256|byte length) mismatch/.test(e)));
    assert.throws(
        () => exportTrafficToHar(trafficDir, path.join(caseDir, 'tampered.har'), {}, { recordBodies: true, trustedLocal: true }),
        { code: 'ERR_CAPTURE_INTEGRITY' }
    );
    writePrivateFile(activeSessionPayloadAbs, goodPayloadBuf);

    // (D) Unindexed orphan payload planted in payloads/
    const plantedOrphan = path.join(trafficDir, 'payloads', 'req-777-001122334455.json');
    writePrivateFile(plantedOrphan, '{"planted":1}');
    const orphanVerify = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
    assert.equal(orphanVerify.valid, false);
    assert.ok(orphanVerify.errors.some((e) => /Orphan unindexed payload file/.test(e)));
    fs.unlinkSync(plantedOrphan);

    // (E) Pre-TLS wire log unfinished suffix blocks resume (ERR_CAPTURE_INCOMPLETE_WIRE)
    const wireLogPath = path.join(trafficDir, 'pre-tls-wire.log');
    const goodWireBuf = fs.readFileSync(wireLogPath);
    fs.appendFileSync(wireLogPath, `${'='.repeat(80)}\n>>> EGRESS [HALF-WRITTEN-WIRE-BLOCK-WITHOUT-CLOSING-SEP\n`);
    assert.throws(
        () => new CamoufoxTrafficRecorder({ trafficDir, profileId: 'chain-guard-01', trustedLocal: true }),
        { code: 'ERR_CAPTURE_INCOMPLETE_WIRE' }
    );
    writePrivateFile(wireLogPath, goodWireBuf);

    // Confirm full integrity restored
    assert.equal(verifyTrafficIntegrity(trafficDir, { trustedLocal: true }).valid, true);
});

test('2.2 Graceful shutdown draining in-flight async captures without losing frames, HAR 1.2 security-block export, and zero secret exfiltration across malformed/oversize bodies & NSS keylogs', async (t) => {
    const caseDir = makeCaseDir(t, 'har-redaction-flush');
    const profileDir = path.join(caseDir, 'Gmail_alice.secret_1732600000000_7');
    const trafficDir = path.join(profileDir, 'traffic');
    const harOutputPath = path.join(caseDir, 'forensic-safe.har');

    const recorder = new CamoufoxTrafficRecorder({
        profileDir,
        trafficDir,
        profileId: 'Gmail_alice.secret_1732600000000_7',
        traceId: 'trace-har-chaos-99',
        proxyServer: 'socks5://proxyuser:UltraSecretProxyPass!@198.51.100.77:1080',
        recordBodies: true,
        maxBodyBytes: 2048,
        sslKeyLog: true,
        neckoMozLog: true,
        recordWireLog: true,
        trustedLocal: true
    });

    // Verify legacy raw profileId with PII is anonymized immediately in attribution
    assert.equal(recorder.attribution.profileId, 'profile-legacy-1732600000000-7');
    assert.equal(isAnonymousProfileId(recorder.attribution.profileId), true);
    assert.equal(recorder.attribution.proxyServer, 'socks5://198.51.100.77:1080');

    // Record valid TLS 1.2 & TLS 1.3 NSS secrets + reject malformed NSS secret injections
    const clientRandom13 = 'a1'.repeat(32);
    const clientRandom12 = 'b2'.repeat(32);
    recorder.recordSslKeyLogSecret('CLIENT_HANDSHAKE_TRAFFIC_SECRET', clientRandom13, 'c3'.repeat(32));
    recorder.recordSslKeyLogSecret('SERVER_HANDSHAKE_TRAFFIC_SECRET', clientRandom13, 'd4'.repeat(32));
    recorder.recordSslKeyLogSecret('CLIENT_RANDOM', clientRandom12, 'e5'.repeat(48));

    assert.throws(() => recorder.recordSslKeyLogSecret('BAD LABEL!', clientRandom13, 'c3'.repeat(32)), /Invalid NSS SSLKEYLOGFILE/);
    assert.throws(() => recorder.recordSslKeyLogSecret('CLIENT_RANDOM', 'short_random', 'c3'.repeat(32)), /Invalid NSS SSLKEYLOGFILE/);
    assert.throws(() => recorder.recordSslKeyLogSecret('CLIENT_RANDOM', clientRandom13, 'abc'), /Invalid NSS SSLKEYLOGFILE/);

    const { context, page, mainFrame } = makeMockPlaywrightContext();
    recorder.attachContext(context);

    // Trigger action with sensitive keystroke vs control key + secret URL
    recorder.recordTriggerAction('page.press', 'input#password', {
        key: 'S',
        authorization: 'Bearer SECRET_IN_TRIGGER_META',
        accountEmail: 'alice.secret@gmail.com'
    }, page);
    recorder.recordTriggerAction('page.press', 'input#password', { key: 'Enter' }, page);

    // 1. Security-block event with embedded secret query tokens in both URL and free-text reason
    recorder.recordSecurityBlock({
        type: 'security-block:local-port-scan-probe',
        method: 'GET',
        url: 'http://127.0.0.1:9222/json/version?access_token=LEAKED_DEVTOOLS_TOKEN_987654&code=OAUTH_CODE_998877',
        initiatorUrl: 'https://evil.example.test/probe?password=MY_SUPER_PASSWORD_123',
        port: 9222,
        scope: 'loopback',
        service: 'chromium-devtools',
        category: 'local-port-scan',
        reason: 'Blocked loopback probe to http://127.0.0.1:9222/json/version?access_token=LEAKED_DEVTOOLS_TOKEN_987654 with token LEAKED_DEVTOOLS_TOKEN_987654'
    });

    // 2. Request to authentication endpoint (/oauth2/token): body MUST be withheld even when recordBodies=true!
    const authReq = makeMockRequest({
        url: 'https://auth.example.test/oauth2/token?client_secret=CLIENT_SECRET_XYZ&code_verifier=PKCE_VERIFIER_999',
        method: 'POST',
        headers: {
            'content-type': 'application/x-www-form-urlencoded',
            'authorization': 'Basic dXNlcjpzdXBlcl9zZWNyZXRfcGFzcw==',
            'cookie': 'SID=GOOGLE_SID_SECRET_VAL; __Host-GAPS=GAPS_SECRET_VAL'
        },
        postDataBuffer: Buffer.from('grant_type=authorization_code&password=PLAIN_PASSWORD_IN_BODY&count=5', 'utf8'),
        frame: mainFrame
    });
    context.emit('request', authReq);
    context.emit('response', makeMockResponse({
        request: authReq,
        status: 200,
        headers: {
            'set-cookie': 'SID=ROTATED_SID_SECRET; Path=/; Secure; HttpOnly',
            'content-type': 'application/json'
        }
    }));
    context.emit('requestfinished', authReq);

    // 3. Request with malformed binary / invalid UTF-8 body claiming application/json + conflicting Content-Type
    const malformedBinReq = makeMockRequest({
        url: 'https://api.example.test/v1/upload',
        method: 'POST',
        headers: {
            'content-type': 'application/json',
            'x-goog-api-key': 'AIzaSySECRET_GOOGLE_API_KEY_000',
            'cf-turnstile-response': 'TURNSTILE_TOKEN_SECRET_111'
        },
        postDataBuffer: Buffer.from([0x7b, 0x22, 0x6f, 0x6b, 0x00, 0xff, 0xfe, 0xfd, 0x7d]),
        frame: mainFrame
    });
    context.emit('request', malformedBinReq);
    context.emit('response', makeMockResponse({ request: malformedBinReq, status: 204 }));
    context.emit('requestfinished', malformedBinReq);

    // 4. Oversize payload (> maxBodyBytes 2048) -> truncated attachment, omitted from HAR projection
    const oversizeObj = {
        ok: true,
        count: 777,
        secretBlob: 'SECRET_PAYLOAD_CHUNK_'.repeat(200)
    };
    const oversizeReq = makeMockRequest({
        url: 'https://api.example.test/v1/bulk',
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        postDataBuffer: Buffer.from(JSON.stringify(oversizeObj), 'utf8'),
        frame: mainFrame
    });
    context.emit('request', oversizeReq);
    context.emit('response', makeMockResponse({ request: oversizeReq, status: 200 }));
    context.emit('requestfinished', oversizeReq);

    // 5. Slow in-flight request + WebSocket frames arriving right before graceful recorder.stop()
    let releaseSlowHeaders;
    const slowHeadersGate = new Promise((resolve) => { releaseSlowHeaders = resolve; });
    const slowAllowedBody = Buffer.from(JSON.stringify({
        ok: true,
        count: 12,
        status: 'completed',
        password: 'BODY_PASSWORD_MUST_BE_PROJECTED_OUT',
        email: 'alice.secret@gmail.com',
        data: { total: 88, accessToken: 'NESTED_SECRET_TOKEN_999' }
    }), 'utf8');

    const slowReq = {
        url: () => 'https://api.example.test/v1/orders?view=summary',
        method: () => 'POST',
        headers: () => ({ 'content-type': 'application/json' }),
        headersArray: async () => {
            await slowHeadersGate;
            return [
                { name: 'Content-Type', value: 'application/json' },
                { name: 'Referer', value: 'https://app.example.test/callback?login_hint=alice.secret%40gmail.com#id_token=FRAGMENT_JWT_SECRET_777' }
            ];
        },
        postDataBuffer: () => slowAllowedBody,
        resourceType: () => 'fetch',
        isNavigationRequest: () => false,
        redirectedFrom: () => null,
        frame: () => mainFrame,
        timing: () => ({ requestStart: 2, responseStart: 10, responseEnd: 18 }),
        sizes: async () => ({
            requestHeadersSize: 150,
            requestBodySize: slowAllowedBody.length,
            responseHeadersSize: 90,
            responseBodySize: 16
        })
    };

    const ws = Object.assign(new EventEmitter(), {
        url: () => 'wss://realtime.example.test/socket?token=WS_SECRET_TOKEN_555'
    });
    page.emit('websocket', ws);
    ws.emit('framesent', { payload: Buffer.from('{"action":"ping","secret":"WS_FRAME_SECRET"}') });
    ws.emit('framereceived', { payload: Buffer.from([0x00, 0x01, 0xff, 0xfe]) });

    // Emit slow HTTP transaction and immediately initiate stop() BEFORE slowHeadersGate resolves!
    context.emit('request', slowReq);
    context.emit('response', makeMockResponse({
        request: slowReq,
        status: 200,
        headers: {
            'content-type': 'application/json',
            'location': 'https://app.example.test/welcome?session_id=REDIRECT_SESSION_SECRET_333'
        }
    }));
    context.emit('requestfinished', slowReq);

    const stopPromise = recorder.stop();
    // Release slow headers asynchronously while stop() is awaiting pendingTasks
    setTimeout(() => releaseSlowHeaders(), 25);
    const finalSummary = await stopPromise;

    // Verify zero dropped frames: all 4 HTTP requests + 1 security-block + 2 WS frames flushed cleanly
    assert.equal(finalSummary.totals.totalRequests, 4);
    assert.equal(finalSummary.totals.totalResponses, 4);
    assert.equal(finalSummary.totals.wsFramesSent, 1);
    assert.equal(finalSummary.totals.wsFramesReceived, 1);

    // Verify NSS keylog integrity in profile's external .native directory (never inside trafficDir!)
    assert.ok(!recorder.sslKeyLogPath.startsWith(trafficDir));
    const sslSummary = parseSslKeyLog(recorder.sslKeyLogPath);
    assert.equal(sslSummary.exists, true);
    assert.equal(sslSummary.entryCount, 3);
    assert.equal(sslSummary.tls13SessionCount, 1);
    assert.equal(sslSummary.tls12SessionCount, 1);
    assert.equal(sslSummary.malformedLineCount, 0);

    const integrityCheck = verifyTrafficIntegrity(trafficDir, {
        nativeDir: recorder.profileNativeDir,
        trustedLocal: true
    });
    assert.equal(integrityCheck.valid, true, integrityCheck.errors.join('; '));

    // Export standalone HAR 1.2 with recordBodies=true and inspect every entry & raw serialized text
    const harResult = exportTrafficToHar(trafficDir, harOutputPath, {}, {
        recordBodies: true,
        trustedLocal: true
    });
    assert.equal(harResult.entryCount, 5); // 1 security-block + 4 HTTP requests
    const harText = fs.readFileSync(harOutputPath, 'utf8');
    const harDoc = JSON.parse(harText);
    assert.equal(harDoc.log.version, '1.2');
    assert.equal(harDoc.log._bodyPolicy.recordBodies, true);

    // Security-block entry verification in HAR 1.2
    const secEntry = harDoc.log.entries.find((e) => e._camoufoxSecurityBlock?.blocked === true);
    assert.ok(secEntry, 'Expected security-block entry in HAR');
    assert.equal(secEntry.response.status, 0);
    assert.equal(secEntry.response.statusText, 'BLOCKED_BY_ZINIAO_SECURITY_GUARD');
    assert.equal(secEntry._camoufoxSecurityBlock.blockType, 'local-port-scan-probe');
    assert.equal(secEntry._camoufoxSecurityBlock.port, 9222);

    // Slow order request body must ONLY project allowlisted diagnostic schema fields (`ok`, `count`, `status`, `data.total`)
    const orderEntry = harDoc.log.entries.find((e) => e.request.url.includes('/v1/orders'));
    assert.ok(orderEntry, 'Expected drained in-flight /v1/orders entry in HAR');
    assert.deepEqual(JSON.parse(orderEntry.request.postData.text), {
        ok: true,
        count: 12,
        status: 'completed',
        data: { total: 88 }
    });

    // Auth endpoint, malformed binary upload, and truncated oversize upload must all have empty HAR postData.text
    const authEntry = harDoc.log.entries.find((e) => e.request.url.includes('/oauth2/token'));
    const binEntry = harDoc.log.entries.find((e) => e.request.url.includes('/v1/upload'));
    const bulkEntry = harDoc.log.entries.find((e) => e.request.url.includes('/v1/bulk'));
    assert.equal(authEntry.request.postData.text, '');
    assert.equal(binEntry.request.postData.text, '');
    assert.equal(bulkEntry.request.postData.text, '');

    // ZERO-PLAINTEXT EXFILTRATION INVARIANT across HAR, attribution-index.json, traffic.ndjson, and pre-tls-wire.log
    const diagnosticTexts = [
        harText,
        fs.readFileSync(path.join(trafficDir, 'attribution-index.json'), 'utf8'),
        fs.readFileSync(path.join(trafficDir, 'traffic.ndjson'), 'utf8'),
        fs.readFileSync(path.join(trafficDir, 'pre-tls-wire.log'), 'utf8')
    ];
    const forbiddenSecrets = [
        'alice.secret',
        'UltraSecretProxyPass',
        'SECRET_IN_TRIGGER_META',
        'LEAKED_DEVTOOLS_TOKEN_987654',
        'OAUTH_CODE_998877',
        'MY_SUPER_PASSWORD_123',
        'CLIENT_SECRET_XYZ',
        'PKCE_VERIFIER_999',
        'dXNlcjpzdXBlcl9zZWNyZXRfcGFzcw==',
        'GOOGLE_SID_SECRET_VAL',
        'GAPS_SECRET_VAL',
        'ROTATED_SID_SECRET',
        'PLAIN_PASSWORD_IN_BODY',
        'AIzaSySECRET_GOOGLE_API_KEY_000',
        'TURNSTILE_TOKEN_SECRET_111',
        'SECRET_PAYLOAD_CHUNK_',
        'BODY_PASSWORD_MUST_BE_PROJECTED_OUT',
        'NESTED_SECRET_TOKEN_999',
        'FRAGMENT_JWT_SECRET_777',
        'WS_SECRET_TOKEN_555',
        'WS_FRAME_SECRET',
        'REDIRECT_SESSION_SECRET_333',
        clientRandom13,
        clientRandom12
    ];
    for (const [docIdx, content] of diagnosticTexts.entries()) {
        for (const secret of forbiddenSecrets) {
            assert.equal(
                content.includes(secret),
                false,
                `Secret "${secret}" leaked into diagnostic artifact #${docIdx}!`
            );
        }
    }

    // Verify press key redaction kept 'Enter' but stripped character key 'S'
    const ndjsonEvents = fs.readFileSync(path.join(trafficDir, 'traffic.ndjson'), 'utf8')
        .trimEnd()
        .split('\n')
        .map((l) => JSON.parse(l));
    const pressEvents = ndjsonEvents.filter((e) => e.type === 'trigger-action');
    assert.equal(pressEvents.length, 2);
    assert.equal(pressEvents[0].metadata.key, undefined);
    assert.equal(pressEvents[1].metadata.key, 'Enter');
});

test('2.3 Redirect upload body drop policy, conflicting Content-Type / non-UTF8 charset blocking, and mixed-profile / shared-correlation transaction rejection', () => {
    // 1. traffic-body.js unit & chaos boundaries
    assert.equal(allowsTrafficBody('https://api.example.test/v1/profile/items'), true);
    assert.equal(allowsTrafficBody('https://api.example.test/v1/auth/login'), false);
    assert.equal(allowsTrafficBody('https://api.example.test/v1/sessions/refresh'), false);
    assert.equal(allowsTrafficBody('https://user:pass@api.example.test/v1/items'), false);
    assert.equal(allowsTrafficBody('https://api.example.test/v1/items?access_token=secret'), false);
    assert.equal(allowsTrafficBody('data:application/json,{"ok":true}'), false);

    // Conflicting Content-Type headers or non-UTF-8 charsets must refuse body sharing
    assert.equal(shareableBodyFormat({
        headers: { 'content-type': 'application/json; charset=utf-8' },
        headersArray: [{ name: 'Content-Type', value: 'application/json' }]
    }), 'json');
    assert.equal(shareableBodyFormat({
        headers: { 'content-type': 'application/json' },
        headersArray: [{ name: 'Content-Type', value: 'text/plain' }]
    }), null);
    assert.equal(shareableBodyFormat({
        headers: { 'content-type': 'application/json; charset=iso-8859-1' }
    }), null);
    assert.equal(shareableBodyFormat({
        type: 'ws-egress',
        headers: { 'content-type': 'application/json' }
    }), null);

    // Malformed percent-encoding in x-www-form-urlencoded must return null instead of partial decode
    assert.equal(projectTrafficBody('ok=true&count=5&secret=%E0%A4%A', 'form', 1024), null);
    assert.equal(projectTrafficBody('ok=true&count=15&status=READY&password=hidden', 'form', 1024), 'ok=true&count=15&status=ready');

    // Multi-byte UTF-8 boundary sampling bounds UTF-16 slice & byte prefix without overrunning maxBytes
    const utf8Emoji = '🔥'.repeat(50); // 200 UTF-8 bytes (100 UTF-16 code units)
    const sampled = sampleTrafficBody(utf8Emoji, 10);
    assert.equal(sampled.buffer.byteLength, 10);
    assert.equal(sampled.byteLength, null);
    // Exact full-fit UTF-8 string preserves exact byteLength
    const exactSample = sampleTrafficBody('🔥ok', 10);
    assert.equal(exactSample.buffer.byteLength, 6);
    assert.equal(exactSample.byteLength, 6);

    // 2. Redirect body chain check:
    //    - POST /login (sensitive) -> 307 POST /items (preserves upload from sensitive URL) => BLOCKED
    //    - POST /login (sensitive) -> 303 GET /items (drops upload on switch to GET) => ALLOWED
    //    - Cycle in redirectedFromCorrelationId (A -> B -> A) => BLOCKED (no infinite loop!)
    const redirectEvents = [
        { type: 'egress', correlationId: 'c-auth', method: 'POST', url: 'https://example.test/login', attribution: { traceId: 't1', profileId: 'p1' } },
        { type: 'egress', correlationId: 'c-307', redirectedFromCorrelationId: 'c-auth', method: 'POST', url: 'https://example.test/items', attribution: { traceId: 't1', profileId: 'p1' } },
        { type: 'egress', correlationId: 'c-303', redirectedFromCorrelationId: 'c-auth', method: 'GET', url: 'https://example.test/items', attribution: { traceId: 't1', profileId: 'p1' } },
        { type: 'egress', correlationId: 'c-loop-a', redirectedFromCorrelationId: 'c-loop-b', method: 'POST', url: 'https://example.test/a', attribution: { traceId: 't1', profileId: 'p1' } },
        { type: 'egress', correlationId: 'c-loop-b', redirectedFromCorrelationId: 'c-loop-a', method: 'POST', url: 'https://example.test/b', attribution: { traceId: 't1', profileId: 'p1' } }
    ];
    const redirectCheck = createCaptureRedirectBodyCheck(redirectEvents);
    assert.equal(redirectCheck.allowsBody(redirectEvents[1]), false);
    assert.equal(redirectCheck.allowsBody(redirectEvents[2]), true);
    assert.equal(redirectCheck.allowsBody(redirectEvents[3]), false);

    // 3. Transaction identity collision & mixed profile detection
    const txIndex = createCaptureTransactionIndex([
        { type: 'egress', correlationId: 'shared-corr', attribution: { traceId: 't1', profileId: 'profile-one', accountId: 10 } },
        { type: 'ingress', correlationId: 'shared-corr', attribution: { traceId: 't1', profileId: 'profile-two', accountId: 20 } },
        { type: 'egress', correlationId: 'dup-phase', attribution: { traceId: 't1', profileId: 'profile-one' } },
        { type: 'egress', correlationId: 'dup-phase', attribution: { traceId: 't1', profileId: 'profile-one' } }
    ]);
    const sharedGroup = txIndex.byCorrelation.get('shared-corr');
    assert.equal(sharedGroup.length, 2);
    assert.equal(sharedGroup[0].hasProfileConflict, true);
    assert.equal(sharedGroup[0].hasSharedCorrelation, true);

    const dupGroup = txIndex.byCorrelation.get('dup-phase');
    assert.equal(dupGroup.length, 2);
    assert.equal(dupGroup[0].hasConflictingPhases, true);
});

// ===========================================================================
// SECTION 3: Cookie/Token Causal Lineage & C++ Necko MOZ_LOG / Pre-TLS Wire Parser
// (Commits: 82e5d0f, 6bc1d75)
// ===========================================================================

test('3.1 CookieLineage causal attribution under cross-domain redirects, Secure/Domain/Path/Partitioned boundaries, token rotation/deletion, clock skew, out-of-order replay, and orphan requests', () => {
    // 1. Set-Cookie & Cookie header parser accuracy + anti-bot token detection + secret path redaction
    const setCookie = parseSetCookieHeader(
        '__cf_bm=CF_BM_RAW_TOKEN_999; Domain=.example.test; Path=/users/alice.secret@gmail.com/profile; Max-Age=1800; Secure; HttpOnly; SameSite=Lax; Partitioned',
        1_700_000_000_000
    );
    assert.equal(setCookie.name, '__cf_bm');
    assert.equal(setCookie.maskedValue, '[REDACTED]');
    assert.equal(setCookie.valueSha256, crypto.createHash('sha256').update('CF_BM_RAW_TOKEN_999', 'utf8').digest('hex'));
    assert.equal(setCookie.isAntiBotToken, true);
    assert.equal(setCookie.secure, true);
    assert.equal(setCookie.httpOnly, true);
    assert.equal(setCookie.partitioned, true);
    assert.equal(setCookie.isDeleted, false);
    assert.equal(setCookie.path, '/users/[REDACTED]/profile');

    const deletedCookie = parseSetCookieHeader('SID=; Domain=accounts.example.test; Path=/; Max-Age=0; Secure');
    assert.equal(deletedCookie.isDeleted, true);
    assert.equal(deletedCookie.isAntiBotToken, true);

    const parsedReqCookies = parseCookieHeader('SID=v1; ct0=twitter_csrf_val; malformed_segment_without_eq; =empty_name; custom_pref=dark');
    assert.deepEqual(parsedReqCookies.map((c) => [c.name, c.isAntiBotToken, c.maskedValue]), [
        ['SID', true, '[REDACTED]'],
        ['ct0', true, '[REDACTED]'],
        ['custom_pref', false, '[REDACTED]']
    ]);

    // 2. Causal lineage chaos across:
    //    - Cross-domain redirect: auth.alpha.test sets cookie with forged Domain=beta.test -> invalid domain (`scopeStatus: 'unknown'`),
    //      subsequent send to beta.test MUST NOT falsely attribute to alpha.test (`unmatched`)!
    //    - Legitimate subdomain inheritance: login.gamma.test sets `SID=tok1; Domain=.gamma.test; Secure` ->
    //      HTTPS egress to app.gamma.test matches (`matchesLatestSetCookie: true`), while HTTP (non-secure) egress to app.gamma.test does NOT match!
    //    - Cookie rotation (`tok1` -> `tok2`) + deletion (`Max-Age=0`) breaks causal chain for stale sends!
    //    - Partitioned CHIPS cookie isolation across different top-level partition keys
    //    - Pure orphan egress cookie never seen in any `Set-Cookie` -> attributed as `unmatched` without throwing
    const lineage = new CookieLineage();
    const baseEpoch = 1_750_000_000_000;
    const attr = { traceId: 'trace-cookie-1', profileId: 'prof-cookie-1', actionStep: 'step_login' };

    // (a) Cross-domain forged Set-Cookie during redirect from auth.alpha.test -> app.beta.test
    lineage.observe({
        type: 'ingress',
        correlationId: 'corr-alpha-302',
        observationSequence: 1,
        epochMs: baseEpoch + 100,
        timestamp: new Date(baseEpoch + 100).toISOString(),
        url: 'https://auth.alpha.test/sso/redirect',
        status: 302,
        headers: {
            'set-cookie': 'cross_token=FORGED_VAL; Domain=beta.test; Path=/; Secure',
            'location': 'https://app.beta.test/landing'
        },
        attribution: attr
    });
    lineage.observe({
        type: 'egress',
        correlationId: 'corr-beta-landing',
        redirectedFromCorrelationId: 'corr-alpha-302',
        observationSequence: 2,
        epochMs: baseEpoch + 200,
        timestamp: new Date(baseEpoch + 200).toISOString(),
        url: 'https://app.beta.test/landing',
        headers: {
            cookie: 'cross_token=FORGED_VAL; orphan_cookie=NEVER_SET_ANYWHERE'
        },
        attribution: attr
    });

    // (b) Legitimate Set-Cookie on login.gamma.test -> sent over HTTPS (matched) vs insecure HTTP (unmatched) -> rotated -> deleted
    lineage.observe({
        type: 'ingress',
        correlationId: 'corr-gamma-set-v1',
        observationSequence: 3,
        epochMs: baseEpoch + 300,
        timestamp: new Date(baseEpoch + 300).toISOString(),
        url: 'https://login.gamma.test/auth',
        status: 200,
        headers: {
            'set-cookie': 'SID=GAMMA_SECRET_V1; Domain=.gamma.test; Path=/app; Max-Age=3600; Secure; HttpOnly'
        },
        triggerAction: { actionId: 'act-login-btn' },
        attribution: attr
    });

    // Matching HTTPS send even when wall-clock skewed slightly backwards (-50ms), because observationSequence (4 > 3) & Max-Age vs expiresAt check:
    // Note: when expiresAt is finite and clock moved back, CookieLineage treats clock-skewed send with Max-Age conservatively as uncertain (`unknown`);
    // let's test normal monotonic clock for v1 match first, and clock-backwards without finite expiry separately!
    lineage.observe({
        type: 'egress',
        correlationId: 'corr-gamma-https-ok',
        observationSequence: 4,
        epochMs: baseEpoch + 400,
        timestamp: new Date(baseEpoch + 400).toISOString(),
        url: 'https://api.gamma.test/app/orders',
        headers: { cookie: 'SID=GAMMA_SECRET_V1' },
        attribution: attr
    });

    // Non-secure HTTP send of Secure cookie -> must NOT match the Secure Set-Cookie!
    lineage.observe({
        type: 'egress',
        correlationId: 'corr-gamma-http-downgrade',
        observationSequence: 5,
        epochMs: baseEpoch + 450,
        timestamp: new Date(baseEpoch + 450).toISOString(),
        url: 'http://api.gamma.test/app/orders',
        headers: { cookie: 'SID=GAMMA_SECRET_V1' },
        attribution: attr
    });

    // Rotate SID to V2, then delete SID
    lineage.observe({
        type: 'ingress',
        correlationId: 'corr-gamma-set-v2',
        observationSequence: 6,
        epochMs: baseEpoch + 500,
        timestamp: new Date(baseEpoch + 500).toISOString(),
        url: 'https://login.gamma.test/refresh',
        status: 200,
        headers: {
            'set-cookie': 'SID=GAMMA_SECRET_V2; Domain=.gamma.test; Path=/app; Max-Age=3600; Secure; HttpOnly'
        },
        attribution: attr
    });
    lineage.observe({
        type: 'ingress',
        correlationId: 'corr-gamma-delete',
        observationSequence: 7,
        epochMs: baseEpoch + 600,
        timestamp: new Date(baseEpoch + 600).toISOString(),
        url: 'https://login.gamma.test/logout',
        status: 200,
        headers: {
            'set-cookie': 'SID=; Domain=.gamma.test; Path=/app; Max-Age=0; Secure; HttpOnly'
        },
        attribution: attr
    });

    // Post-deletion stale send of V2 -> causal chain broken (`unmatched`)
    lineage.observe({
        type: 'egress',
        correlationId: 'corr-gamma-post-logout-stale',
        observationSequence: 8,
        epochMs: baseEpoch + 700,
        timestamp: new Date(baseEpoch + 700).toISOString(),
        url: 'https://api.gamma.test/app/orders',
        headers: { cookie: 'SID=GAMMA_SECRET_V2' },
        attribution: attr
    });

    // (c) Partitioned CHIPS cookie isolation across partitionKey
    lineage.observe({
        type: 'ingress',
        correlationId: 'corr-chips-set',
        observationSequence: 9,
        epochMs: baseEpoch + 800,
        timestamp: new Date(baseEpoch + 800).toISOString(),
        url: 'https://embed.widget.test/init',
        cookiePartitionKey: 'https://site-a.example',
        status: 200,
        headers: {
            'set-cookie': '__Host-chips=CHIPS_VAL_1; Path=/; Secure; Partitioned'
        },
        attribution: attr
    });
    // Sent under different top-level site-b.example -> must NOT match site-a's partitioned cookie!
    lineage.observe({
        type: 'egress',
        correlationId: 'corr-chips-wrong-partition',
        observationSequence: 10,
        epochMs: baseEpoch + 900,
        timestamp: new Date(baseEpoch + 900).toISOString(),
        url: 'https://embed.widget.test/ping',
        cookiePartitionKey: 'https://site-b.example',
        headers: { cookie: '__Host-chips=CHIPS_VAL_1' },
        attribution: attr
    });

    const snap = lineage.snapshot();

    // Verify orphan cookie attribution
    assert.equal(snap.orphan_cookie.scopeStatus, 'unmatched');
    assert.equal(snap.orphan_cookie.firstSetByCorrelationId, null);
    assert.deepEqual(snap.orphan_cookie.sentInCorrelationIds, ['corr-beta-landing']);
    assert.equal(snap.orphan_cookie.matchesLatestSetCookie, null);

    // Verify cross-domain forged cookie did NOT match beta.test egress
    assert.equal(snap.cross_token.instances.length, 2);
    const betaUnmatched = snap.cross_token.instances.find((i) => i.domain === 'app.beta.test');
    assert.equal(betaUnmatched.scopeStatus, 'unmatched');
    assert.equal(betaUnmatched.matchesLatestSetCookie, null);

    // Verify SID lineage: 1 set-cookie scope (3 mutations: v1 -> v2 -> deleted, matched only corr-gamma-https-ok) + 1 unmatched bucket (http downgrade & post-logout stale)
    assert.equal(snap.SID.isAntiBotToken, true);
    const sidSetScope = snap.SID.instances.find((i) => i.scopeStatus === 'set-cookie');
    const sidUnmatchedScope = snap.SID.instances.find((i) => i.scopeStatus === 'unmatched');
    assert.ok(sidSetScope);
    assert.ok(sidUnmatchedScope);
    assert.equal(sidSetScope.firstSetByCorrelationId, 'corr-gamma-set-v1');
    assert.equal(sidSetScope.firstSetByTrigger, 'act-login-btn');
    assert.equal(sidSetScope.lastSetByCorrelationId, 'corr-gamma-delete');
    assert.equal(sidSetScope.mutationsCount, 3);
    assert.deepEqual(sidSetScope.sentInCorrelationIds, ['corr-gamma-https-ok']);
    assert.deepEqual(sidUnmatchedScope.sentInCorrelationIds, ['corr-gamma-http-downgrade', 'corr-gamma-post-logout-stale']);

    // Verify CHIPS partition mismatch stayed isolated
    assert.equal(snap['__Host-chips'].instances.length, 2);
    const chipsUnmatched = snap['__Host-chips'].instances.find((i) => i.scopeStatus === 'unmatched');
    assert.deepEqual(chipsUnmatched.sentInCorrelationIds, ['corr-chips-wrong-partition']);

    // 3. Out-of-order observation triggers `needsReplay = true`, and `observeAll` restores deterministic causal order
    lineage.observe({
        type: 'egress',
        correlationId: 'corr-out-of-order',
        observationSequence: 2, // < last sequence 10!
        epochMs: baseEpoch + 150,
        url: 'https://api.gamma.test/app/late',
        headers: { cookie: 'SID=GAMMA_SECRET_V1' },
        attribution: attr
    });
    assert.equal(lineage.needsReplay, true);

    const replayed = new CookieLineage();
    replayed.observeAll([
        {
            type: 'egress',
            correlationId: 'corr-send-seq2',
            observationSequence: 2,
            epochMs: baseEpoch + 200,
            timestamp: new Date(baseEpoch + 200).toISOString(),
            url: 'https://shop.delta.test/cart',
            headers: { cookie: 'cf_clearance=CLEARANCE_99' },
            attribution: attr
        },
        {
            type: 'ingress',
            correlationId: 'corr-set-seq1',
            observationSequence: 1,
            epochMs: baseEpoch + 100,
            timestamp: new Date(baseEpoch + 100).toISOString(),
            url: 'https://shop.delta.test/challenge',
            status: 200,
            headers: { 'set-cookie': 'cf_clearance=CLEARANCE_99; Path=/; Secure' },
            attribution: attr
        }
    ]);
    const replayedSnap = replayed.snapshot();
    assert.equal(replayed.needsReplay, false);
    assert.equal(replayedSnap.cf_clearance.scopeStatus, 'set-cookie');
    assert.equal(replayedSnap.cf_clearance.firstSetByCorrelationId, 'corr-set-seq1');
    assert.deepEqual(replayedSnap.cf_clearance.sentInCorrelationIds, ['corr-send-seq2']);
    assert.equal(replayedSnap.cf_clearance.matchesLatestSetCookie, true);
});

test('3.2 C++ Necko MOZ_LOG parser, child process log aggregation, query-traffic-attribution scope isolation, and malformed/garbled stream resilience', async (t) => {
    const caseDir = makeCaseDir(t, 'necko-mozlog-chaos');
    const profilesDir = path.join(caseDir, 'profiles');
    ensurePrivateDirectory(profilesDir);

    // 1. Standalone C++ Necko MOZ_LOG file with:
    //    - Multi-thread interleaved `http request [` and `http response [` blocks (`Socket Thread` vs `Main Thread`)
    //    - Interleaved `nsHostResolver` DNS lines, `nsSocketTransport` `PR_Connect`, and `Http2Session` `[HEADERS frame]` / `[SETTINGS frame]`
    //    - HTTP/2 pseudo-headers (`:method`, `:path`, `:authority`) + `OriginalHeaders` stop marker
    //    - Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`), secret URL query params, and email PII in paths
    //    - Malformed binary garbage lines, invalid header tokens, C++ `nsHttpChannel::Init` method noise, and a truncated unclosed block at EOF!
    const mozLogDir = path.join(caseDir, 'mozlog-standalone');
    ensurePrivateDirectory(mozLogDir);
    const mozLogPath = path.join(mozLogDir, 'necko-pre-tls.moz_log');

    const garbledPrefix = Buffer.from([0xff, 0xfe, 0x00, 0x1b, 0x5b, 0x33, 0x31, 0x6d]).toString('latin1');
    const mozLogContent = [
        `${garbledPrefix} CORRUPTED_BINARY_PREAMBLE_LINE`,
        '2026-11-26 02:27:00.100000 UTC - [Parent 4100: DNS Resolver #1]: D/nsHostResolver Resolving host [accounts.google.com] type 0.',
        '2026-11-26 02:27:00.105000 UTC - [Parent 4100: Socket Thread]: D/nsSocketTransport SocketTransport::PR_Connect [host=accounts.google.com:443]',
        '2026-11-26 02:27:00.110000 UTC - [Parent 4100: Main Thread]: V/nsHttp nsHttpChannel::SetupTransaction [this=0x7f9a001]',
        '2026-11-26 02:27:00.112000 UTC - [Parent 4100: Main Thread]: E/nsHttp http request [',
        '2026-11-26 02:27:00.112001 UTC - [Parent 4100: Main Thread]: E/nsHttp   POST /v3/signin/alice.secret@gmail.com?access_token=NECKO_QUERY_SECRET_111&hl=en HTTP/2.0',
        '2026-11-26 02:27:00.112002 UTC - [Parent 4100: Main Thread]: E/nsHttp   :authority: accounts.google.com',
        '2026-11-26 02:27:00.112003 UTC - [Parent 4100: Main Thread]: E/nsHttp   :path: /v3/signin/alice.secret@gmail.com?access_token=NECKO_QUERY_SECRET_111',
        '2026-11-26 02:27:00.112004 UTC - [Parent 4100: Socket Thread]: I/Http2Session Http2Session::RecvSettings [SETTINGS frame] stream=0',
        // Interleaved response block on Socket Thread while Main Thread request block is still open!
        '2026-11-26 02:27:00.113000 UTC - [Parent 4100: Socket Thread]: E/nsHttp http response [',
        '2026-11-26 02:27:00.113001 UTC - [Parent 4100: Socket Thread]: E/nsHttp   HTTP/2.0 302 Found',
        '2026-11-26 02:27:00.113002 UTC - [Parent 4100: Socket Thread]: E/nsHttp   Set-Cookie: __Secure-1PSID=NECKO_COOKIE_SECRET_222; Path=/; Secure; HttpOnly',
        '2026-11-26 02:27:00.113003 UTC - [Parent 4100: Socket Thread]: E/nsHttp   Location: https://mail.google.com/mail?code=NECKO_REDIRECT_CODE_333',
        '2026-11-26 02:27:00.113004 UTC - [Parent 4100: Socket Thread]: E/nsHttp ]',
        // Resume Main Thread request block
        '2026-11-26 02:27:00.114001 UTC - [Parent 4100: Main Thread]: E/nsHttp   Authorization: Bearer NECKO_BEARER_SECRET_444',
        '2026-11-26 02:27:00.114002 UTC - [Parent 4100: Main Thread]: E/nsHttp   Cookie: SID=NECKO_REQ_COOKIE_555',
        '2026-11-26 02:27:00.114003 UTC - [Parent 4100: Main Thread]: E/nsHttp   INVALID HEADER NAME WITH SPACES: should_be_ignored',
        '2026-11-26 02:27:00.114004 UTC - [Parent 4100: Main Thread]: E/nsHttp   OriginalHeaders',
        '2026-11-26 02:27:00.114005 UTC - [Parent 4100: Main Thread]: E/nsHttp   X-After-OriginalHeaders: must_stop_before_this',
        '2026-11-26 02:27:00.114006 UTC - [Parent 4100: Main Thread]: E/nsHttp ]',
        '2026-11-26 02:27:00.120000 UTC - [Parent 4100: Socket Thread]: V/nsHttp [HEADERS frame] stream=0x3 fin=1',
        // Truncated unclosed request block at EOF (browser killed mid-log) -> must still finalize safely without crash!
        '2026-11-26 02:27:00.130000 UTC - [Parent 4100: Worker Thread]: E/nsHttp http request [',
        '2026-11-26 02:27:00.130001 UTC - [Parent 4100: Worker Thread]: E/nsHttp   GET /api/ping?token=TRUNCATED_EOF_SECRET_666 HTTP/1.1',
        '2026-11-26 02:27:00.130002 UTC - [Parent 4100: Worker Thread]: E/nsHttp   Host: api.google.com'
    ].join('\n');

    writePrivateFile(mozLogPath, mozLogContent);
    const parsedMoz = parseNeckoMozLog(mozLogPath);

    assert.equal(parsedMoz.exists, true);
    assert.equal(parsedMoz.requestBlockCount, 2); // Main Thread + finalized EOF truncated Worker Thread
    assert.equal(parsedMoz.responseBlockCount, 1); // Interleaved Socket Thread
    assert.equal(parsedMoz.dnsLookupCount, 1);
    assert.equal(parsedMoz.socketEventCount, 1);
    assert.equal(parsedMoz.http2FrameCount, 2);

    const mainReq = parsedMoz.parsedRequests.find((r) => r.host === 'accounts.google.com');
    assert.ok(mainReq);
    assert.equal(mainReq.headers['x-after-originalheaders'], undefined);
    assert.equal(mainReq.headers['invalid header name with spaces'], undefined);
    assert.equal(mainReq.headers.authorization, 'Bearer [REDACTED]');
    assert.equal(mainReq.headers.cookie, '[REDACTED]');

    const serializedMoz = JSON.stringify(parsedMoz);
    for (const secret of [
        'alice.secret',
        'NECKO_QUERY_SECRET_111',
        'NECKO_COOKIE_SECRET_222',
        'NECKO_REDIRECT_CODE_333',
        'NECKO_BEARER_SECRET_444',
        'NECKO_REQ_COOKIE_555',
        'TRUNCATED_EOF_SECRET_666'
    ]) {
        assert.equal(serializedMoz.includes(secret), false, `Necko MOZ_LOG leaked secret: ${secret}`);
    }

    // 2. Profile-integrated Necko parent + `.child-1.moz_log` aggregation & native generation rotation + queryProfileTraffic scope enforcement
    const locA = locateProfile('prof-alpha', profilesDir, true);
    const leaseA = acquireProfileLease(locA);
    initializeProfileStorageAt(locA, { id: 'prof-alpha', os: 'linux' });
    releaseProfileLease(leaseA);

    const locB = locateProfile('prof-beta', profilesDir, true);
    const leaseB = acquireProfileLease(locB);
    initializeProfileStorageAt(locB, { id: 'prof-beta', os: 'linux' });
    releaseProfileLease(leaseB);

    const recA = new CamoufoxTrafficRecorder({
        profilesDir,
        profileId: 'prof-alpha',
        neckoMozLog: true,
        sslKeyLog: true,
        recordWireLog: true,
        trustedLocal: true
    });
    recA.recordNeckoMozLogBlock([
        '[Parent 100: Main Thread]: E/nsHttp http request [',
        '[Parent 100: Main Thread]: E/nsHttp   GET /parent-hop?secret=PARENT_HOP_SECRET HTTP/1.1',
        '[Parent 100: Main Thread]: E/nsHttp   Host: parent.example.test',
        '[Parent 100: Main Thread]: E/nsHttp ]'
    ].join('\n'));
    // Simulate Firefox writing a content-process child MOZ_LOG alongside parent log
    const childMozPath = `${recA.neckoMozLogPath}.child-1.moz_log`;
    writePrivateFile(childMozPath, [
        '[Child 101: Socket Thread]: D/nsHostResolver DNS lookup child.example.test',
        '[Child 101: Main Thread]: E/nsHttp http request [',
        '[Child 101: Main Thread]: E/nsHttp   GET /child-hop?token=CHILD_HOP_SECRET HTTP/1.1',
        '[Child 101: Main Thread]: E/nsHttp   Host: child.example.test',
        '[Child 101: Main Thread]: E/nsHttp ]'
    ].join('\n'), { requireOwner: true, checkAcl: true });

    const { context: ctxA, mainFrame: frameA } = makeMockPlaywrightContext();
    recA.attachContext(ctxA);
    const reqA = makeMockRequest({
        url: 'https://parent.example.test/api/data',
        method: 'GET',
        headers: {
            'user-agent': 'Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0',
            // Inject Chromium client hint on Gecko wire to trigger wire-header-anomaly detection!
            'sec-ch-ua': '"Chromium";v="130"'
        },
        frame: frameA
    });
    ctxA.emit('request', reqA);
    ctxA.emit('response', makeMockResponse({ request: reqA, status: 200 }));
    ctxA.emit('requestfinished', reqA);
    const summaryA = await recA.stop();

    // Parent + child-1 Necko logs aggregated and sealed in integrity.nativeArtifacts
    assert.equal(summaryA.neckoMozLog.requestBlockCount, 2);
    assert.equal(summaryA.neckoMozLog.dnsLookupCount, 1);
    assert.equal(summaryA.integrity.nativeArtifacts.neckoMozLog.closed, true);
    assert.equal(summaryA.integrity.nativeArtifacts.neckoMozLog.children.length, 1);
    assert.ok(summaryA.anomaliesAndRiskSignals.some((a) => a.type === 'wire-header-anomaly:chromium-client-hints-on-gecko'));

    // Next session on prof-alpha must rotate native log paths to `.generation-<uuid>` so historical sealed evidence is never clobbered!
    const nextNativePaths = selectProfileNativeLogPaths(recA.trafficDir, recA.profileNativeDir, {
        sslKeyLogPath: path.join(recA.profileNativeDir, 'sslkeylog.txt'),
        neckoMozLogPath: path.join(recA.profileNativeDir, 'necko-pre-tls.moz_log')
    });
    assert.match(path.basename(nextNativePaths.sslKeyLogPath), /^sslkeylog\.txt\.generation-[0-9a-f-]{36}$/);
    assert.match(path.basename(nextNativePaths.neckoMozLogPath), /^necko-pre-tls\.moz_log\.generation-[0-9a-f-]{36}$/);

    // Verify prof-alpha integrity with nativeDir
    const profVerify = verifyTrafficIntegrity(recA.trafficDir, {
        nativeDir: recA.profileNativeDir,
        trustedLocal: true
    });
    assert.equal(profVerify.valid, true, profVerify.errors.join('; '));

    // Query scope & cross-profile boundary checks via queryProfileTraffic:
    // - Traversal profileId rejected
    assert.throws(() => queryProfileTraffic({ profilesDir, profileId: '../prof-alpha' }), /Invalid Camoufox profile ID/);
    // - Spoofed profile.json inside prof-beta claiming id="prof-alpha" rejected by queryProfileTraffic
    writePrivateFile(path.join(locB.profileDir, 'profile.json'), JSON.stringify({ id: 'prof-alpha' }), { requireOwner: true });
    assert.throws(
        () => queryProfileTraffic({ profilesDir, profileId: 'prof-beta', verifyIntegrity: true }),
        /does not match ID: prof-beta/
    );

    // - Valid query on prof-alpha returns verified integrity & redacted report without leaking parent/child Necko secrets
    const integrityReportA = queryProfileTraffic({
        profilesDir,
        profileId: 'prof-alpha',
        verifyIntegrity: true
    });
    assert.equal(integrityReportA.mode, 'verify-integrity');
    assert.equal(integrityReportA.valid, true, (integrityReportA.errors || []).join('; '));
    const fullReportA = queryProfileTraffic({
        profilesDir,
        profileId: 'prof-alpha'
    });
    const reportJson = JSON.stringify({ integrityReportA, fullReportA });
    assert.equal(reportJson.includes('PARENT_HOP_SECRET'), false);
    assert.equal(reportJson.includes('CHILD_HOP_SECRET'), false);

    // 3. Legacy in-tree `.private/sslkeylog.txt` migration via archiveLegacyNativeLogs preserves old archive under `.native/legacy-*`
    const legacyProfileDir = path.join(caseDir, 'legacy-in-tree-profile');
    const legacyTrafficDir = path.join(legacyProfileDir, 'traffic');
    const legacyPayloadsDir = path.join(legacyTrafficDir, 'payloads');
    const legacyNativeDir = path.join(legacyProfileDir, '.native');
    const legacyDotPrivate = path.join(legacyTrafficDir, '.private');
    ensurePrivateDirectory(legacyPayloadsDir);
    ensurePrivateDirectory(legacyDotPrivate);
    writePrivateFile(path.join(legacyDotPrivate, 'sslkeylog.txt'), '# legacy keylog\n');
    writePrivateFile(path.join(legacyTrafficDir, 'traffic.ndjson'), '{"legacy":true}\n');

    assert.throws(() => assertExternalNativePath(legacyTrafficDir, legacyDotPrivate), /outside the traffic directory/);
    archiveLegacyNativeLogs({
        trafficDir: legacyTrafficDir,
        payloadsDir: legacyPayloadsDir,
        nativeDir: legacyNativeDir
    });
    // Fresh trafficDir must have no `.private` or old ndjson, while `.native/legacy-*/traffic` preserved the archive intact!
    assert.equal(fs.existsSync(path.join(legacyTrafficDir, '.private')), false);
    assert.equal(fs.existsSync(path.join(legacyTrafficDir, 'traffic.ndjson')), false);
    const archivedDirs = fs.readdirSync(legacyNativeDir).filter((n) => n.startsWith('legacy-'));
    assert.equal(archivedDirs.length, 1);
    assert.equal(
        fs.readFileSync(path.join(legacyNativeDir, archivedDirs[0], 'traffic', 'traffic.ndjson'), 'utf8'),
        '{"legacy":true}\n'
    );
});
