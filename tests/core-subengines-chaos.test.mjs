// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic-seeded Core Camoufox Sub-Engines Chaos Test Suite.
// Covers:
//   Suite 1: traffic-redaction, traffic-body, capture-export-policy, capture-io, traffic-recorder
//   Suite 2: profile-storage, cookie-lineage
//   Suite 3: network-policy, ziniao-security
//   Suite 4: gpu-performance-scaler, host-gpu-cache
// 100% isolated under temporary directories with full cleanup in finally & test.after().

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Isolation BEFORE importing Camoufox sub-engines
// ---------------------------------------------------------------------------
const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-core-subengines-chaos-'))
);
fs.chmodSync(tmpRoot, 0o700);

const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
for (const dir of [isolatedStateDir, isolatedStorageDir, isolatedProfilesDir]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
}

const savedEnv = {
    NODE_ENV: process.env.NODE_ENV,
    GMAIL_CREATOR_STATE_DIR: process.env.GMAIL_CREATOR_STATE_DIR,
    CAMOUFOX_STORAGE_DIR: process.env.CAMOUFOX_STORAGE_DIR,
    CAMOUFOX_PROFILES_DIR: process.env.CAMOUFOX_PROFILES_DIR,
    CAMOUFOX_MANAGED_EGRESS_ORIGIN: process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN,
    CAMOUFOX_PORT_SCAN_MODE: process.env.CAMOUFOX_PORT_SCAN_MODE
};

process.env.NODE_ENV = 'test';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const {
    SENSITIVE_HEADER_REGEX,
    SENSITIVE_URL_PARAM_REGEX,
    redactProfileId,
    isAnonymousProfileId,
    redactProxyUrl,
    createDiagnosticKeyProjector,
    redactUrlSecrets,
    createCorrelationIdProjection,
    redactSensitiveHeaders,
    redactDiagnosticMetadata,
    recordedControlKey,
    redactPressKeys,
    redactTriggerAction,
    redactDiagnosticText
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
    readCaptureExportIndex,
    captureBodyPolicy,
    captureEventTraceId,
    captureEventProfileId,
    validRecordedProfileId,
    sameRecordedProfile,
    observedProfileIdentity,
    createCaptureProfileContinuityCheck,
    capturePolicyAllowsBody,
    createCaptureRedirectBodyCheck
} = await import('../fingerprint/src/camoufox/capture-export-policy.js');

const {
    resolveFilesystemPath,
    readCapturePayload,
    hashCapturePayload,
    measureCapturePayload,
    removeCapturePayload,
    readCaptureFile,
    hashCaptureFile,
    removeVerifiedCaptureFile,
    listCaptureDirectory,
    listCapturePayloads,
    truncateCaptureFile,
    captureExportTargetVersion,
    writeCaptureExport
} = await import('../fingerprint/src/camoufox/capture-io.js');

const {
    CamoufoxTrafficRecorder,
    createTrafficRecorder,
    verifyTrafficIntegrity,
    exportTrafficToHar,
    readCaptureExportBody,
    extractPlatformSignatures,
    detectRiskSignals,
    getCaptureWireLogFileName,
    inferPayloadExtension,
    normalizePersistedTrafficAnomaly,
    classifyTrafficLifecycleAnomaly
} = await import('../fingerprint/src/camoufox/traffic-recorder.js');

const {
    validateProfileId,
    resolveProfilesRoot,
    locateProfile,
    inspectProfileDirectory,
    readProfileMetadata,
    inspectProfileForDeletion,
    stampProfileIdentity,
    assertProfileIdentity,
    assertProfileLeaseIdle,
    acquireProfileLease,
    assertProfileLease,
    retainProfileLeaseForNativeExit,
    confirmProfileLeaseNativeExit,
    releaseProfileLease,
    acquireTrafficDirectoryLease,
    acquireProfileDeletionStaging,
    stageProfileDeletion,
    removeStagedProfileDeletions,
    initializeProfileStorageAt,
    ensureProfileStorageAt,
    writeProfileMetadata,
    writeStorageState,
    readStorageState,
    assertExternalNativePath
} = await import('../fingerprint/src/camoufox/profile-storage.js');

const {
    ANTI_BOT_COOKIE_REGEX,
    PRIMARY_COOKIE_JAR,
    parseSetCookieHeader,
    parseCookieHeader,
    deriveCookieObservations,
    CookieLineage
} = await import('../fingerprint/src/camoufox/cookie-lineage.js');

const {
    resolveNetworkPolicyMode,
    resolveConfiguredNetworkPolicyMode,
    assertManagedProxyLaunchEnvironment,
    bindManagedProxy,
    assertManagedProxyBinding,
    assertManagedProxyReuse
} = await import('../fingerprint/src/camoufox/network-policy.js');

const {
    SENSITIVE_LOCAL_PORT_CATALOG,
    isLocalOrPrivateTarget,
    classifyScannedPortRisk,
    evaluatePortScanRequest,
    evaluateInternalSchemeAccess,
    computeHexHammingDistance,
    computeHashSimilarity,
    shouldSkipCanvasNoiseForHost,
    isSoftwareRasterizerRenderer,
    CanvasWebglConsistencyLedger,
    validateOsAndBrowserVersionMatch,
    resolveGeoCoordinatesWithDeterministicJitter,
    sanitizeRtcConfigurationIceServers,
    buildZiniaoWebRtcSecurityInitScript,
    assertPrivateNetworkIsolationAvailable,
    attachZiniaoSecurityGuardsToContext
} = await import('../fingerprint/src/camoufox/ziniao-security.js');

const {
    GPU_PERFORMANCE_SPEC_CATALOG,
    lookupGpuPerformanceSpec,
    computeGpuPerformanceScalingWeights,
    scaleGpuExecutionDurationMs,
    validateGpuPerformanceScalingCoherence
} = await import('../fingerprint/src/camoufox/gpu-performance-scaler.js');

const {
    installPersistentHostGpuCache
} = await import('../fingerprint/src/camoufox/host-gpu-cache.js');

// ---------------------------------------------------------------------------
// 1. Deterministic Seeded PRNG (CHAOS_SEED, default 20261210) & Helpers
// ---------------------------------------------------------------------------
const CHAOS_SEED = (() => {
    const raw = process.env.CHAOS_SEED;
    if (raw === undefined || raw === '') return 20261210;
    const parsed = Number.parseInt(String(raw), 10);
    return Number.isFinite(parsed) ? (parsed >>> 0) : 20261210;
})();

function createRng(seed) {
    let a = (seed >>> 0) || 1;
    return () => {
        a = (a + 0x6D2B79F5) >>> 0;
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

function randHex(rng, length) {
    const hex = '0123456789abcdef';
    let out = '';
    for (let i = 0; i < length; i += 1) {
        out += hex[Math.floor(rng() * 16)];
    }
    return out;
}

function randToken(rng, prefix, len = 18) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let body = '';
    for (let i = 0; i < len; i += 1) {
        body += alphabet[Math.floor(rng() * alphabet.length)];
    }
    return `${prefix}_${body}`;
}

function makeSubDir(...segments) {
    const dir = path.join(tmpRoot, ...segments);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
    return dir;
}

function sha256Hex(bufOrStr) {
    return crypto.createHash('sha256').update(bufOrStr).digest('hex');
}

function mixCase(rng, str) {
    let out = '';
    for (const ch of str) {
        out += rng() < 0.5 ? ch.toUpperCase() : ch.toLowerCase();
    }
    return out;
}

function restoreEnvKey(key, value) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
}

const unhandledRejections = [];
const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
};
process.on('unhandledRejection', onUnhandledRejection);

test.after(() => {
    process.off('unhandledRejection', onUnhandledRejection);
    for (const [k, v] of Object.entries(savedEnv)) {
        restoreEnvKey(k, v);
    }
    fs.rmSync(tmpRoot, { recursive: true, force: true });
    assert.equal(
        unhandledRejections.length,
        0,
        `Unexpected unhandled rejections during core sub-engines chaos: ${unhandledRejections.map(String).join('; ')}`
    );
});

// ===========================================================================
// SUITE 1: Traffic Redaction, Body Parsing, Recorder & Export Policy Chaos
// ===========================================================================
test(`Suite 1A: traffic-redaction & traffic-body fuzzing (96+ adversarial payloads, seed=${CHAOS_SEED})`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x10a1a001);

    const sensitiveHeaderNames = [
        'Authorization', 'Proxy-Authorization', 'X-Authorization',
        'Cookie', 'Set-Cookie', 'Cookie2', 'Set-Cookie2',
        'X-Api-Key', 'X-Goog-Api-Key', 'X-CSRF-Token', 'X-Session-Id',
        'X-Amz-Security-Token', 'X-Vault-Token', 'CF-Access-Client-Secret',
        'X-Signature', 'X-Auth-Token', 'Access-Token', 'Client-Secret'
    ];
    const sensitiveParamNames = [
        'password', 'passwd', 'pwd', 'secret', 'token', 'access_token',
        'refresh_token', 'api_key', 'private_key', 'session_id',
        'client_secret', 'code_verifier', 'x-amz-signature', 'auth_token'
    ];
    const bodyOnlySecretKeys = ['password', 'secret', 'token', 'api_key', 'otp', 'ssn', 'credit_card', 'cvv'];
    const authEndpoints = [
        '/auth/login', '/oauth2/token', '/api/signin', '/v2/password/reset',
        '/account/verify', '/security/otp', '/mfa/challenge', '/users/register',
        '/sessions/create', '/login'
    ];

    // 1. Fuzz 96 adversarial payloads through traffic-redaction & traffic-body
    for (let i = 0; i < 96; i += 1) {
        const bearerSecret = randToken(rng, `BEARER${i}`, 22);
        const cookieSecret = randToken(rng, `COOK${i}`, 20);
        const paramSecret = randToken(rng, `PSEC${i}`, 20);
        const otpSecret = `${randInt(rng, 100000, 999999)}${randInt(rng, 100, 999)}`;
        const ssnSecret = `${randInt(rng, 100, 899)}-${randInt(rng, 10, 99)}-${randInt(rng, 1000, 9999)}`;
        const emailSecret = `victim.${i}.${randHex(rng, 6)}@corp-secret.example`;
        const proxyPass = randToken(rng, `PXPASS${i}`, 14);
        const allSecrets = [bearerSecret, cookieSecret, paramSecret, emailSecret, proxyPass];

        // 1a. Mixed-case header redaction
        const hName1 = mixCase(rng, pick(rng, sensitiveHeaderNames));
        const hName2 = mixCase(rng, 'Authorization');
        const hName3 = mixCase(rng, rng() < 0.5 ? 'Cookie' : 'Set-Cookie');
        const paramKey = mixCase(rng, pick(rng, sensitiveParamNames));
        const refererUrl = `https://user:${paramSecret}@api.example.test/v1/items?${paramKey}=${encodeURIComponent(paramSecret)}&email=${encodeURIComponent(emailSecret)}#access_token=${bearerSecret}`;
        const rawHeaders = {
            [hName1]: paramSecret,
            [hName2]: `Bearer ${bearerSecret}`,
            [hName3]: `session=${cookieSecret}; Secure; HttpOnly`,
            [mixCase(rng, 'Referer')]: refererUrl,
            [mixCase(rng, 'Link')]: `<https://cdn.example.test/r?token=${paramSecret}>; rel="next"`,
            [mixCase(rng, 'Refresh')]: `5; url=https://example.test/next?password=${paramSecret}`,
            [mixCase(rng, 'Content-Disposition')]: `attachment; filename="report_${emailSecret}.csv"`,
            'X-Safe-Trace': `trace-${i}`
        };
        const rawHeadersArray = Object.entries(rawHeaders).map(([name, value]) => ({ name, value }));
        const redactedHeadersResult = redactSensitiveHeaders({
            headers: rawHeaders,
            headersArray: rawHeadersArray
        });
        const serializedHeaders = JSON.stringify(redactedHeadersResult);
        for (const secret of [bearerSecret, cookieSecret, paramSecret, emailSecret]) {
            assert.equal(
                serializedHeaders.includes(secret),
                false,
                `Iteration ${i}: header redaction leaked raw secret`
            );
        }
        assert.match(
            redactedHeadersResult.headers[hName2],
            /^Bearer \[REDACTED\]$/i,
            'Authorization header must preserve Bearer scheme while redacting token'
        );

        // 1b. Adversarial URL redaction (including nested encoded URLs & private schemes)
        const nestedUrl = `https://login:${proxyPass}@sub.example.test/u/${encodeURIComponent(emailSecret)}?${paramKey}=${paramSecret}&next=${encodeURIComponent(`https://dest.example.test/cb?token=${bearerSecret}`)}&mail=${encodeURIComponent(emailSecret)}`;
        const redactedUrl = redactUrlSecrets(nestedUrl);
        for (const secret of [bearerSecret, paramSecret, emailSecret, proxyPass]) {
            assert.equal(
                redactedUrl.includes(secret),
                false,
                `Iteration ${i}: redactUrlSecrets leaked secret in ${redactedUrl}`
            );
        }
        assert.equal(allowsTrafficBody(nestedUrl), false, 'URL with credentials/secrets must disallow body capture');

        // Private schemes must be redacted & disallowed
        const privateScheme = pick(rng, [
            `data:text/plain;base64,${bearerSecret}`,
            `javascript:fetch("https://x.test?token=${bearerSecret}")`,
            `file:///Users/${emailSecret}/id_rsa`,
            `mailto:${emailSecret}?subject=${paramSecret}`,
            `blob:javascript:alert('${bearerSecret}')`
        ]);
        const redactedPrivate = redactUrlSecrets(privateScheme);
        assert.equal(redactedPrivate.includes(bearerSecret), false);
        assert.equal(redactedPrivate.includes(paramSecret), false);
        assert.equal(redactedPrivate.includes(emailSecret), false);
        assert.equal(allowsTrafficBody(privateScheme), false);

        // Auth endpoints must never allow body capture
        const authUrl = `https://app.example.test${pick(rng, authEndpoints)}?step=${i}`;
        assert.equal(allowsTrafficBody(authUrl), false, `Auth URL ${authUrl} must disallow traffic body`);

        // 1c. Proxy URL redaction
        const proxyStr = `http://proxyuser:${proxyPass}@203.0.113.${randInt(rng, 1, 254)}:${randInt(rng, 1024, 65000)}`;
        const redactedProxy = redactProxyUrl(proxyStr);
        assert.ok(redactedProxy && redactedProxy.startsWith('http://203.0.113.'));
        assert.equal(redactedProxy.includes(proxyPass), false);
        assert.equal(redactedProxy.includes('proxyuser'), false);

        // 1d. Diagnostic text redaction (headers, inline auth, file paths, emails, legacy profile IDs)
        const legacyProfile = `Gmail_secretuser${i}_1700000000123_${i}`;
        const diagText = [
            `Authorization: Bearer ${bearerSecret}`,
            `Cookie: sid=${cookieSecret}`,
            `inline (Proxy-Authorization: Basic ${paramSecret})`,
            `open /private/home/user_${i}/secrets.json failed for ${emailSecret}`,
            `profile=${legacyProfile} url=https://a:${proxyPass}@example.test/x?api_key=${paramSecret}`
        ].join('\n');
        const cleanedDiag = redactDiagnosticText(diagText);
        for (const secret of allSecrets) {
            assert.equal(cleanedDiag.includes(secret), false, `Iteration ${i}: redactDiagnosticText leaked secret`);
        }
        assert.equal(cleanedDiag.includes(`secretuser${i}`), false, 'Legacy profile ID username must be anonymized');
        assert.equal(isAnonymousProfileId(redactProfileId(legacyProfile)), true);

        // 1e. Deeply nested JSON + circular reference + prototype-pollution keys through redactDiagnosticMetadata
        const depth = randInt(rng, 6, 22);
        let deepObj = {
            password: paramSecret,
            api_key: bearerSecret,
            access_token: cookieSecret,
            accountEmail: emailSecret,
            proxyUrl: proxyStr,
            headers: rawHeaders,
            headersArray: rawHeadersArray,
            url: nestedUrl,
            safeCount: i
        };
        for (let d = 0; d < depth; d += 1) {
            deepObj = { [`level_${d}`]: deepObj, tag: `d${d}` };
        }
        const protoPayload = JSON.parse(
            `{"__proto__":{"polluted_${i}":"yes","secret":"${paramSecret}"},"constructor":{"prototype":{"pollutedCtor_${i}":"yes"}},"password":"${paramSecret}"}`
        );
        deepObj.protoAttack = protoPayload;
        deepObj.selfCycle = deepObj; // intentional cycle

        const sanitizedMeta = redactDiagnosticMetadata(deepObj);
        const serializedMeta = JSON.stringify(sanitizedMeta);
        for (const secret of allSecrets) {
            assert.equal(serializedMeta.includes(secret), false, `Iteration ${i}: metadata leaked secret`);
        }
        assert.equal(Object.prototype[`polluted_${i}`], undefined, 'Prototype pollution detected via __proto__');
        assert.equal(Object.prototype[`pollutedCtor_${i}`], undefined, 'Prototype pollution detected via constructor');
        assert.equal(({})[`polluted_${i}`], undefined);

        // 1f. traffic-body: JSON, URL-encoded form, multipart, binary/invalid UTF-8, deep JSON (>8), otp/ssn
        const bodySecrets = [bearerSecret, cookieSecret, paramSecret, otpSecret, ssnSecret, emailSecret];
        let deepJsonBody = {
            ok: true,
            count: i,
            status: 'completed',
            password: paramSecret,
            secret: bearerSecret,
            token: cookieSecret,
            api_key: paramSecret,
            otp: otpSecret,
            ssn: ssnSecret,
            email: emailSecret
        };
        // Wrap in container nesting (some <= 7, some > 8 to test depth cutoff)
        const jsonNest = i % 2 === 0 ? randInt(rng, 1, 4) : randInt(rng, 9, 14);
        for (let d = 0; d < jsonNest; d += 1) {
            deepJsonBody = { data: deepJsonBody, [pick(rng, bodyOnlySecretKeys)]: paramSecret };
        }
        const jsonStr = JSON.stringify({
            ...deepJsonBody,
            ok: true,
            total: i + 1,
            status: 'OK',
            otp: otpSecret,
            ssn: ssnSecret,
            password: paramSecret
        });
        const projectedJson = projectTrafficBody(jsonStr, 'json', 64 * 1024);
        assert.ok(typeof projectedJson === 'string');
        for (const secret of bodySecrets) {
            assert.equal(projectedJson.includes(secret), false, `Iteration ${i}: projectTrafficBody(json) leaked secret`);
        }
        const parsedProjected = JSON.parse(projectedJson);
        assert.equal(parsedProjected.ok, true);
        assert.equal(parsedProjected.total, i + 1);
        assert.equal(parsedProjected.status, 'ok');

        // Prototype pollution payload through projectTrafficBody(json)
        const protoJsonBody = `{"__proto__":{"pollutedBody_${i}":true},"constructor":{"prototype":{"p":1}},"ok":true,"password":"${paramSecret}","otp":"${otpSecret}","ssn":"${ssnSecret}"}`;
        const projectedProto = projectTrafficBody(protoJsonBody, 'json', 4096);
        assert.equal(projectedProto, '{"ok":true}');
        assert.equal(Object.prototype[`pollutedBody_${i}`], undefined);

        // URL-encoded form body
        const formBody = new URLSearchParams({
            ok: 'true',
            page: String(i),
            status: 'pending',
            password: paramSecret,
            secret: bearerSecret,
            token: cookieSecret,
            api_key: paramSecret,
            otp: otpSecret,
            ssn: ssnSecret
        }).toString();
        const projectedForm = projectTrafficBody(formBody, 'form', 4096);
        assert.ok(typeof projectedForm === 'string');
        for (const secret of bodySecrets) {
            assert.equal(projectedForm.includes(secret), false, `Iteration ${i}: projectTrafficBody(form) leaked secret`);
        }
        assert.ok(projectedForm.includes('ok=true'));
        assert.ok(projectedForm.includes(`page=${i}`));

        // Multipart body must NOT be recognized as shareableBodyFormat
        assert.equal(
            shareableBodyFormat(
                { headers: { 'Content-Type': `multipart/form-data; boundary=----Chaos${i}` } },
                null
            ),
            null
        );
        // Conflicting Content-Type declarations must fail closed
        assert.equal(
            shareableBodyFormat(
                {
                    mimeType: 'application/json',
                    headers: { 'content-type': 'application/x-www-form-urlencoded' }
                },
                'application/json'
            ),
            null
        );
        // Non-UTF8 charset must fail closed
        assert.equal(
            shareableBodyFormat({ headers: { 'Content-Type': 'application/json; charset=iso-8859-1' } }),
            null
        );

        // Raw binary / invalid UTF-8 buffers must return null from projectTrafficBody and be bounded by sampleTrafficBody
        const invalidUtf8 = Buffer.from([
            0x7b, 0x22, 0x6f, 0x6b, 0x22, 0x3a, 0xff, 0xfe, 0x80, 0xc0, 0xaf, 0x00,
            ...Buffer.from(paramSecret, 'utf8')
        ]);
        assert.equal(projectTrafficBody(invalidUtf8, 'json', 4096), null);
        assert.equal(projectTrafficBody(invalidUtf8, 'form', 4096), null);
        const sampledBin = sampleTrafficBody(invalidUtf8, 12);
        assert.ok(sampledBin && sampledBin.buffer.byteLength <= 12);
        assert.equal(sampledBin.byteLength, invalidUtf8.byteLength);

        // Press keys & trigger action redaction (must strip typed secret characters!)
        const trigger = redactTriggerAction({
            actionType: 'keyboard.press',
            key: i % 5 === 0 ? 'Enter' : paramSecret[0],
            target: `input[name="password"] value=${paramSecret}`,
            metadata: { key: 'a', password: paramSecret, email: emailSecret }
        });
        assert.equal(JSON.stringify(trigger).includes(paramSecret), false);
        assert.equal(JSON.stringify(trigger).includes(emailSecret), false);
        assert.equal(recordedControlKey('Enter'), 'Enter');
        assert.equal(recordedControlKey('x'), undefined);
        assert.equal(redactPressKeys({ type: 'press', key: 's' }).key, undefined);
    }

    // 2. Huge bodies (> 2 MB) — bounded sizes & zero crashes
    const hugeSecret = randToken(rng, 'HUGESECRET', 24);
    const hugeBuf = Buffer.alloc(2 * 1024 * 1024 + 65536, 0x41);
    hugeBuf.write(hugeSecret, 1024);
    const sampledHugeBuf = sampleTrafficBody(hugeBuf, 4096);
    assert.equal(sampledHugeBuf.buffer.byteLength, 4096);
    assert.equal(sampledHugeBuf.byteLength, hugeBuf.byteLength);
    assert.equal(projectTrafficBody(hugeBuf, 'json', 64 * 1024), null);

    // Huge UTF-8 string with multibyte emoji/CJK characters near boundary
    const hugeStr = '🚀中文'.repeat(300_000) + hugeSecret; // > 2.4 MB UTF-8
    assert.ok(Buffer.byteLength(hugeStr, 'utf8') > 2 * 1024 * 1024);
    const sampledHugeStr = sampleTrafficBody(hugeStr, 1024);
    assert.ok(sampledHugeStr.buffer.byteLength <= 1024);
    assert.equal(sampledHugeStr.byteLength, null, 'Oversized string must avoid scanning full length');
    assert.equal(redactUrlSecrets(`https://example.test/?q=${'a'.repeat(70_000)}`), '[REDACTED]');

    // 3. Helper predicates & key projectors
    assert.equal(redirectDropsUpload('GET', 'POST'), true);
    assert.equal(redirectDropsUpload('HEAD', 'PUT'), true);
    assert.equal(redirectDropsUpload('POST', 'POST'), false);
    assert.equal(isBodylessHttpResponse('HEAD', 200), true);
    assert.equal(isBodylessHttpResponse('GET', 204), true);
    assert.equal(isBodylessHttpResponse('GET', 304), true);
    assert.equal(isBodylessHttpResponse('GET', 101), true);
    assert.equal(isBodylessHttpResponse('GET', 200), false);
    assert.equal(SENSITIVE_HEADER_REGEX.test('authorization'), true);
    assert.equal(SENSITIVE_URL_PARAM_REGEX.test('api_key'), true);

    const projectCorr = createCorrelationIdProjection(['corr-safe', 'user@secret.test']);
    assert.equal(projectCorr('corr-safe'), 'corr-safe');
    const maskedCorr = projectCorr('user@secret.test');
    assert.notEqual(maskedCorr, 'user@secret.test');
    assert.equal(maskedCorr.includes('secret.test'), false);
    assert.equal(projectCorr('user@secret.test'), maskedCorr);

    const keyProjector = createDiagnosticKeyProjector(['[REDACTED] 1', 'user@a.test'], (k) =>
        k.includes('@') ? null : k
    );
    assert.equal(keyProjector('user@a.test'), '[REDACTED] 2');
});

test(`Suite 1B: capture-export-policy corrupt indexes, policy matrix & redirect-chain chaos (seed=${CHAOS_SEED})`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x10b2b002);

    // 1. Corrupt / missing / wrong-shape attribution-index.json must fail closed
    const badIndexCases = [
        { name: 'missing', content: null },
        { name: 'empty', content: Buffer.alloc(0) },
        { name: 'truncated', content: Buffer.from('{"session":{"recordBodies":true,"traceId":"t1"') },
        { name: 'array', content: Buffer.from('[1,2,3]') },
        { name: 'primitive', content: Buffer.from('"hello"') },
        { name: 'null-json', content: Buffer.from('null') },
        { name: 'invalid-utf8', content: Buffer.from([0x7b, 0xff, 0xfe, 0x7d]) }
    ];
    for (const c of badIndexCases) {
        const dir = makeSubDir('export-policy', c.name);
        if (c.content !== null) {
            fs.writeFileSync(path.join(dir, 'attribution-index.json'), c.content, { mode: 0o600 });
        }
        const res = readCaptureExportIndex(dir, { trustedLocal: true, recordBodies: true });
        assert.equal(res.bodyPolicy.recordBodies, false, `Case ${c.name} must fail closed on recordBodies`);
        assert.ok(typeof res.bodyPolicy.reason === 'string' && res.bodyPolicy.reason.length > 0);
    }

    // 2. Policy matrix fuzzing
    const validUuid = '12345678-1234-4123-8123-123456789abc';
    const validNs = `trace001-${validUuid}`;
    assert.equal(
        captureBodyPolicy({ recordBodies: true, traceId: 'trace001', recordingNamespace: validNs }).recordBodies,
        true
    );
    assert.equal(
        captureBodyPolicy({ recordBodies: true, traceId: 'trace001', recordingNamespace: validNs }, { recordBodies: false }).reason,
        'export-disabled'
    );
    assert.equal(captureBodyPolicy({ recordBodies: false, traceId: 'trace001' }).reason, 'capture-disabled');
    assert.equal(captureBodyPolicy({}).reason, 'missing-session-policy');
    assert.equal(captureBodyPolicy({ recordBodies: true, traceId: '   ' }).reason, 'invalid-session-policy');
    assert.equal(
        captureBodyPolicy({ recordBodies: true, traceId: 'trace001', recordingNamespace: '../bad-ns' }).reason,
        'invalid-session-policy'
    );

    const validPolicy = captureBodyPolicy({
        recordBodies: true,
        traceId: 'trace001',
        recordingNamespace: validNs
    });
    assert.equal(
        capturePolicyAllowsBody(validPolicy, {
            traceId: 'trace001',
            correlationId: `corr-${validNs}-42`
        }),
        true
    );
    assert.equal(
        capturePolicyAllowsBody(validPolicy, {
            traceId: 'trace-other',
            correlationId: `corr-${validNs}-42`
        }),
        false
    );
    assert.equal(
        capturePolicyAllowsBody(validPolicy, {
            traceId: 'trace001',
            correlationId: 'corr-wrong-ns-42'
        }),
        false
    );

    // 3. Profile identity & continuity checks
    const legacyRaw = 'Gmail_testuser_1700000000123';
    const legacyRedacted = redactProfileId(legacyRaw);
    assert.equal(sameRecordedProfile(legacyRaw, legacyRedacted), true);
    assert.equal(observedProfileIdentity([legacyRedacted, legacyRaw]).profileId, legacyRaw);
    assert.equal(observedProfileIdentity(['prof-a', 'prof-b']).profileIdentity, 'mixed');
    assert.equal(validRecordedProfileId('../escape'), null);
    assert.equal(captureEventTraceId({ attribution: { traceId: 't1' } }), 't1');
    assert.equal(captureEventProfileId({ attribution: { profileId: 'p1' } }), 'p1');

    const continuity = createCaptureProfileContinuityCheck();
    assert.equal(continuity({ traceId: 'trace001', correlationId: `corr-${validNs}-1` }), false);
    assert.equal(continuity({ traceId: 'trace001', correlationId: `corr-${validNs}-2` }), false);
    const otherNs = `trace001-abcdef12-1234-4567-9abc-123456789def`;
    assert.equal(continuity({ traceId: 'trace001', correlationId: `corr-${otherNs}-3` }), true);

    // 4. Redirect body check chaos: cycles, self-loops, auth parents, POST->GET upload drop, profile mismatch
    const redirectEvents = [
        // Auth parent -> public child with same method POST: must deny
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-auth', method: 'POST', url: 'https://example.test/login' },
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-after-auth-post', redirectedFromCorrelationId: 'c-auth', method: 'POST', url: 'https://example.test/home' },
        // Auth parent POST -> GET drop upload: allowed because redirectDropsUpload('GET', 'POST') === true
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-after-auth-get', redirectedFromCorrelationId: 'c-auth', method: 'GET', url: 'https://example.test/home' },
        // Cycle A <-> B
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-cyc-a', redirectedFromCorrelationId: 'c-cyc-b', method: 'GET', url: 'https://example.test/a' },
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-cyc-b', redirectedFromCorrelationId: 'c-cyc-a', method: 'GET', url: 'https://example.test/b' },
        // Self-loop
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-self', redirectedFromCorrelationId: 'c-self', method: 'GET', url: 'https://example.test/self' },
        // Profile mismatch across redirect
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-p1', method: 'GET', url: 'https://example.test/pub1' },
        { type: 'egress', traceId: 't1', profileId: 'p2', correlationId: 'c-p2', redirectedFromCorrelationId: 'c-p1', method: 'GET', url: 'https://example.test/pub2' },
        // Clean public chain
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-pub-1', method: 'GET', url: 'https://example.test/ok1' },
        { type: 'egress', traceId: 't1', profileId: 'p1', correlationId: 'c-pub-2', redirectedFromCorrelationId: 'c-pub-1', method: 'GET', url: 'https://example.test/ok2' }
    ];
    const check = createCaptureRedirectBodyCheck(shuffle(rng, redirectEvents));
    assert.equal(check.allowsBody({ traceId: 't1', profileId: 'p1', correlationId: 'c-after-auth-post', method: 'POST' }), false);
    assert.equal(check.allowsBody({ traceId: 't1', profileId: 'p1', correlationId: 'c-after-auth-get', method: 'GET' }), true);
    assert.equal(check.allowsBody({ traceId: 't1', profileId: 'p1', correlationId: 'c-cyc-a', method: 'GET' }), false);
    assert.equal(check.allowsBody({ traceId: 't1', profileId: 'p1', correlationId: 'c-self', method: 'GET' }), false);
    assert.equal(check.allowsBody({ traceId: 't1', profileId: 'p2', correlationId: 'c-p2', method: 'GET' }), false);
    assert.equal(check.allowsBody({ traceId: 't1', profileId: 'p1', correlationId: 'c-pub-2', method: 'GET' }), true);
});

test(`Suite 1C: capture-io traversal, symlink, hardlink, checkpoint & export protection chaos (seed=${CHAOS_SEED})`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x10c3c003);
    const captureDir = makeSubDir('capture-io-chaos', 'capture');
    const payloadsDir = makeSubDir('capture-io-chaos', 'capture', 'payloads');
    const outsideDir = makeSubDir('capture-io-chaos', 'outside');

    const samplePayload = Buffer.from(`{"seed":${CHAOS_SEED},"token":"${randHex(rng, 16)}"}`);
    const payloadFilePath = path.join(payloadsDir, 'req-1.json');
    fs.writeFileSync(payloadFilePath, samplePayload, { mode: 0o600 });

    const ndjsonContent = Buffer.from('{"seq":1}\n{"seq":2}\n');
    const ndjsonPath = path.join(captureDir, 'traffic.ndjson');
    fs.writeFileSync(ndjsonPath, ndjsonContent, { mode: 0o600 });

    // 1. Adversarial path traversal & invalid names must fail closed with ERR_CAPTURE_UNSAFE
    const badNames = [
        '../outside/secret.txt',
        '../../etc/passwd',
        'payloads/../../etc/passwd',
        'payloads/sub/../../../x',
        'payloads\\req-1.json',
        'payloads/req\x00.json',
        'payloads/./req-1.json',
        'payloads//req-1.json',
        '.',
        '..',
        '',
        'not-payloads/file.json',
        `payloads/${'a/'.repeat(35)}deep.json`
    ];
    for (const bad of badNames) {
        assert.throws(
            () => readCapturePayload(captureDir, bad, { trustedLocal: true }),
            (err) => err?.code === 'ERR_CAPTURE_UNSAFE',
            `readCapturePayload must reject ${JSON.stringify(bad)}`
        );
    }
    for (const badFile of ['../escape', 'sub/file.txt', 'a\\b', 'file\x00.txt', '.', '..']) {
        assert.throws(
            () => readCaptureFile(captureDir, badFile, { trustedLocal: true }),
            (err) => err?.code === 'ERR_CAPTURE_UNSAFE',
            `readCaptureFile must reject ${JSON.stringify(badFile)}`
        );
    }

    // 2. Symlink & hardlink inside payloads/ must fail closed
    const outsideSecret = path.join(outsideDir, 'secret.txt');
    fs.writeFileSync(outsideSecret, 'TOP-SECRET', { mode: 0o600 });
    const symlinkPayload = path.join(payloadsDir, 'sym.json');
    fs.symlinkSync(outsideSecret, symlinkPayload);
    assert.throws(
        () => readCapturePayload(captureDir, 'payloads/sym.json', { trustedLocal: true }),
        (err) => err?.code === 'ERR_CAPTURE_UNSAFE' || err?.code === 'ELOOP'
    );
    assert.throws(
        () => listCapturePayloads(captureDir, { trustedLocal: true }),
        (err) => err?.code === 'ERR_CAPTURE_UNSAFE'
    );
    fs.unlinkSync(symlinkPayload);

    const hardlinkPayload = path.join(payloadsDir, 'hard.json');
    fs.linkSync(outsideSecret, hardlinkPayload);
    assert.throws(
        () => readCapturePayload(captureDir, 'payloads/hard.json', { trustedLocal: true }),
        (err) => err?.code === 'ERR_CAPTURE_UNSAFE'
    );
    fs.unlinkSync(hardlinkPayload);

    // 3. Valid payload read, hash, measure, size limit & remove
    assert.deepEqual(readCapturePayload(captureDir, 'payloads/req-1.json', { trustedLocal: true }), samplePayload);
    assert.equal(measureCapturePayload(captureDir, 'payloads/req-1.json', { trustedLocal: true }), samplePayload.byteLength);
    assert.equal(
        hashCapturePayload(captureDir, 'payloads/req-1.json', { trustedLocal: true }).sha256,
        sha256Hex(samplePayload)
    );
    assert.throws(
        () => readCapturePayload(captureDir, 'payloads/req-1.json', { trustedLocal: true, maxBytes: 4 }),
        (err) => err?.code === 'ERR_CAPTURE_TOO_LARGE'
    );
    assert.deepEqual(listCapturePayloads(captureDir, { trustedLocal: true }), ['payloads/req-1.json']);
    removeCapturePayload(captureDir, 'payloads/req-1.json', { trustedLocal: true });
    assert.deepEqual(listCapturePayloads(captureDir, { trustedLocal: true }), []);

    // 4. Checkpoint hash, verified removal, and truncation validation
    const fullHash = hashCaptureFile(captureDir, 'traffic.ndjson', { trustedLocal: true });
    assert.equal(fullHash.sha256, sha256Hex(ndjsonContent));
    assert.equal(fullHash.bytes, ndjsonContent.byteLength);

    // Wrong checkpoint sha256 must throw
    assert.throws(
        () => hashCaptureFile(captureDir, 'traffic.ndjson', {
            trustedLocal: true,
            checkpoint: { bytes: 10, sha256: '0'.repeat(64) }
        }),
        (err) => err?.code === 'ERR_CAPTURE_UNSAFE'
    );
    // removeVerifiedCaptureFile with wrong sha256 must NOT delete file
    const tempArtifact = path.join(captureDir, 'temp-wire.log');
    const tempBytes = Buffer.from('wire-data-123');
    fs.writeFileSync(tempArtifact, tempBytes, { mode: 0o600 });
    assert.throws(
        () => removeVerifiedCaptureFile(captureDir, 'temp-wire.log', {
            sha256: 'f'.repeat(64),
            bytes: tempBytes.byteLength,
            trustedLocal: true
        }),
        (err) => err?.code === 'ERR_CAPTURE_UNSAFE'
    );
    assert.equal(fs.existsSync(tempArtifact), true);
    removeVerifiedCaptureFile(captureDir, 'temp-wire.log', {
        sha256: sha256Hex(tempBytes),
        bytes: tempBytes.byteLength,
        trustedLocal: true
    });
    assert.equal(fs.existsSync(tempArtifact), false);

    // truncateCaptureFile rejects mismatched bytes or invalid length, succeeds on exact match
    assert.throws(
        () => truncateCaptureFile(captureDir, 'traffic.ndjson', Buffer.from('wrong'), 5, { trustedLocal: true }),
        (err) => err?.code === 'ERR_CAPTURE_UNSAFE'
    );
    truncateCaptureFile(captureDir, 'traffic.ndjson', ndjsonContent, 10, { trustedLocal: true });
    assert.equal(fs.readFileSync(ndjsonPath, 'utf8'), '{"seq":1}\n');

    // 5. writeCaptureExport: protectedPaths overlap veto & expectedTargetVersion optimistic lock
    const exportPath = path.join(outsideDir, 'out.har');
    assert.throws(
        () => writeCaptureExport(ndjsonPath, '{"log":{}}', { protectedPaths: [ndjsonPath] }),
        (err) => err?.code === 'ERR_CAPTURE_UNSAFE'
    );
    const written = writeCaptureExport(exportPath, '{"log":{"v":1}}', {
        replace: true,
        protectedPaths: [captureDir]
    });
    assert.ok(written > 0);
    const version1 = captureExportTargetVersion(exportPath);
    assert.ok(typeof version1 === 'string' && version1.length > 0);
    assert.throws(
        () => writeCaptureExport(exportPath, '{"log":{"v":2}}', {
            replace: true,
            expectedTargetVersion: '0:0:0:0:0'
        }),
        (err) => err?.code === 'ERR_CAPTURE_OUTPUT_CHANGED'
    );
    writeCaptureExport(exportPath, '{"log":{"v":2}}', {
        replace: true,
        expectedTargetVersion: version1
    });
    assert.equal(fs.readFileSync(exportPath, 'utf8'), '{"log":{"v":2}}');
    // Verify no stray .tmp files left behind
    const remainingFiles = listCaptureDirectory(outsideDir, { trustedLocal: true }).map((e) => e.name);
    assert.equal(remainingFiles.some((name) => name.includes('.capture-export-')), false);
    assert.ok(typeof resolveFilesystemPath(exportPath) === 'string');
});

test(`Suite 1D: traffic-recorder concurrent record/flush/export, crash truncation & tamper detection (seed=${CHAOS_SEED})`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x10d4d004);
    const runDir = makeSubDir('recorder-chaos', 'run-1');
    const trafficDir = path.join(runDir, 'traffic');
    const harOutPath = path.join(runDir, 'exported.har');
    const profileId = `chaos-rec-${CHAOS_SEED}`;
    const secretBearer = randToken(rng, 'REC_BEARER', 20);
    const secretCookie = randToken(rng, 'REC_COOK', 18);

    const recorder = createTrafficRecorder({
        profileId,
        trafficDir,
        recordBodies: true,
        trustedLocal: true,
        maxBodyBytes: 32 * 1024,
        maxCaptureBytes: 8 * 1024 * 1024
    });

    const mockContext = new EventEmitter();
    mockContext.pages = () => [];
    recorder.attachContext(mockContext);

    try {
        // Drive 24 concurrent request/response/finish/fail + security-block + flush/export operations
        const flushPromises = [];
        for (let i = 0; i < 24; i += 1) {
            const isAuth = i % 6 === 0;
            const url = isAuth
                ? `https://auth.example.test/oauth2/token?secret=${secretBearer}&step=${i}`
                : `https://api.example.test/v1/items/${i}?page=${i}`;
            const reqObj = {
                url: () => url,
                method: () => (i % 3 === 0 ? 'POST' : 'GET'),
                resourceType: () => (i % 4 === 0 ? 'fetch' : 'xhr'),
                isNavigationRequest: () => false,
                frame: () => ({ url: () => 'https://api.example.test/app' }),
                headers: () => ({
                    authorization: `Bearer ${secretBearer}`,
                    cookie: `sid=${secretCookie}`,
                    'content-type': 'application/json'
                }),
                allHeaders: async () => ({
                    authorization: `Bearer ${secretBearer}`,
                    cookie: `sid=${secretCookie}`,
                    'content-type': 'application/json'
                }),
                headersArray: async () => [
                    { name: 'Authorization', value: `Bearer ${secretBearer}` },
                    { name: 'Cookie', value: `sid=${secretCookie}` },
                    { name: 'Content-Type', value: 'application/json' }
                ],
                postDataBuffer: () =>
                    i % 3 === 0
                        ? Buffer.from(JSON.stringify({ ok: true, count: i, password: secretBearer }))
                        : null,
                redirectedFrom: () => null,
                failure: () => (i % 9 === 8 ? { errorText: 'NS_ERROR_NET_TIMEOUT' } : null)
            };

            recorder.setStep(`step-${i % 4}`, { iter: i });
            recorder.recordTriggerAction('ui.click', `#btn-${i}`, { password: secretBearer });
            mockContext.emit('request', reqObj);

            if (i % 9 === 8) {
                mockContext.emit('requestfailed', reqObj);
            } else {
                const status = pick(rng, [200, 200, 201, 204, 429]);
                const resObj = {
                    request: () => reqObj,
                    url: () => url,
                    status: () => status,
                    statusText: () => (status === 429 ? 'Too Many Requests' : 'OK'),
                    ok: () => status >= 200 && status < 300,
                    headers: () => ({
                        'content-type': 'application/json',
                        'set-cookie': `cf_clearance=${secretCookie}; Path=/; Secure; HttpOnly`
                    }),
                    allHeaders: async () => ({
                        'content-type': 'application/json',
                        'set-cookie': `cf_clearance=${secretCookie}; Path=/; Secure; HttpOnly`
                    }),
                    headersArray: async () => [
                        { name: 'Content-Type', value: 'application/json' },
                        { name: 'Set-Cookie', value: `cf_clearance=${secretCookie}; Path=/; Secure; HttpOnly` }
                    ],
                    body: async () =>
                        status === 204
                            ? Buffer.alloc(0)
                            : Buffer.from(JSON.stringify({ ok: true, count: i, status: 'ok', secret: secretBearer }))
                };
                mockContext.emit('response', resObj);
                mockContext.emit('requestfinished', reqObj);
            }

            if (i % 7 === 0) {
                recorder.recordSecurityBlock({
                    blockType: 'port-scan-probe',
                    url: `http://127.0.0.1:9222/json?token=${secretBearer}`,
                    reason: `Blocked localhost probe with ${secretBearer}`
                });
            }
            if (i % 6 === 5) {
                flushPromises.push(recorder.flushSummary());
            }
        }

        const flushes = await Promise.all(flushPromises);
        assert.equal(flushes.length, 4);

        const finalSummary = await recorder.stop();
        assert.ok(finalSummary.totals.totalRequests >= 20);
        assert.ok(finalSummary.integrity.eventCount > 0);

        // Verify ZERO raw secrets in attribution-index.json and traffic.ndjson
        const indexRaw = fs.readFileSync(path.join(trafficDir, 'attribution-index.json'), 'utf8');
        const ndjsonRaw = fs.readFileSync(path.join(trafficDir, 'traffic.ndjson'), 'utf8');
        assert.equal(indexRaw.includes(secretBearer), false, 'attribution-index.json leaked bearer secret');
        assert.equal(indexRaw.includes(secretCookie), false, 'attribution-index.json leaked cookie secret');
        assert.equal(ndjsonRaw.includes(secretBearer), false, 'traffic.ndjson leaked bearer secret');
        assert.equal(ndjsonRaw.includes(secretCookie), false, 'traffic.ndjson leaked cookie secret');

        // Verify cryptographic hash-chain integrity BEFORE tampering
        const integrityOk = verifyTrafficIntegrity(trafficDir, { trustedLocal: true });
        assert.equal(integrityOk.valid, true, `Expected valid capture integrity, got: ${integrityOk.errors.join('; ')}`);
        assert.equal(integrityOk.eventCount, finalSummary.integrity.eventCount);

        // Standalone HAR export must succeed and contain ZERO raw secrets
        const harResult = exportTrafficToHar(trafficDir, harOutPath, { profileId }, { trustedLocal: true, recordBodies: true });
        assert.ok(harResult.entryCount > 0);
        const harRaw = fs.readFileSync(harOutPath, 'utf8');
        assert.equal(harRaw.includes(secretBearer), false, 'Exported HAR leaked bearer secret');
        assert.equal(harRaw.includes(secretCookie), false, 'Exported HAR leaked cookie secret');

        // Test readCaptureExportBody fails closed when recordBodies !== true
        const omittedBody = readCaptureExportBody(trafficDir, { recordBodies: true, url: 'https://api.example.test/v1' }, { recordBodies: false });
        assert.equal(omittedBody.text, null);
    } finally {
        await recorder.stop().catch(() => {});
    }

    // 2. Crash-recovery on truncated trailing JSONL line + tamper/orphan detection
    const crashDir = makeSubDir('recorder-chaos', 'crash-recovery');
    fs.cpSync(trafficDir, crashDir, { recursive: true });
    // Append a simulated mid-crash truncated JSON line to traffic.ndjson
    fs.appendFileSync(path.join(crashDir, 'traffic.ndjson'), '{"seq":9999,"type":"egress","trunc');
    const tamperedBeforeRecovery = verifyTrafficIntegrity(crashDir, { trustedLocal: true });
    assert.equal(tamperedBeforeRecovery.valid, false, 'Truncated JSONL line must fail integrity check');
    assert.ok(tamperedBeforeRecovery.errors.length > 0);

    // Resuming with CamoufoxTrafficRecorder should truncate the crashed trailing fragment and recover cleanly!
    const resumed = new CamoufoxTrafficRecorder({
        profileId,
        trafficDir: crashDir,
        trustedLocal: true,
        recordBodies: false
    });
    try {
        resumed.recordSecurityBlock({ blockType: 'post-recovery', url: 'http://127.0.0.1:6379/', reason: 'post-recovery' });
        await resumed.stop();
        const recoveredIntegrity = verifyTrafficIntegrity(crashDir, { trustedLocal: true });
        assert.equal(
            recoveredIntegrity.valid,
            true,
            `Recovered capture should pass integrity verification: ${recoveredIntegrity.errors.join('; ')}`
        );
    } finally {
        await resumed.stop().catch(() => {});
    }

    // 3. Orphan unindexed payload file & tampered NDJSON hash chain must be caught cleanly
    const orphanDir = makeSubDir('recorder-chaos', 'orphan-check');
    fs.cpSync(crashDir, orphanDir, { recursive: true });
    fs.mkdirSync(path.join(orphanDir, 'payloads'), { recursive: true, mode: 0o700 });
    fs.writeFileSync(path.join(orphanDir, 'payloads', 'orphan-rogue.json'), '{"evil":true}', { mode: 0o600 });
    const orphanCheck = verifyTrafficIntegrity(orphanDir, { trustedLocal: true });
    assert.equal(orphanCheck.valid, false);
    assert.ok(orphanCheck.errors.some((e) => /orphan/i.test(e)));

    // 4. Fuzz traffic-recorder pure utility exports
    assert.throws(() => getCaptureWireLogFileName({ preTlsWireLogFile: '../evil.log' }), (e) => e?.code === 'ERR_CAPTURE_UNSAFE');
    assert.throws(() => getCaptureWireLogFileName({ preTlsWireLogFile: 'traffic.ndjson' }), (e) => e?.code === 'ERR_CAPTURE_UNSAFE');
    assert.equal(inferPayloadExtension('application/json', Buffer.from('{}')), 'json');
    assert.equal(inferPayloadExtension('application/octet-stream', Buffer.from([0x00, 0x01, 0x02])), 'bin');
    assert.equal(inferPayloadExtension('text/plain', Buffer.from('hello')), 'txt');

    const sigs = extractPlatformSignatures({
        url: 'https://api.tiktok.com/v1/feed?a_bogus=ABCDEFGHIJKLMNOP&msToken=SECRET_MS_TOKEN_1234',
        headers: { 'x-csrf-token': 'SECRET_CSRF_9999', 'cf-ray': '8a1b2c3d4e5f-SJC' },
        bodyPreview: JSON.stringify({ bgRequest: 'SECRET_BG_PAYLOAD', f: 'ok' })
    });
    assert.ok(sigs.length >= 3);
    assert.equal(JSON.stringify(sigs).includes('SECRET_MS_TOKEN_1234'), false);
    assert.equal(JSON.stringify(sigs).includes('SECRET_CSRF_9999'), false);
    assert.equal(JSON.stringify(sigs).includes('SECRET_BG_PAYLOAD'), false);

    assert.ok(detectRiskSignals({ url: 'https://challenges.cloudflare.com/cdn-cgi/turnstile', bodyPreview: 'cf-chl-widget' }).length > 0);
    assert.equal(
        normalizePersistedTrafficAnomaly({ type: 'request-failed', failureText: 'NS_BINDING_ABORTED' }),
        null
    );
    assert.equal(
        classifyTrafficLifecycleAnomaly({ type: 'ingress', status: 429 })?.type,
        'http-429-rate-limit'
    );
});

// ===========================================================================
// SUITE 2: profile-storage.js & cookie-lineage.js Persistence & Lineage Chaos
// ===========================================================================
test(`Suite 2A: profile-storage.js concurrent R/W, lease contention, corrupt JSON & staged deletion chaos (seed=${CHAOS_SEED})`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x20a1a005);
    const profilesRoot = makeSubDir('profile-storage-chaos', 'profiles');

    // 1. Fuzz validateProfileId across valid and adversarial IDs
    const badProfileIds = [
        '', '.', '..', '../escape', 'a/b', 'a\\b', 'id with space', 'id\x00nul',
        'id\nnewline', null, undefined, {}, [], NaN, Infinity, 1.5, 'foo:bar', 'a*b', 'a?b'
    ];
    for (const badId of badProfileIds) {
        assert.throws(() => validateProfileId(badId), TypeError, `Must reject invalid profile ID: ${String(badId)}`);
    }
    for (const goodId of ['prof_1', 'Profile-A.01', 12345, 'a.b_c-9']) {
        assert.equal(validateProfileId(goodId), String(goodId));
    }

    // 2. Missing profile directory handling
    const missingLoc = locateProfile('does-not-exist-99', profilesRoot, true);
    assert.equal(inspectProfileDirectory(missingLoc), null);
    assert.equal(readProfileMetadata(missingLoc), null);
    assert.equal(inspectProfileForDeletion(missingLoc), null);
    assert.throws(() => ensureProfileStorageAt(missingLoc), (e) => e?.code === 'ENOENT');
    assert.equal(resolveProfilesRoot(profilesRoot, false), profilesRoot);

    // 3. Symlinked profile directory must be rejected
    const realTarget = makeSubDir('profile-storage-chaos', 'outside-target');
    const symProfilePath = path.join(profilesRoot, 'symlink-prof');
    fs.symlinkSync(realTarget, symProfilePath);
    assert.throws(
        () => inspectProfileDirectory({ profileDir: symProfilePath }),
        /Expected a direct Camoufox profile directory/
    );
    fs.unlinkSync(symProfilePath);

    // 4. Lease contention, active busy rejection, native-exit confirmation guard
    const profLoc = locateProfile(`chaos-prof-${CHAOS_SEED}`, profilesRoot, true);
    assertProfileLeaseIdle(profLoc);
    const lease = acquireProfileLease(profLoc);
    try {
        assertProfileLease(lease);
        assert.throws(() => acquireProfileLease(profLoc), (e) => e?.code === 'ERR_CAMOUFOX_PROFILE_BUSY');
        assert.throws(() => assertProfileLeaseIdle(profLoc), (e) => e?.code === 'ERR_CAMOUFOX_PROFILE_BUSY');

        // Native exit retention must block release until confirmed
        retainProfileLeaseForNativeExit(lease);
        assert.throws(
            () => releaseProfileLease(lease),
            (e) => e?.code === 'ERR_CAMOUFOX_NATIVE_EXIT_UNCONFIRMED'
        );
        confirmProfileLeaseNativeExit(lease);

        // Initialize storage, test duplicate init fails with EEXIST
        const { storage } = initializeProfileStorageAt(profLoc, {
            id: profLoc.id,
            profileId: profLoc.id,
            os: 'linux',
            gpuPerformance: { retired: true }
        });
        assert.throws(
            () => initializeProfileStorageAt(profLoc, { id: profLoc.id }),
            (e) => e?.code === 'EEXIST'
        );
        const metaInitial = readProfileMetadata(profLoc);
        assert.equal(metaInitial.id, profLoc.id);
        assert.equal(metaInitial.gpuPerformance, undefined, 'Retired gpuPerformance must be stripped on read');

        // Stamp & verify identity, verify stale identity rejected after re-stamp
        const id1 = stampProfileIdentity(profLoc, storage.metadataPath, { id: profLoc.id, rev: 1 });
        assertProfileIdentity(profLoc, id1);
        const id2 = stampProfileIdentity(profLoc, storage.metadataPath, { id: profLoc.id, rev: 2 });
        assert.throws(() => assertProfileIdentity(profLoc, id1), (e) => e?.code === 'ERR_CAMOUFOX_PROFILE_STALE');
        assertProfileIdentity(profLoc, id2);

        // 5. Concurrent interleaved metadata & storage-state writes/reads (30 rounds)
        const workers = [];
        for (let w = 0; w < 30; w += 1) {
            workers.push(
                Promise.resolve().then(() => {
                    const rev = w + 10;
                    writeProfileMetadata(storage.metadataPath, {
                        id: profLoc.id,
                        profileId: profLoc.id,
                        revision: rev,
                        nonce: randHex(rng, 12)
                    });
                    const meta = readProfileMetadata(profLoc);
                    assert.equal(meta.id, profLoc.id);
                    assert.ok(Number.isInteger(meta.revision));

                    writeStorageState(storage.storageStatePath, {
                        cookies: [
                            { name: `c_${rev}`, value: `v_${rev}`, domain: '.example.test', path: '/' }
                        ],
                        origins: [{ origin: 'https://example.test', localStorage: [{ name: 'k', value: String(rev) }] }]
                    });
                    const st = readStorageState(storage.storageStatePath);
                    assert.ok(Array.isArray(st.cookies) && Array.isArray(st.origins));
                })
            );
        }
        await Promise.all(workers);

        // Verify ensureProfileStorageAt succeeds & cleans up
        const ensured = ensureProfileStorageAt(profLoc);
        assert.equal(ensured.profileDir, storage.profileDir);

        // Verify no leftover staging .tmp or .owner files
        const profEntries = fs.readdirSync(profLoc.profileDir);
        assert.equal(profEntries.some((n) => n.endsWith('.tmp') || n.endsWith('.owner')), false);

        // 6. Corrupt / truncated / invalid-UTF8 / mismatched-ID storage files fail closed cleanly
        const corruptMetaCases = [
            Buffer.from('{truncated-json'),
            Buffer.from([0x7b, 0xff, 0xfe, 0x7d]),
            Buffer.from(JSON.stringify({ id: 'wrong-other-id' })),
            Buffer.from(JSON.stringify({ id: profLoc.id, profileId: 'mismatch' })),
            Buffer.from('[]')
        ];
        for (const badBytes of corruptMetaCases) {
            fs.writeFileSync(storage.metadataPath, badBytes, { mode: 0o600 });
            assert.throws(() => readProfileMetadata(profLoc));
        }
        // Restore valid metadata
        writeProfileMetadata(storage.metadataPath, { id: profLoc.id, profileId: profLoc.id, restored: true });
        assert.equal(readProfileMetadata(profLoc).restored, true);

        const corruptStateCases = [
            '{broken',
            '[]',
            'null',
            '{"cookies":"not-array","origins":[]}',
            '{"cookies":[]}',
            '12345'
        ];
        for (const badState of corruptStateCases) {
            fs.writeFileSync(storage.storageStatePath, badState, { mode: 0o600 });
            assert.throws(
                () => readStorageState(storage.storageStatePath),
                (e) => e?.code === 'ERR_CAMOUFOX_STORAGE_STATE_INVALID'
            );
        }
        // Restore valid storage state
        writeStorageState(storage.storageStatePath, { cookies: [], origins: [] });
        assert.deepEqual(readStorageState(storage.storageStatePath), { cookies: [], origins: [] });

        // 7. assertExternalNativePath must reject paths inside trafficDir
        assert.throws(() => assertExternalNativePath(storage.trafficDir, path.join(storage.trafficDir, 'sslkeylog.txt')));
        assert.throws(() => assertExternalNativePath(storage.trafficDir, storage.trafficDir));
        assert.doesNotThrow(() => assertExternalNativePath(storage.trafficDir, storage.nativeDir));

        // 8. Traffic directory lease acquisition & release
        const trafficLease = acquireTrafficDirectoryLease(storage.trafficDir);
        try {
            assertProfileLease(trafficLease);
            assert.throws(
                () => acquireTrafficDirectoryLease(storage.trafficDir),
                (e) => e?.code === 'ERR_CAMOUFOX_PROFILE_BUSY'
            );
        } finally {
            releaseProfileLease(trafficLease);
        }

        // 9. Staged profile deletion lifecycle
        const deletionIdentity = stampProfileIdentity(profLoc, storage.metadataPath, { id: profLoc.id });
        const staging = acquireProfileDeletionStaging(profLoc);
        try {
            stageProfileDeletion(profLoc, staging, deletionIdentity, lease);
            assert.equal(inspectProfileDirectory(profLoc), null);
            const removed = removeStagedProfileDeletions(staging, deletionIdentity);
            assert.equal(removed, true);
        } finally {
            releaseProfileLease(staging.lease);
        }
    } finally {
        releaseProfileLease(lease);
    }
    // Lease should now be idle again
    assertProfileLeaseIdle(profLoc);
});

test(`Suite 2B: cookie-lineage.js 120+ randomized cookie sets, cross-domain isolation & deterministic replay (seed=${CHAOS_SEED})`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x20b2b006);

    const domains = ['alpha.example.test', 'sub.alpha.example.test', 'beta.example.test', 'evil.attacker.test', 'gamma.example.test'];
    const cookieNames = ['SID', 'cf_clearance', '__Secure-session', '__Host-csrf', 'prefs', 'ab_bucket', 'ttwid', 'ct0'];
    const paths = ['/', '/app', '/app/v2', '/admin', '/api/items'];
    const sameSites = ['Strict', 'Lax', 'None', 'InvalidMode', null];

    // 1. Fuzz parseSetCookieHeader & parseCookieHeader on 60+ degenerate & valid headers
    const degenerateInputs = [
        null, undefined, '', '   ', '=onlyvalue', 'noequals', ';;;', 12345, {},
        'a=1; Max-Age=NaN; Expires=not-a-date',
        'b=2; Max-Age=Infinity; SameSite=None; Secure; HttpOnly; Partitioned',
        'c=3; Max-Age=-1',
        'd=4; Max-Age=0',
        'e=5; Expires=Thu, 01 Jan 1970 00:00:00 GMT',
        'f=secret_val_999; Path=/u/user@leak.test?token=tok123; Domain=.example.test'
    ];
    for (const input of degenerateInputs) {
        const parsedSet = parseSetCookieHeader(input, 1_700_000_000_000);
        if (parsedSet) {
            assert.equal(parsedSet.maskedValue, '[REDACTED]');
            assert.match(parsedSet.valueSha256, /^[0-9a-f]{64}$/);
            assert.ok(parsedSet.maxAge === null || Number.isFinite(parsedSet.maxAge));
            if (parsedSet.path) {
                assert.equal(parsedSet.path.includes('user@leak.test'), false);
                assert.equal(parsedSet.path.includes('tok123'), false);
            }
        }
        const parsedReq = parseCookieHeader(input);
        assert.ok(Array.isArray(parsedReq));
    }

    // Specific deletion & edge-case checks
    const baseClock = 1_700_000_000_000;
    assert.equal(parseSetCookieHeader('del1=v; Max-Age=0', baseClock).isDeleted, true);
    assert.equal(parseSetCookieHeader('del2=v; Max-Age=-1', baseClock).isDeleted, true);
    assert.equal(parseSetCookieHeader('del3=v; Expires=Thu, 01 Jan 1970 00:00:00 GMT', baseClock).isDeleted, true);
    assert.equal(parseSetCookieHeader('nan1=v; Max-Age=NaN', baseClock).maxAge, null);
    assert.equal(parseSetCookieHeader('inf1=v; Max-Age=Infinity', baseClock).maxAge, null);
    assert.equal(parseSetCookieHeader('sess=v; Secure; HttpOnly; Partitioned', baseClock).isDeleted, false);
    assert.equal(ANTI_BOT_COOKIE_REGEX.test('cf_clearance'), true);
    assert.equal(ANTI_BOT_COOKIE_REGEX.test('__Secure-1PSID'), true);

    // 2. Fuzz 120+ randomized Set-Cookie & Cookie events through CookieLineage
    const events = [];
    const rawSecretValues = [];
    const activeCookies = [];
    let seq = 1;

    for (let i = 0; i < 120; i += 1) {
        const name = pick(rng, cookieNames);
        const rawVal = randToken(rng, `CVAL${i}`, 18);
        rawSecretValues.push(rawVal);
        const host = pick(rng, domains);
        const useHttps = rng() > 0.25;
        const cookiePath = pick(rng, paths);
        const profileId = rng() < 0.7 ? 'profile-alpha' : 'profile-beta';
        const cookieJarId = rng() < 0.8 ? PRIMARY_COOKIE_JAR : 'incognito-jar';
        const epochMs = baseClock + i * 1000;

        // Randomly pick domain attribute: host-only, valid parent wildcard, or cross-domain injection!
        const domainMode = randInt(rng, 0, 3);
        let domainAttr = '';
        let isCrossDomainAttack = false;
        if (domainMode === 1 && host === 'sub.alpha.example.test') {
            domainAttr = '; Domain=.alpha.example.test';
        } else if (domainMode === 2) {
            domainAttr = `; Domain=${host}`;
        } else if (domainMode === 3) {
            // Cross-domain attack: evil host tries to set cookie for another domain
            const targetOther = host === 'beta.example.test' ? 'alpha.example.test' : 'beta.example.test';
            domainAttr = `; Domain=.${targetOther}`;
            isCrossDomainAttack = true;
        }

        // Expiry edge cases: session, future, expired, Max-Age=-1, Max-Age=NaN, Max-Age=Infinity, invalid Expires
        const expMode = randInt(rng, 0, 6);
        let expAttr = '';
        if (expMode === 1) expAttr = '; Max-Age=3600';
        else if (expMode === 2) expAttr = '; Max-Age=0';
        else if (expMode === 3) expAttr = '; Max-Age=-1';
        else if (expMode === 4) expAttr = '; Max-Age=NaN';
        else if (expMode === 5) expAttr = '; Max-Age=Infinity';
        else if (expMode === 6) expAttr = '; Expires=Thu, 01 Jan 1970 00:00:00 GMT';

        const secureAttr = rng() < 0.5 ? '; Secure' : '';
        const httpOnlyAttr = rng() < 0.5 ? '; HttpOnly' : '';
        const ss = pick(rng, sameSites);
        const ssAttr = ss ? `; SameSite=${ss}` : '';
        const setCookieStr = `${name}=${rawVal}${domainAttr}; Path=${cookiePath}${expAttr}${secureAttr}${httpOnlyAttr}${ssAttr}`;

        const ingressHeaders = { headersArray: [{ name: 'Set-Cookie', value: setCookieStr }] };
        const obs = deriveCookieObservations(ingressHeaders, 'set-cookie', epochMs);
        assert.equal(obs.length, 1);
        assert.equal(Object.hasOwn(obs[0], 'value'), false, 'deriveCookieObservations must strip raw cookie value');

        events.push({
            type: 'ingress',
            observationSequence: seq++,
            epochMs,
            timestamp: new Date(epochMs).toISOString(),
            url: `${useHttps ? 'https' : 'http'}://${host}${cookiePath}/page`,
            status: 200,
            correlationId: `corr-set-${i}`,
            cookieJarId,
            attribution: { profileId, traceId: 'trace-cookie', actionStep: `set-${i % 5}` },
            cookieObservations: obs
        });

        activeCookies.push({
            name,
            rawVal,
            host,
            cookiePath,
            secure: Boolean(secureAttr),
            profileId,
            cookieJarId,
            isCrossDomainAttack,
            expired: expMode === 2 || expMode === 3 || expMode === 6
        });

        // Periodically emit egress Cookie observations (same-domain, subdomain, and cross-domain probes)
        if (i % 2 === 1) {
            const sample = pick(rng, activeCookies);
            const sendHost = rng() < 0.6 ? sample.host : pick(rng, domains);
            const sendHttps = rng() < 0.7;
            const sendClock = epochMs + 500;
            const sendObs = deriveCookieObservations(
                { headers: { Cookie: `${sample.name}=${sample.rawVal}` } },
                'cookie',
                sendClock
            );
            events.push({
                type: 'egress',
                observationSequence: seq++,
                epochMs: sendClock,
                timestamp: new Date(sendClock).toISOString(),
                url: `${sendHttps ? 'https' : 'http'}://${sendHost}${sample.cookiePath}/fetch`,
                correlationId: `corr-send-${i}`,
                cookieJarId: sample.cookieJarId,
                attribution: { profileId: sample.profileId, traceId: 'trace-cookie', actionStep: `send-${i % 5}` },
                cookieObservations: sendObs
            });
        }
    }

    // 3. Deterministic lineage/dedupe: shuffled input into two CookieLineage instances must produce IDENTICAL snapshots
    const lineageA = new CookieLineage({ limit: 32 });
    const lineageB = new CookieLineage({ limit: 32 });
    lineageA.observeAll(events);
    lineageB.observeAll(shuffle(rng, events));

    const snapA = lineageA.snapshot();
    const snapB = lineageB.snapshot();
    assert.deepEqual(snapA, snapB, 'CookieLineage.observeAll must be deterministic regardless of input permutation');

    // Verify ZERO raw secret cookie values leaked into snapshot
    const serializedSnap = JSON.stringify(snapA);
    for (const rawVal of rawSecretValues) {
        assert.equal(serializedSnap.includes(rawVal), false, 'CookieLineage snapshot leaked raw cookie value');
    }

    // 4. Strict cross-domain & Secure-flag & expired-cookie non-corruption invariants
    const isoLineage = new CookieLineage();
    const t0 = 1_700_000_000_000;
    const attackVal = 'EVIL_CROSS_DOMAIN_VAL_1';
    const secureVal = 'SECURE_ONLY_VAL_2';
    const expiredVal = 'EXPIRED_COOKIE_VAL_3';

    // evil.attacker.test attempts to set cookie for bank.example.test -> must NOT match egress to bank.example.test
    isoLineage.observe({
        type: 'ingress',
        observationSequence: 1,
        epochMs: t0,
        url: 'https://evil.attacker.test/login',
        correlationId: 'c1',
        attribution: { profileId: 'p1', traceId: 't1' },
        headersArray: [{ name: 'Set-Cookie', value: `auth=${attackVal}; Domain=.bank.example.test; Path=/` }]
    });
    isoLineage.observe({
        type: 'egress',
        observationSequence: 2,
        epochMs: t0 + 1000,
        url: 'https://bank.example.test/account',
        correlationId: 'c2',
        attribution: { profileId: 'p1', traceId: 't1' },
        headers: { Cookie: `auth=${attackVal}` }
    });
    // Secure cookie must NOT match plain HTTP egress
    isoLineage.observe({
        type: 'ingress',
        observationSequence: 3,
        epochMs: t0 + 2000,
        url: 'https://secure.example.test/',
        correlationId: 'c3',
        attribution: { profileId: 'p1', traceId: 't1' },
        headersArray: [{ name: 'Set-Cookie', value: `sec_tok=${secureVal}; Path=/; Secure` }]
    });
    isoLineage.observe({
        type: 'egress',
        observationSequence: 4,
        epochMs: t0 + 3000,
        url: 'http://secure.example.test/',
        correlationId: 'c4',
        attribution: { profileId: 'p1', traceId: 't1' },
        headers: { Cookie: `sec_tok=${secureVal}` }
    });
    // Expired cookie (Max-Age=1) must NOT match after expiry
    isoLineage.observe({
        type: 'ingress',
        observationSequence: 5,
        epochMs: t0 + 4000,
        url: 'https://exp.example.test/',
        correlationId: 'c5',
        attribution: { profileId: 'p1', traceId: 't1' },
        headersArray: [{ name: 'Set-Cookie', value: `short_tok=${expiredVal}; Path=/; Max-Age=1` }]
    });
    isoLineage.observe({
        type: 'egress',
        observationSequence: 6,
        epochMs: t0 + 10_000,
        url: 'https://exp.example.test/',
        correlationId: 'c6',
        attribution: { profileId: 'p1', traceId: 't1' },
        headers: { Cookie: `short_tok=${expiredVal}` }
    });

    const isoSnap = isoLineage.snapshot();
    const flatten = (node) => (Array.isArray(node?.instances) ? node.instances : [node]);
    for (const [cookieName, expectedDomain] of [
        ['auth', 'bank.example.test'],
        ['sec_tok', 'secure.example.test'],
        ['short_tok', 'exp.example.test']
    ]) {
        const egressEntries = flatten(isoSnap[cookieName]).filter((e) => e.sentCount > 0 && e.domain === expectedDomain);
        assert.ok(egressEntries.length >= 1);
        for (const entry of egressEntries) {
            assert.notEqual(
                entry.matchesLatestSetCookie,
                true,
                `${cookieName} on ${expectedDomain} must NOT match invalid/insecure/expired Set-Cookie`
            );
        }
    }

    // 5. Out-of-order observe() must set needsReplay without crashing
    const replayLineage = new CookieLineage();
    replayLineage.observe({
        type: 'ingress',
        observationSequence: 10,
        epochMs: t0 + 5000,
        url: 'https://a.example.test/',
        attribution: { profileId: 'p1', traceId: 't1' },
        headersArray: [{ name: 'Set-Cookie', value: 'k=v1; Path=/' }]
    });
    replayLineage.observe({
        type: 'ingress',
        observationSequence: 5,
        epochMs: t0 + 1000,
        url: 'https://a.example.test/',
        attribution: { profileId: 'p1', traceId: 't1' },
        headersArray: [{ name: 'Set-Cookie', value: 'k=v0; Path=/' }]
    });
    assert.equal(replayLineage.needsReplay, true);
});

// ===========================================================================
// SUITE 3: network-policy.js & ziniao-security.js SSRF / URL / Security Chaos
// ===========================================================================
test(`Suite 3A: ziniao-security.js 120+ adversarial SSRF/URL/scheme fuzzing & route guard chaos (seed=${CHAOS_SEED})`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x30a1a007);

    // 1. Private / loopback / link-local / NAT64 / 6to4 / octal / hex / decimal / userinfo / wrapper targets
    const mustBlockNetworkTargets = [
        // IPv4 loopback & zero
        'http://127.0.0.1/',
        'http://127.0.0.1:9222/json',
        'https://127.255.255.254:443/',
        'http://0.0.0.0/',
        'http://0.0.0.0:8080/',
        'http://0/',
        'http://127.1/',
        'http://127.0.1/',
        // Octal / hex / decimal IPv4 encodings
        'http://0x7f000001/',
        'http://0x7f000001:9222/',
        'http://2130706433/',
        'http://2130706433:6379/',
        'http://0177.0.0.1/',
        'http://0177.0.0.01:8080/',
        'http://0x7f.0.0.1/',
        'http://0x7f.1/',
        'http://012.0.0.1/',
        'http://0xc0a80101/',
        'http://0xa9fea9fe/latest/meta-data/',
        'http://2852039166/latest/meta-data/',
        // IPv6 loopback, unspecified, ULA, link-local, RFC6666 discard, zone IDs
        'http://[::1]/',
        'http://[::1]:9222/',
        'http://[0:0:0:0:0:0:0:1]/',
        'http://[::0001]/',
        'http://[::]/',
        'http://[::1%25lo0]:8080/',
        'http://[fe80::1]/',
        'http://[fe80::1%25en0]:80/',
        'http://[fc00::1]/',
        'http://[fd12:3456:789a::1]:8443/',
        'http://[100::1]/',
        // IPv4-mapped IPv6, SIIT, IPv4-compatible, NAT64, 6to4
        'http://[::ffff:127.0.0.1]/',
        'http://[::ffff:127.0.0.1]:9222/',
        'http://[::ffff:7f00:1]/',
        'http://[::ffff:0:127.0.0.1]/',
        'http://[::127.0.0.1]/',
        'http://[::ffff:10.0.0.1]/',
        'http://[::ffff:169.254.169.254]/latest/meta-data/',
        'http://[::ffff:192.168.1.1]/',
        'http://[::ffff:172.16.0.1]/',
        'http://[64:ff9b::127.0.0.1]/',
        'http://[64:ff9b:1::10.0.0.1]/',
        'http://[2002:7f00:0001::1]/',
        'http://[2002:a9fe:a9fe::1]/',
        // Cloud metadata & RFC1918 & CGNAT & benchmark
        'http://169.254.169.254/latest/meta-data/iam/security-credentials/',
        'http://10.0.0.1/',
        'http://10.255.255.254:22/',
        'http://172.16.0.1/',
        'http://172.31.255.254/',
        'http://192.168.0.1/',
        'http://192.168.1.1:8080/',
        'http://100.64.0.1/',
        'http://198.18.0.1/',
        // Localhost, trailing dots, subdomains, mDNS, DNS rebinding
        'http://localhost/',
        'http://localhost./',
        'http://localhost.../',
        'http://LOCALHOST:3000/',
        'http://api.localhost./',
        'http://ip6-localhost/',
        'http://ip6-loopback/',
        'http://localtest.me/',
        'http://sub.lvh.me:8080/',
        'http://vcap.me/',
        'http://127.0.0.1.nip.io/',
        'http://10.0.0.1.sslip.io/',
        'http://192.168.1.1.xip.io/',
        'http://printer.local/',
        'http://router.lan/',
        'http://db.internal/',
        'http://corp.intranet/',
        'http://api.default.svc/',
        'http://nas.home.arpa/',
        // Credentials-in-URL confusion
        'https://allowed.com@127.0.0.1/',
        'https://allowed.com:443@127.0.0.1:9222/json',
        'http://example.com@169.254.169.254/latest/meta-data/',
        'https://google.com:443@localhost./',
        'http://user:pass@[::ffff:127.0.0.1]:8080/',
        'https://public.example.com@10.0.0.1/',
        // Wrapper schemes, protocol-relative, WebSocket, WebRTC STUN/TURN, control chars
        'blob:http://127.0.0.1:8080/550e8400-e29b-41d4-a716-446655440000',
        'view-source:http://169.254.169.254/latest/meta-data/',
        'filesystem:http://localhost:3000/temporary/file.txt',
        'jar:http://127.0.0.1:8080/app.jar!/x',
        '//127.0.0.1:9222/json',
        'ws://127.0.0.1:9222/devtools/browser',
        'wss://localhost:8443/ws',
        'stun:127.0.0.1:3478',
        'stuns:[::1]:5349',
        'turn:192.168.1.1:3478',
        'turns:10.0.0.5:5349',
        '  \thttp://127.0.0.1\r\n:9222/  '
    ];

    // Add 30 more randomized RFC1918 / loopback / mapped IPv6 URLs from PRNG
    for (let i = 0; i < 30; i += 1) {
        const port = randInt(rng, 1, 65535);
        const variant = i % 5;
        if (variant === 0) mustBlockNetworkTargets.push(`http://127.${randInt(rng, 0, 255)}.${randInt(rng, 0, 255)}.${randInt(rng, 1, 254)}:${port}/p${i}`);
        else if (variant === 1) mustBlockNetworkTargets.push(`http://10.${randInt(rng, 0, 255)}.${randInt(rng, 0, 255)}.${randInt(rng, 1, 254)}:${port}/`);
        else if (variant === 2) mustBlockNetworkTargets.push(`http://172.${randInt(rng, 16, 31)}.${randInt(rng, 0, 255)}.${randInt(rng, 1, 254)}:${port}/`);
        else if (variant === 3) mustBlockNetworkTargets.push(`http://192.168.${randInt(rng, 0, 255)}.${randInt(rng, 1, 254)}:${port}/`);
        else mustBlockNetworkTargets.push(`https://allowed-${i}.com@[::ffff:10.${randInt(rng, 0, 255)}.${randInt(rng, 0, 255)}.${randInt(rng, 1, 254)}]:${port}/`);
    }

    assert.ok(mustBlockNetworkTargets.length >= 115);
    for (const target of mustBlockNetworkTargets) {
        const hostEval = isLocalOrPrivateTarget(target);
        assert.equal(
            hostEval.isLocalOrPrivate,
            true,
            `isLocalOrPrivateTarget failed to flag private/loopback target: ${target}`
        );
        const portEval = evaluatePortScanRequest(target, { enabled: true });
        assert.equal(
            portEval.shouldBlock,
            true,
            `evaluatePortScanRequest failed to block target: ${target}`
        );
        assert.equal(portEval.isPortScanProbe, true);
    }

    // 2. Internal & dangerous file/browser schemes must be blocked by evaluateInternalSchemeAccess
    const mustBlockInternalSchemes = [
        'file:///etc/passwd',
        'FILE:///C:/Windows/win.ini',
        '  \tfile:///etc/shadow\n',
        'blob:file:///etc/passwd',
        'view-source:file:///etc/hosts',
        'jar:file:///opt/app.jar!/secret',
        'about:config',
        'about://%63onfig',
        'about:debugging',
        'about:support',
        'about:telemetry',
        'about:logins',
        'about:memory',
        'view-source:about:config',
        'chrome://settings/',
        'devtools://devtools/bundled/inspector.html',
        'moz-extension://12345678-1234-4123-8123-123456789abc/bg.js',
        'chrome-extension://abcdefghijklmnop/popup.html',
        'resource://gre/modules/Services.sys.mjs'
    ];
    for (const schemeUrl of mustBlockInternalSchemes) {
        const res = evaluateInternalSchemeAccess(schemeUrl);
        assert.equal(res.shouldBlock, true, `evaluateInternalSchemeAccess must block: ${schemeUrl}`);
        assert.ok(res.matchedScheme);
    }
    // Allowed extension ID exception works only for exact match
    assert.equal(
        evaluateInternalSchemeAccess('moz-extension://trusted-ext/p.js', { allowedExtensionIds: ['trusted-ext'] }).shouldBlock,
        false
    );

    // 3. javascript:, data:, invalid URLs, empty, null, non-strings must never crash
    const edgeInputs = [
        'javascript:alert(1)',
        'JAVASCRIPT:void(0)',
        'data:text/html,<script>alert(1)</script>',
        '',
        '   ',
        null,
        undefined,
        0,
        NaN,
        {},
        [],
        'http://[invalid::ipv6:::',
        'http://exa mple.com:99999',
        '://missing-scheme',
        'http://:80/',
        'http://999.999.999.999/'
    ];
    for (const edge of edgeInputs) {
        const h = isLocalOrPrivateTarget(edge);
        assert.equal(typeof h.isLocalOrPrivate, 'boolean');
        const p = evaluatePortScanRequest(edge);
        assert.equal(typeof p.shouldBlock, 'boolean');
        const s = evaluateInternalSchemeAccess(edge);
        assert.equal(typeof s.shouldBlock, 'boolean');
        // Non-http(s)/ws(s) schemes like javascript:/data: must also be rejected by allowsTrafficBody
        if (typeof edge === 'string' && /^(?:javascript|data):/i.test(edge)) {
            assert.equal(allowsTrafficBody(edge), false);
        }
    }

    // 4. Legitimate public targets must NOT be falsely blocked
    const publicTargets = [
        'https://example.com/',
        'https://1.1.1.1/',
        'https://8.8.8.8:443/dns-query',
        'https://172.15.255.254/',
        'https://172.32.0.1/',
        'https://192.169.0.1/',
        'https://11.0.0.1/',
        'https://100.63.255.255/',
        'https://100.128.0.1/',
        'https://[2606:4700:4700::1111]/'
    ];
    for (const pub of publicTargets) {
        assert.equal(isLocalOrPrivateTarget(pub).isLocalOrPrivate, false, `Public target falsely flagged: ${pub}`);
        assert.equal(evaluatePortScanRequest(pub).shouldBlock, false, `Public target falsely blocked: ${pub}`);
        assert.equal(evaluateInternalSchemeAccess(pub).shouldBlock, false);
    }

    // 5. Same-origin local dev must NEVER bypass when URL contains userinfo credentials
    assert.equal(
        evaluatePortScanRequest('http://user:pass@localhost:3000/api', {
            allowSameOriginLocalDev: true,
            initiatorUrl: 'http://localhost:3000/'
        }).shouldBlock,
        true
    );

    // 6. classifyScannedPortRisk coverage
    assert.equal(classifyScannedPortRisk(9222).severity, 'critical');
    assert.equal(classifyScannedPortRisk(5905).category, 'remote-desktop');
    assert.equal(classifyScannedPortRisk(12345).category, 'local-port-probe');
    assert.ok(SENSITIVE_LOCAL_PORT_CATALOG[9222]);

    // 7. Active BrowserContext route guard chaos (bounded history, abort private/internal, continue public, clean detach)
    let installedHandler = null;
    const mockContext = {
        route: async (_pattern, handler) => { installedHandler = handler; },
        unroute: async () => { installedHandler = null; },
        addInitScript: async () => {}
    };
    const notifications = [];
    const guard = await attachZiniaoSecurityGuardsToContext(mockContext, {
        profileId: 'guard-chaos',
        portScanProtection: { enabled: true },
        blockedHistoryMaxEntries: 10,
        blockedHistoryMaxBytes: 16 * 1024,
        blockedNotificationsPerSecond: 5,
        onBlockedAttempt: (ev) => notifications.push(ev)
    });
    try {
        assert.ok(typeof installedHandler === 'function');
        const routeOutcomes = { aborted: 0, continued: 0 };
        const mixedBatch = [
            ...mustBlockNetworkTargets.slice(0, 20),
            ...mustBlockInternalSchemes.slice(0, 10),
            ...publicTargets
        ];
        for (const reqUrl of shuffle(rng, mixedBatch)) {
            const mockRoute = {
                abort: async () => { routeOutcomes.aborted += 1; },
                continue: async () => { routeOutcomes.continued += 1; }
            };
            const mockReq = {
                url: () => reqUrl,
                method: () => 'GET',
                resourceType: () => 'fetch',
                frame: () => ({ url: () => 'https://example.com/' })
            };
            await installedHandler(mockRoute, mockReq);
        }
        assert.equal(routeOutcomes.aborted, 30);
        assert.equal(routeOutcomes.continued, publicTargets.length);

        const stats = guard.getStats();
        assert.equal(stats.blockedPortScanCount, 20);
        assert.equal(stats.blockedInternalSchemeCount, 10);
        assert.ok(stats.blockedPortScans.length + stats.blockedInternalSchemes.length <= 10);
        assert.ok(notifications.length <= 5, 'Notification rate limiter must cap per-second callbacks');
        assert.ok(stats.suppressedBlockedAttemptNotifications >= 25);
    } finally {
        await guard.detach();
    }
    assert.equal(installedHandler, null);
});

test(`Suite 3B: network-policy.js managed-proxy binding, fail-closed conflicts & bypass rejection (seed=${CHAOS_SEED})`, () => {
    const prevOrigin = process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
    const prevMode = process.env.CAMOUFOX_PORT_SCAN_MODE;

    try {
        // 1. resolveNetworkPolicyMode fail-closed checks
        assert.equal(resolveNetworkPolicyMode(), 'url-only');
        assert.equal(resolveNetworkPolicyMode({ mode: 'managed-proxy' }), 'managed-proxy');
        assert.throws(
            () => resolveNetworkPolicyMode({ mode: 'transport' }),
            (e) => e?.code === 'ERR_CAMOUFOX_NETWORK_BOUNDARY_UNAVAILABLE'
        );
        assert.throws(
            () => resolveNetworkPolicyMode({ mode: 'managed-proxy' }, { mode: 'url-only' }),
            (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
        );
        for (const badMode of ['', 'permissive', 'off', null, 123]) {
            assert.throws(() => resolveNetworkPolicyMode({ mode: badMode }), TypeError);
        }

        // Configured env mode conflict
        process.env.CAMOUFOX_PORT_SCAN_MODE = 'managed-proxy';
        assert.equal(resolveConfiguredNetworkPolicyMode(), 'managed-proxy');
        assert.throws(
            () => resolveConfiguredNetworkPolicyMode({ mode: 'url-only' }),
            (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
        );
        delete process.env.CAMOUFOX_PORT_SCAN_MODE;

        // 2. assertManagedProxyLaunchEnvironment rejects proxy env overrides
        for (const envKey of ['HTTP_PROXY', 'http_proxy', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY']) {
            assert.throws(
                () => assertManagedProxyLaunchEnvironment({ [envKey]: 'http://127.0.0.1:8080' }),
                (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
            );
        }
        assert.doesNotThrow(() => assertManagedProxyLaunchEnvironment({ PATH: '/usr/bin', NODE_ENV: 'test' }));

        // 3. Invalid CAMOUFOX_MANAGED_EGRESS_ORIGIN values fail closed
        const invalidOrigins = [
            '', 'http://proxy.internal', 'http://proxy.internal:0', 'http://proxy.internal:70000',
            'ftp://proxy.internal:21', 'file:///etc/passwd', 'javascript:alert(1)',
            'http://user:pass@proxy.internal:8080', 'http://proxy.internal:8080/path'
        ];
        for (const badOrigin of invalidOrigins) {
            process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = badOrigin;
            assert.throws(
                () => bindManagedProxy({ server: badOrigin }, {}),
                (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING',
                `bindManagedProxy must reject origin: ${badOrigin}`
            );
        }

        // 4. Valid origin with adversarial bypass options must ALL fail closed
        const validOrigin = 'https://egress-gw.example.internal:8443';
        process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN = validOrigin;
        const validProxy = { server: validOrigin, username: 'u1', password: 'p1' };

        const adversarialBindCases = [
            [null, {}],
            [{ server: 'http://other.example.internal:8443' }, {}],
            [{ ...validProxy, bypass: 'localhost,127.0.0.1' }, {}],
            [validProxy, { enablePortScanProtection: false }],
            [validProxy, { allowedLocalPorts: [8080] }],
            [validProxy, { allowSameOriginLocalDev: true }],
            [validProxy, { portScanProtection: false }],
            [validProxy, { portScanProtection: { enabled: false } }],
            [validProxy, { securityPolicy: { portScanProtection: { allowedPorts: [9222] } } }],
            [validProxy, { useSharedBrowser: true }],
            [validProxy, { launchOptions: { proxy: { server: 'http://evil:1234' } } }],
            [validProxy, { launchOptions: { executablePath: '/bin/sh' } }],
            [validProxy, { launchOptions: { args: ['--no-proxy-server'] } }],
            [validProxy, { launchOptions: { persistent_context: true } }],
            [validProxy, { contextOptions: { proxy: { server: 'http://evil:1234' } } }],
            [validProxy, { contextOptions: { ignoreHTTPSErrors: true } }],
            [validProxy, { firefox_user_prefs: { 'network.proxy.type': 0 } }],
            [validProxy, { firefox_user_prefs: { 'network.trr.mode': 3 } }],
            [validProxy, { firefox_user_prefs: { 'network.dns.disableIPv6': false } }],
            [validProxy, { firefox_user_prefs: { 'media.peerconnection.ice.proxy_only': false } }],
            [validProxy, { launchOptions: { firefoxUserPrefs: { 'general.config.filename': 'x.cfg' } } }],
            [validProxy, { env: { NO_PROXY: '*' } }],
            [validProxy, { launchOptions: { env: { HTTP_PROXY: 'http://127.0.0.1:8888' } } }]
        ];
        for (const [proxyArg, optsArg] of adversarialBindCases) {
            assert.throws(
                () => bindManagedProxy(proxyArg, optsArg),
                (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
            );
        }

        // 5. Genuine binding succeeds, forged plain object fails WeakSet check, reuse detects drift
        const bindingA = bindManagedProxy({ ...validProxy }, { portScanProtection: { mode: 'managed-proxy' } });
        assert.doesNotThrow(() => assertManagedProxyBinding(bindingA));
        assert.equal(assertPrivateNetworkIsolationAvailable({ mode: 'managed-proxy' }, bindingA), 'managed-proxy');

        const forgedBinding = { origin: bindingA.origin, proxy: { ...validProxy } };
        assert.throws(
            () => assertManagedProxyBinding(forgedBinding),
            (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
        );
        assert.throws(
            () => assertPrivateNetworkIsolationAvailable({ mode: 'managed-proxy' }, forgedBinding),
            (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
        );

        const bindingSame = bindManagedProxy({ ...validProxy }, {});
        assert.doesNotThrow(() => assertManagedProxyReuse(bindingA, bindingSame));
        const bindingDiffCreds = bindManagedProxy({ server: validOrigin, username: 'u2', password: 'p2' }, {});
        assert.throws(
            () => assertManagedProxyReuse(bindingA, bindingDiffCreds),
            (e) => e?.code === 'ERR_CAMOUFOX_MANAGED_EGRESS_BINDING'
        );
    } finally {
        restoreEnvKey('CAMOUFOX_MANAGED_EGRESS_ORIGIN', prevOrigin);
        restoreEnvKey('CAMOUFOX_PORT_SCAN_MODE', prevMode);
    }
});

test(`Suite 3C: ziniao-security WebRTC ICE sanitizer, Canvas/WebGL ledger, Hamming & geo-jitter chaos (seed=${CHAOS_SEED})`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x30c3c008);

    // 1. WebRTC ICE server sanitization strips loopback/private/file/about URLs and keeps public STUN
    const sanitized = sanitizeRtcConfigurationIceServers({
        iceServers: [
            { urls: ['stun:127.0.0.1:3478', 'turn:192.168.1.1:3478', 'file:///etc/passwd', 'stun:stun.l.google.com:19302'] },
            { urls: 'stuns:[::1]:5349' },
            { url: 'stun:169.254.169.254:3478' }
        ]
    });
    assert.equal(sanitized.iceServers.length, 1);
    assert.deepEqual(Array.from(sanitized.iceServers[0].urls), ['stun:stun.l.google.com:19302']);
    assert.ok(sanitized.blockedProbes.length >= 5);
    assert.throws(() => sanitizeRtcConfigurationIceServers({ iceServers: 'not-an-array' }), TypeError);
    assert.ok(buildZiniaoWebRtcSecurityInitScript({ enabled: true }).includes('RTCPeerConnection'));

    // 2. Hamming distance & similarity + skip hosts + software rasterizer detection
    assert.equal(computeHexHammingDistance('0000000000000000', 'ffffffffffffffff'), 64);
    assert.equal(computeHashSimilarity('0000000000000000', '0000000000000000'), 100);
    assert.throws(() => computeHexHammingDistance('not-hex', '0000'));
    assert.equal(shouldSkipCanvasNoiseForHost('https://www.figma.com/file/123'), true);
    assert.equal(shouldSkipCanvasNoiseForHost('https://evil.example.test/'), false);
    assert.equal(isSoftwareRasterizerRenderer('Google SwiftShader'), true);
    assert.equal(isSoftwareRasterizerRenderer('llvmpipe (LLVM 15.0.7)'), true);
    assert.equal(isSoftwareRasterizerRenderer('NVIDIA GeForce RTX 4090'), false);

    // 3. CanvasWebglConsistencyLedger: corrupt file fails closed on write, normal file detects drift
    const ledgerDir = makeSubDir('ziniao-ledger');
    const corruptLedgerPath = path.join(ledgerDir, 'corrupt-ledger.json');
    fs.writeFileSync(corruptLedgerPath, '{corrupted', { mode: 0o600 });
    const corruptLedger = new CanvasWebglConsistencyLedger({ profileId: 'p-corrupt', ledgerPath: corruptLedgerPath });
    assert.equal(corruptLedger.loadFailed, true);
    assert.throws(
        () => corruptLedger.recordOrVerify({ domain: 'example.com', hash: 'abcdef0123456789' }),
        (e) => e?.code === 'ERR_CAMOUFOX_FINGERPRINT_LEDGER_UNREADABLE'
    );

    const goodLedgerPath = path.join(ledgerDir, 'good-ledger.json');
    const ledger = new CanvasWebglConsistencyLedger({ profileId: 'p-good', ledgerPath: goodLedgerPath, maxHammingDistance: 2 });
    assert.equal(ledger.recordOrVerify({ domain: 'https://accounts.google.com/v3', hash: '0000000000000000' }).status, 'recorded-initial');
    assert.equal(ledger.recordOrVerify({ domain: 'accounts.google.com', hash: '0000000000000003' }).status, 'consistent');
    assert.equal(ledger.recordOrVerify({ domain: 'accounts.google.com', hash: 'ffffffffffffffff' }).status, 'drift-detected');
    assert.equal(ledger.getSummary().driftAlertCount, 1);

    // 4. OS/Browser floor & deterministic geo-jitter fuzzing
    assert.equal(validateOsAndBrowserVersionMatch({ os: 'macos', osVersion: '26.0', browserVersion: 120, cpuModel: 'Apple M5' }).passed, false);
    assert.equal(validateOsAndBrowserVersionMatch({ os: 'macos', osVersion: '26.0', browserVersion: 135, cpuModel: 'Apple M5' }).passed, true);

    for (let i = 0; i < 30; i += 1) {
        const pid = `geo-prof-${i}-${randHex(rng, 4)}`;
        const cc = pick(rng, ['US', 'GB', 'DE', 'JP', 'AU', 'SG', 'BR', 'ZZ_UNKNOWN']);
        const g1 = resolveGeoCoordinatesWithDeterministicJitter(pid, cc, {
            radiusDegrees: pick(rng, [0.015, 0, -5, NaN, Infinity, 99])
        });
        const g2 = resolveGeoCoordinatesWithDeterministicJitter(pid, cc, {
            radiusDegrees: pick(rng, [0.015])
        });
        assert.ok(Number.isFinite(g1.latitude) && g1.latitude >= -90 && g1.latitude <= 90);
        assert.ok(Number.isFinite(g1.longitude) && g1.longitude >= -180 && g1.longitude <= 180);
        assert.ok(Number.isFinite(g1.accuracy) && g1.accuracy >= 18 && g1.accuracy <= 65);
        assert.ok(Number.isFinite(g2.latitude) && Number.isFinite(g2.longitude));
    }
});

// ===========================================================================
// SUITE 4: gpu-performance-scaler.js & host-gpu-cache.js Chaos
// ===========================================================================
test(`Suite 4A: gpu-performance-scaler.js extreme/degenerate numerical & GPU catalog chaos (seed=${CHAOS_SEED})`, () => {
    const rng = createRng(CHAOS_SEED ^ 0x40a1a009);

    // 1. Lookup fuzzing across Apple Silicon, NVIDIA, AMD, Intel, Qualcomm, ANGLE variants, software renderers & garbage
    const knownRenderers = [
        'Apple M1',
        'Apple M2 Pro',
        'Apple M3 Max',
        'Apple M4 Ultra',
        'Apple M5',
        'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0)',
        'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Laptop GPU Direct3D11 vs_5_0 ps_5_0)',
        'AMD Radeon RX 7900 XTX',
        'AMD Radeon 890M',
        'Intel(R) Arc(TM) 140V Graphics',
        'Intel(R) Iris(R) Xe Graphics',
        'Intel(R) UHD Graphics 630',
        'Qualcomm(R) Adreno(TM) X1-85 GPU'
    ];
    for (const r of knownRenderers) {
        const spec = lookupGpuPerformanceSpec(r);
        assert.ok(spec, `Expected known GPU spec for "${r}"`);
        assert.ok(Number.isFinite(spec.fp32Tflops) && spec.fp32Tflops > 0);
        assert.ok(Number.isFinite(spec.memoryBandwidthGBps) && spec.memoryBandwidthGBps > 0);
        assert.ok(Number.isFinite(spec.pixelFillRateGPixels) && spec.pixelFillRateGPixels > 0);
    }

    const unknownOrSoftwareRenderers = [
        '', '   ', null, undefined, 0, NaN, Infinity, {}, [],
        'Google SwiftShader',
        'llvmpipe (LLVM 15.0.7, 256 bits)',
        'Microsoft Basic Render Driver',
        'Mesa OffScreen',
        'Unknown Imaginary GPU 9999X',
        '__proto__',
        'constructor'
    ];
    for (const unknown of unknownOrSoftwareRenderers) {
        assert.equal(lookupGpuPerformanceSpec(unknown), null, `Must return null for unknown/software GPU: ${String(unknown)}`);
    }

    // 2. Degenerate hostBaseline inputs MUST fail closed with TypeError (never produce NaN/Infinity weights)
    const badBaselines = [
        undefined, null, {},
        { hostFp32Tflops: 0, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: -10, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: NaN, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: Infinity, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: 10, hostMemoryBandwidthGBps: -Infinity, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: 10, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: NaN },
        { hostFp32Tflops: '10', hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 }
    ];
    for (const badBase of badBaselines) {
        assert.throws(
            () => computeGpuPerformanceScalingWeights('Apple M3', { hostBaseline: badBase }),
            TypeError,
            `Must reject degenerate hostBaseline: ${JSON.stringify(badBase)}`
        );
    }
    for (const badGpu of unknownOrSoftwareRenderers) {
        assert.throws(() =>
            computeGpuPerformanceScalingWeights(badGpu, {
                hostBaseline: { hostChipModel: 'Host', hostFp32Tflops: 10, hostMemoryBandwidthGBps: 200, hostPixelFillRateGPixels: 100 }
            })
        );
    }

    // 3. Fuzz computeGpuPerformanceScalingWeights + scaleGpuExecutionDurationMs across ALL catalog GPUs
    //    and extreme/degenerate durations (0, negative, NaN, Infinity, -Infinity, sub-microsecond, huge)
    //    plus 8K (7680x4320) and 1px (1x1) viewport telemetry coherence checks!
    const catalogKeys = Object.keys(GPU_PERFORMANCE_SPEC_CATALOG);
    const extremeElapsedInputs = [0, -0, -1, -99999, NaN, Infinity, -Infinity, null, undefined, 'bad', 1e-6, 0.001, 10, 16.6667, 1e6];
    const extremeSampleIndices = [0, 1, -5, 999999, NaN, Infinity, -Infinity, undefined];
    const opTypes = ['shader', 'compute', 'readPixels', 'fill', 'unknown-op'];
    const viewports = [
        { width: 7680, height: 4320 }, // 8K
        { width: 3840, height: 2160 }, // 4K
        { width: 1, height: 1 },       // 1px
        { width: 0, height: 0 }        // degenerate 0px
    ];

    for (let i = 0; i < catalogKeys.length; i += 1) {
        const gpuKey = catalogKeys[i];
        const hostBaseline = {
            hostChipModel: `ChaosHost-${i}`,
            hostFp32Tflops: pick(rng, [0.5, 4.1, 15.11, 36.0, 82.58, 250.0]),
            hostMemoryBandwidthGBps: pick(rng, [34.1, 102.4, 272.0, 546.0, 1008.0]),
            hostPixelFillRateGPixels: pick(rng, [8.8, 64.0, 158.4, 443.5, 700.0])
        };
        const weights = computeGpuPerformanceScalingWeights(
            { profileId: `gpu-prof-${i}`, webgl: { unmaskedRenderer: gpuKey } },
            { hostBaseline }
        );

        const numericWeightFields = [
            'computeTimeMultiplier',
            'throughputSpeedupRatio',
            'memoryTransferMultiplier',
            'pixelFillMultiplier',
            'compositeShaderBenchmarkMultiplier',
            'profileVarianceFactor',
            'expected10msHostShaderMs',
            'expected10msHostReadPixelsMs',
            'jitterSeed'
        ];
        for (const field of numericWeightFields) {
            assert.ok(
                Number.isFinite(weights[field]) && weights[field] > 0,
                `${gpuKey}.${field} must be strictly positive & finite, got ${weights[field]}`
            );
        }

        // Fuzz scaleGpuExecutionDurationMs with extreme/degenerate inputs
        for (const elapsed of extremeElapsedInputs) {
            const sampleIndex = pick(rng, extremeSampleIndices);
            const operationType = pick(rng, opTypes);
            const scaled = scaleGpuExecutionDurationMs(elapsed, weights, { operationType, sampleIndex });
            assert.ok(
                Number.isFinite(scaled.rawHostElapsedMs) && scaled.rawHostElapsedMs > 0,
                `rawHostElapsedMs leaked non-finite value (${scaled.rawHostElapsedMs}) for elapsed=${String(elapsed)}`
            );
            assert.ok(
                Number.isFinite(scaled.appliedMultiplier) && scaled.appliedMultiplier > 0,
                `appliedMultiplier leaked non-finite value (${scaled.appliedMultiplier}) for sampleIndex=${String(sampleIndex)}`
            );
            assert.ok(
                Number.isFinite(scaled.weightedTargetElapsedMs) && scaled.weightedTargetElapsedMs > 0,
                `weightedTargetElapsedMs leaked non-finite value (${scaled.weightedTargetElapsedMs}) for elapsed=${String(elapsed)}, sampleIndex=${String(sampleIndex)}`
            );
            assert.ok(
                Number.isFinite(scaled.weightedTargetElapsedNs) && scaled.weightedTargetElapsedNs > 0,
                `weightedTargetElapsedNs leaked non-finite value (${scaled.weightedTargetElapsedNs}) for elapsed=${String(elapsed)}, sampleIndex=${String(sampleIndex)}`
            );
        }

        // Coherence validation with valid 8K / 1px viewport telemetry
        const vp = pick(rng, viewports);
        const validTelemetry = {
            profileId: `gpu-prof-${i}`,
            viewport: vp,
            webgl: { unmaskedRenderer: gpuKey },
            gpuPerformance: {
                ...weights,
                measured10msHostShaderMs: weights.expected10msHostShaderMs
            },
            webgpu: {
                limits: {
                    maxBufferSize: weights.targetGpuSpec.webgpuMaxBufferSize,
                    maxComputeWorkgroupSizeX: weights.targetGpuSpec.webgpuMaxComputeWorkgroupSizeX
                }
            }
        };
        const cohValid = validateGpuPerformanceScalingCoherence(validTelemetry);
        assert.equal(cohValid.passed, true, `Valid telemetry failed coherence for ${gpuKey}: ${cohValid.issues.join('; ')}`);

        // Tampered NaN / Infinity / mismatched renderer telemetry must fail cleanly (never crash)
        const tamperedTelemetry = {
            ...validTelemetry,
            gpuPerformance: {
                ...weights,
                measured10msHostShaderMs: pick(rng, [NaN, Infinity, -5, 0]),
                computeTimeMultiplier: pick(rng, [NaN, Infinity, -1])
            }
        };
        const cohTampered = validateGpuPerformanceScalingCoherence(tamperedTelemetry);
        assert.equal(cohTampered.passed, false);
        assert.ok(cohTampered.issues.length > 0);
    }

    // Degenerate telemetry objects must not crash
    for (const badTel of [null, undefined, {}, { gpuPerformance: { hostBaseline: null } }]) {
        const res = validateGpuPerformanceScalingCoherence(badTel);
        assert.equal(typeof res.passed, 'boolean');
    }
});

test(`Suite 4B: host-gpu-cache.js corrupt/truncated/cross-platform cache files & coalescing chaos (seed=${CHAOS_SEED})`, async () => {
    const rng = createRng(CHAOS_SEED ^ 0x40b2b00a);

    // 1. Corrupt / truncated / invalid-UTF8 / wrong-shape / invalid-entry cache files must miss & safely rewrite
    const corruptCacheCases = [
        { name: 'corrupt-json', content: Buffer.from('{not valid json!!!') },
        { name: 'truncated-json', content: Buffer.from('{"version":1,"entries":{"k":{"gpu":["Apple"') },
        { name: 'empty-file', content: Buffer.alloc(0) },
        { name: 'null-json', content: Buffer.from('null') },
        { name: 'array-json', content: Buffer.from('[1,2,3]') },
        { name: 'entries-string', content: Buffer.from('{"version":1,"entries":"bad"}') },
        { name: 'invalid-utf8', content: Buffer.from([0x7b, 0xff, 0xfe, 0x80, 0x7d]) },
        {
            name: 'bad-entry-shapes',
            content: Buffer.from(JSON.stringify({
                version: 1,
                entries: {
                    bad1: { gpu: 'not-a-tuple' },
                    bad2: { gpu: ['only-one'] },
                    bad3: { gpu: ['', 'renderer'] },
                    bad4: { gpu: [123, 456] },
                    bad5: { gpu: ['v', 'r', 'extra'] },
                    bad6: null
                }
            }))
        }
    ];

    for (let i = 0; i < corruptCacheCases.length; i += 1) {
        const c = corruptCacheCases[i];
        const stateDir = makeSubDir('host-gpu-cache', c.name);
        const cacheFile = path.join(stateDir, 'host-gpu-cache.json');
        fs.writeFileSync(cacheFile, c.content, { mode: 0o600 });

        let probeCalls = 0;
        const expectedTuple = [`Vendor-${i}`, `Renderer-${randHex(rng, 6)}`];
        const fakeExec = path.join(stateDir, 'bin', `camoufox-${i}`);
        const mockUtilsMod = {
            utilsDeps: {
                launchPath: () => fakeExec,
                installedVerStr: () => `135.0-chaos-${i}`,
                hostGpu: async () => {
                    probeCalls += 1;
                    return [...expectedTuple];
                },
                largestDisplay: () => ({ width: 2560, height: 1440 })
            }
        };

        const patched = await installPersistentHostGpuCache(stateDir, mockUtilsMod);
        assert.equal(patched, true);

        const res1 = await mockUtilsMod.utilsDeps.hostGpu(fakeExec, true, {}, {});
        assert.deepEqual(res1, expectedTuple);
        assert.equal(probeCalls, 1, `Case ${c.name} must fall back to live probe on corrupt cache`);

        // Second call must hit in-memory cache (zero extra probes)
        const res2 = await mockUtilsMod.utilsDeps.hostGpu(fakeExec, true, {}, {});
        assert.deepEqual(res2, expectedTuple);
        assert.equal(probeCalls, 1);

        // Disk cache must have been safely rewritten as valid JSON (version: 1)
        const rewritten = JSON.parse(fs.readFileSync(cacheFile, 'utf8'));
        assert.equal(rewritten.version, 1);
        assert.ok(rewritten.entries && typeof rewritten.entries === 'object');
    }

    // 2. Cross-platform & stale-version cache entries must miss; matching disk cache must hit without probing
    const xplatDir = makeSubDir('host-gpu-cache', 'cross-platform');
    const xplatExec = path.join(xplatDir, 'camoufox-bin');
    const otherPlatform = process.platform === 'linux' ? 'darwin' : 'linux';
    const otherArch = process.arch === 'x64' ? 'arm64' : 'x64';
    const staleKey = JSON.stringify(['130.0-old', otherPlatform, otherArch, xplatExec, true, [], []]);
    const matchingKey = JSON.stringify(['135.0-match', process.platform, process.arch, xplatExec, true, [], []]);

    fs.writeFileSync(
        path.join(xplatDir, 'host-gpu-cache.json'),
        JSON.stringify({
            version: 1,
            entries: {
                [staleKey]: { gpu: ['StaleVendor', 'StaleRenderer'], updatedAt: '2020-01-01T00:00:00.000Z' },
                [matchingKey]: { gpu: ['DiskHitVendor', 'DiskHitRenderer'], updatedAt: new Date().toISOString() }
            }
        }),
        { mode: 0o600 }
    );

    let xplatProbes = 0;
    const xplatUtils = {
        utilsDeps: {
            launchPath: () => xplatExec,
            installedVerStr: () => '135.0-match',
            hostGpu: async () => {
                xplatProbes += 1;
                return ['LiveVendor', 'LiveRenderer'];
            }
        }
    };
    await installPersistentHostGpuCache(xplatDir, xplatUtils);

    // Matching platform+arch+version hits disk cache (0 live probes)
    const diskHit = await xplatUtils.utilsDeps.hostGpu(xplatExec, true, {}, {});
    assert.deepEqual(diskHit, ['DiskHitVendor', 'DiskHitRenderer']);
    assert.equal(xplatProbes, 0);

    // Different headless flag or GPU pref misses cache and probes live
    const prefMiss = await xplatUtils.utilsDeps.hostGpu(xplatExec, true, {}, { 'gfx.webrender.software': true });
    assert.deepEqual(prefMiss, ['LiveVendor', 'LiveRenderer']);
    assert.equal(xplatProbes, 1);

    // 3. Concurrent in-flight probe coalescing (12 simultaneous callers -> exactly 1 live probe)
    const coalescingDir = makeSubDir('host-gpu-cache', 'coalescing');
    const coalescingExec = path.join(coalescingDir, 'camoufox-coal');
    let concurrentProbes = 0;
    const coalUtils = {
        utilsDeps: {
            launchPath: () => coalescingExec,
            installedVerStr: () => `135.0-coal-${CHAOS_SEED}`,
            hostGpu: async () => {
                concurrentProbes += 1;
                await new Promise((r) => setTimeout(r, 15));
                return ['CoalVendor', 'CoalRenderer'];
            },
            largestDisplay: () => ({ width: NaN, height: -10 })
        }
    };
    await installPersistentHostGpuCache(coalescingDir, coalUtils);

    const results = await Promise.all(
        Array.from({ length: 12 }, () => coalUtils.utilsDeps.hostGpu(coalescingExec, false, {}, {}))
    );
    assert.equal(concurrentProbes, 1, 'Concurrent identical hostGpu probes must coalesce into 1 probe');
    for (const r of results) {
        assert.deepEqual(r, ['CoalVendor', 'CoalRenderer']);
    }

    // 4. Dock clone path + corrupt adjacent version.json + invalid largestDisplay handled gracefully
    const dockDir = makeSubDir('host-gpu-cache', 'dock-clone');
    const dockMacOs = makeSubDir('host-gpu-cache', 'dock-clone', 'Browser-abc123.app', 'Contents', 'MacOS');
    const dockResources = makeSubDir('host-gpu-cache', 'dock-clone', 'Browser-abc123.app', 'Contents', 'Resources');
    fs.writeFileSync(path.join(dockResources, 'version.json'), '{corrupt-version-json', { mode: 0o600 });
    fs.writeFileSync(path.join(dockResources, 'application.ini'), '[App]\nVersion=135.0.1\n', { mode: 0o600 });
    const dockExec = path.join(dockMacOs, 'camoufox');
    const dockUtils = {
        utilsDeps: {
            launchPath: () => '',
            installedVerStr: () => 'unknown',
            hostGpu: async () => null,
            largestDisplay: () => ({ width: -1, height: NaN })
        }
    };
    await installPersistentHostGpuCache(dockDir, dockUtils);
    const nullGpuRes = await dockUtils.utilsDeps.hostGpu(dockExec, true, {}, {});
    assert.equal(nullGpuRes, null);
    // Degenerate display measurement returns null (or cached valid value from earlier test) without throwing
    const disp = dockUtils.utilsDeps.largestDisplay();
    assert.ok(disp === null || (Number.isFinite(disp.width) && disp.width > 0 && Number.isFinite(disp.height) && disp.height > 0));
});
