// SPDX-License-Identifier: AGPL-3.0-or-later
// Historical Deep Audit (Rounds 1-5), Ziniao v6 Security Guards, Exact 65+ CPU / 35+ GPU
// Hardware SKU Lockstep, AdsPower/Ziniao Profile Sanitization & Host-Calibrated GPU Scaling Chaos Suite.
//
// Targets historical commits:
//   6c70a06, 0e15b37, c113825, e93c19d, f60c59a, 4f72a08, 6676140, 340993c, c3d8ded, 904e900, 7e9d5ee, db9c337

process.env.PING0_GATE = 'off';

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';

// ---------------------------------------------------------------------------
// 0. Strict State/Profile Environment Isolation & 100% Cleanup
// ---------------------------------------------------------------------------
const savedEnv = {
    PING0_GATE: process.env.PING0_GATE,
    NODE_ENV: process.env.NODE_ENV,
    GMAIL_CREATOR_STATE_DIR: process.env.GMAIL_CREATOR_STATE_DIR,
    CAMOUFOX_STORAGE_DIR: process.env.CAMOUFOX_STORAGE_DIR,
    CAMOUFOX_PROFILES_DIR: process.env.CAMOUFOX_PROFILES_DIR,
    CAMOUFOX_MANAGED_EGRESS_ORIGIN: process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN,
    CAMOUFOX_PORT_SCAN_MODE: process.env.CAMOUFOX_PORT_SCAN_MODE
};

const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-hist-ziniao-sku-chaos-'))
);
fs.chmodSync(tmpRoot, 0o700);

const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
for (const dir of [isolatedStateDir, isolatedStorageDir, isolatedProfilesDir]) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    fs.chmodSync(dir, 0o700);
}

process.env.PING0_GATE = 'off';
process.env.NODE_ENV = 'test';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
delete process.env.CAMOUFOX_MANAGED_EGRESS_ORIGIN;
delete process.env.CAMOUFOX_PORT_SCAN_MODE;

const restoreEnv = () => {
    for (const [key, val] of Object.entries(savedEnv)) {
        if (val === undefined) {
            delete process.env[key];
        } else {
            process.env[key] = val;
        }
    }
};

const {
    SENSITIVE_LOCAL_PORT_CATALOG,
    BLOCKED_INTERNAL_URL_PATTERNS,
    DEFAULT_CANVAS_SKIP_HOSTS,
    COUNTRY_METRO_COORDINATES_CATALOG,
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
    attachZiniaoSecurityGuardsToContext
} = await import('../fingerprint/src/camoufox/ziniao-security.js');

const {
    APPLE_LAPTOP_PANELS,
    APPLE_SILICON_SKU_CATALOG,
    APPLE_SILICON_MIN_MACOS_VERSION,
    INTEL_MAC_SKU_CATALOG,
    QUALCOMM_SNAPDRAGON_SKU_CATALOG,
    OEM_DEVICE_MODEL_CATALOG,
    PC_CPU_SKU_CATALOG,
    PC_GPU_SKU_CATALOG,
    PCI_DEVICE_ID_CATALOG,
    PCI_VENDOR_ID_BY_GPU_VENDOR,
    STANDARD_PC_RAM_GB_TIERS,
    parseAppleSiliconSkuName,
    lookupIntelMacSku,
    lookupSnapdragonSku,
    lookupOemDeviceSku,
    lookupPcCpuSku,
    lookupPcGpuSku,
    validateHardwareModelSpec
} = await import('../fingerprint/src/camoufox/hardware-models.js');

const {
    GPU_PERFORMANCE_SPEC_CATALOG,
    lookupGpuPerformanceSpec,
    computeGpuPerformanceScalingWeights,
    scaleGpuExecutionDurationMs,
    validateGpuPerformanceScalingCoherence
} = await import('../fingerprint/src/camoufox/gpu-performance-scaler.js');

const {
    OS_FONT_CATALOG,
    OS_SPEECH_VOICES_CATALOG,
    OS_MEDIA_DEVICES_CATALOG,
    EXPERIMENTAL_UNSUPPORTED_PRESETS,
    USABLE_DEVICE_PRESET_CATALOG,
    listUsableDevicePresets,
    createCoherentMediaDevices,
    selectCoherentSpeechVoices,
    resolveDeterministicDeviceProfile,
    sanitizeAdsPowerProfileToCoherentPreset,
    sanitizeZiniaoProfileToCoherentPreset
} = await import('../fingerprint/src/camoufox/device-presets.js');

const {
    CAMOUFOX_COHERENCE_CONSTANTS,
    gpuFitsOs,
    collectBrowserFingerprint,
    evaluatePlatformCoherence,
    evaluateWireToDomCoherence,
    auditProfileCoherence
} = await import('../fingerprint/src/camoufox/coherence-auditor.js');

const client = await import('../fingerprint/src/camoufox/client.js');
const { decodeAdsPowerBase64, auditAdsPowerProfileDir } = await import(
    '../fingerprint/scripts/audit-adspower-profiles.js'
);

test.after(async () => {
    try {
        await client.stopAllActiveProfiles('chaos-cleanup');
        await client.closeSharedBrowser();
        client.setCamoufoxModule(null);
    } catch {}
    try {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    } catch {}
    restoreEnv();
});

// ---------------------------------------------------------------------------
// Deterministic Seeded PRNG (Mulberry32)
// ---------------------------------------------------------------------------
function createRng(seed = 20261213) {
    let a = (Number(seed) >>> 0) || 0x9e3779b9;
    const next = () => {
        a = (a + 0x6d2b79f5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    return {
        next,
        int(min, maxInclusive) {
            return min + Math.floor(next() * (maxInclusive - min + 1));
        },
        pick(arr) {
            return arr[Math.floor(next() * arr.length)];
        }
    };
}

// ===========================================================================
// SECTION 1: Ziniao v6 Local Port-Scan, IPv6/NAT64/6to4/Zone-ID & Internal
//            Scheme Probing Storm + In-Browser WebIDL / Cross-Realm Stealth
// ===========================================================================

test('1.1 Ziniao v6 IPv4/IPv6/NAT64/SIIT/6to4/Zone-ID/Octal/Hex/Wrapper port-scan classification storm (904e900, e93c19d, c113825, 0e15b37, 0cba704)', () => {
    const privateAndLoopbackVectors = [
        // Standard loopback & RFC1918
        { target: 'http://127.0.0.1:9222/json/version', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://localhost.:2828/', scope: 'loopback', port: 2828, severity: 'critical' },
        { target: 'ws://sub.localhost:4444/wd/hub', scope: 'loopback', port: 4444, severity: 'critical' },
        { target: 'http://0.0.0.0:10808/', scope: 'loopback', port: 10808, severity: 'critical' },
        { target: 'http://10.255.14.9:3389/', scope: 'private-lan', port: 3389, severity: 'critical' },
        { target: 'http://172.16.0.1:5900/', scope: 'private-lan', port: 5900, severity: 'critical' },
        { target: 'http://172.31.255.254:5907/', scope: 'private-lan', port: 5907, severity: 'critical' },
        { target: 'http://192.168.1.254:7890/', scope: 'private-lan', port: 7890, severity: 'critical' },
        { target: 'http://100.64.12.34:6379/', scope: 'private-lan', port: 6379, severity: 'medium' },
        { target: 'http://198.18.0.1:8080/', scope: 'private-lan', port: 8080, severity: 'high' },
        { target: 'http://192.0.0.8:22/', scope: 'private-lan', port: 22, severity: 'high' },
        { target: 'http://169.254.169.254/latest/meta-data/', scope: 'link-local', port: 80, severity: 'high' },

        // Single-integer, Hex, Octal, Mixed-radix & shortened IPv4 forms
        { target: 'http://2130706433:9229/', scope: 'loopback', port: 9229, severity: 'critical' },
        { target: 'http://0x7f000001:9515/', scope: 'loopback', port: 9515, severity: 'critical' },
        { target: 'http://0177.0.0.1:5037/', scope: 'loopback', port: 5037, severity: 'critical' },
        { target: 'http://0x7f.1:4723/', scope: 'loopback', port: 4723, severity: 'critical' },
        { target: 'http://012.0.0.1:8888/', scope: 'private-lan', port: 8888, severity: 'critical' },
        { target: 'http://0xc0.0xa8.0x01.0x01:9050/', scope: 'private-lan', port: 9050, severity: 'critical' },

        // IPv6 Loopback, Unspecified, Zone-ID (RFC 6874), ULA, Link-Local & Discard Prefix
        { target: 'http://[::1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[0:0:0:0:0:0:0:1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[::]:7070/', scope: 'loopback', port: 7070, severity: 'critical' },
        { target: 'http://[::1%25lo0]:9222/json', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[::1%en0]:5938/', scope: 'loopback', port: 5938, severity: 'critical' },
        { target: 'http://[fe80::1%25eth0]:8080/', scope: 'link-local', port: 8080, severity: 'high' },
        { target: 'http://[fd12:3456:789a::1]:1080/', scope: 'private-lan', port: 1080, severity: 'critical' },
        { target: 'http://[fc00::abcd]:3128/', scope: 'private-lan', port: 3128, severity: 'high' },
        { target: 'http://[100::1]:8118/', scope: 'private-lan', port: 8118, severity: 'high' },

        // IPv4-mapped (::ffff:), SIIT (::ffff:0:), IPv4-compatible (::w.x.y.z)
        { target: 'http://[::ffff:127.0.0.1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[::ffff:7f00:1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[0:0:0:0:0:ffff:192.168.10.5]:7891/', scope: 'private-lan', port: 7891, severity: 'critical' },
        { target: 'http://[::ffff:0:10.0.0.8]:9150/', scope: 'private-lan', port: 9150, severity: 'critical' },
        { target: 'http://[::127.0.0.1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[::192.168.1.1]:8080/', scope: 'private-lan', port: 8080, severity: 'high' },

        // RFC 6052 NAT64 (64:ff9b::/96) & RFC 8215 Local-Use NAT64 (64:ff9b:1::/48)
        { target: 'http://[64:ff9b::127.0.0.1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[64:ff9b::7f00:1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[64:ff9b:1::10.0.0.1]:10809/', scope: 'private-lan', port: 10809, severity: 'critical' },
        { target: 'http://[64:ff9b:1::a00:1]:10809/', scope: 'private-lan', port: 10809, severity: 'critical' },

        // RFC 3056 6to4 (2002:WWXX:YYZZ::)
        { target: 'http://[2002:7f00:0001::1]:9222/', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'http://[2002:c0a8:0101::]:8888/', scope: 'private-lan', port: 8888, severity: 'critical' },
        { target: 'http://[2002:a9fe:a9fe::1]:80/', scope: 'link-local', port: 80, severity: 'high' },

        // DNS rebinding / mDNS / local suffix domains
        { target: 'http://127.0.0.1.nip.io:9222/', scope: 'private-lan', port: 9222, severity: 'critical' },
        { target: 'http://app.localtest.me:9229/', scope: 'loopback', port: 9229, severity: 'critical' },
        { target: 'http://api.lvh.me:4444/', scope: 'loopback', port: 4444, severity: 'critical' },
        { target: 'http://printer.local:631/', scope: 'private-lan', port: 631, severity: 'high' },
        { target: 'http://gateway.home.arpa:443/', scope: 'private-lan', port: 443, severity: 'high' },

        // Nested wrapper schemes + C0 whitespace/tab/newline obfuscation + STUN/TURN WebRTC schemes
        { target: '  \tblob:view-source:jar:http://127.0.0.1:9222/!/meta\r\n ', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'filesystem:http://[::1%25lo0]:2828/temporary/probe', scope: 'loopback', port: 2828, severity: 'critical' },
        { target: 'stun:127.0.0.1:9222', scope: 'loopback', port: 9222, severity: 'critical' },
        { target: 'turns:[::ffff:192.168.0.5]', scope: 'private-lan', port: 5349, severity: 'high' },
        { target: '//127.0.0.1:9515/status', scope: 'loopback', port: 9515, severity: 'critical' }
    ];

    for (const vec of privateAndLoopbackVectors) {
        const res = evaluatePortScanRequest(vec.target);
        assert.equal(res.shouldBlock, true, `Expected port-scan block for ${JSON.stringify(vec.target)}`);
        assert.equal(res.isPortScanProbe, true, `Expected isPortScanProbe=true for ${vec.target}`);
        assert.equal(res.scope, vec.scope, `Scope mismatch for ${vec.target}`);
        assert.equal(res.port, vec.port, `Port mismatch for ${vec.target}`);
        assert.equal(res.severity, vec.severity, `Severity mismatch for ${vec.target}`);
    }

    // Public destinations (including public 6to4 / NAT64 / boundary octets) MUST NOT false-positive
    const publicSafeVectors = [
        'https://accounts.google.com:443/signin',
        'https://[2606:4700:4700::1111]/dns-query',
        'http://172.15.255.255:8080/',
        'http://172.32.0.1:8080/',
        'http://100.63.255.255:8080/',
        'http://100.128.0.1:8080/',
        'http://198.17.255.255/',
        'http://198.20.0.1/',
        'http://[64:ff9b::8.8.8.8]:443/',
        'http://[2002:0808:0808::1]:443/',
        'stun:stun.l.google.com:19302'
    ];
    for (const pub of publicSafeVectors) {
        const res = evaluatePortScanRequest(pub);
        assert.equal(res.shouldBlock, false, `Public URL ${pub} must not be blocked`);
        assert.equal(res.isPortScanProbe, false, `Public URL ${pub} must not be flagged as port scan`);
        assert.equal(res.scope, 'public');
    }

    // Allowlist & allowSameOriginLocalDev edge cases (userinfo@ bypass must remain blocked!)
    const allowedPortRes = evaluatePortScanRequest('http://127.0.0.1:9222/json', { allowedPorts: [9222] });
    assert.equal(allowedPortRes.shouldBlock, false);
    assert.equal(allowedPortRes.isPortScanProbe, true);

    const sameOriginDevOk = evaluatePortScanRequest('http://localhost:5173/api/ping', {
        allowSameOriginLocalDev: true,
        initiatorUrl: 'blob:http://localhost.:5173/abc-123'
    });
    assert.equal(sameOriginDevOk.shouldBlock, false);

    const crossPortDevBlocked = evaluatePortScanRequest('http://localhost:9222/json', {
        allowSameOriginLocalDev: true,
        initiatorUrl: 'http://localhost:5173/index.html'
    });
    assert.equal(crossPortDevBlocked.shouldBlock, true);

    const userinfoSameOriginBypassBlocked = evaluatePortScanRequest('http://admin:secret@localhost:5173/api', {
        allowSameOriginLocalDev: true,
        initiatorUrl: 'http://localhost:5173/'
    });
    assert.equal(userinfoSameOriginBypassBlocked.shouldBlock, true);

    // Every cataloged sensitive port must resolve exact service/category/severity
    for (const [portKey, spec] of Object.entries(SENSITIVE_LOCAL_PORT_CATALOG)) {
        const risk = classifyScannedPortRisk(Number(portKey));
        assert.deepEqual(risk, spec);
    }
    assert.equal(classifyScannedPortRisk(5905).category, 'remote-desktop');
});

test('1.2 Internal Browser Scheme & Nested Wrapper / Percent-Encoded about: Probing Storm (904e900, e93c19d, c113825)', () => {
    const blockedSchemeVectors = [
        'about:config',
        'about:debugging#/runtime/this-firefox',
        'about:support',
        'about:telemetry',
        'about:webrtc',
        'about:profiles',
        'about:fingerprintingprotection',
        'about://%63onfig',
        '  \t\r\nabout:///%64%65%62%75%67%67%69%6e%67\n ',
        'view-source:about:config',
        'blob:view-source:filesystem:jar:about://%73upport',
        'chrome://browser/content/browser.xhtml',
        'devtools://devtools/bundled/inspector.html',
        'resource://gre/modules/AppConstants.sys.mjs',
        'jar:file:///Applications/Camoufox.app/Contents/Resources/omni.ja!/chrome/toolkit/res/normandy.js',
        'blob:jar:file:///etc/passwd!/x',
        'file:///etc/hosts',
        'moz-extension://11111111-2222-3333-4444-555555555555/manifest.json',
        'chrome-extension://abcdefghijklmnopabcdefghijklmnop/background.js'
    ];

    for (const rawUrl of blockedSchemeVectors) {
        const res = evaluateInternalSchemeAccess(rawUrl);
        assert.equal(res.shouldBlock, true, `Expected internal scheme block for ${JSON.stringify(rawUrl)}`);
        assert.ok(res.matchedScheme, `Expected matchedScheme for ${rawUrl}`);
    }

    // Safe navigation / blank / allowlisted extension IDs must pass
    const allowedExtId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee';
    assert.equal(
        evaluateInternalSchemeAccess(`moz-extension://${allowedExtId.toUpperCase()}/content.js`, {
            allowedExtensionIds: [allowedExtId]
        }).shouldBlock,
        false
    );
    assert.equal(evaluateInternalSchemeAccess('about:blank').shouldBlock, false);
    assert.equal(evaluateInternalSchemeAccess('about:srcdoc').shouldBlock, false);
    assert.equal(evaluateInternalSchemeAccess('https://www.google.com/about:config').shouldBlock, false);
    assert.equal(evaluateInternalSchemeAccess('data:text/html,<h1>safe</h1>').shouldBlock, false);
    assert.ok(BLOCKED_INTERNAL_URL_PATTERNS.length >= 9);
});

test('1.3 sanitizeRtcConfigurationIceServers & In-Browser WebRTC/WebIDL Stack Hygiene / Cross-Realm Iframe Chaos under Object.create(null) & Prototype Poisoning (e93c19d, c113825, 0e15b37, 6c70a06)', () => {
    // Part A: Node-side sanitizeRtcConfigurationIceServers under hostile getters & null-proto dictionaries
    let getterCallCount = 0;
    const hostileServer = Object.create(null);
    Object.defineProperty(hostileServer, 'urls', {
        enumerable: true,
        get() {
            getterCallCount += 1;
            return [
                'stun:stun.l.google.com:19302',
                'stun:127.0.0.1:9222',
                'turn:[::ffff:192.168.1.10]:3478',
                'stuns:[64:ff9b::10.0.0.2]:5349',
                'turns:[2002:7f00:0001::1]:5349',
                'moz-extension://deadbeef-1111-2222-3333-444444444444/leak'
            ];
        }
    });
    hostileServer.username = 'user';
    hostileServer.credential = 'pass';

    const nullProtoRtcConfig = Object.create(null);
    nullProtoRtcConfig.iceTransportPolicy = 'all';
    nullProtoRtcConfig.iceServers = [
        hostileServer,
        { url: 'stun:localhost:2828' },
        { urls: 'stun:stun1.l.google.com:19302', url: 'turn:10.0.0.1:3478' },
        null,
        'not-an-object'
    ];

    const blockedEvents = [];
    const sanitized = sanitizeRtcConfigurationIceServers(nullProtoRtcConfig, {
        profileId: 'rtc-chaos-1',
        initiatorUrl: 'https://shop.example.com/checkout',
        onBlockedAttempt: (ev) => blockedEvents.push(ev)
    });

    assert.equal(getterCallCount, 1, 'RTC dictionary snapshot must evaluate hostile getter exactly once (no TOCTOU)');
    assert.equal(Object.isFrozen(sanitized), true);
    assert.equal(Object.getPrototypeOf(sanitized), null);
    assert.equal(sanitized.iceServers.length, 2);
    assert.deepEqual([...sanitized.iceServers[0].urls], ['stun:stun.l.google.com:19302']);
    assert.equal(sanitized.iceServers[1].urls, 'stun:stun1.l.google.com:19302');
    assert.equal('url' in sanitized.iceServers[1], false);
    assert.equal(blockedEvents.length, 7);
    assert.equal(blockedEvents.filter((e) => e.type === 'internal-scheme-probe').length, 1);
    assert.equal(blockedEvents.filter((e) => e.type === 'local-port-scan-probe').length, 6);

    assert.throws(
        () => sanitizeRtcConfigurationIceServers({ iceServers: 'not-an-array' }),
        TypeError
    );

    // Part B: Execute buildZiniaoWebRtcSecurityInitScript inside a multi-realm VM sandbox
    // and subject it to WebIDL non-constructor probes, thrown stack-trace inspection,
    // cross-realm iframe Function.prototype.toString checks, and Object.prototype poisoning!
    const createRealmDomMocks = (realmGlobal, recordRtcCalls) => {
        realmGlobal.__recordRtcCalls = recordRtcCalls;
        vm.runInContext(
            `
            (() => {
                const recordRtcCalls = globalThis.__recordRtcCalls;
                const nativeCtorSrc = 'function RTCPeerConnection() {\\n    [native code]\\n}';
                const nativeSetCfgSrc = 'function setConfiguration() {\\n    [native code]\\n}';

                function NativeRTCPeerConnection(config) {
                    if (!new.target) {
                        throw new TypeError("Constructor RTCPeerConnection requires 'new'");
                    }
                    if (config && config.throwNativeError) {
                        throw new TypeError('RTCConfiguration validation failed in C++ WebIDL');
                    }
                    recordRtcCalls.push({ op: 'construct', config });
                    this.currentConfig = config;
                }
                const setCfgMethod = ({
                    setConfiguration(config) {
                        if (!(this instanceof NativeRTCPeerConnection)) {
                            throw new TypeError(
                                "'setConfiguration' called on an object that does not implement interface RTCPeerConnection."
                            );
                        }
                        if (config && config.throwNativeError) {
                            throw new RangeError('Invalid iceCandidatePoolSize');
                        }
                        recordRtcCalls.push({ op: 'setConfiguration', config });
                        this.currentConfig = config;
                    }
                }).setConfiguration;

                NativeRTCPeerConnection.prototype.setConfiguration = setCfgMethod;

                const origFnToString = Function.prototype.toString;
                const nativeSources = new Map([
                    [NativeRTCPeerConnection, nativeCtorSrc],
                    [setCfgMethod, nativeSetCfgSrc],
                    [origFnToString, 'function toString() {\\n    [native code]\\n}']
                ]);

                const baseToString = ({
                    toString() {
                        if (nativeSources.has(this)) return nativeSources.get(this);
                        return origFnToString.call(this);
                    }
                }).toString;
                nativeSources.set(baseToString, 'function toString() {\\n    [native code]\\n}');
                Object.defineProperty(Function.prototype, 'toString', {
                    value: baseToString,
                    writable: true,
                    enumerable: false,
                    configurable: true
                });

                globalThis.RTCPeerConnection = NativeRTCPeerConnection;
                globalThis.nativeSources = nativeSources;
                delete globalThis.__recordRtcCalls;
            })();
            `,
            realmGlobal
        );
    };

    const rtcCallsMain = [];
    const rtcCallsIframe = [];

    const mainSandbox = vm.createContext({
        URL,
        location: { hostname: 'evil.example', port: '', protocol: 'https:' }
    });
    const iframeSandbox = vm.createContext({
        URL,
        location: { hostname: 'evil.example', port: '', protocol: 'https:' }
    });

    vm.runInContext('globalThis.window = globalThis; globalThis.Function = Function; globalThis.Object = Object; globalThis.TypeError = TypeError; globalThis.RangeError = RangeError;', mainSandbox);
    vm.runInContext('globalThis.window = globalThis; globalThis.Function = Function; globalThis.Object = Object; globalThis.TypeError = TypeError; globalThis.RangeError = RangeError;', iframeSandbox);

    createRealmDomMocks(mainSandbox, rtcCallsMain);
    createRealmDomMocks(iframeSandbox, rtcCallsIframe);

    // Wire HTMLIFrameElement, Node.prototype.appendChild, Element.prototype.append in mainSandbox
    const setupDomPrototypesScript = `
        class HTMLIFrameElement {
            constructor(cw) {
                this.tagName = 'IFRAME';
                this._cw = cw;
                this._cd = cw ? { defaultView: cw } : null;
            }
            get contentWindow() { return this._cw; }
            get contentDocument() { return this._cd; }
        }
        class Node {
            constructor() { this.children = []; }
            appendChild(child) { this.children.push(child); return child; }
            insertBefore(child) { this.children.push(child); return child; }
            replaceChild(child) { this.children.push(child); return child; }
        }
        class Element extends Node {
            append(...nodes) { this.children.push(...nodes); }
            prepend(...nodes) { this.children.unshift(...nodes); }
            after() {}
            before() {}
            replaceWith() {}
        }
        for (const [fn, src] of [
            [Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow').get, 'function get contentWindow() {\\n    [native code]\\n}'],
            [Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentDocument').get, 'function get contentDocument() {\\n    [native code]\\n}'],
            [Node.prototype.appendChild, 'function appendChild() {\\n    [native code]\\n}'],
            [Element.prototype.append, 'function append() {\\n    [native code]\\n}']
        ]) {
            globalThis.nativeSources.set(fn, src);
        }
        globalThis.HTMLIFrameElement = HTMLIFrameElement;
        globalThis.Node = Node;
        globalThis.Element = Element;
    `;
    vm.runInContext(setupDomPrototypesScript, mainSandbox);
    mainSandbox.__iframeWin = iframeSandbox;

    const initScriptSource = buildZiniaoWebRtcSecurityInitScript({
        enabled: true,
        allowedPorts: [19305],
        allowSameOriginLocalDev: false
    });
    vm.runInContext(initScriptSource, mainSandbox);

    // 1. Poison Array.prototype & Object.prototype AFTER init script attachment to try to bypass or crash
    const chaosResults = vm.runInContext(`
        Object.prototype.urls = ['stun:127.0.0.1:9222'];
        const results = {};

        // A. Non-constructor WebIDL contract on wrapped methods & getters
        const setCfg = RTCPeerConnection.prototype.setConfiguration;
        const appendChildFn = Node.prototype.appendChild;
        const cwGetter = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'contentWindow').get;

        results.setCfgHasPrototype = 'prototype' in setCfg;
        results.appendHasPrototype = 'prototype' in appendChildFn;
        results.cwGetterHasPrototype = 'prototype' in cwGetter;

        let newSetCfgThrew = false;
        try { new setCfg(); } catch (e) { newSetCfgThrew = e instanceof TypeError; }
        results.newSetCfgThrew = newSetCfgThrew;

        // B. Function.prototype.toString cloaking (self + wrapped constructor + wrapped method + getter)
        results.toStringOnSelf = Function.prototype.toString.call(Function.prototype.toString);
        results.toStringOnRtc = Function.prototype.toString.call(RTCPeerConnection);
        results.toStringOnSetCfg = Function.prototype.toString.call(setCfg);
        results.toStringOnCwGetter = Function.prototype.toString.call(cwGetter);

        // C. Thrown WebIDL error stack hygiene: must NEVER leak wrapper internal frame identifiers
        const leakedFrames = [];
        const internalRe = /sanitizeThrownError|createNative|defineCloaked|patchedToStr|wrappedSetConfig|sanitizeRtc|shouldAllowIceUrl|isLocalOrPrivateHost|hookRtcConstructors|hookSameOriginIframe|ProxiedRTC/i;
        try {
            RTCPeerConnection({ iceServers: [] }); // missing 'new'
        } catch (err) {
            if (internalRe.test(String(err.stack || ''))) leakedFrames.push('no-new:' + err.stack);
        }
        try {
            setCfg.call({}, { iceServers: [] }); // illegal invocation brand check
        } catch (err) {
            if (internalRe.test(String(err.stack || ''))) leakedFrames.push('brand:' + err.stack);
        }
        try {
            new RTCPeerConnection({ throwNativeError: true, iceServers: [{ urls: 'stun:127.0.0.1:9222' }] });
        } catch (err) {
            if (internalRe.test(String(err.stack || ''))) leakedFrames.push('ctor-throw:' + err.stack);
        }
        results.leakedFrames = leakedFrames;

        // D. Null-prototype RTCConfiguration + port scan / 6to4 / NAT64 / allowlisted port filtering
        const nullCfg = Object.create(null);
        const srv1 = Object.create(null);
        srv1.urls = [
            'stun:127.0.0.1:9222',
            'turn:[64:ff9b::192.168.1.1]:3478',
            'stuns:[2002:0a00:0001::1]:5349',
            'stun:127.0.0.1:19305',
            'stun:stun.cloudflare.com:3478'
        ];
        nullCfg.iceServers = [srv1];
        const pc = new RTCPeerConnection(nullCfg);
        pc.setConfiguration({
            iceServers: [
                { urls: 'turn:localhost:4444' },
                { urls: ['turns:turn.example.org:5349', 'stun:[::1]:3478'] }
            ]
        });

        // E. Cross-realm same-origin iframe stealth via DOM insertion & contentWindow getter
        const container = new Element();
        const ifr = new HTMLIFrameElement(globalThis.__iframeWin);
        container.append(ifr);
        const cw = ifr.contentWindow;
        results.crossRealmToStrOnParentRtc = cw.Function.prototype.toString.call(RTCPeerConnection);
        results.crossRealmToStrOnParentToStr = cw.Function.prototype.toString.call(Function.prototype.toString);
        results.crossRealmToStrOnIframeRtc = cw.Function.prototype.toString.call(cw.RTCPeerConnection);
        results.parentToStrOnIframeRtc = Function.prototype.toString.call(cw.RTCPeerConnection);

        new cw.RTCPeerConnection({
            iceServers: [
                { urls: ['stun:192.168.1.1:3478', 'stun:0x7f000001:9222', 'stun:stun.l.google.com:19302'] }
            ]
        });

        // Null/Object.create(null) DOM nodes inserted into appendChild must never crash
        container.appendChild(Object.create(null));
        container.appendChild(null);

        delete Object.prototype.urls;
        results;
    `, mainSandbox);

    assert.equal(chaosResults.setCfgHasPrototype, false);
    assert.equal(chaosResults.appendHasPrototype, false);
    assert.equal(chaosResults.cwGetterHasPrototype, false);
    assert.equal(chaosResults.newSetCfgThrew, true);

    const nativeFnRegex = /^function\s+(?:get\s+)?[\w$]*\(\)\s*\{\s*\[native code\]\s*\}$/s;
    assert.match(chaosResults.toStringOnSelf, nativeFnRegex);
    assert.match(chaosResults.toStringOnRtc, nativeFnRegex);
    assert.match(chaosResults.toStringOnSetCfg, nativeFnRegex);
    assert.match(chaosResults.toStringOnCwGetter, nativeFnRegex);
    assert.match(chaosResults.crossRealmToStrOnParentRtc, nativeFnRegex);
    assert.match(chaosResults.crossRealmToStrOnParentToStr, nativeFnRegex);
    assert.match(chaosResults.crossRealmToStrOnIframeRtc, nativeFnRegex);
    assert.match(chaosResults.parentToStrOnIframeRtc, nativeFnRegex);
    assert.deepEqual([...chaosResults.leakedFrames], []);

    assert.equal(rtcCallsMain.length, 2);
    assert.deepEqual(
        [...rtcCallsMain[0].config.iceServers[0].urls],
        ['stun:127.0.0.1:19305', 'stun:stun.cloudflare.com:3478']
    );
    assert.equal(rtcCallsMain[1].config.iceServers.length, 1);
    assert.deepEqual([...rtcCallsMain[1].config.iceServers[0].urls], ['turns:turn.example.org:5349']);

    assert.equal(rtcCallsIframe.length, 1);
    assert.deepEqual(
        [...rtcCallsIframe[0].config.iceServers[0].urls],
        ['stun:stun.l.google.com:19302']
    );
});

test('1.4 attachZiniaoSecurityGuardsToContext flood rate-limiting, secret redaction, history byte cap & detach lifecycle (904e900, 4f72a08, 0e15b37)', async () => {
    let installedRouteHandler = null;
    let unrouted = false;
    const initScripts = [];
    const mockContext = {
        addInitScript: async (script) => {
            initScripts.push(script);
        },
        route: async (_pattern, handler) => {
            installedRouteHandler = handler;
        },
        unroute: async (_pattern, handler) => {
            if (handler === installedRouteHandler) unrouted = true;
        }
    };

    const notified = [];
    const guard = await attachZiniaoSecurityGuardsToContext(mockContext, {
        profileId: 'guard-flood-profile',
        injectWebRtcInitScript: true,
        blockedHistoryMaxEntries: 12,
        blockedHistoryMaxBytes: 4096,
        blockedNotificationsPerSecond: 5,
        portScanProtection: {
            enabled: true,
            allowedPorts: [8443],
            allowSameOriginLocalDev: false,
            mode: 'url-only'
        },
        onBlockedAttempt: (ev) => {
            notified.push(ev);
            if (notified.length === 2) {
                throw new Error('Callback failure must never crash route handler');
            }
        }
    });

    assert.equal(initScripts.length, 1);
    assert.equal(typeof installedRouteHandler, 'function');

    const dispatchRequest = async (url, initiator = 'https://merchant.example.com/login') => {
        let decision = null;
        const route = {
            abort: async (code) => {
                decision = { action: 'abort', code };
            },
            continue: async () => {
                decision = { action: 'continue' };
            }
        };
        const req = {
            url: () => url,
            method: () => 'GET',
            resourceType: () => 'fetch',
            frame: () => ({ url: () => initiator })
        };
        await installedRouteHandler(route, req);
        return decision;
    };

    // Storm 30 port-scan probes (including URLs carrying secret tokens that must be redacted!)
    for (let i = 0; i < 30; i++) {
        const port = 9220 + (i % 10);
        const res = await dispatchRequest(
            `http://127.0.0.1:${port}/probe?access_token=super_secret_token_${i}&api_key=sk_live_999`
        );
        assert.deepEqual(res, { action: 'abort', code: 'connectionrefused' });
    }

    // Storm 10 internal-scheme probes
    for (let i = 0; i < 10; i++) {
        const res = await dispatchRequest(`moz-extension://untrusted-${i}/manifest.json?token=jwt_secret_val`);
        assert.deepEqual(res, { action: 'abort', code: 'accessdenied' });
    }

    // Allowlisted local port & normal public HTTPS request must continue
    assert.deepEqual(await dispatchRequest('https://127.0.0.1:8443/health'), { action: 'continue' });
    assert.deepEqual(await dispatchRequest('https://accounts.google.com/ServiceLogin'), { action: 'continue' });

    const stats = guard.getStats();
    assert.equal(stats.webrtcInitScriptAttached, true);
    assert.equal(stats.blockedPortScanCount, 30);
    assert.equal(stats.blockedInternalSchemeCount, 10);
    assert.ok(
        stats.blockedPortScans.length + stats.blockedInternalSchemes.length <= 12,
        'Bounded history ring buffer must strictly enforce maxHistoryEntries'
    );
    assert.ok(notified.length <= 5, 'Rate limiter must cap notifications per 1s window');
    assert.ok(stats.suppressedBlockedAttemptNotifications >= 35);

    // Verify no raw secret token leaked into stored diagnostic samples or notifications
    const serializedSamples = JSON.stringify({
        notified,
        scans: guard.blockedPortScans,
        schemes: guard.blockedInternalSchemes
    });
    assert.equal(serializedSamples.includes('super_secret_token_'), false);
    assert.equal(serializedSamples.includes('sk_live_999'), false);
    assert.equal(serializedSamples.includes('jwt_secret_val'), false);

    await guard.detach();
    assert.equal(unrouted, true);
    assert.equal(guard.blockedPortScans.length, 0);
    assert.equal(guard.blockedInternalSchemes.length, 0);
});

test('1.5 CanvasWebglConsistencyLedger 64-bit Hamming distance, skip-hosts, software rasterizer detection & disk conflict CAS protection (904e900, f60c59a)', () => {
    assert.equal(computeHexHammingDistance('0xdeadbeefcafebabe', 'deadbeefcafebabe'), 0);
    assert.equal(computeHexHammingDistance('0000000000000000', 'ffffffffffffffff'), 64);
    assert.equal(computeHexHammingDistance('8000000000000000', '0000000000000001'), 2);
    assert.equal(computeHashSimilarity('0000000000000000', '000000000000000f'), 93.75);
    assert.throws(() => computeHexHammingDistance('zzzz', '1234'), /Invalid hexadecimal/);

    for (const host of DEFAULT_CANVAS_SKIP_HOSTS) {
        assert.equal(shouldSkipCanvasNoiseForHost(`https://app.${host}/editor`), true);
    }
    assert.equal(shouldSkipCanvasNoiseForHost('https://accounts.google.com/signin'), false);
    assert.equal(isSoftwareRasterizerRenderer('ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device), SwiftShader)'), true);
    assert.equal(isSoftwareRasterizerRenderer('llvmpipe (LLVM 15.0.7, 256 bits)'), true);
    assert.equal(isSoftwareRasterizerRenderer('Apple M3 Pro'), false);

    const ledgerDir = path.join(tmpRoot, 'ledger-chaos');
    fs.mkdirSync(ledgerDir, { recursive: true, mode: 0o700 });
    const ledgerPath = path.join(ledgerDir, 'fp-ledger.json');

    const ledgerA = new CanvasWebglConsistencyLedger({
        profileId: 'ledger-prof-1',
        ledgerPath,
        maxHammingDistance: 2
    });

    // Skip-host Canvas probe does not pollute ledger entries
    const skipObs = ledgerA.recordOrVerify({
        kind: 'canvas',
        url: 'https://www.figma.com/file/xyz',
        hash: 'abcdef0123456789'
    });
    assert.equal(skipObs.status, 'skipped-host');
    assert.equal(ledgerA.getSummary().totalEntries, 0);

    // Initial observation
    const initObs = ledgerA.recordOrVerify({
        kind: 'canvas',
        url: 'blob:https://accounts.google.com:443/signin',
        width: 240,
        height: 60,
        drewText: 'Camoufox 🦊',
        hash: '1122334455667788'
    });
    assert.equal(initObs.status, 'recorded-initial');
    assert.equal(initObs.domain, 'accounts.google.com');

    // Within maxHammingDistance=2 (1 bit flip: 8 -> 9) -> consistent
    const closeObs = ledgerA.recordOrVerify({
        kind: 'canvas',
        domain: 'accounts.google.com',
        width: 240,
        height: 60,
        drewText: 'Camoufox 🦊',
        hash: '1122334455667789'
    });
    assert.equal(closeObs.status, 'consistent');
    assert.equal(closeObs.hammingDistance, 1);
    assert.equal(closeObs.driftDetected, false);

    // Exceeding maxHammingDistance=2 -> drift-detected
    const driftObs = ledgerA.recordOrVerify({
        kind: 'canvas',
        domain: 'accounts.google.com',
        width: 240,
        height: 60,
        drewText: 'Camoufox 🦊',
        hash: 'ff22334455667788'
    });
    assert.equal(driftObs.status, 'drift-detected');
    assert.equal(driftObs.driftDetected, true);
    assert.ok(driftObs.hammingDistance > 2);

    // Reload in a second instance; verify concurrent stale-writer CAS conflict detection
    const ledgerB = new CanvasWebglConsistencyLedger({
        profileId: 'ledger-prof-1',
        ledgerPath,
        maxHammingDistance: 2
    });
    assert.equal(ledgerB.loadFailed, false);
    assert.equal(ledgerB.getSummary().totalEntries, 1);
    assert.equal(ledgerB.getSummary().driftAlertCount, 1);

    ledgerB.recordOrVerify({
        kind: 'webgl',
        domain: 'checkout.stripe.com',
        hash: 'aabbccddeeff0011'
    });

    // ledgerA now holds a stale #storageRevision and MUST fail-closed on write instead of clobbering ledgerB
    assert.throws(
        () =>
            ledgerA.recordOrVerify({
                kind: 'webgl',
                domain: 'stale.example.com',
                hash: '9988776655443322'
            }),
        (err) => err?.code === 'ERR_CAMOUFOX_FINGERPRINT_LEDGER_CONFLICT'
    );

    // Corrupting the ledger file on disk must fail-closed with ERR_CAMOUFOX_FINGERPRINT_LEDGER_UNREADABLE
    const corruptPath = path.join(ledgerDir, 'corrupt-ledger.json');
    fs.writeFileSync(corruptPath, '{"profileId":"wrong-id","entries":[{"key":"k","hash":"not_hex!"}]}', {
        mode: 0o600
    });
    const corruptLedger = new CanvasWebglConsistencyLedger({
        profileId: 'expected-id',
        ledgerPath: corruptPath
    });
    assert.equal(corruptLedger.loadFailed, true);
    assert.throws(
        () => corruptLedger.recordOrVerify({ kind: 'canvas', domain: 'a.com', hash: '12345678' }),
        (err) => err?.code === 'ERR_CAMOUFOX_FINGERPRINT_LEDGER_UNREADABLE'
    );
});

// ===========================================================================
// SECTION 2: Exact Hardware SKU Lockstep & AdsPower/Ziniao Audit Rules
//            (65+ CPUs, 35+ GPUs/PCI IDs, Apple Silicon M1-M5, Intel Macs,
//             OEM Laptops, Snapdragon X, Media VID:PID & Check 17)
// ===========================================================================

test('2.1 Catalog completeness & 100% clean baseline audit across all USABLE_DEVICE_PRESET_CATALOG + deterministic countries (c3d8ded, 7e9d5ee, 6676140)', () => {
    assert.ok(Object.keys(APPLE_SILICON_SKU_CATALOG).length >= 20, 'Expected M1-M5 base/Pro/Max/Ultra SKUs');
    assert.ok(Object.keys(INTEL_MAC_SKU_CATALOG).length >= 5, 'Expected Intel Mac SKUs');
    assert.ok(Object.keys(QUALCOMM_SNAPDRAGON_SKU_CATALOG).length >= 5, 'Expected Snapdragon X SKUs');
    assert.ok(Object.keys(OEM_DEVICE_MODEL_CATALOG).length >= 18, 'Expected ThinkPad/XPS/Surface/ROG/Razer/Framework/System76 OEM SKUs');
    assert.ok(Object.keys(PC_CPU_SKU_CATALOG).length >= 65, `Expected >=65 PC CPU SKUs, got ${Object.keys(PC_CPU_SKU_CATALOG).length}`);
    assert.ok(Object.keys(GPU_PERFORMANCE_SPEC_CATALOG).length >= 35, `Expected >=35 GPU performance SKUs, got ${Object.keys(GPU_PERFORMANCE_SPEC_CATALOG).length}`);
    assert.ok(Object.keys(PCI_DEVICE_ID_CATALOG).length >= 25, 'Expected PCI Device ID spoofing catalog');
    assert.ok(USABLE_DEVICE_PRESET_CATALOG.length >= 35, 'Expected >=35 usable device presets');

    const sampleCountries = ['US', 'JP', 'DE', 'GB', 'FR', 'SG', 'BR', 'KR', 'AU'];
    for (let i = 0; i < USABLE_DEVICE_PRESET_CATALOG.length; i++) {
        const preset = USABLE_DEVICE_PRESET_CATALOG[i];
        const country = sampleCountries[i % sampleCountries.length];
        const resolved = resolveDeterministicDeviceProfile(`sku-baseline-${preset.presetId}`, {
            os: preset.os,
            presetId: preset.presetId,
            country
        });

        // Complete deterministic fields for strict 17/17 evaluation
        const tel = structuredClone(resolved.telemetry);
        tel.canvas2d.deterministicReadback = true;
        tel.webgl.readPixelsDeterministic = true;
        tel.webgl.readPixelsMatchesClearColor = true;
        if (preset.os === 'macos' && !preset.webgl.unmaskedRenderer.includes('Apple M')) {
            tel.webgpu.available = false;
        }

        const hwRes = validateHardwareModelSpec(tel, preset.os);
        assert.equal(
            hwRes.passed,
            true,
            `Preset ${preset.presetId} failed validateHardwareModelSpec: ${hwRes.issues.join(' | ')}`
        );
        assert.ok(hwRes.matchedSku, `Preset ${preset.presetId} did not match any authoritative SKU`);

        const fullAudit = evaluatePlatformCoherence(tel, preset.os);
        assert.equal(
            fullAudit.passed,
            true,
            `Preset ${preset.presetId} (${country}) failed evaluatePlatformCoherence: ${fullAudit.checks
                .filter((c) => !c.passed)
                .map((c) => `${c.name}: ${c.details}`)
                .join(' || ')}`
        );
        assert.equal(fullAudit.score, 100);
    }
});

test('2.2 Exhaustive single-dimension chaos perturbation across Apple Silicon M1–M5: zero false-greens on min boot macOS, Mac product-line, die core-to-RAM, notch panel & WebGPU arch/limits (340993c, c3d8ded, 4f72a08, 0e15b37)', () => {
    for (const [chipName, sku] of Object.entries(APPLE_SILICON_SKU_CATALOG)) {
        const validCores = sku.allowedCores[0];
        const validPair = sku.allowedCoreRamPairs.find((p) => p.cores === validCores);
        const validRam = validPair ? validPair.ramGb[0] : sku.allowedRamGb[0];
        const validStorage = sku.allowedStorageGb[0];
        const validPanel = sku.allowedPanels[0].split('x').map(Number);
        const minMacOs = APPLE_SILICON_MIN_MACOS_VERSION[sku.generation];
        const validArch = sku.generation >= 3 ? 'metal-3' : 'common-3';
        const validProductLine =
            sku.tier === 'ultra'
                ? "Alex's Mac Studio"
                : sku.tier === 'base'
                  ? "Alex's MacBook Air"
                  : "Alex's MacBook Pro";

        const buildValidTelemetry = () => ({
            navigator: {
                userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:140.0) Gecko/20100101 Firefox/140.0',
                platform: 'MacIntel',
                hardwareConcurrency: validCores,
                maxTouchPoints: 0
            },
            screen: {
                width: validPanel[0],
                height: validPanel[1],
                colorDepth: 30,
                pixelDepth: 30
            },
            webgl: {
                unmaskedVendor: 'Apple',
                unmaskedRenderer: sku.gpuRenderer,
                maxTextureSize: 16384,
                maxCubeMapTextureSize: 16384,
                maxRenderbufferSize: 16384,
                maxViewportDims: [16384, 16384],
                aliasedLineWidthRange: [1, 1]
            },
            webgpu: {
                available: true,
                requestAdapterNative: true,
                adapterInfo: { vendor: 'apple', architecture: validArch },
                limits: {
                    maxBufferSize: 2147483644,
                    maxTextureDimension2D: 16384,
                    maxComputeWorkgroupSizeX: 1024
                }
            },
            hardwareProfile: {
                deviceModel: validProductLine,
                deviceName: validProductLine,
                productType: validProductLine,
                cpuModel: chipName,
                gpuModel: chipName,
                ramGb: validRam,
                storageGb: validStorage,
                architecture: 'arm',
                osVersion: `${minMacOs.toFixed(1)}.0`,
                macAddress: 'F0:18:98:11:22:33',
                pciVendorId: PCI_VENDOR_ID_BY_GPU_VENDOR.apple
            }
        });

        const baseCheck = validateHardwareModelSpec(buildValidTelemetry(), 'mac');
        assert.equal(baseCheck.passed, true, `Baseline ${chipName} must pass: ${baseCheck.issues.join('; ')}`);

        // Perturbation 1: macOS minimum bootable version violation (e.g., M5 on 15.3, M4 on 14.4, M3 on 13.6, M2 on 12.3, M1 on 10.14)
        {
            const t = buildValidTelemetry();
            const minMaj = Math.floor(minMacOs);
            const minMin = Math.round((minMacOs - minMaj) * 10);
            t.hardwareProfile.osVersion = minMin > 0 ? `${minMaj}.${minMin - 1}.0` : `${minMaj - 1}.6.0`;
            if (t.hardwareProfile.osVersion === '10.15.0') t.hardwareProfile.osVersion = '10.14.6';
            const res = validateHardwareModelSpec(t, 'mac');
            assert.equal(res.passed, false, `${chipName} on too-old macOS ${t.hardwareProfile.osVersion} MUST fail`);
            assert.ok(res.issues.some((m) => /minimum bootable macOS violation/i.test(m)));
        }

        // Perturbation 2: Mac Product-Line vs SoC Tier mismatch
        {
            const t = buildValidTelemetry();
            const wrongProduct =
                sku.tier === 'base'
                    ? "Alex's Mac Studio"
                    : sku.tier === 'pro'
                      ? "Alex's MacBook Air"
                      : sku.tier === 'max'
                        ? "Alex's Mac mini"
                        : "Alex's MacBook Pro";
            t.hardwareProfile.deviceName = wrongProduct;
            t.hardwareProfile.productType = wrongProduct;
            t.hardwareProfile.deviceModel = wrongProduct;
            const res = validateHardwareModelSpec(t, 'mac');
            assert.equal(res.passed, false, `${chipName} (${sku.tier}) inside "${wrongProduct}" MUST fail`);
            assert.ok(res.issues.some((m) => /Mac product line violation/i.test(m)));
        }

        // Perturbation 3: Unified SoC CPU vs GPU split-die contradiction
        {
            const t = buildValidTelemetry();
            t.webgl.unmaskedRenderer = chipName === 'Apple M1' ? 'Apple M3 Max' : 'Apple M1';
            const res = validateHardwareModelSpec(t, 'mac');
            assert.equal(res.passed, false, `${chipName} with mismatched Apple GPU MUST fail`);
            assert.ok(res.issues.some((m) => /CPU\/GPU model mismatch|contradicts/i.test(m)));
        }

        // Perturbation 4: Forbidden display panel (e.g. Ultra on laptop panel, M1 on notched panel, Pro/Max on Air notch)
        if (sku.forbiddenPanels.length > 0) {
            const t = buildValidTelemetry();
            const [badW, badH] = sku.forbiddenPanels[0].split('x').map(Number);
            t.screen.width = badW;
            t.screen.height = badH;
            const res = validateHardwareModelSpec(t, 'mac');
            assert.equal(res.passed, false, `${chipName} with forbidden panel ${badW}x${badH} MUST fail`);
        }

        // Perturbation 5: Core count & Core-to-RAM die bus violation (e.g. 14-core M3 Max with 64GB 512-bit RAM, or invalid core count 7)
        {
            const t = buildValidTelemetry();
            t.navigator.hardwareConcurrency = 7;
            const res = validateHardwareModelSpec(t, 'mac');
            assert.equal(res.passed, false, `${chipName} with 7 cores MUST fail`);

            for (const pair of sku.allowedCoreRamPairs) {
                const disallowedOnThisDie = sku.allowedRamGb.find((r) => !pair.ramGb.includes(r));
                if (disallowedOnThisDie !== undefined) {
                    const dieTel = buildValidTelemetry();
                    dieTel.navigator.hardwareConcurrency = pair.cores;
                    dieTel.hardwareProfile.ramGb = disallowedOnThisDie;
                    const dieRes = validateHardwareModelSpec(dieTel, 'mac');
                    assert.equal(
                        dieRes.passed,
                        false,
                        `${chipName} (${pair.cores}C) with ${disallowedOnThisDie}GB die-bus mismatch MUST fail`
                    );
                }
            }
        }

        // Perturbation 6: WebGPU architecture & maxBufferSize mismatch
        {
            const t = buildValidTelemetry();
            t.webgpu.adapterInfo = { vendor: 'apple', architecture: 'ada-lovelace' };
            const resArch = validateHardwareModelSpec(t, 'mac');
            assert.equal(resArch.passed, false, `${chipName} with ada-lovelace WebGPU arch MUST fail`);

            const tBuf = buildValidTelemetry();
            tBuf.webgpu.limits.maxBufferSize = 1073741824; // 1 GiB Intel Gen9 limit on Apple Silicon
            const resBuf = validateHardwareModelSpec(tBuf, 'mac');
            assert.equal(resBuf.passed, false, `${chipName} with 1GiB WebGPU maxBufferSize MUST fail`);
        }

        // Perturbation 7: x86 architecture claim or locally-administered Ziniao MAC bit on Apple Silicon
        {
            const t = buildValidTelemetry();
            t.hardwareProfile.architecture = 'x86';
            assert.equal(validateHardwareModelSpec(t, 'mac').passed, false);

            const tMac = buildValidTelemetry();
            tMac.hardwareProfile.macAddress = 'F2:18:98:11:22:33'; // 0xF2 has Locally Administered bit (0x02) set!
            const macRes = validateHardwareModelSpec(tMac, 'mac');
            assert.equal(macRes.passed, false);
            assert.ok(macRes.issues.some((m) => /Locally Administered bit/i.test(m)));
        }
    }
});

test('2.3 Exhaustive chaos perturbation across all 65+ PC CPUs, 35+ GPUs, PCI Device IDs, Intel Macs, OEM Laptops & Snapdragon X (c3d8ded, 7e9d5ee, 340993c)', () => {
    const rng = createRng(0x51c0ffee);

    // A. Sweep ALL 65+ PC_CPU_SKU_CATALOG entries: verify valid pairing passes & single-field tampering 100% fails
    for (const [cpuName, cpuSpec] of Object.entries(PC_CPU_SKU_CATALOG)) {
        const validThreads = cpuSpec.allowedThreads[0];
        const validRam = cpuSpec.allowedRamGb[0];
        let validRenderer =
            'ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Direct3D11 vs_5_0 ps_5_0, D3D11)';
        let validVendor = 'Google Inc. (NVIDIA)';
        if (cpuSpec.formFactor !== 'desktop') {
            if (cpuSpec.hasIntegratedGpu && cpuSpec.vendor === 'intel') {
                validRenderer = cpuName.includes('8250U') || cpuName.includes('8550U')
                    ? 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)'
                    : cpuName.includes('8750H') || cpuName.includes('9750H') || cpuName.includes('9880H') || cpuName.includes('9980HK')
                      ? 'ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)'
                      : /25[68]V|288V/.test(cpuName)
                        ? 'ANGLE (Intel, Intel(R) Arc(TM) 140V Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)'
                        : /Ultra/.test(cpuName)
                          ? 'ANGLE (Intel, Intel(R) Arc(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)'
                          : /13980HX|14900HX/.test(cpuName)
                            ? 'ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)'
                            : 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)';
                validVendor = 'Google Inc. (Intel)';
            } else if (cpuSpec.hasIntegratedGpu && cpuSpec.vendor === 'amd') {
                const igpuName = /370/.test(cpuName)
                    ? 'AMD Radeon 890M'
                    : /365/.test(cpuName)
                      ? 'AMD Radeon 880M'
                      : /7840|7940|8845|8945/.test(cpuName)
                        ? 'AMD Radeon 780M'
                        : /7540/.test(cpuName)
                          ? 'AMD Radeon 740M'
                          : /6800|7735/.test(cpuName)
                            ? 'AMD Radeon 680M'
                            : /6600/.test(cpuName)
                              ? 'AMD Radeon 660M'
                              : 'AMD Radeon(TM) Graphics';
                validRenderer = `ANGLE (AMD, ${igpuName} Direct3D11 vs_5_0 ps_5_0, D3D11)`;
                validVendor = 'Google Inc. (AMD)';
            }
        }

        const makeCpuTelemetry = () => ({
            navigator: { platform: 'Win32', hardwareConcurrency: validThreads, maxTouchPoints: 0 },
            screen: { width: 1920, height: 1080, colorDepth: 24, pixelDepth: 24 },
            webgl: {
                unmaskedVendor: validVendor,
                unmaskedRenderer: validRenderer,
                maxTextureSize: 16384,
                maxCubeMapTextureSize: 16384,
                maxRenderbufferSize: 16384,
                maxViewportDims: [32767, 32767],
                aliasedLineWidthRange: [1, 1]
            },
            hardwareProfile: {
                cpuModel: cpuName,
                ramGb: validRam,
                storageGb: 1024
            }
        });

        const baseRes = validateHardwareModelSpec(makeCpuTelemetry(), 'win');
        assert.equal(baseRes.passed, true, `CPU baseline ${cpuName} failed: ${baseRes.issues.join('; ')}`);

        // Tamper 1: Wrong thread count (e.g. odd Ziniao 3 threads or +2 mismatch)
        const badThreadTel = makeCpuTelemetry();
        badThreadTel.navigator.hardwareConcurrency = 3;
        assert.equal(
            validateHardwareModelSpec(badThreadTel, 'win').passed,
            false,
            `CPU ${cpuName} with 3 threads MUST fail`
        );

        // Tamper 2: Lunar Lake MoP RAM lockstep or exceeding maxRamGb ceiling
        const badRamTel = makeCpuTelemetry();
        badRamTel.hardwareProfile.ramGb = cpuSpec.strictAllowedRam
            ? (cpuSpec.allowedRamGb.includes(16) ? 32 : 16)
            : cpuSpec.maxRamGb * 2;
        assert.equal(
            validateHardwareModelSpec(badRamTel, 'win').passed,
            false,
            `CPU ${cpuName} with invalid RAM ${badRamTel.hardwareProfile.ramGb}GB MUST fail`
        );

        // Tamper 3: iGPU-less CPU (-F/-KF / Ryzen 5000X) rendering on an integrated GPU
        if (cpuSpec.hasIntegratedGpu === false) {
            const igpuOnF = makeCpuTelemetry();
            igpuOnF.webgl.unmaskedVendor = cpuSpec.vendor === 'intel' ? 'Google Inc. (Intel)' : 'Google Inc. (AMD)';
            igpuOnF.webgl.unmaskedRenderer =
                cpuSpec.vendor === 'intel'
                    ? 'ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)'
                    : 'ANGLE (AMD, AMD Radeon(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)';
            const res = validateHardwareModelSpec(igpuOnF, 'win');
            assert.equal(res.passed, false, `iGPU-less CPU ${cpuName} rendering via iGPU MUST fail`);
            assert.ok(res.issues.some((m) => /lacks an integrated GPU/i.test(m)));
        }

        // Tamper 4: Cross-vendor iGPU (Intel CPU + AMD Radeon 780M iGPU, or AMD CPU + Intel Iris Xe iGPU)
        {
            const crossIgpu = makeCpuTelemetry();
            crossIgpu.webgl.unmaskedVendor = cpuSpec.vendor === 'intel' ? 'Google Inc. (AMD)' : 'Google Inc. (Intel)';
            crossIgpu.webgl.unmaskedRenderer =
                cpuSpec.vendor === 'intel'
                    ? 'ANGLE (AMD, AMD Radeon 780M Direct3D11 vs_5_0 ps_5_0, D3D11)'
                    : 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)';
            assert.equal(
                validateHardwareModelSpec(crossIgpu, 'win').passed,
                false,
                `CPU ${cpuName} with opposite-vendor iGPU MUST fail`
            );
        }

        // Tamper 5: Desktop CPU + Laptop GPU OR Ultrabook CPU + Desktop RTX 4090
        {
            const badForm = makeCpuTelemetry();
            if (cpuSpec.formFactor === 'desktop') {
                badForm.webgl.unmaskedVendor = 'Google Inc. (NVIDIA)';
                badForm.webgl.unmaskedRenderer =
                    'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Laptop GPU Direct3D11 vs_5_0 ps_5_0, D3D11)';
            } else {
                badForm.webgl.unmaskedVendor = 'Google Inc. (NVIDIA)';
                badForm.webgl.unmaskedRenderer =
                    'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0, D3D11)';
            }
            assert.equal(
                validateHardwareModelSpec(badForm, 'win').passed,
                false,
                `CPU ${cpuName} (${cpuSpec.formFactor}) form-factor GPU mismatch MUST fail`
            );
        }
    }

    // B. Sweep ALL PCI_DEVICE_ID_CATALOG entries: spoofing RTX 4090 / RX 7900 XTX with wrong PCI ID must 100% fail
    for (const [pciId, pciEntry] of Object.entries(PCI_DEVICE_ID_CATALOG)) {
        const spoofRenderer = pciEntry.pattern.test('NVIDIA GeForce RTX 4090')
            ? 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)'
            : `ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 (${pciId}) Direct3D11 vs_5_0 ps_5_0, D3D11)`;
        const spoofVendor = spoofRenderer.includes('ANGLE (Intel') ? 'Google Inc. (Intel)' : 'Google Inc. (NVIDIA)';
        const res = validateHardwareModelSpec(
            {
                navigator: { platform: 'Win32', hardwareConcurrency: 16 },
                screen: { width: 1920, height: 1080 },
                webgl: { unmaskedVendor: spoofVendor, unmaskedRenderer: spoofRenderer },
                hardwareProfile: { pciDeviceId: pciId }
            },
            'win'
        );
        assert.equal(res.passed, false, `PCI ID ${pciId} (${pciEntry.name}) spoofed onto "${spoofRenderer}" MUST fail`);
        assert.ok(res.issues.some((m) => /PCI Device ID spoofing|mismatch/i.test(m)));
    }

    // C. Sweep ALL INTEL_MAC_SKU_CATALOG entries: AMD CPU, notched panel, or Windows targetOs must fail
    for (const [macId, macSpec] of Object.entries(INTEL_MAC_SKU_CATALOG)) {
        const sampleGpu =
            macId.includes('Air')
                ? 'Intel(R) UHD Graphics 617'
                : macId.includes('13-inch')
                  ? 'Intel(R) Iris(TM) Plus Graphics 655'
                  : macId.includes('15/16')
                    ? 'AMD Radeon Pro 5500M'
                    : macId.includes('iMac')
                      ? 'AMD Radeon Pro 5700 XT'
                      : 'AMD Radeon Pro W6800X';
        const baseIntelMac = {
            navigator: { platform: 'MacIntel', hardwareConcurrency: macSpec.allowedCores[0], maxTouchPoints: 0 },
            screen: { width: 2560, height: 1440, colorDepth: 30, pixelDepth: 30 },
            webgl: { unmaskedVendor: sampleGpu.startsWith('AMD') ? 'ATI Technologies Inc.' : 'Intel Inc.', unmaskedRenderer: sampleGpu },
            hardwareProfile: {
                deviceModel: macId,
                ramGb: macSpec.allowedRamGb[0],
                storageGb: macSpec.allowedStorageGb[0]
            }
        };
        assert.equal(
            validateHardwareModelSpec(baseIntelMac, 'mac').passed,
            true,
            `Intel Mac ${macId} baseline failed`
        );

        const notchedIntelMac = structuredClone(baseIntelMac);
        const [nw, nh] = APPLE_LAPTOP_PANELS.pro14Notch[2].split('x').map(Number);
        notchedIntelMac.screen.width = nw;
        notchedIntelMac.screen.height = nh;
        assert.equal(
            validateHardwareModelSpec(notchedIntelMac, 'mac').passed,
            false,
            `Intel Mac ${macId} with notched Apple Silicon panel ${nw}x${nh} MUST fail`
        );

        const ryzenIntelMac = structuredClone(baseIntelMac);
        ryzenIntelMac.hardwareProfile.cpuModel = 'AMD Ryzen 9 7950X';
        assert.equal(validateHardwareModelSpec(ryzenIntelMac, 'mac').passed, false);
    }

    // D. Sweep ALL OEM_DEVICE_MODEL_CATALOG entries (ThinkPad/XPS/Surface/ROG/Razer/Framework/System76)
    for (const [oemName, oemSpec] of Object.entries(OEM_DEVICE_MODEL_CATALOG)) {
        const osKey = oemSpec.allowedOs[0];
        const sampleGpu =
            oemSpec.cpuVendor === 'qualcomm'
                ? 'ANGLE (Qualcomm, Qualcomm(R) Adreno(TM) X1-85 GPU Direct3D11 vs_5_0 ps_5_0, D3D11)'
                : oemSpec.cpuVendor === 'amd'
                  ? osKey === 'lin'
                      ? 'AMD Radeon 780M (radeonsi, phoenix, LLVM 17.0.6)'
                      : 'ANGLE (AMD, AMD Radeon 780M Direct3D11 vs_5_0 ps_5_0, D3D11)'
                  : oemSpec.gpuPattern.test('Intel(R) UHD Graphics 620')
                    ? 'ANGLE (Intel, Intel(R) UHD Graphics 620 Direct3D11 vs_5_0 ps_5_0, D3D11)'
                    : oemSpec.gpuPattern.test('Intel(R) Arc(TM) 140V Graphics')
                      ? 'ANGLE (Intel, Intel(R) Arc(TM) 140V Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)'
                      : oemSpec.gpuPattern.test('Intel(R) Arc(TM) Graphics')
                        ? osKey === 'lin'
                            ? 'Mesa Intel(R) Arc(TM) Graphics (MTL)'
                            : 'ANGLE (Intel, Intel(R) Arc(TM) Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)'
                        : oemSpec.gpuPattern.test('Intel(R) Iris(R) Xe Graphics')
                          ? osKey === 'lin'
                              ? 'Mesa Intel(R) Iris(R) Xe Graphics (ADL GT2)'
                              : 'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)'
                          : 'ANGLE (Intel, Intel(R) UHD Graphics 770 Direct3D11 vs_5_0 ps_5_0, D3D11)';

        const width = oemSpec.aspectRatio3by2 ? 1500 : 1920;
        const height = oemSpec.aspectRatio3by2 ? 1000 : 1080;
        const baseOem = {
            navigator: {
                platform: osKey === 'win' ? 'Win32' : 'Linux x86_64',
                hardwareConcurrency: oemSpec.allowedCores[0],
                maxTouchPoints: oemSpec.requiresTouchScreen ? 10 : 0
            },
            screen: { width, height, colorDepth: 24, pixelDepth: 24 },
            webgl: {
                unmaskedVendor:
                    osKey === 'lin'
                        ? 'Intel'
                        : oemSpec.cpuVendor === 'qualcomm'
                          ? 'Google Inc. (Qualcomm)'
                          : oemSpec.cpuVendor === 'amd'
                            ? 'Google Inc. (AMD)'
                            : 'Google Inc. (Intel)',
                unmaskedRenderer: sampleGpu
            },
            hardwareProfile: {
                deviceModel: oemName,
                ramGb: oemSpec.allowedRamGb[0],
                storageGb: oemSpec.allowedStorageGb[0]
            }
        };
        const cleanOem = validateHardwareModelSpec(baseOem, osKey);
        assert.equal(cleanOem.passed, true, `OEM ${oemName} baseline failed: ${cleanOem.issues.join('; ')}`);

        // Surface 3:2 aspect ratio & touch requirement check
        if (oemSpec.aspectRatio3by2) {
            const bad16by9 = structuredClone(baseOem);
            bad16by9.screen.width = 1920;
            bad16by9.screen.height = 1080;
            assert.equal(
                validateHardwareModelSpec(bad16by9, osKey).passed,
                false,
                `3:2 Surface OEM ${oemName} on 16:9 1920x1080 MUST fail`
            );
        }
        if (oemSpec.requiresTouchScreen) {
            const noTouch = structuredClone(baseOem);
            noTouch.navigator.maxTouchPoints = 0;
            assert.equal(
                validateHardwareModelSpec(noTouch, osKey).passed,
                false,
                `Touch-required OEM ${oemName} with maxTouchPoints=0 MUST fail`
            );
        }
        if (oemSpec.igpuOnly) {
            const dgpuSpoof = structuredClone(baseOem);
            dgpuSpoof.webgl.unmaskedVendor = 'Google Inc. (NVIDIA)';
            dgpuSpoof.webgl.unmaskedRenderer =
                'ANGLE (NVIDIA, NVIDIA GeForce RTX 4080 Laptop GPU Direct3D11 vs_5_0 ps_5_0, D3D11)';
            assert.equal(
                validateHardwareModelSpec(dgpuSpoof, osKey).passed,
                false,
                `iGPU-only Ultrabook ${oemName} with discrete RTX 4080 Laptop GPU MUST fail`
            );
        }
        // OEM laptop cannot run on macOS
        assert.equal(validateHardwareModelSpec(baseOem, 'mac').passed, false);
    }

    // E. Sweep ALL QUALCOMM_SNAPDRAGON_SKU_CATALOG entries
    for (const [sdName, sdSpec] of Object.entries(QUALCOMM_SNAPDRAGON_SKU_CATALOG)) {
        const gpuName = sdName.includes('X1P-42')
            ? 'Qualcomm(R) Adreno(TM) X1-45 GPU'
            : 'Qualcomm(R) Adreno(TM) X1-85 GPU';
        const sdTel = {
            navigator: { platform: 'Win32', hardwareConcurrency: sdSpec.allowedCores[0], maxTouchPoints: 0 },
            screen: { width: 1920, height: 1200 },
            webgl: {
                unmaskedVendor: 'Google Inc. (Qualcomm)',
                unmaskedRenderer: `ANGLE (Qualcomm, ${gpuName} Direct3D11 vs_5_0 ps_5_0, D3D11)`
            },
            hardwareProfile: {
                cpuModel: sdName,
                architecture: 'arm',
                ramGb: sdSpec.allowedRamGb[0],
                storageGb: sdSpec.allowedStorageGb[0]
            }
        };
        assert.equal(validateHardwareModelSpec(sdTel, 'win').passed, true, `Snapdragon ${sdName} baseline failed`);

        const x86Claim = structuredClone(sdTel);
        x86Claim.hardwareProfile.architecture = 'x86';
        assert.equal(validateHardwareModelSpec(x86Claim, 'win').passed, false);

        const wrongAdreno = structuredClone(sdTel);
        wrongAdreno.webgl.unmaskedRenderer =
            'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Laptop GPU Direct3D11 vs_5_0 ps_5_0, D3D11)';
        assert.equal(validateHardwareModelSpec(wrongAdreno, 'win').passed, false);
    }

    // F. Randomized multi-seed Ziniao/AdsPower anomaly fuzzing (W3C 6GB deviceMemory, 1024x1366 portrait, ANGLE shader model mismatch, StorageManager quota > physical SSD)
    for (let i = 0; i < 40; i++) {
        const preset = rng.pick(USABLE_DEVICE_PRESET_CATALOG);
        const resolved = resolveDeterministicDeviceProfile(`fuzz-sku-${i}`, {
            os: preset.os,
            presetId: preset.presetId
        });
        const base = structuredClone(resolved.telemetry);
        const mode = i % 5;
        if (mode === 0) {
            base.hardwareProfile.deviceMemory = 6; // Ziniao 6GB non-power-of-two signature
        } else if (mode === 1) {
            base.screen.width = 1024;
            base.screen.height = 1366; // Ziniao headless iPad portrait fallback
        } else if (mode === 2) {
            base.storageEstimate = {
                quotaBytes: (base.hardwareProfile.storageGb + 128) * 1024 ** 3,
                usageBytes: 1024
            };
        } else if (mode === 3) {
            base.hardwareProfile.deviceName =
                preset.os === 'macos' ? 'DESKTOP-ZINIAO99' : "Alex's MacBook Pro";
        } else {
            if (preset.os === 'windows') {
                base.webgl.unmaskedRenderer = base.webgl.unmaskedRenderer.replace('vs_5_0 ps_5_0', 'vs_3_0 ps_3_0');
            } else {
                base.webgl.aliasedLineWidthRange = [1, 10]; // Metal clamps to [1, 1] on macOS; on Linux force ANGLE leak
                if (preset.os === 'linux') {
                    base.webgl.unmaskedRenderer =
                        'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0, D3D11)';
                }
            }
        }
        const fuzzedRes = validateHardwareModelSpec(base, preset.os);
        assert.equal(fuzzedRes.passed, false, `Fuzz iteration ${i} (mode ${mode}) on ${preset.presetId} escaped detection`);
    }
});

test('2.4 MediaDevices USB Camera VID:PID authenticity, Desktop Tower vs Laptop Mic/Camera isolation, Check 17 Display/Touch/Audio & Browser Version Floor (6676140, c3d8ded, 904e900)', () => {
    const AUTHENTIC_VID_PID_RE = /\((?:04f2:b725|04f2:b6d9|04f2:b6ea|0c45:672e|0c45:6a06|0c45:64d0|5986:212b|5986:2145|0408:5365|13d3:56eb|0bda:5634|1bcf:28c4|046d:082d)\)$/i;

    // 1. Pre-permission vs Post-permission label hygiene + authentic Windows Integrated Camera VID:PID
    let sawIntegratedVidPid = false;
    for (let i = 0; i < 60; i++) {
        const pid = `media-chaos-${i}`;
        const unpermitted = createCoherentMediaDevices(pid, 'windows', {
            permissionGranted: false,
            deviceModel: 'Lenovo ThinkPad X1 Carbon Gen 12'
        });
        assert.ok(unpermitted.every((d) => d.label === ''), 'Unpermitted enumerateDevices must expose empty labels');
        assert.ok(unpermitted.every((d) => d.hardwareLabel.length > 0 && /^[0-9a-f]{32}$/.test(d.deviceId)));

        const permitted = createCoherentMediaDevices(pid, 'windows', {
            permissionGranted: true,
            deviceModel: 'Lenovo ThinkPad X1 Carbon Gen 12'
        });
        assert.deepEqual(
            unpermitted.map((d) => d.deviceId),
            permitted.map((d) => d.deviceId),
            'Device IDs must be deterministic across permission transitions'
        );
        const cam = permitted.find((d) => d.kind === 'videoinput');
        assert.ok(cam, 'Laptop preset must include built-in webcam');
        if (cam.label.startsWith('Integrated Camera (')) {
            sawIntegratedVidPid = true;
            assert.match(cam.label, AUTHENTIC_VID_PID_RE, `Invalid USB VID:PID in "${cam.label}"`);
        }
    }
    assert.equal(sawIntegratedVidPid, true, 'Expected deterministic Windows Integrated Camera (VID:PID) samples');

    // 2. Desktop towers & headless Macs (Mac Studio / Mac mini / Mac Pro) must not leak laptop Microphone Array / FaceTime built-in cam
    const winTowerDevices = createCoherentMediaDevices('tower-1', 'windows', {
        permissionGranted: true,
        deviceModel: 'Custom Gaming Desktop Tower'
    });
    for (const dev of winTowerDevices) {
        assert.doesNotMatch(dev.label, /Microphone Array|Smart Sound|Integrated Webcam|HP TrueVision/i);
    }

    const macStudioDevices = createCoherentMediaDevices('studio-1', 'macos', {
        permissionGranted: true,
        deviceModel: 'Mac Studio (Apple M4 Max)'
    });
    assert.equal(
        macStudioDevices.some((d) => d.kind === 'videoinput'),
        false,
        'Headless Mac Studio must not expose built-in FaceTime webcam'
    );
    assert.ok(macStudioDevices.some((d) => /Built-in/i.test(d.label)));

    // 3. Check 17 Display Gamut/HDR, Touch/Pointer & AudioContext Coherence + Check 15 unpermitted label leak
    const macPreset = resolveDeterministicDeviceProfile('chk17-mac', {
        os: 'macos',
        presetId: 'mac-mbp14-m4-pro-14c-48g'
    });
    const makeCleanMac = () => {
        const t = structuredClone(macPreset.telemetry);
        t.canvas2d.deterministicReadback = true;
        t.webgl.readPixelsDeterministic = true;
        t.webgl.readPixelsMatchesClearColor = true;
        return t;
    };
    assert.equal(evaluatePlatformCoherence(makeCleanMac(), 'macos').passed, true);

    const check17Mutations = [
        (t) => {
            t.screen.mediaQueries.colorGamutP3 = true; // Stock Gecko Bugzilla #1422237 always false
        },
        (t) => {
            t.screen.mediaQueries.dynamicRangeHigh = true;
        },
        (t) => {
            t.screen.colorDepth = 24;
            t.screen.pixelDepth = 24;
        },
        (t) => {
            t.navigator.maxTouchPoints = 5; // No Mac has touchscreen
            t.iframeParity.maxTouchPoints = 5;
        },
        (t) => {
            t.screen.mediaQueries.pointerFine = false;
            t.screen.mediaQueries.pointerCoarse = true;
        },
        (t) => {
            t.screen.mediaQueries.hoverSupported = false;
        },
        (t) => {
            t.audio.sampleRate = 22050; // Non-desktop sample rate
        },
        (t) => {
            t.audio.channelCount = 8;
            t.audio.maxChannelCount = 2; // channelCount > maxChannelCount
        },
        (t) => {
            t.audio.state = 'suspended';
            t.audio.outputLatency = 0.015; // Non-zero outputLatency while suspended
        }
    ];
    for (let idx = 0; idx < check17Mutations.length; idx++) {
        const mutated = makeCleanMac();
        check17Mutations[idx](mutated);
        const res = evaluatePlatformCoherence(mutated, 'macos');
        assert.equal(res.passed, false, `Check 17 mutation #${idx} MUST fail`);
        const chk17 = res.checks.find((c) => c.name === 'display-gamut-touch-and-audio-coherence');
        assert.equal(chk17.passed, false, `Check 17 itself must catch mutation #${idx}`);
    }

    // Check 15: unpermitted media label leak & V8 stack format leak
    const labelLeakMac = makeCleanMac();
    labelLeakMac.stackAndMediaHygiene.unpermittedLabelsLeaked = true;
    const labelRes = evaluatePlatformCoherence(labelLeakMac, 'macos');
    assert.equal(labelRes.passed, false);
    assert.equal(labelRes.checks.find((c) => c.name === 'stack-trace-and-mediadevices-hygiene').passed, false);

    // 4. OS & Silicon Generation vs Browser Engine Major Version Floor (validateOsAndBrowserVersionMatch + Check 16)
    assert.equal(
        validateOsAndBrowserVersionMatch({
            os: 'macos',
            osVersion: '26.0.0',
            cpuModel: 'Apple M5 Pro',
            browserVersion: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:128.0) Gecko/20100101 Firefox/128.0'
        }).passed,
        false
    );
    assert.equal(
        validateOsAndBrowserVersionMatch({
            os: 'windows',
            osVersion: '10.0.26100 (24H2)',
            cpuModel: 'Intel Core Ultra 7 258V',
            browserVersion: 'Firefox/120.0'
        }).passed,
        false
    );
    assert.equal(
        validateOsAndBrowserVersionMatch({
            os: 'macos',
            osVersion: '26.1.0',
            cpuModel: 'Apple M5 Max',
            browserVersion: 'Firefox/140.0'
        }).passed,
        true
    );
});

test('2.5 AdsPower Custom Shuffled-Base64 Decoder, Cache Auditor & Broken AdsPower/Ziniao Auto-Healer Chaos (340993c, 904e900, 4f72a08)', () => {
    // 1. Custom AdsPower shuffled-alphabet Base64 round-trip + auditAdsPowerProfileDir on contradictory local cache
    const STD_B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
    const ADS_B64 = 'hTy1bfRJz4nLPcBCO7WtmNIaGvVeul5Zo8kq32UxrYw_-0gsjp96SDFXQiEMKdHA';
    const encodeAdsPowerBase64 = (obj) => {
        const std = Buffer.from(JSON.stringify(obj), 'utf8').toString('base64');
        let out = '';
        for (const ch of std) {
            const idx = STD_B64.indexOf(ch);
            out += idx < 0 ? ch : ADS_B64[idx];
        }
        return out;
    };

    const brokenAdsStatic = {
        Platform: 'MacIntel',
        DeviceName: 'DESKTOP-99WINLEAK', // Windows hostname on Mac!
        ProductType: 'MacBook Air', // Air product line with M3 Ultra!
        HardwareConcurrency: 7, // Impossible core count!
        DeviceMemory: 6, // Invalid W3C 6GB!
        MaxTouchPoints: 0,
        UserAgentMetadata: {
            architecture: 'x86', // x86 on Apple Silicon!
            platformVersion: '12.1.0' // macOS 12.1 cannot boot M3 Ultra (min 14.0)!
        }
    };
    const brokenAdsWebgl = {
        UNMASKED_VENDOR_WEBGL: 'Google Inc. (Apple)',
        UNMASKED_RENDERER_WEBGL: 'ANGLE (Apple, Apple M3 Ultra, OpenGL 4.1)',
        GPUAdapterInfo: { vendor: 'intel', architecture: 'gen-12lp' }
    };

    const encodedStatic = encodeAdsPowerBase64(brokenAdsStatic);
    assert.deepEqual(JSON.parse(decodeAdsPowerBase64(encodedStatic)), brokenAdsStatic);

    const adsCacheDir = path.join(tmpRoot, 'adspower-cache', 'k99xyz_profile');
    fs.mkdirSync(adsCacheDir, { recursive: true, mode: 0o700 });
    const staticMd5 = crypto.createHash('md5').update('k99xyz_static').digest('hex');
    const webglMd5 = crypto.createHash('md5').update('k99xyz_webgl').digest('hex');
    fs.writeFileSync(path.join(adsCacheDir, staticMd5), encodedStatic, { mode: 0o600 });
    fs.writeFileSync(path.join(adsCacheDir, `${webglMd5}_fp`), JSON.stringify(brokenAdsWebgl), { mode: 0o600 });

    const auditReport = auditAdsPowerProfileDir(adsCacheDir);
    assert.ok(auditReport);
    assert.equal(auditReport.status, 'failed');
    assert.equal(auditReport.passed, false);
    assert.ok(auditReport.issues.length >= 4, `Expected multiple contradictions caught, got: ${auditReport.issues.join(' | ')}`);
    assert.equal(auditReport.healed.validation.passed, true, 'Auto-healed AdsPower profile MUST pass 100% SKU validation');
    assert.match(auditReport.healed.healedProfile.deviceName, /Mac Studio/);

    // 2. Ziniao broken-profile healer across odd cores=3, device_memory=6, locally-administered MAC, SwiftShader webgl_metadata=1 & port_scan_protection
    const rawZiniaoConfigs = [
        {
            ContainerId: 'ziniao-mac-broken-1',
            Detail: {
                browser: { user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)' },
                advanced: {
                    system_value: 2,
                    concurrent_hardware_num: 3,
                    memery_device: 6,
                    device_info_str: 'DESKTOP-ZINIAO123',
                    mac_address_str: 'A2:BB:CC:DD:EE:FF',
                    webgl_metadata: 1,
                    port_scan_protection: { switcher: 1, value: '8080, 9000, invalid, 70000' }
                }
            },
            canvas_fingerprint_skip_hosts: 'canva.com|custom-erp.example.com'
        },
        {
            ContainerId: 'ziniao-win-rtx4090-laptop',
            system_value: 1,
            hardware_concurrency: 5,
            device_memory: 12,
            mac_address_str: '06:11:22:33:44:55',
            webgl_renderer: 'ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Laptop GPU Direct3D11 vs_5_0 ps_5_0, D3D11)'
        },
        {
            ContainerId: 'ziniao-linux-broken',
            os: 'linux',
            hardware_concurrency: 3,
            device_memory: 6,
            device_info_str: 'LAPTOP-WINHOST'
        }
    ];

    for (const rawCfg of rawZiniaoConfigs) {
        const healed = sanitizeZiniaoProfileToCoherentPreset(rawCfg);
        assert.equal(
            healed.validation.passed,
            true,
            `Healed Ziniao profile ${rawCfg.ContainerId} failed SKU check: ${healed.validation.issues.join('; ')}`
        );
        assert.ok(healed.repairsApplied.length >= 2);

        const tel = structuredClone(healed.healedTelemetry);
        tel.canvas2d.deterministicReadback = true;
        tel.webgl.readPixelsDeterministic = true;
        tel.webgl.readPixelsMatchesClearColor = true;
        const coh = evaluatePlatformCoherence(tel, healed.healedProfile.os);
        assert.equal(coh.passed, true, `Healed Ziniao telemetry failed 17-check audit: ${JSON.stringify(coh.checks.filter((c) => !c.passed))}`);
    }

    const firstHealed = sanitizeZiniaoProfileToCoherentPreset(rawZiniaoConfigs[0]);
    assert.deepEqual(firstHealed.absorbedSecurityPolicy.portScanProtection.allowedPorts, [8080, 9000]);
    assert.deepEqual(firstHealed.absorbedSecurityPolicy.canvasSkipHosts, ['canva.com', 'custom-erp.example.com']);

    // Verify Laptop RTX 4090 was NOT conflated with Desktop RTX 4090 during healing
    const secondHealed = sanitizeZiniaoProfileToCoherentPreset(rawZiniaoConfigs[1]);
    assert.match(secondHealed.healedTelemetry.webgl.unmaskedRenderer, /RTX 4090 Laptop GPU/i);
});

// ===========================================================================
// SECTION 3: Host-Calibrated GPU Performance Scaling, Extreme Jitter / NaN /
//            Prototype-Pollution Resilience & Monotonic Boundaries
// ===========================================================================

test('3.1 GPU performance catalog lookup resilience (__proto__/constructor safety, longest-key Laptop vs Desktop & Apple M5 Pro vs M5 priority) (db9c337, 6676140, 0cba704)', () => {
    // Prototype property names MUST return null, never Object.prototype methods
    for (const protoKey of ['__proto__', 'constructor', 'toString', 'valueOf', 'hasOwnProperty', '', '   ']) {
        assert.equal(lookupGpuPerformanceSpec(protoKey), null, `Key "${protoKey}" must resolve to null`);
    }
    assert.equal(lookupGpuPerformanceSpec(null), null);
    assert.equal(lookupGpuPerformanceSpec(undefined), null);
    assert.equal(lookupGpuPerformanceSpec(12345), null);
    assert.equal(lookupGpuPerformanceSpec('Fictional Quantum GPU 9999 XT'), null);

    // Longest-key disambiguation: Laptop vs Desktop, SUPER/Ti vs Base, Pro/Max/Ultra vs Base
    assert.equal(
        lookupGpuPerformanceSpec('ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Laptop GPU Direct3D11 vs_5_0 ps_5_0, D3D11)')?.model,
        'NVIDIA GeForce RTX 4090 Laptop GPU'
    );
    assert.equal(
        lookupGpuPerformanceSpec('ANGLE (NVIDIA, NVIDIA GeForce RTX 4090 Direct3D11 vs_5_0 ps_5_0, D3D11)')?.model,
        'NVIDIA GeForce RTX 4090'
    );
    assert.equal(
        lookupGpuPerformanceSpec('ANGLE (NVIDIA, NVIDIA GeForce RTX 4070 Ti SUPER Direct3D11 vs_5_0 ps_5_0, D3D11)')?.model,
        'NVIDIA GeForce RTX 4070 Ti SUPER'
    );
    assert.equal(lookupGpuPerformanceSpec('Apple M5 Ultra')?.model, 'Apple M5 Ultra');
    assert.equal(lookupGpuPerformanceSpec('Apple M5 Max')?.model, 'Apple M5 Max');
    assert.equal(lookupGpuPerformanceSpec('Apple M5 Pro')?.model, 'Apple M5 Pro');
    assert.equal(lookupGpuPerformanceSpec('Apple M5')?.model, 'Apple M5');
    assert.equal(
        lookupGpuPerformanceSpec('Intel(R) Arc(TM) 140V Graphics')?.architecture,
        'xe2-lpg'
    );
});

test('3.2 Host-calibrated GPU scaling weights, extreme NaN/Infinity/negative inputs & high-concurrency monotonic tier ordering (db9c337, 4f72a08, c113825, 6c70a06)', async () => {
    const hostMacM2Baseline = {
        hostChipModel: 'Apple M2',
        hostFp32Tflops: 3.6,
        hostMemoryBandwidthGBps: 102.4,
        hostPixelFillRateGPixels: 55.0
    };

    // 1. Invalid / missing / NaN / negative / zero host baselines must throw TypeError
    const invalidBaselines = [
        null,
        undefined,
        {},
        { hostFp32Tflops: 0, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: -10, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: Number.NaN, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: Number.POSITIVE_INFINITY, hostMemoryBandwidthGBps: 100, hostPixelFillRateGPixels: 50 },
        { hostFp32Tflops: 10, hostMemoryBandwidthGBps: '100', hostPixelFillRateGPixels: 50 }
    ];
    for (const badBase of invalidBaselines) {
        assert.throws(
            () => computeGpuPerformanceScalingWeights('NVIDIA GeForce RTX 4090', { hostBaseline: badBase }),
            TypeError
        );
    }

    // 2. Monotonic tier ordering across the entire GPU catalog:
    // Higher FP32 TFLOPS target GPU MUST yield strictly smaller computeTimeMultiplier than lower TFLOPS GPU
    const allSpecs = Object.values(GPU_PERFORMANCE_SPEC_CATALOG).sort((a, b) => a.fp32Tflops - b.fp32Tflops);
    let prevComputeMult = Number.POSITIVE_INFINITY;
    for (const spec of allSpecs) {
        const w = computeGpuPerformanceScalingWeights(spec.model, {
            profileId: 'tier-monotonic-check',
            hostBaseline: hostMacM2Baseline
        });
        assert.ok(Number.isFinite(w.computeTimeMultiplier) && w.computeTimeMultiplier > 0);
        assert.ok(Number.isFinite(w.compositeShaderBenchmarkMultiplier) && w.compositeShaderBenchmarkMultiplier > 0);
        assert.ok(w.profileVarianceFactor >= 0.985 && w.profileVarianceFactor <= 1.015);
        assert.equal(w.antiPenetrationActive, true);
        assert.ok(
            w.computeTimeMultiplier <= prevComputeMult + 1e-6,
            `Monotonicity violated between GPU tiers at ${spec.model} (${spec.fp32Tflops} TFLOPS): ${w.computeTimeMultiplier} > ${prevComputeMult}`
        );
        prevComputeMult = w.computeTimeMultiplier;
    }

    // 3. Extreme host duration jitter, NaN, -Infinity, +Infinity, 0, negative weights & corrupted weight fields
    const rtx4090Weights = computeGpuPerformanceScalingWeights('NVIDIA GeForce RTX 4090', {
        profileId: 'chaos-scaler-4090',
        hostBaseline: hostMacM2Baseline
    });
    const uhd620Weights = computeGpuPerformanceScalingWeights('Intel(R) UHD Graphics 620', {
        profileId: 'chaos-scaler-uhd620',
        hostBaseline: hostMacM2Baseline
    });

    const hostileDurations = [
        Number.NaN,
        Number.NEGATIVE_INFINITY,
        Number.POSITIVE_INFINITY,
        -99999,
        -0,
        0,
        1e-12,
        0.001,
        10.0,
        1e15,
        'not-a-number',
        null,
        undefined
    ];
    const hostileSampleIndices = [0, 1, -50, Number.NaN, Number.POSITIVE_INFINITY, 9_999_999_999, 'abc'];
    const opTypes = ['shader', 'compute', 'readPixels', 'fill', 'unknown-op'];

    for (const dur of hostileDurations) {
        for (const sIdx of hostileSampleIndices) {
            for (const op of opTypes) {
                const scaled = scaleGpuExecutionDurationMs(dur, rtx4090Weights, {
                    operationType: op,
                    sampleIndex: sIdx
                });
                assert.ok(Number.isFinite(scaled.rawHostElapsedMs) && scaled.rawHostElapsedMs >= 0.001 && scaled.rawHostElapsedMs <= 1e9);
                assert.ok(Number.isFinite(scaled.weightedTargetElapsedMs) && scaled.weightedTargetElapsedMs >= 0.0001);
                assert.ok(Number.isInteger(scaled.weightedTargetElapsedNs) && scaled.weightedTargetElapsedNs >= 1);
                assert.ok(Number.isFinite(scaled.appliedMultiplier) && scaled.appliedMultiplier >= 1e-6);
            }
        }
    }

    // Corrupted / NaN / negative custom weights object must safely fall back to positive finite multiplier (never NaN!)
    const corruptedWeights = {
        ...rtx4090Weights,
        compositeShaderBenchmarkMultiplier: -500,
        computeTimeMultiplier: Number.NaN,
        memoryTransferMultiplier: Number.POSITIVE_INFINITY,
        pixelFillMultiplier: 0,
        jitterSeed: Number.NaN,
        profileVarianceFactor: -2
    };
    for (const op of opTypes) {
        const res = scaleGpuExecutionDurationMs(12.5, corruptedWeights, { operationType: op, sampleIndex: 7 });
        assert.ok(Number.isFinite(res.weightedTargetElapsedMs) && res.weightedTargetElapsedMs > 0);
        assert.ok(res.appliedMultiplier >= 0.98 && res.appliedMultiplier <= 1.02);
    }

    // 4. Monotonicity across elapsed host durations & thermal jitter envelope (±1.8%) under 1,000 concurrent samples
    const concurrentTasks = Array.from({ length: 1000 }, (_, idx) =>
        Promise.resolve().then(() => {
            const fast = scaleGpuExecutionDurationMs(10, rtx4090Weights, {
                operationType: 'compute',
                sampleIndex: idx
            });
            const slow = scaleGpuExecutionDurationMs(10, uhd620Weights, {
                operationType: 'compute',
                sampleIndex: idx
            });
            assert.ok(
                fast.weightedTargetElapsedMs < slow.weightedTargetElapsedMs,
                `RTX 4090 (${fast.weightedTargetElapsedMs}ms) must always execute faster than UHD 620 (${slow.weightedTargetElapsedMs}ms)`
            );
            // Verify thermal jitter stays strictly within ±1.85% of baseMultiplier * profileVarianceFactor
            const expectedBase = rtx4090Weights.computeTimeMultiplier * rtx4090Weights.profileVarianceFactor;
            const ratio = fast.appliedMultiplier / expectedBase;
            assert.ok(ratio >= 0.981 && ratio <= 1.019, `Thermal jitter escaped ±1.8% envelope: ratio=${ratio}`);
            return fast.weightedTargetElapsedNs;
        })
    );
    const nsResults = await Promise.all(concurrentTasks);
    assert.equal(nsResults.length, 1000);

    // Determinism check: identical (hostElapsedMs, profileId, sampleIndex) yields bit-identical output
    const repA = scaleGpuExecutionDurationMs(16.667, rtx4090Weights, { operationType: 'shader', sampleIndex: 42 });
    const repB = scaleGpuExecutionDurationMs(16.667, rtx4090Weights, { operationType: 'shader', sampleIndex: 42 });
    assert.deepEqual(repA, repB);
});

test('3.3 validateGpuPerformanceScalingCoherence & Check 16 anti-penetration / unweighted clock / WebGPU limit tampering detection (db9c337, 4f72a08, c113825, 0e15b37)', () => {
    const hostBase = {
        hostChipModel: 'Apple M2',
        hostFp32Tflops: 3.6,
        hostMemoryBandwidthGBps: 102.4,
        hostPixelFillRateGPixels: 55.0
    };

    const win4090 = resolveDeterministicDeviceProfile('gpu-coh-4090', {
        os: 'windows',
        presetId: 'win-desktop-i9-14900k-rtx4090-64g'
    });
    const weights4090 = computeGpuPerformanceScalingWeights(win4090.telemetry, {
        profileId: 'gpu-coh-4090',
        hostBaseline: hostBase
    });

    const buildValidGpuTelemetry = () => {
        const t = structuredClone(win4090.telemetry);
        t.profileId = 'gpu-coh-4090';
        t.canvas2d.deterministicReadback = true;
        t.webgl.readPixelsDeterministic = true;
        t.webgl.readPixelsMatchesClearColor = true;
        t.gpuPerformance = {
            ...weights4090,
            measured10msHostShaderMs: weights4090.expected10msHostShaderMs
        };
        t.gpuPerformanceState = {
            antiPenetrationActive: true,
            targetGpuModel: 'NVIDIA GeForce RTX 4090',
            computeTimeMultiplier: weights4090.computeTimeMultiplier,
            webgpuMaxBufferSize: 4294967296,
            webgpuMaxComputeWorkgroupSizeX: 1024
        };
        return t;
    };

    const cleanAudit = evaluatePlatformCoherence(buildValidGpuTelemetry(), 'windows');
    assert.equal(cleanAudit.passed, true);
    const chk16 = cleanAudit.checks.find((c) => c.name === 'exact-hardware-sku-model-coherence');
    assert.equal(chk16.passed, true);
    assert.equal(chk16.gpuPerformanceMeasured, true);

    // Attack 1: Unweighted raw host timing leaked (10.0ms instead of ~0.64ms on RTX 4090 when host is M2 3.6 TFLOPS)
    {
        const t = buildValidGpuTelemetry();
        t.gpuPerformance.measured10msHostShaderMs = 10.0;
        const res = validateGpuPerformanceScalingCoherence(t);
        assert.equal(res.passed, false);
        assert.ok(res.issues.some((m) => /unweighted timing sample|tier mismatch/i.test(m)));
        assert.equal(evaluatePlatformCoherence(t, 'windows').passed, false);
    }

    // Attack 2: Unweighted computeTimeMultiplier = 1.0 when host & target TFLOPS differ by >25%
    {
        const t = buildValidGpuTelemetry();
        t.gpuPerformance.computeTimeMultiplier = 1.0;
        t.gpuPerformanceState.computeTimeMultiplier = 1.0;
        const res = validateGpuPerformanceScalingCoherence(t);
        assert.equal(res.passed, false);
        assert.ok(res.issues.some((m) => /unweighted computeTimeMultiplier|computeTimeMultiplier mismatch/i.test(m)));
    }

    // Attack 3: antiPenetrationActive disabled in reported browser state
    {
        const t = buildValidGpuTelemetry();
        t.gpuPerformanceState.antiPenetrationActive = false;
        const res = validateGpuPerformanceScalingCoherence(t);
        assert.equal(res.passed, false);
        assert.ok(res.issues.some((m) => /antiPenetrationActive=false/i.test(m)));
    }

    // Attack 4: Scaler target GPU model contradicts WebGL unmaskedRenderer (e.g. Intel UHD 620 weights on RTX 4090 renderer)
    {
        const t = buildValidGpuTelemetry();
        t.gpuPerformanceState.targetGpuModel = 'Intel(R) UHD Graphics 620';
        const res = validateGpuPerformanceScalingCoherence(t);
        assert.equal(res.passed, false);
        assert.ok(res.issues.some((m) => /contradicts expected profile GPU/i.test(m)));
    }

    // Attack 5: WebGPU maxBufferSize / maxComputeWorkgroupSizeX leaked host Apple Metal 2147483644 on Windows RTX 4090 (expected 4294967296)
    {
        const t = buildValidGpuTelemetry();
        t.webgpu.limits.maxBufferSize = 2147483644;
        const res = validateGpuPerformanceScalingCoherence(t);
        assert.equal(res.passed, false);
        assert.ok(res.issues.some((m) => /WebGPU maxBufferSize mismatch/i.test(m)));

        const tWg = buildValidGpuTelemetry();
        tWg.webgpu.limits.maxComputeWorkgroupSizeX = 512;
        const resWg = validateGpuPerformanceScalingCoherence(tWg);
        assert.equal(resWg.passed, false);
        assert.ok(resWg.issues.some((m) => /WebGPU maxComputeWorkgroupSizeX mismatch/i.test(m)));
    }

    // Verify Apple Silicon Metal 2147483644 (0x7ffffffc) AND 2147483648 (2 GiB) are both accepted on Apple M1–M5
    const macM3Pro = resolveDeterministicDeviceProfile('gpu-coh-m3pro', {
        os: 'macos',
        presetId: 'mac-mbp14-m3-pro-12c-18g'
    });
    const m3Weights = computeGpuPerformanceScalingWeights(macM3Pro.telemetry, {
        profileId: 'gpu-coh-m3pro',
        hostBaseline: hostBase
    });
    for (const validMetalMaxBuf of [2147483644, 2147483648, 4294967296]) {
        const macTel = structuredClone(macM3Pro.telemetry);
        macTel.profileId = 'gpu-coh-m3pro';
        macTel.gpuPerformance = m3Weights;
        macTel.webgpu.limits.maxBufferSize = validMetalMaxBuf;
        const macRes = validateGpuPerformanceScalingCoherence(macTel);
        assert.equal(macRes.passed, true, `Apple M3 Pro should accept Metal maxBufferSize=${validMetalMaxBuf}`);
    }
});

test('3.4 Exotic Object.create(null) / Symbol / circular telemetry resilience, Cross-Realm iframe parity & Geolocation Micro-Jitter bounds (e93c19d, c113825, 0e15b37, 904e900)', () => {
    // 1. evaluatePlatformCoherence must never crash on Object.create(null), Symbol values, or circular references
    const baseProfile = resolveDeterministicDeviceProfile('exotic-proto-chaos', {
        os: 'linux',
        presetId: 'lin-thinkpad-x1-i7-16g'
    });
    const nullProtoTel = Object.assign(Object.create(null), structuredClone(baseProfile.telemetry));
    nullProtoTel.navigator = Object.assign(Object.create(null), nullProtoTel.navigator);
    nullProtoTel.canvas2d.deterministicReadback = true;
    nullProtoTel.webgl.readPixelsDeterministic = true;
    nullProtoTel.webgl.readPixelsMatchesClearColor = true;
    nullProtoTel.exoticSymbol = Symbol('chaos-probe');
    nullProtoTel.selfCycle = nullProtoTel;

    const exoticRes = evaluatePlatformCoherence(nullProtoTel, 'linux');
    assert.equal(exoticRes.passed, true, `Null-proto + cyclic telemetry failed: ${JSON.stringify(exoticRes.checks.filter((c) => !c.passed))}`);

    // 2. Cross-realm iframe clock desynchronization (>25ms drift), <object> realm toString leak & WebIDL descriptor asymmetry MUST fail Check 12
    const makeCleanIframeTel = () => {
        const t = structuredClone(baseProfile.telemetry);
        t.canvas2d.deterministicReadback = true;
        t.webgl.readPixelsDeterministic = true;
        t.webgl.readPixelsMatchesClearColor = true;
        return t;
    };

    const driftTel = makeCleanIframeTel();
    driftTel.iframeParity.performanceNowDriftMs = 42.5;
    const driftRes = evaluatePlatformCoherence(driftTel, 'linux');
    assert.equal(driftRes.passed, false);
    assert.match(
        driftRes.checks.find((c) => c.name === 'iframe-contentwindow-parity').details,
        /desynchronized from main window/
    );

    const crossToStrLeakTel = makeCleanIframeTel();
    crossToStrLeakTel.iframeParity.crossRealmToStringNative = false;
    assert.equal(evaluatePlatformCoherence(crossToStrLeakTel, 'linux').passed, false);

    const objRealmLeakTel = makeCleanIframeTel();
    objRealmLeakTel.iframeParity.objectRealmToStringNative = false;
    assert.equal(evaluatePlatformCoherence(objRealmLeakTel, 'linux').passed, false);

    // 3. Deterministic Metropolitan Geolocation Micro-Jitter: anti-Ningxia fallback, pole/dateline clamping & per-profile uniqueness
    for (const [cc, metro] of Object.entries(COUNTRY_METRO_COORDINATES_CATALOG)) {
        const g1 = resolveGeoCoordinatesWithDeterministicJitter('geo-prof-alpha', cc);
        const g2 = resolveGeoCoordinatesWithDeterministicJitter('geo-prof-beta', cc);
        const g1Repeat = resolveGeoCoordinatesWithDeterministicJitter('geo-prof-alpha', cc);

        assert.deepEqual(g1, g1Repeat, `Geo jitter must be deterministic for ${cc}`);
        assert.notEqual(`${g1.latitude},${g1.longitude}`, `${g2.latitude},${g2.longitude}`, `Distinct profiles in ${cc} must not share identical 6-decimal GPS coordinates`);
        assert.ok(Math.abs(g1.latitude - metro.latitude) <= 0.015001);
        assert.ok(Math.abs(g1.longitude - metro.longitude) <= 0.015001);
        assert.ok(g1.accuracy >= 18 && g1.accuracy <= 65);
        // Never hits Ziniao's hardcoded Ningxia (37.2534, 105.9976) bug
        assert.notEqual(`${g1.latitude.toFixed(4)},${g1.longitude.toFixed(4)}`, '37.2534,105.9976');
    }

    // Pole & Antimeridian wraparound boundaries
    const datelineGeo = resolveGeoCoordinatesWithDeterministicJitter('dateline-wrap', 'NZ', {
        baseLatitude: 89.995,
        baseLongitude: 179.995,
        radiusDegrees: 2.0
    });
    assert.ok(datelineGeo.latitude >= -90 && datelineGeo.latitude <= 90);
    assert.ok(datelineGeo.longitude >= -180 && datelineGeo.longitude <= 180);

    // 4. client.js Firefox User-Agent coherence guard rejects Chromium/Safari/Mobile UA overrides across all option paths
    const forbiddenUas = [
        'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36',
        'Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/133.0 Mobile/15E148',
        'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/136.0.0.0 Safari/537.36 Edg/136.0.0.0'
    ];
    for (const badUa of forbiddenUas) {
        assert.throws(() => client.assertFirefoxCoherence(badUa), /Forbidden User-Agent override/);
        assert.throws(
            () => client.assertFirefoxCoherence({ firefox_user_prefs: { 'general.useragent.override': badUa } }),
            /Forbidden User-Agent override/
        );
    }
});
