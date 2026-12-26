import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');
const SERVER_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs');

const tmpRoot = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-swarm-server-repro-')));
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedStorageDir = path.join(tmpRoot, 'storage');
const isolatedProfilesDir = path.join(tmpRoot, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_TELEMETRY = '1';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;
delete process.env.CAMOUFOX_CANVAS_NOISE;
delete process.env.CAMOUFOX_ALLOW_REJECT_EXIT;

const serverMod = await import('../fingerprint/desktop/server.mjs');
const { __serverTestHooks: hooks, resolveEffectiveNetworkConfigForProxy } = serverMod;
const serverSource = fs.readFileSync(SERVER_PATH, 'utf8');

test.after(() => {
    try { hooks.flushPendingStateSync?.(); } catch {}
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

const ALL_18_PASS_CHECKS = [
    '1. 内核·UA·appVersion 隔离',
    '2. WebIDL 原型链完整性',
    '3. CPU 逻辑核心隔离',
    '4. WebGL & WebGPU 硬件隔离',
    '5. 屏幕几何·DPR·媒体查询',
    '6. Intl 时区与系统时钟对齐',
    '7. 语言区域链与 Intl 对齐',
    '8. Worker 跨线程一致性',
    '9. 动态 iframe 沙箱一致性',
    '10. Canvas 2D · WebGL 像素与浮点指纹',
    '11. AudioContext 与语音库隔离',
    '12. 跨系统与宿主机字体隔离',
    '13. WebRTC 局域网 IP 防泄漏',
    '14. WebIDL 构造器与权限状态',
    '15. 摄像头与媒体设备伪装',
    '16. 隐私外设与音频延迟一致性',
    '17. 硬件 SKU 与跨维硬件自洽',
    '18. Gecko 引擎面·时钟栈与环境自洽'
].map((name) => ({ name, ok: true, detail: 'ok' }));

test('(a)#1: Asia/Macau exists in TIMEZONE_METRO_COORDINATES, TZ_COUNTRY_MAP, ISO2_TO_ISO3_COUNTRY and triggers foreign-TZ guard for HK', () => {
    const macauCoords = hooks.TIMEZONE_METRO_COORDINATES['Asia/Macau'];
    assert.ok(
        macauCoords && Number.isFinite(macauCoords.latitude) && Number.isFinite(macauCoords.longitude),
        'TIMEZONE_METRO_COORDINATES must contain Asia/Macau'
    );
    assert.ok(macauCoords.latitude > 21 && macauCoords.latitude < 23, `Unexpected Macau lat: ${macauCoords.latitude}`);
    assert.ok(macauCoords.longitude > 113 && macauCoords.longitude < 114, `Unexpected Macau lon: ${macauCoords.longitude}`);
    assert.equal(hooks.TZ_COUNTRY_MAP['Asia/Macau'], 'MO', 'TZ_COUNTRY_MAP must map Asia/Macau -> MO');
    assert.equal(hooks.TZ_COUNTRY_MAP['Asia/Macao'], 'MO', 'TZ_COUNTRY_MAP must map legacy alias Asia/Macao -> MO');
    assert.equal(hooks.ISO2_TO_ISO3_COUNTRY.MO, 'MAC', 'ISO2_TO_ISO3_COUNTRY must map MO -> MAC');

    const macPreset = hooks.findPreset('mac-mbp14-m2-pro-10c-16g') || hooks.getStudioUsablePresets()[0];
    const geoHkWithMacauTz = hooks.resolveProfileGeoAndLocale(
        { id: 'repro-hk-macau-tz', persona_id: macPreset.presetId, overrides: {} },
        macPreset,
        {
            kind: 'socks5',
            host: '198.51.100.10',
            port: 1080,
            last_ip: '60.246.11.136',
            last_country: 'HK',
            last_timezone: 'Asia/Macau'
        }
    );
    assert.equal(
        geoHkWithMacauTz.timezone,
        'Asia/Hong_Kong',
        'Foreign TZ guard must reject Asia/Macau alias when proxy country is HK'
    );
});

test('(a)#2: summarizeFingerprintAndVpnAudit never reports pass/allPassed under exitIpMismatch, exitIpVerified:false, or vpnEffective:false, and rotating proxies never pass stale last_ip as expectedPublicIp', () => {
    const basePayload = {
        passedCount: 18,
        totalCount: 18,
        allPassed: true,
        failedChecks: [],
        checks: ALL_18_PASS_CHECKS
    };

    const mismatchSummary = hooks.summarizeFingerprintAndVpnAudit(basePayload, {
        proxyBound: true,
        activeEngine: 'xfrpc-netd',
        expectedExitIp: '60.246.11.136',
        observedExitIp: '82.152.142.53',
        exitIpVerified: false,
        exitIpMismatch: true,
        vpnEffective: false
    });
    assert.notEqual(mismatchSummary.status, 'pass', 'exitIpMismatch must never yield status="pass"');
    assert.equal(mismatchSummary.status, 'exit_ip_mismatch');
    assert.equal(mismatchSummary.allPassed, false);
    assert.equal(mismatchSummary.fingerprintEffective, false);
    assert.equal(mismatchSummary.vpnRouting.exitIpMismatch, true);
    assert.equal(mismatchSummary.vpnRouting.vpnEffective, false);

    const unverifiedSummary = hooks.summarizeFingerprintAndVpnAudit(basePayload, {
        proxyBound: true,
        activeEngine: 'xfrpc-netd',
        expectedExitIp: '60.246.11.136',
        observedExitIp: null,
        exitIpVerified: false,
        vpnEffective: true
    });
    assert.notEqual(unverifiedSummary.status, 'pass', 'exitIpVerified:false must never yield status="pass"');
    assert.equal(unverifiedSummary.allPassed, false);
    assert.equal(unverifiedSummary.fingerprintEffective, false);

    const vpnOffSummary = hooks.summarizeFingerprintAndVpnAudit(basePayload, {
        proxyBound: true,
        activeEngine: 'node-relay',
        fallbackFromNetd: true,
        expectedExitIp: '60.246.11.136',
        observedExitIp: '60.246.11.136',
        exitIpVerified: true,
        vpnEffective: false
    });
    assert.notEqual(vpnOffSummary.status, 'pass', 'vpnEffective:false must never yield status="pass"');
    assert.equal(vpnOffSummary.allPassed, false);
    assert.equal(vpnOffSummary.fingerprintEffective, false);

    // Rotating proxy must NOT pass stale proxy.last_ip as expectedPublicIp
    assert.equal(
        typeof hooks.resolveExpectedPublicExitIpForAudit,
        'function',
        'server.mjs must expose resolveExpectedPublicExitIpForAudit'
    );
    const rotatingProxy = {
        kind: 'socks5',
        host: 'gw.dataimpulse.com',
        port: 823,
        username: 'user__cr.mo;sessttl.10',
        last_ip: '60.246.11.136',
        last_country: 'MO',
        last_timezone: 'Asia/Macau'
    };
    assert.equal(
        hooks.resolveExpectedPublicExitIpForAudit(rotatingProxy, { ipReputation: null }),
        null,
        'Rotating proxy without fresh live ipReputation must NOT use stale proxy.last_ip'
    );
    assert.equal(
        hooks.resolveExpectedPublicExitIpForAudit(rotatingProxy, { ipReputation: { ip: '82.152.142.53' } }),
        '82.152.142.53',
        'Rotating proxy with fresh live ipReputation must use live observed IPv4'
    );
    const staticProxy = {
        kind: 'socks5',
        host: '198.51.100.12',
        port: 1080,
        last_ip: '198.51.100.12',
        last_country: 'JP',
        last_timezone: 'Asia/Tokyo'
    };
    assert.equal(
        hooks.resolveExpectedPublicExitIpForAudit(staticProxy, { ipReputation: null }),
        '198.51.100.12',
        'Static proxy retains verified last_ip fallback'
    );
});

test('(a)#4: resolveStudioCanvasNoise enables CanvasRandomization by default on same-host Apple Silicon while honoring explicit opt-out', () => {
    const crossTierApple = hooks.resolveStudioCanvasNoise({
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M4 Max',
        webglDonor: ['Apple', 'Apple M1, or similar'],
        headless: false,
        cloudMode: false
    });
    assert.equal(
        crossTierApple,
        true,
        'Same-host Apple Silicon default must enable CanvasRandomization to prevent cross-profile canvas clustering'
    );

    const sameChipApple = hooks.resolveStudioCanvasNoise({
        targetOs: 'macos',
        hostPlatform: 'darwin',
        hostCpuModel: 'Apple M4 Max',
        webglDonor: ['Apple', 'Apple M4 Max'],
        headless: false,
        cloudMode: false
    });
    assert.equal(
        sameChipApple,
        true,
        'Even exact-chip Apple Silicon profiles must enable CanvasRandomization by default'
    );

    // Explicit opt-outs must still disable canvas noise
    assert.equal(
        hooks.resolveStudioCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M4 Max',
            webglDonor: ['Apple', 'Apple M4 Max'],
            headless: false,
            cloudMode: false,
            explicitCanvasMode: 'real'
        }),
        false,
        'Explicit canvas="real" must still disable canvas noise'
    );
    assert.equal(
        hooks.resolveStudioCanvasNoise({
            targetOs: 'macos',
            hostPlatform: 'darwin',
            hostCpuModel: 'Apple M4 Max',
            webglDonor: ['Apple', 'Apple M4 Max'],
            headless: false,
            cloudMode: false,
            explicitCanvasMode: false
        }),
        false,
        'Explicit canvas=false must still disable canvas noise'
    );
});

test('(a)#5: Vault launch pins inert geo.provider.network.url instead of deleting it when effectiveVaultGeoCoords is null', () => {
    const winPreset = hooks.getStudioUsablePresets().find((p) => p.os === 'windows') || hooks.getStudioUsablePresets()[0];
    const staleUsGeoUrl = `data:application/json,${encodeURIComponent(JSON.stringify({
        status: 'OK',
        location: { lat: 40.7128, lng: -74.006 },
        accuracy: 35
    }))}`;
    const vaultCfg = hooks.buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'vault-null-geo-repro',
        accountId: 'acc-null-geo',
        email: 'nullgeo@example.com',
        profileSpec: {
            os: 'windows',
            presetId: winPreset.presetId,
            firefoxUserPrefs: {
                'geo.provider.network.url': staleUsGeoUrl
            }
        },
        proxy: 'socks5://127.0.0.1:1080',
        proxyGeo: {
            ip: '198.51.100.42'
        },
        profilesDir: isolatedProfilesDir,
        profileDir: path.join(isolatedProfilesDir, 'vault-null-geo-repro'),
        storageStatePath: path.join(isolatedProfilesDir, 'vault-null-geo-repro', 'storage-state.json')
    });
    const prefs = vaultCfg.launchOptions.firefox_user_prefs;
    assert.equal(
        prefs['geo.provider.network.url'],
        'data:application/json,{}',
        `Vault null-geo launch must pin inert data:application/json,{} instead of deleting or keeping stale coords (got ${JSON.stringify(prefs['geo.provider.network.url'])})`
    );
    assert.equal(prefs['geo.enabled'], true);
    assert.equal(prefs['geo.provider.use_corelocation'], false);
    assert.equal(prefs['geo.provider.ms-windows-location'], false);
    assert.equal(prefs['geo.provider.use_gpsd'], false);
    assert.equal(prefs['geo.provider.use_geoclue'], false);
    assert.equal(prefs['permissions.default.geo'], 0);

    // Also verify when cleanSpec has NO geo.provider.network.url and effectiveVaultGeoCoords is null
    const vaultNoGeoCfg = hooks.buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'vault-null-geo-clean',
        accountId: 'acc-null-geo-2',
        email: 'nullgeo2@example.com',
        profileSpec: {
            os: 'windows',
            presetId: winPreset.presetId
        },
        proxy: 'socks5://127.0.0.1:1080',
        proxyGeo: { ip: '198.51.100.43' },
        profilesDir: isolatedProfilesDir,
        profileDir: path.join(isolatedProfilesDir, 'vault-null-geo-clean'),
        storageStatePath: path.join(isolatedProfilesDir, 'vault-null-geo-clean', 'storage-state.json')
    });
    assert.equal(vaultNoGeoCfg.launchOptions.firefox_user_prefs['geo.provider.network.url'], 'data:application/json,{}');
});

test('(a)#6: fail-closed exit IP launch guard blocks ipVerdict="reject" and ipBlacklisted=true unless explicitly opted out', () => {
    assert.equal(
        typeof hooks.evaluateExitIpLaunchGuard,
        'function',
        'server.mjs must expose evaluateExitIpLaunchGuard'
    );
    const proxy = {
        kind: 'socks5',
        host: '149.119.186.14',
        port: 1080,
        last_ip: '149.119.186.14',
        last_country: 'US',
        last_timezone: 'America/Chicago'
    };
    const rejectedRep = {
        ip: '149.119.186.14',
        overallScore: 44,
        riskScore: 100,
        grade: 'D',
        recommendation: 'reject',
        shortReasonEn: 'Datacenter · Fraud 100',
        flags: { isDatacenter: true, isResidential: false, isBlacklisted: false }
    };

    const blockedReject = hooks.evaluateExitIpLaunchGuard({
        proxy,
        ipReputation: rejectedRep,
        env: {}
    });
    assert.equal(blockedReject.blocked, true, 'ipVerdict="reject" must block launch by default');
    assert.equal(blockedReject.code, 'HIGH_RISK_EXIT_IP_REJECTED');

    const blockedBlacklist = hooks.evaluateExitIpLaunchGuard({
        proxy,
        ipReputation: {
            ip: '149.119.186.14',
            overallScore: 60,
            recommendation: 'caution',
            flags: { isBlacklisted: true }
        },
        env: {}
    });
    assert.equal(blockedBlacklist.blocked, true, 'ipBlacklisted=true must block launch by default');
    assert.equal(blockedBlacklist.code, 'HIGH_RISK_EXIT_IP_REJECTED');

    // Explicit env opt-out
    const allowedByEnv = hooks.evaluateExitIpLaunchGuard({
        proxy,
        ipReputation: rejectedRep,
        env: { CAMOUFOX_ALLOW_REJECT_EXIT: '1' }
    });
    assert.equal(allowedByEnv.blocked, false, 'CAMOUFOX_ALLOW_REJECT_EXIT=1 must allow opt-out');
    assert.equal(allowedByEnv.overridden, true);

    // Explicit options override
    const allowedByOpt = hooks.evaluateExitIpLaunchGuard({
        proxy,
        ipReputation: rejectedRep,
        options: { allowRejectExit: true },
        env: {}
    });
    assert.equal(allowedByOpt.blocked, false, 'options.allowRejectExit=true must allow opt-out');
    assert.equal(allowedByOpt.overridden, true);

    // Clean/caution IP is allowed
    const allowedClean = hooks.evaluateExitIpLaunchGuard({
        proxy,
        ipReputation: {
            ip: '149.119.186.14',
            overallScore: 92,
            recommendation: 'adopt',
            flags: { isDatacenter: false, isBlacklisted: false }
        },
        env: {}
    });
    assert.equal(allowedClean.blocked, false);

    // Verify launchLocalBrowserWindowImpl wires the guard
    const launchFnSrc = serverSource.slice(
        serverSource.indexOf('async function launchLocalBrowserWindowImpl'),
        serverSource.indexOf('async function stopLocalBrowserWindow')
    );
    assert.ok(
        launchFnSrc.includes('evaluateExitIpLaunchGuard(') && launchFnSrc.includes('if (exitIpGuard.blocked)'),
        'launchLocalBrowserWindowImpl must enforce evaluateExitIpLaunchGuard fail-closed'
    );
});

test('(a)#7: resolveEffectiveNetworkConfigForProxy downgrades http and https proxies from socks5-udp / udp-over-tcp to block-udp', async () => {
    for (const kind of ['http', 'https']) {
        for (const udpMode of ['socks5-udp', 'udp-over-tcp']) {
            const res = await resolveEffectiveNetworkConfigForProxy(
                {
                    kind,
                    host: '198.51.100.77',
                    port: 8080,
                    last_ip: '198.51.100.77',
                    last_country: 'US',
                    last_timezone: 'America/New_York'
                },
                {
                    engine: 'xfrpc-netd',
                    udp_mode: udpMode,
                    tcp2udp_enable: true
                }
            );
            assert.equal(
                res.udp_mode,
                'block-udp',
                `Expected ${kind} proxy with ${udpMode} to downgrade to block-udp, got ${res.udp_mode}`
            );
            assert.equal(
                res.tcp2udp_enable,
                false,
                `Expected ${kind} proxy to set tcp2udp_enable=false`
            );
        }
    }
});

test('(a)#9: #cfx-restore-tab-anchor tab restore aborts cleanly without injecting DOM or calling window.open when startTab navigates mid-flight', async () => {
    assert.equal(
        typeof hooks.restoreExtraTabsViaStartPage,
        'function',
        'server.mjs must expose restoreExtraTabsViaStartPage helper for atomic TOCTOU-safe tab restoration'
    );

    const startPageUrl = 'file:///tmp/camoufox-repro/start.html';
    const liveRemoteUrl = 'https://claude.ai/login';

    // Simulate TOCTOU race: url() returns startPageUrl when checked before evaluate(),
    // then navigates to https://claude.ai/login right as evaluate() executes!
    let currentHref = startPageUrl;
    let urlReads = 0;
    let clickCalls = 0;
    let windowOpenCalls = 0;
    const remoteDomElements = new Map();

    const makeMockDomRealm = (href) => {
        const parsed = new URL(href);
        const body = {
            appendChild(el) {
                if (el?.id) remoteDomElements.set(el.id, el);
                return el;
            }
        };
        return {
            window: {
                location: { href, protocol: parsed.protocol },
                open: () => {
                    windowOpenCalls += 1;
                    return null;
                }
            },
            location: { href, protocol: parsed.protocol },
            document: {
                body,
                getElementById: (id) => remoteDomElements.get(id) || null,
                createElement: (tag) => ({
                    tagName: String(tag).toUpperCase(),
                    id: '',
                    href: '',
                    target: '',
                    rel: '',
                    style: { cssText: '' },
                    remove() {
                        if (this.id) remoteDomElements.delete(this.id);
                    }
                })
            }
        };
    };

    const racyStartTab = {
        url() {
            urlReads += 1;
            // First check sees startPageUrl, simulating user navigation right before evaluate()
            return urlReads <= 1 ? startPageUrl : liveRemoteUrl;
        },
        async evaluate(fn, arg) {
            currentHref = liveRemoteUrl;
            const realm = makeMockDomRealm(currentHref);
            const ctx = vm.createContext(realm);
            const compiled = vm.runInContext(`(${fn.toString()})`, ctx);
            return compiled(arg);
        },
        async click() {
            clickCalls += 1;
        },
        async bringToFront() {}
    };

    const openedUrls = [];
    await hooks.restoreExtraTabsViaStartPage({
        startTab: racyStartTab,
        startPageUrl,
        extraUrls: ['https://mail.google.com/'],
        pwContext: { waitForEvent: async () => null },
        isSessionActive: () => true,
        tabTracker: {
            markRestoreTabOpened: (u) => openedUrls.push(u),
            scheduleSave: () => {}
        }
    });

    assert.equal(
        remoteDomElements.has('cfx-restore-tab-anchor'),
        false,
        'TOCTOU race must NEVER inject #cfx-restore-tab-anchor into navigated live page DOM (claude.ai/login)'
    );
    assert.equal(clickCalls, 0, 'TOCTOU race must NOT click #cfx-restore-tab-anchor on navigated page');
    assert.equal(windowOpenCalls, 0, 'TOCTOU race must NOT invoke window.open on navigated page');
    assert.equal(openedUrls.length, 0);

    // Control check: when startTab stays on startPageUrl, restore succeeds and cleans up anchor
    const startDomElements = new Map();
    let startClickCalls = 0;
    const stableStartTab = {
        url: () => startPageUrl,
        async evaluate(fn, arg) {
            const parsed = new URL(startPageUrl);
            const body = {
                appendChild(el) {
                    if (el?.id) startDomElements.set(el.id, el);
                    return el;
                }
            };
            const ctx = vm.createContext({
                window: { location: { href: startPageUrl, protocol: parsed.protocol }, open: () => null },
                location: { href: startPageUrl, protocol: parsed.protocol },
                document: {
                    body,
                    getElementById: (id) => startDomElements.get(id) || null,
                    createElement: (tag) => ({
                        tagName: String(tag).toUpperCase(),
                        id: '',
                        href: '',
                        target: '',
                        rel: '',
                        style: { cssText: '' },
                        remove() {
                            if (this.id) startDomElements.delete(this.id);
                        }
                    })
                }
            });
            const compiled = vm.runInContext(`(${fn.toString()})`, ctx);
            return compiled(arg);
        },
        async click(selector) {
            assert.equal(selector, '#cfx-restore-tab-anchor');
            assert.ok(startDomElements.has('cfx-restore-tab-anchor'), 'Anchor must exist during click on start.html');
            startClickCalls += 1;
        },
        async bringToFront() {}
    };
    const restoredStable = [];
    await hooks.restoreExtraTabsViaStartPage({
        startTab: stableStartTab,
        startPageUrl,
        extraUrls: ['https://mail.google.com/'],
        pwContext: { waitForEvent: async () => ({ url: () => 'https://mail.google.com/' }) },
        isSessionActive: () => true,
        tabTracker: {
            markRestoreTabOpened: (u) => restoredStable.push(u),
            scheduleSave: () => {}
        }
    });
    assert.equal(startClickCalls, 1);
    assert.deepEqual(restoredStable, ['https://mail.google.com/']);
    assert.equal(startDomElements.has('cfx-restore-tab-anchor'), false, 'Anchor must be removed after restore');
});

test('(c)#4: self-audit summary extracts compact non-PII fpSummary/webrtcSrflxStatus/mediaDevicesTimedOut and cloud mode does not suppress vpn-effective/self-audit telemetry', () => {
    const sampleFpSummary = {
        ua: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:159.0) Gecko/20100101 Firefox/159.0',
        platform: 'MacIntel',
        cores: 12,
        webglVendor: 'Apple',
        webglRenderer: 'Apple M4 Max',
        canvasHash: 'a1b2c3d4e5f60718',
        audioSampleRate: 48000,
        screen: '1728x1117',
        dpr: 2,
        timezone: 'Asia/Macau',
        language: 'zh-MO',
        voicesCount: 42,
        webrtcSrflxStatus: 'verified',
        webrtcCandidatesCount: 2,
        mediaDevicesTimedOut: false,
        permissionsTimedOut: false,
        // Extra PII field that MUST be stripped by sanitizer
        secretCookie: 'SHOULD_NOT_PASS_THROUGH'
    };

    const summary = hooks.summarizeFingerprintAndVpnAudit(
        {
            passedCount: 18,
            totalCount: 18,
            allPassed: true,
            failedChecks: [],
            checks: ALL_18_PASS_CHECKS,
            webrtcSrflxStatus: 'verified',
            mediaDevicesTimedOut: false,
            permissionsTimedOut: false,
            fpSummary: sampleFpSummary
        },
        {
            proxyBound: true,
            activeEngine: 'xfrpc-netd',
            expectedExitIp: '60.246.11.136',
            observedExitIp: '60.246.11.136',
            exitIpVerified: true,
            vpnEffective: true
        }
    );

    assert.equal(summary.webrtcSrflxStatus, 'verified');
    assert.equal(summary.mediaDevicesTimedOut, false);
    assert.equal(summary.permissionsTimedOut, false);
    assert.ok(summary.fpSummary && typeof summary.fpSummary === 'object', 'summary.fpSummary must be populated');
    assert.equal(summary.fpSummary.canvasHash, 'a1b2c3d4e5f60718');
    assert.equal(summary.fpSummary.webglRenderer, 'Apple M4 Max');
    assert.equal(summary.fpSummary.audioSampleRate, 48000);
    assert.equal(summary.fpSummary.screen, '1728x1117');
    assert.equal(summary.fpSummary.dpr, 2);
    assert.equal(summary.fpSummary.webrtcSrflxStatus, 'verified');
    assert.equal(Object.hasOwn(summary.fpSummary, 'secretCookie'), false, 'Unknown/PII keys must be stripped from fpSummary');

    // WebRTC srflxStatus === 'leaked' must classify as webrtc_leak even if check title missed it
    const leakedSummary = hooks.summarizeFingerprintAndVpnAudit(
        {
            passedCount: 18,
            totalCount: 18,
            allPassed: true,
            failedChecks: [],
            checks: ALL_18_PASS_CHECKS,
            webrtcSrflxStatus: 'leaked',
            mediaDevicesTimedOut: true,
            permissionsTimedOut: false,
            fpSummary: { ...sampleFpSummary, webrtcSrflxStatus: 'leaked', mediaDevicesTimedOut: true }
        },
        {
            proxyBound: true,
            activeEngine: 'xfrpc-netd',
            expectedExitIp: '60.246.11.136',
            observedExitIp: '60.246.11.136',
            exitIpVerified: true,
            vpnEffective: true
        }
    );
    assert.equal(leakedSummary.status, 'webrtc_leak');
    assert.equal(leakedSummary.webrtcLeakDetected, true);
    assert.equal(leakedSummary.allPassed, false);
    assert.equal(leakedSummary.mediaDevicesTimedOut, true);

    // Cloud mode must NOT suppress vpn-effective / self-audit telemetry emission
    const capturedEvents = [];
    const prevTel = hooks.setAdminTelemetryForTests({
        capture(ev) {
            capturedEvents.push(ev);
            return ev;
        },
        flush: async () => ({ ok: true })
    });
    try {
        assert.equal(
            typeof hooks.emitLaunchVpnEffectiveTelemetry,
            'function',
            'server.mjs must expose emitLaunchVpnEffectiveTelemetry'
        );
        assert.equal(
            typeof hooks.emitSelfAuditTelemetry,
            'function',
            'server.mjs must expose emitSelfAuditTelemetry'
        );

        const vpnSnap = hooks.buildVpnEffectiveTelemetrySnapshot({
            profile: { id: 'cloud-prof-1', name: 'cloud-test' },
            preset: { presetId: 'mac-mbp14-m2-pro-10c-16g', os: 'macos', deviceModel: 'MacBook Pro' },
            proxy: { kind: 'socks5', host: '60.246.11.136', port: 1080, last_ip: '60.246.11.136', last_country: 'MO', last_timezone: 'Asia/Macau' },
            relay: { engine: 'xfrpc-netd', port: 51234, fallbackFromNetd: false },
            effectiveNetworkConfig: { engine: 'xfrpc-netd', udp_mode: 'socks5-udp' },
            launchBundle: { firefoxUserPrefs: { 'network.proxy.failover_direct': false, 'network.proxy.socks_remote_dns': true }, canvasNoiseActive: true },
            geoLocale: { country: 'MO', timezone: 'Asia/Macau' },
            ipReputation: { ip: '60.246.11.136', country: 'MO', overallScore: 90, recommendation: 'adopt' },
            ipv4OnlyProxy: true
        });
        hooks.emitLaunchVpnEffectiveTelemetry({
            profile: { id: 'cloud-prof-1', name: 'cloud-test' },
            preset: { presetId: 'mac-mbp14-m2-pro-10c-16g', os: 'macos', deviceModel: 'MacBook Pro' },
            launchBundle: { firefoxUserPrefs: {}, canvasNoiseActive: true },
            vpnTelemetrySnapshot: vpnSnap,
            effectiveCloudMode: true
        });
        hooks.emitSelfAuditTelemetry({
            profile: { id: 'cloud-prof-1', name: 'cloud-test' },
            safeTelemetryProfileName: 'cloud-test',
            preset: { presetId: 'mac-mbp14-m2-pro-10c-16g', os: 'macos', deviceModel: 'MacBook Pro' },
            geoLocale: { country: 'MO', timezone: 'Asia/Macau', primaryLang: 'zh-MO', languages: ['zh-MO', 'zh-HK', 'en-US'] },
            browser: { kind: 'camoufox', version: '159.0' },
            relay: { engine: 'xfrpc-netd' },
            launchBundle: { firefoxUserPrefs: { 'gfx.blacklist.webgpu': 4 }, canvasNoiseActive: true },
            vpnCtx: vpnSnap.context,
            summary,
            summaryMsg: 'Self-audit 18/18 PASS',
            durationMs: 420,
            effectiveCloudMode: true
        });

        const vpnEv = capturedEvents.find((e) => e.category === 'vpn-effective');
        const auditEv = capturedEvents.find((e) => e.category === 'self-audit');
        assert.ok(vpnEv, 'cloudMode=true must still emit vpn-effective telemetry');
        assert.equal(vpnEv.context.cloudMode, true);
        assert.ok(auditEv, 'cloudMode=true must still emit self-audit telemetry');
        assert.equal(auditEv.context.cloudMode, true);
        assert.equal(auditEv.context.webrtcSrflxStatus, 'verified');
        assert.equal(auditEv.context.mediaDevicesTimedOut, false);
        assert.equal(auditEv.context.permissionsTimedOut, false);
        assert.equal(auditEv.context.fpSummary?.canvasHash, 'a1b2c3d4e5f60718');
        assert.equal(auditEv.context.canvasNoiseActive, true);
    } finally {
        hooks.setAdminTelemetryForTests(prevTel);
    }
});
