/**
 * In-Browser Fingerprint & Anti-Bot Environment Coherence Auditor for Camoufox
 *
 * Implements defensive runtime probes and cross-field hardware/OS invariant checks
 * modeled on Camoufox's `coherence.py` / `coherence.ts` and the environmental signals
 * inspected by Google BotGuard, Arkose BDA, Meta Device Graph, and ByteDance JSVMP.
 */

import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { isIP } from 'node:net';
import { types as utilTypes } from 'node:util';
import { readCaptureFile } from './capture-io.js';
import { captureEventTraceId } from './capture-export-policy.js';
import {
    APPLE_SILICON_SKU_CATALOG,
    INTEL_MAC_SKU_CATALOG,
    QUALCOMM_SNAPDRAGON_SKU_CATALOG,
    OEM_DEVICE_MODEL_CATALOG,
    PC_CPU_SKU_CATALOG,
    PC_GPU_SKU_CATALOG,
    PCI_DEVICE_ID_CATALOG,
    PCI_VENDOR_ID_BY_GPU_VENDOR,
    parseAppleSiliconSkuName,
    lookupIntelMacSku,
    lookupSnapdragonSku,
    lookupOemDeviceSku,
    lookupPcCpuSku,
    lookupPcGpuSku,
    validateHardwareModelSpec
} from './hardware-models.js';
import {
    OS_FONT_CATALOG,
    LOCALE_FALLBACK_CHAINS,
    COUNTRY_GEO_PROFILE_CATALOG,
    OS_SPEECH_VOICES_CATALOG,
    OS_MEDIA_DEVICES_CATALOG,
    USABLE_DEVICE_PRESET_CATALOG,
    normalizePresetOs,
    listUsableDevicePresets,
    expandCompatibleLanguages,
    buildAcceptLanguageHeader,
    resolveCountryGeoProfile,
    selectCoherentSpeechVoices,
    createCoherentMediaDevices,
    resolveDeterministicDeviceProfile,
    sanitizeAdsPowerProfileToCoherentPreset,
    sanitizeZiniaoProfileToCoherentPreset,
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
    attachZiniaoSecurityGuardsToContext,
    GPU_PERFORMANCE_SPEC_CATALOG,
    lookupGpuPerformanceSpec,
    computeGpuPerformanceScalingWeights,
    scaleGpuExecutionDurationMs,
    validateGpuPerformanceScalingCoherence
} from './device-presets.js';

export {
    APPLE_SILICON_SKU_CATALOG,
    INTEL_MAC_SKU_CATALOG,
    QUALCOMM_SNAPDRAGON_SKU_CATALOG,
    OEM_DEVICE_MODEL_CATALOG,
    PC_CPU_SKU_CATALOG,
    PC_GPU_SKU_CATALOG,
    PCI_DEVICE_ID_CATALOG,
    PCI_VENDOR_ID_BY_GPU_VENDOR,
    parseAppleSiliconSkuName,
    lookupIntelMacSku,
    lookupSnapdragonSku,
    lookupOemDeviceSku,
    lookupPcCpuSku,
    lookupPcGpuSku,
    validateHardwareModelSpec,
    OS_FONT_CATALOG,
    LOCALE_FALLBACK_CHAINS,
    COUNTRY_GEO_PROFILE_CATALOG,
    OS_SPEECH_VOICES_CATALOG,
    OS_MEDIA_DEVICES_CATALOG,
    USABLE_DEVICE_PRESET_CATALOG,
    normalizePresetOs,
    listUsableDevicePresets,
    expandCompatibleLanguages,
    buildAcceptLanguageHeader,
    resolveCountryGeoProfile,
    selectCoherentSpeechVoices,
    createCoherentMediaDevices,
    resolveDeterministicDeviceProfile,
    sanitizeAdsPowerProfileToCoherentPreset,
    sanitizeZiniaoProfileToCoherentPreset,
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
    attachZiniaoSecurityGuardsToContext,
    GPU_PERFORMANCE_SPEC_CATALOG,
    lookupGpuPerformanceSpec,
    computeGpuPerformanceScalingWeights,
    scaleGpuExecutionDurationMs,
    validateGpuPerformanceScalingCoherence
};

const requireFromAuditor = createRequire(import.meta.url);

const FALLBACK_SDK_LAUNCHER_CONSTANTS = Object.freeze({
    windows11MarkerFonts: [
        'Sans Serif Collection',
        'Segoe Fluent Icons',
        'Segoe UI Variable',
        'Segoe UI Variable Display',
        'Segoe UI Variable Small',
        'Segoe UI Variable Text'
    ],
    appleSiliconCores: [8, 10, 11, 12, 14, 16, 20, 24, 28, 32],
    appleSiliconPanels: {
        'MacBook Air 13.6"': [[1024, 665], [1280, 832], [1470, 956], [1710, 1112]],
        'MacBook Air 15.3"': [[1280, 828], [1440, 932], [1710, 1107]],
        'MacBook Pro 14"': [[1147, 745], [1352, 878], [1512, 982], [1800, 1169]],
        'MacBook Pro 16"': [[1312, 848], [1496, 967], [1728, 1117], [2056, 1329]],
        'iMac 24"': [[2240, 1260]]
    },
    intelMacIgpCores: [2, 4, 6, 8, 12, 16],
    intelMacDgpuExtraCores: [10, 14, 18, 20, 24, 28, 32, 36, 48, 56],
    plausibleDpr: {
        win: [1, 1.25, 1.5, 1.75, 2, 2.5, 3],
        mac: [1, 2],
        lin: [1, 1.25, 1.5, 1.75, 2]
    },
    intelOnlyCoreCounts: [10, 14, 18, 22, 28]
});

function loadSdkLauncherConstants() {
    const candidates = [
        'camoufox/dist/data-files/launcher-constants.json',
        '../../desktop/node_modules/camoufox/dist/data-files/launcher-constants.json'
    ];
    for (const specifier of candidates) {
        try {
            const loaded = requireFromAuditor(specifier);
            if (loaded && typeof loaded === 'object' && Array.isArray(loaded.appleSiliconCores)) {
                return loaded;
            }
        } catch {
            // Try next candidate
        }
    }
    return FALLBACK_SDK_LAUNCHER_CONSTANTS;
}

const SDK_LAUNCHER_CONSTANTS = loadSdkLauncherConstants();

/**
 * Hardware & OS coherence constants synchronized with Camoufox `launcher-constants.json`
 * and `coherence.ts`.
 */
export const CAMOUFOX_COHERENCE_CONSTANTS = Object.freeze({
    appleSiliconCores: new Set(
        Array.isArray(SDK_LAUNCHER_CONSTANTS.appleSiliconCores)
            ? SDK_LAUNCHER_CONSTANTS.appleSiliconCores
            : FALLBACK_SDK_LAUNCHER_CONSTANTS.appleSiliconCores
    ),
    intelMacIgpCores: new Set(
        Array.isArray(SDK_LAUNCHER_CONSTANTS.intelMacIgpCores)
            ? SDK_LAUNCHER_CONSTANTS.intelMacIgpCores
            : FALLBACK_SDK_LAUNCHER_CONSTANTS.intelMacIgpCores
    ),
    intelMacDgpuCores: new Set([
        ...(Array.isArray(SDK_LAUNCHER_CONSTANTS.intelMacIgpCores)
            ? SDK_LAUNCHER_CONSTANTS.intelMacIgpCores
            : FALLBACK_SDK_LAUNCHER_CONSTANTS.intelMacIgpCores),
        ...(Array.isArray(SDK_LAUNCHER_CONSTANTS.intelMacDgpuExtraCores)
            ? SDK_LAUNCHER_CONSTANTS.intelMacDgpuExtraCores
            : FALLBACK_SDK_LAUNCHER_CONSTANTS.intelMacDgpuExtraCores)
    ]),
    intelOnlyCoreCounts: new Set(
        Array.isArray(SDK_LAUNCHER_CONSTANTS.intelOnlyCoreCounts)
            ? SDK_LAUNCHER_CONSTANTS.intelOnlyCoreCounts
            : FALLBACK_SDK_LAUNCHER_CONSTANTS.intelOnlyCoreCounts
    ),
    intelIgpus: Object.freeze([
        'Intel(R) HD Graphics, or similar',
        'Intel(R) HD Graphics 400, or similar',
        'Intel(R) HD Graphics Direct3D11',
        'Intel(R) HD Graphics 400 Direct3D11'
    ]),
    amdApuGpus: Object.freeze([
        'Radeon HD 3200 Graphics',
        'AMD Radeon(TM) Graphics',
        'Radeon(TM) Graphics',
        'Radeon Vega',
        'Radeon(TM) Vega',
        'Radeon 680M',
        'Radeon 780M',
        'Radeon 890M',
        'AMD APU'
    ]),
    appleSiliconPanels: new Set(
        Object.values(
            SDK_LAUNCHER_CONSTANTS.appleSiliconPanels || FALLBACK_SDK_LAUNCHER_CONSTANTS.appleSiliconPanels
        ).flatMap((panels) => panels.map(([w, h]) => `${w}x${h}`))
    ),
    plausibleDpr: Object.freeze({
        win: Object.freeze([
            ...(SDK_LAUNCHER_CONSTANTS.plausibleDpr?.win || FALLBACK_SDK_LAUNCHER_CONSTANTS.plausibleDpr.win)
        ]),
        mac: Object.freeze([
            ...(SDK_LAUNCHER_CONSTANTS.plausibleDpr?.mac || FALLBACK_SDK_LAUNCHER_CONSTANTS.plausibleDpr.mac)
        ]),
        lin: Object.freeze([
            ...(SDK_LAUNCHER_CONSTANTS.plausibleDpr?.lin || FALLBACK_SDK_LAUNCHER_CONSTANTS.plausibleDpr.lin)
        ])
    }),
    plausibleColorDepth: new Set([24, 30]),
    maxPlausibleTouchPoints: 10,
    browserChromeHeight: 86,
    browserChromeHeightRange: Object.freeze([74, 92]),
    windows11MarkerFonts: Object.freeze([
        ...(Array.isArray(SDK_LAUNCHER_CONSTANTS.windows11MarkerFonts)
            ? SDK_LAUNCHER_CONSTANTS.windows11MarkerFonts
            : FALLBACK_SDK_LAUNCHER_CONSTANTS.windows11MarkerFonts)
    ]),
    mathPrecisionSignatures: Object.freeze({
        // IEEE-754 float64 hex signatures for SpiderMonkey Math probes:
        // Windows Firefox uses UCRT (`javascript.options.use_ucrt_math=true` on non-Windows hosts),
        // while macOS (libSystem) and Linux (glibc) use POSIX libm / fdlibm.
        sin1e6: Object.freeze({
            win: Object.freeze(['0xbfd6664b2568d867']),
            mac: Object.freeze(['0xbfd6664b2568d867']),
            lin: Object.freeze(['0xbfd6664b2568d867'])
        }),
        cos1e6: Object.freeze({
            win: Object.freeze(['0x3fedf9df9906d32c', '0x3fedf9df9906d32d']),
            mac: Object.freeze(['0x3fedf9df9906d32c']),
            lin: Object.freeze(['0x3fedf9df9906d32c'])
        }),
        tan1e6: Object.freeze({
            win: Object.freeze(['0xbfd7e9768ab734c0', '0xbfd7e9768ab734bf', '0xbfd7e9768ab734c1']),
            mac: Object.freeze(['0xbfd7e9768ab734c0']),
            lin: Object.freeze(['0xbfd7e9768ab734c0'])
        }),
        powPi: Object.freeze({
            win: Object.freeze(['0x3f2ec88982ef125f', '0x3f2ec88982ef1260']),
            mac: Object.freeze(['0x3f2ec88982ef125f']),
            lin: Object.freeze(['0x3f2ec88982ef125f'])
        }),
        powPiNeg100: Object.freeze({
            // SpiderMonkey 159 uses bundled fdlibm for Math.pow(Math.PI, -100) and outputs
            // 0x359cd9065a12ae75 on win/mac/lin (verified live on Camoufox 159.0-beta.43), while
            // native Windows UCRT / legacy MSVC can also produce 0x359cd9065a12ae74 / 0x359cd9065a12ae6c
            // (which remain strictly invalid on macOS/Linux).
            win: Object.freeze(['0x359cd9065a12ae75', '0x359cd9065a12ae74', '0x359cd9065a12ae6c']),
            mac: Object.freeze(['0x359cd9065a12ae75']),
            lin: Object.freeze(['0x359cd9065a12ae75'])
        }),
        tanNeg1e300: Object.freeze({
            win: Object.freeze(['0xbff6be411f37ac76', '0xbff6be411f37ac77', '0xc013f2e1717a265c']),
            mac: Object.freeze(['0xbff6be411f37ac76', '0xbff6be411f37ac77']),
            lin: Object.freeze(['0xbff6be411f37ac77'])
        })
    }),
    notAMacGpu: ['ANGLE', 'llvmpipe'],
    ephemeralPortRanges: Object.freeze({
        win: [49152, 65535],
        mac: [49152, 65535],
        lin: [32768, 60999]
    }),
    forbiddenAutomationGlobals: Object.freeze([
        '__playwright',
        '__playwright__binding__',
        '__playwright__binding__controller__',
        '__pw_manual',
        '__camoufox_proxy_country__',
        '__camoufox_resolve_qr_target__',
        '__camoufox_downgrade_qr__',
        '__camoufoxPullCameraFrame__',
        '__CAMERA_KERNEL__',
        '__CAMERA_GESTURE__',
        '__CAMERA_INJECT',
        '__CAMERA_INJECTED__',
        '__CAMERA_READY__',
        '__CAMERA_DIAG__',
        '__CAMERA_GESTURE_STATE__',
        '__googleQrSmsHelper',
        '__puppeteer_evaluation_script__',
        '_selenium',
        'callPhantom',
        '_phantom',
        'domAutomation',
        'domAutomationController',
        '_WEBDRIVER_ELEM_CACHE'
    ]),
    navigatorCoreGetterProps: Object.freeze([
        'userAgent',
        'appVersion',
        'platform',
        'vendor',
        'oscpu',
        'hardwareConcurrency',
        'maxTouchPoints',
        'languages',
        'language',
        'webdriver',
        'buildID',
        'pdfViewerEnabled',
        'cookieEnabled'
    ]),
    windowsExclusiveFonts: Object.freeze([
        'Segoe UI',
        'Consolas',
        'Calibri',
        'Cambria',
        'Candara',
        'Gabriola',
        'Ebrima',
        'Microsoft YaHei',
        'SimSun',
        'Malgun Gothic',
        'Yu Gothic'
    ]),
    macosExclusiveFonts: Object.freeze([
        'SF Pro',
        'SF Pro Text',
        'SF Pro Display',
        'Helvetica Neue',
        'Menlo',
        'Apple Color Emoji',
        'Geneva',
        'Monaco',
        'Lucida Grande',
        'PingFang SC',
        'PingFang TC',
        'PingFang HK',
        'Heiti SC',
        'Heiti TC',
        'GB18030 Bitmap',
        'Hiragino Sans',
        'Hiragino Sans GB',
        'Apple SD Gothic Neo'
    ]),
    linuxExclusiveFonts: Object.freeze([
        'Ubuntu',
        'Ubuntu Mono',
        'Cantarell',
        'Noto Color Emoji'
    ]),
    // Stock Linux Fontconfig `30-metric-aliases.conf` (and Camoufox 159 Linux Crosextra
    // Carlito/Caladea) legitimately maps Calibri -> Carlito and Cambria -> Caladea, so
    // canvas.measureText detects those family names on authentic Linux profiles (never on macOS).
    linuxFontconfigMetricAliasFonts: Object.freeze([
        'Calibri',
        'Cambria'
    ]),
    forbiddenChromiumApisOnGecko: Object.freeze([
        'deviceMemory',
        'getBattery',
        'bluetooth',
        'usb',
        'serial',
        'hid',
        'openDatabase'
    ]),
    forbiddenStackMarkers: Object.freeze([
        '__puppeteer_evaluation_script__',
        '__playwright',
        'UtilityScript',
        'pptr:',
        'evaluateOnNewDocument',
        'juggler://',
        'webdriver'
    ])
});

/**
 * Normalize an OS identifier ('win', 'windows', 'win32', 'mac', 'macos', 'darwin', 'lin', 'linux')
 * into Camoufox's canonical short OS key: 'win' | 'mac' | 'lin'.
 *
 * @param {string} [osInput]
 * @returns {'win' | 'mac' | 'lin' | null}
 */
export function normalizeTargetOs(osInput) {
    if (!osInput || typeof osInput !== 'string') {
        return null;
    }
    const cleaned = osInput.trim().toLowerCase();
    if (cleaned.startsWith('win')) return 'win';
    if (cleaned.startsWith('mac') || cleaned === 'darwin' || cleaned === 'osx') return 'mac';
    if (cleaned.startsWith('lin') || cleaned === 'ubuntu' || cleaned === 'debian') return 'lin';
    return null;
}

/**
 * Check whether a WebGL renderer string fits the target OS according to Camoufox's `gpuFitsOs`.
 *
 * @param {string | null | undefined} rendererString
 * @param {'win' | 'mac' | 'lin'} targetOs
 * @returns {boolean}
 */
export function gpuFitsOs(rendererString, targetOs) {
    const r = typeof rendererString === 'string' ? rendererString.trim() : '';
    if (!r) return false;
    if (targetOs === 'mac') {
        return !CAMOUFOX_COHERENCE_CONSTANTS.notAMacGpu.some((bad) => r.includes(bad));
    }
    if (targetOs === 'win') {
        return r.startsWith('ANGLE');
    }
    if (targetOs === 'lin') {
        return !r.includes('ANGLE') && !r.includes('Apple M');
    }
    return true;
}

/**
 * Collect comprehensive in-browser fingerprint telemetry from a Playwright/Puppeteer page.
 *
 * @param {import('playwright').Page | import('puppeteer-core').Page} page
 * @returns {Promise<object>} Collected telemetry payload
 */
export async function collectBrowserFingerprint(page) {
    if (!page || typeof page.evaluate !== 'function') {
        throw new TypeError('collectBrowserFingerprint requires a valid browser Page instance with .evaluate()');
    }

    return await page.evaluate(async () => {
        const fnToString = Function.prototype.toString;
        const nativeCodeRegex = /^function\s+(?:get\s+|set\s+)?[\w$]*\(\)\s*\{\s*\[native code\]\s*\}$/s;

        const navCoreProps = [
            'userAgent',
            'appVersion',
            'platform',
            'vendor',
            'oscpu',
            'hardwareConcurrency',
            'maxTouchPoints',
            'languages',
            'language',
            'webdriver',
            'buildID',
            'pdfViewerEnabled',
            'cookieEnabled'
        ];

        const inspectGetter = (proto, prop, realmFnToString = fnToString, realmTypeError = TypeError) => {
            try {
                const desc = proto ? Object.getOwnPropertyDescriptor(proto, prop) : undefined;
                if (!desc || typeof desc.get !== 'function') {
                    return {
                        exists: Boolean(desc),
                        isGetter: false,
                        enumerable: desc ? Boolean(desc.enumerable) : false,
                        configurable: desc ? Boolean(desc.configurable) : false,
                        getterName: null,
                        hasPrototype: false,
                        brandCheckThrowsTypeError: false,
                        source: null,
                        isNative: false
                    };
                }
                const source = realmFnToString.call(desc.get);
                const getterName = desc.get.name;
                const hasOwnName = getterName === `get ${prop}`;
                const hasPrototype = 'prototype' in desc.get;
                const enumerable = desc.enumerable === true;
                const configurable = desc.configurable === true;
                let brandCheckThrowsTypeError = false;
                try {
                    desc.get.call({});
                } catch (brandErr) {
                    brandCheckThrowsTypeError = Boolean(
                        brandErr &&
                        ((typeof realmTypeError === 'function' && brandErr instanceof realmTypeError) ||
                            brandErr instanceof TypeError ||
                            brandErr.name === 'TypeError')
                    );
                }
                return {
                    exists: true,
                    isGetter: true,
                    enumerable,
                    configurable,
                    getterName,
                    hasPrototype,
                    brandCheckThrowsTypeError,
                    source,
                    isNative:
                        nativeCodeRegex.test(source) &&
                        hasOwnName &&
                        !hasPrototype &&
                        enumerable &&
                        configurable &&
                        brandCheckThrowsTypeError
                };
            } catch (err) {
                return {
                    exists: false,
                    isGetter: false,
                    enumerable: false,
                    configurable: false,
                    getterName: null,
                    hasPrototype: false,
                    brandCheckThrowsTypeError: false,
                    source: String(err),
                    isNative: false
                };
            }
        };

        const inspectMethod = (proto, prop, expectedLength = null) => {
            try {
                const desc = Object.getOwnPropertyDescriptor(proto, prop);
                if (!desc || typeof desc.value !== 'function') {
                    return {
                        exists: Boolean(desc),
                        isMethod: false,
                        source: null,
                        name: null,
                        length: null,
                        isNative: false
                    };
                }
                const source = fnToString.call(desc.value);
                const nameMatches = desc.value.name === prop;
                const lengthMatches = expectedLength === null || desc.value.length === expectedLength;
                return {
                    exists: true,
                    isMethod: true,
                    source,
                    name: desc.value.name,
                    length: desc.value.length,
                    isNative: nativeCodeRegex.test(source) && nameMatches && lengthMatches
                };
            } catch (err) {
                return {
                    exists: false,
                    isMethod: false,
                    source: String(err),
                    name: null,
                    length: null,
                    isNative: false
                };
            }
        };

        // 1. Navigator & Prototype Integrity
        const navProto = Object.getPrototypeOf(navigator);
        const ownNavigatorOverrides =
            typeof Navigator === 'function' && navigator instanceof Navigator
                ? Object.getOwnPropertyNames(navigator)
                : navCoreProps.filter((prop) => Object.prototype.hasOwnProperty.call(navigator, prop));

        const navigatorGetters = {};
        for (const prop of navCoreProps) {
            navigatorGetters[prop] = inspectGetter(navProto, prop);
        }

        const toStringSelfSource = fnToString.call(fnToString);
        const functionToString = inspectMethod(Function.prototype, 'toString', 0);
        const toStringIntact =
            nativeCodeRegex.test(toStringSelfSource) && Boolean(functionToString.isNative);

        const prototypeIntegrity = {
            toStringIntact,
            functionToString,
            ownNavigatorOverrides,
            navigatorGetters,
            userAgentGetter: navigatorGetters.userAgent,
            webdriverGetter: navigatorGetters.webdriver,
            platformGetter: navigatorGetters.platform,
            hardwareConcurrencyGetter: navigatorGetters.hardwareConcurrency,
            performanceNow:
                typeof Performance !== 'undefined' && Performance.prototype
                    ? inspectMethod(Performance.prototype, 'now', 0)
                    : { exists: false, isMethod: false, source: null, name: null, length: null, isNative: false },
            webglGetParameter:
                typeof WebGLRenderingContext !== 'undefined'
                    ? inspectMethod(WebGLRenderingContext.prototype, 'getParameter', 1)
                    : { exists: false, isMethod: false, source: null, name: null, length: null, isNative: false },
            webgl2GetParameter:
                typeof WebGL2RenderingContext !== 'undefined'
                    ? inspectMethod(WebGL2RenderingContext.prototype, 'getParameter', 1)
                    : { exists: false, isMethod: false, source: null, name: null, length: null, isNative: false },
            webglReadPixels:
                typeof WebGLRenderingContext !== 'undefined'
                    ? inspectMethod(WebGLRenderingContext.prototype, 'readPixels', 7)
                    : { exists: false, isMethod: false, source: null, name: null, length: null, isNative: false },
            webglDrawArrays:
                typeof WebGLRenderingContext !== 'undefined'
                    ? inspectMethod(WebGLRenderingContext.prototype, 'drawArrays', 3)
                    : { exists: false, isMethod: false, source: null, name: null, length: null, isNative: false }
        };

        const navigatorInfo = {
            userAgent: navigator.userAgent,
            appVersion: 'appVersion' in navigator ? navigator.appVersion : null,
            platform: navigator.platform,
            oscpu: 'oscpu' in navigator ? navigator.oscpu : null,
            hardwareConcurrency: navigator.hardwareConcurrency,
            languages: Array.isArray(navigator.languages) ? [...navigator.languages] : [],
            language: navigator.language,
            webdriver: navigator.webdriver,
            maxTouchPoints: typeof navigator.maxTouchPoints === 'number' ? navigator.maxTouchPoints : 0,
            pdfViewerEnabled: 'pdfViewerEnabled' in navigator ? navigator.pdfViewerEnabled : true,
            cookieEnabled: 'cookieEnabled' in navigator ? navigator.cookieEnabled : true,
            hasUserAgentData: 'userAgentData' in navigator && Boolean(navigator.userAgentData),
            hasWindowChrome: typeof window.chrome !== 'undefined' && Boolean(window.chrome),
            vendor: navigator.vendor || '',
            buildID: 'buildID' in navigator ? navigator.buildID : null
        };

        // 2. Dedicated Worker Parity via inline Blob Worker
        const collectWorkerTelemetry = () =>
            new Promise((resolve) => {
                if (typeof Worker === 'undefined' || typeof Blob === 'undefined' || typeof URL === 'undefined') {
                    resolve({ supported: false, error: 'Worker or Blob API unavailable' });
                    return;
                }
                let workerUrl = null;
                let worker = null;
                const timer = setTimeout(() => {
                    try {
                        if (worker) worker.terminate();
                        if (workerUrl) URL.revokeObjectURL(workerUrl);
                    } catch {}
                    resolve({ supported: true, timedOut: true, error: 'Worker probe timed out after 2500ms' });
                }, 2500);

                try {
                    const workerScript = `
                        self.onmessage = function () {
                            try {
                                const nav = self.navigator || {};
                                self.postMessage({
                                    ok: true,
                                    userAgent: nav.userAgent,
                                    platform: nav.platform,
                                    hardwareConcurrency: nav.hardwareConcurrency,
                                    languages: Array.isArray(nav.languages) ? Array.from(nav.languages) : [],
                                    language: nav.language,
                                    webdriver: nav.webdriver,
                                    timeZone: Intl.DateTimeFormat().resolvedOptions().timeZone,
                                    math: {
                                        sin1e6: Math.sin(1e6),
                                        cos1e6: Math.cos(1e6),
                                        tan1e6: Math.tan(1e6),
                                        powPi: Math.pow(3.141592653589793, -7.3),
                                        powPiNeg100: Math.pow(Math.PI, -100),
                                        tanNeg1e300: Math.tan(-1e300)
                                    }
                                });
                            } catch (e) {
                                self.postMessage({ ok: false, error: String(e) });
                            }
                        };
                    `;
                    const blob = new Blob([workerScript], { type: 'application/javascript' });
                    workerUrl = URL.createObjectURL(blob);
                    worker = new Worker(workerUrl);
                    worker.onmessage = (event) => {
                        clearTimeout(timer);
                        try {
                            worker.terminate();
                            URL.revokeObjectURL(workerUrl);
                        } catch {}
                        resolve({ supported: true, ...event.data });
                    };
                    worker.onerror = (err) => {
                        clearTimeout(timer);
                        try {
                            worker.terminate();
                            URL.revokeObjectURL(workerUrl);
                        } catch {}
                        resolve({
                            supported: true,
                            ok: false,
                            error: err?.message || 'Worker execution blocked (possibly by CSP)'
                        });
                    };
                    worker.postMessage('probe');
                } catch (err) {
                    clearTimeout(timer);
                    try {
                        if (worker) worker.terminate();
                        if (workerUrl) URL.revokeObjectURL(workerUrl);
                    } catch {}
                    resolve({ supported: true, ok: false, error: String(err) });
                }
            });

        const workerInfo = await collectWorkerTelemetry();

        // 3. WebGL & Deterministic Canvas 2D
        const collectWebGlAndCanvas = () => {
            const result = {
                webgl: {
                    available: false,
                    vendor: null,
                    renderer: null,
                    version: null,
                    shadingLanguageVersion: null,
                    unmaskedVendor: null,
                    unmaskedRenderer: null,
                    extensionsCount: 0
                },
                canvas2d: {
                    available: false,
                    fnv1aHash: null,
                    pixelSampleSum: 0,
                    dataUrlLength: 0
                }
            };

            try {
                const glCanvas = document.createElement('canvas');
                glCanvas.width = 64;
                glCanvas.height = 64;
                const gl =
                    glCanvas.getContext('webgl') ||
                    glCanvas.getContext('experimental-webgl') ||
                    glCanvas.getContext('webgl2');

                const readTypedArraySafe = (arr) => {
                    if (!arr) return null;
                    try {
                        return Array.from(arr);
                    } catch {
                        try {
                            const joined = typeof arr.join === 'function' ? arr.join(',') : String(arr);
                            const nums = String(joined).split(',').map((x) => Number(x.trim()));
                            return nums.length > 0 && nums.every((n) => Number.isFinite(n)) ? nums : null;
                        } catch {
                            return null;
                        }
                    }
                };

                if (gl) {
                    const dbg = gl.getExtension('WEBGL_debug_renderer_info');
                    const exts = gl.getSupportedExtensions() || [];
                    let rawViewportDims = null;
                    let rawLineWidthRange = null;
                    let readPixelsDeterministic = null;
                    let readPixelsMatchesClearColor = null;
                    try { rawViewportDims = gl.getParameter(gl.MAX_VIEWPORT_DIMS); } catch {}
                    try { rawLineWidthRange = gl.getParameter(gl.ALIASED_LINE_WIDTH_RANGE); } catch {}
                    try {
                        gl.clearColor(0.2, 0.4, 0.6, 1.0);
                        gl.clear(gl.COLOR_BUFFER_BIT);
                        const p1 = new Uint8Array(16);
                        const p2 = new Uint8Array(16);
                        gl.readPixels(0, 0, 2, 2, gl.RGBA, gl.UNSIGNED_BYTE, p1);
                        gl.readPixels(0, 0, 2, 2, gl.RGBA, gl.UNSIGNED_BYTE, p2);
                        let same = true;
                        let matchesExpected = true;
                        for (let i = 0; i < 16; i++) {
                            if (p1[i] !== p2[i]) same = false;
                            const exp = i % 4 === 0 ? 51 : i % 4 === 1 ? 102 : i % 4 === 2 ? 153 : 255;
                            if (Math.abs(p1[i] - exp) > 2 || (i % 4 === 3 && p1[i] !== 255)) {
                                matchesExpected = false;
                            }
                        }
                        readPixelsDeterministic = same;
                        readPixelsMatchesClearColor = matchesExpected;
                    } catch {}
                    result.webgl = {
                        available: true,
                        vendor: gl.getParameter(gl.VENDOR),
                        renderer: gl.getParameter(gl.RENDERER),
                        version: gl.getParameter(gl.VERSION),
                        shadingLanguageVersion: gl.getParameter(gl.SHADING_LANGUAGE_VERSION),
                        unmaskedVendor: dbg ? gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL) : gl.getParameter(gl.VENDOR),
                        unmaskedRenderer: dbg
                            ? gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL)
                            : gl.getParameter(gl.RENDERER),
                        extensionsCount: exts.length,
                        maxTextureSize: gl.getParameter(gl.MAX_TEXTURE_SIZE),
                        maxCubeMapTextureSize: gl.getParameter(gl.MAX_CUBE_MAP_TEXTURE_SIZE),
                        maxRenderbufferSize: gl.getParameter(gl.MAX_RENDERBUFFER_SIZE),
                        maxViewportDims: readTypedArraySafe(rawViewportDims),
                        maxVertexAttribs: gl.getParameter(gl.MAX_VERTEX_ATTRIBS),
                        aliasedLineWidthRange: readTypedArraySafe(rawLineWidthRange),
                        readPixelsDeterministic,
                        readPixelsMatchesClearColor
                    };
                }
            } catch (err) {
                result.webgl.error = String(err);
            }

            try {
                const c2d = document.createElement('canvas');
                c2d.width = 240;
                c2d.height = 60;
                const ctx = c2d.getContext('2d');
                if (ctx) {
                    ctx.textBaseline = 'alphabetic';
                    ctx.fillStyle = '#f60';
                    ctx.fillRect(100, 2, 62, 20);

                    const grad = ctx.createLinearGradient(0, 0, 240, 0);
                    grad.addColorStop(0, '#1a73e8');
                    grad.addColorStop(0.5, '#34a853');
                    grad.addColorStop(1, '#ea4335');
                    ctx.fillStyle = grad;
                    ctx.font = '15px sans-serif';
                    ctx.fillText('Camoufox Coherence 🦊 123.45', 4, 18);

                    ctx.strokeStyle = 'rgba(120, 186, 176, 0.75)';
                    ctx.beginPath();
                    ctx.arc(60, 38, 16, 0, Math.PI * 1.65, false);
                    ctx.stroke();

                    const dataUrl = c2d.toDataURL('image/png');
                    const dataUrlRepeat = c2d.toDataURL('image/png');
                    let hashHigh = 0x811c9dc5;
                    let hashLow = 0xcbf29ce4;
                    let nonZeroSum = 0;
                    try {
                        const imgData = ctx.getImageData(0, 0, c2d.width, c2d.height).data;
                        for (let i = 0; i < imgData.length; i++) {
                            const byte = imgData[i];
                            nonZeroSum += byte;
                            hashHigh ^= byte;
                            hashHigh = Math.imul(hashHigh, 0x01000193) >>> 0;
                            if ((i & 1) === 1) {
                                hashLow ^= byte;
                                hashLow = Math.imul(hashLow, 0x01000193) >>> 0;
                            }
                        }
                    } catch {
                        // Juggler isolated sandbox XrayWrapper fallback: hash PNG payload bytes from toDataURL()
                        const b64Idx = dataUrl.indexOf(',');
                        const rawStr = b64Idx >= 0 && typeof atob === 'function'
                            ? atob(dataUrl.slice(b64Idx + 1))
                            : dataUrl;
                        for (let i = 0; i < rawStr.length; i++) {
                            const byte = rawStr.charCodeAt(i) & 0xff;
                            nonZeroSum += byte;
                            hashHigh ^= byte;
                            hashHigh = Math.imul(hashHigh, 0x01000193) >>> 0;
                            if ((i & 1) === 1) {
                                hashLow ^= byte;
                                hashLow = Math.imul(hashLow, 0x01000193) >>> 0;
                            }
                        }
                    }
                    result.canvas2d = {
                        available: true,
                        fnv1aHash:
                            hashHigh.toString(16).padStart(8, '0') + hashLow.toString(16).padStart(8, '0'),
                        pixelSampleSum: nonZeroSum,
                        dataUrlLength: dataUrl.length,
                        deterministicReadback: dataUrl === dataUrlRepeat
                    };
                }
            } catch (err) {
                result.canvas2d.error = String(err);
            }

            return result;
        };

        const graphicsInfo = collectWebGlAndCanvas();

        // 4. AudioContext & CPU Math Precision
        const float64ToHex = (val) => {
            const buf = new ArrayBuffer(8);
            const view = new DataView(buf);
            view.setFloat64(0, val, false);
            const hi = view.getUint32(0, false).toString(16).padStart(8, '0');
            const lo = view.getUint32(4, false).toString(16).padStart(8, '0');
            return `0x${hi}${lo}`;
        };

        const sin1e6 = Math.sin(1e6);
        const cos1e6 = Math.cos(1e6);
        const tan1e6 = Math.tan(1e6);
        const powPi = Math.pow(3.141592653589793, -7.3);
        const powPiNeg100 = Math.pow(Math.PI, -100);
        const tanNeg1e300 = Math.tan(-1e300);

        const mathPrecision = {
            sin1e6,
            cos1e6,
            tan1e6,
            powPi,
            powPiNeg100,
            tanNeg1e300,
            hex: {
                sin1e6: float64ToHex(sin1e6),
                cos1e6: float64ToHex(cos1e6),
                tan1e6: float64ToHex(tan1e6),
                powPi: float64ToHex(powPi),
                powPiNeg100: float64ToHex(powPiNeg100),
                tanNeg1e300: float64ToHex(tanNeg1e300)
            }
        };

        const collectAudioInfo = () => {
            const audio = {
                available: false,
                sampleRate: null,
                maxChannelCount: null,
                channelCount: null,
                state: null,
                baseLatency: null,
                outputLatency: null
            };
            try {
                const OfflineCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
                const AudioCtx = window.AudioContext || window.webkitAudioContext;
                if (AudioCtx) {
                    const ctx = new AudioCtx();
                    audio.available = true;
                    audio.sampleRate = ctx.sampleRate;
                    audio.maxChannelCount = ctx.destination?.maxChannelCount ?? null;
                    audio.channelCount = ctx.destination?.channelCount ?? null;
                    audio.state = ctx.state;
                    audio.baseLatency = typeof ctx.baseLatency === 'number' ? ctx.baseLatency : null;
                    audio.outputLatency = typeof ctx.outputLatency === 'number' ? ctx.outputLatency : null;
                    if (typeof ctx.close === 'function') {
                        ctx.close().catch(() => {});
                    }
                } else if (OfflineCtx) {
                    const offCtx = new OfflineCtx(1, 44100, 44100);
                    audio.available = true;
                    audio.sampleRate = offCtx.sampleRate;
                    audio.maxChannelCount = offCtx.destination?.maxChannelCount ?? 1;
                    audio.channelCount = offCtx.destination?.channelCount ?? 1;
                    audio.state = offCtx.state;
                }
            } catch (err) {
                audio.error = String(err);
            }
            return audio;
        };

        const audioInfo = collectAudioInfo();

        // 5. Screen & CSS Media Query Parity
        const scr = window.screen;
        const dpr = window.devicePixelRatio;
        const mm = (query) => {
            try {
                return window.matchMedia(query).matches;
            } catch {
                return false;
            }
        };

        let scrollbarWidth = null;
        try {
            if (typeof document !== 'undefined' && typeof document.createElement === 'function') {
                const host = document.body || document.documentElement;
                if (host) {
                    const sbDiv = document.createElement('div');
                    sbDiv.style.cssText =
                        'position:absolute;top:-9999px;left:-9999px;width:100px;height:100px;overflow:scroll;visibility:hidden;';
                    host.appendChild(sbDiv);
                    scrollbarWidth = sbDiv.offsetWidth - sbDiv.clientWidth;
                    sbDiv.remove();
                }
            }
        } catch {}

        const isFractionalDpr = Number.isFinite(dpr) && Math.abs(dpr - Math.round(dpr)) > 1e-6;
        const mmDim = (prop, value) =>
            mm(`(${prop}: ${value}px)`) ||
            (isFractionalDpr &&
                Number.isFinite(value) &&
                mm(`(min-${prop}: ${Math.max(0, value - 1)}px) and (max-${prop}: ${value + 1}px)`));

        const screenInfo = {
            width: scr.width,
            height: scr.height,
            availWidth: scr.availWidth,
            availHeight: scr.availHeight,
            colorDepth: scr.colorDepth,
            pixelDepth: scr.pixelDepth,
            innerWidth: window.innerWidth,
            innerHeight: window.innerHeight,
            outerWidth: window.outerWidth,
            outerHeight: window.outerHeight,
            devicePixelRatio: dpr,
            scrollbarWidth,
            mediaQueries: {
                deviceWidthMatches: mmDim('device-width', scr.width),
                deviceHeightMatches: mmDim('device-height', scr.height),
                innerWidthMatches: mmDim('width', window.innerWidth),
                innerHeightMatches: mmDim('height', window.innerHeight),
                dprResolutionMatches:
                    mm(`(resolution: ${dpr}dppx)`) ||
                    mm(`(min-resolution: ${Math.max(0.5, dpr - 0.01)}dppx) and (max-resolution: ${dpr + 0.01}dppx)`),
                orientationLandscape: mm('(orientation: landscape)'),
                orientationPortrait: mm('(orientation: portrait)'),
                colorBitsAtLeast8: mm('(min-color: 8)'),
                colorGamutSrgb: mm('(color-gamut: srgb)'),
                colorGamutP3: mm('(color-gamut: p3)'),
                dynamicRangeHigh: mm('(dynamic-range: high)'),
                pointerFine: mm('(pointer: fine)'),
                pointerCoarse: mm('(pointer: coarse)'),
                hoverSupported: mm('(hover: hover)')
            }
        };

        // 6. Timezone & Intl Coherence
        let intlOptions = {};
        try {
            intlOptions = Intl.DateTimeFormat().resolvedOptions();
        } catch {}

        const intlInfo = {
            timeZone: intlOptions.timeZone || null,
            locale: intlOptions.locale || null,
            calendar: intlOptions.calendar || null,
            numberingSystem: intlOptions.numberingSystem || null,
            timezoneOffsetMinutes: new Date().getTimezoneOffset()
        };

        // 7. Automation Globals, SpeechSynthesis Voices & WebRTC Surface
        const forbiddenGlobalsSet = new Set([
            '__playwright',
            '__playwright__binding__',
            '__playwright__binding__controller__',
            '__pw_manual',
            '__camoufox_proxy_country__',
            '__camoufox_resolve_qr_target__',
            '__camoufox_downgrade_qr__',
            '__camoufoxPullCameraFrame__',
            '__CAMERA_KERNEL__',
            '__CAMERA_GESTURE__',
            '__CAMERA_INJECT',
            '__CAMERA_INJECTED__',
            '__CAMERA_READY__',
            '__CAMERA_DIAG__',
            '__CAMERA_GESTURE_STATE__',
            '__googleQrSmsHelper',
            '__puppeteer_evaluation_script__',
            '_selenium',
            'callPhantom',
            '_phantom',
            'domAutomation',
            'domAutomationController',
            '_WEBDRIVER_ELEM_CACHE'
        ]);
        const forbiddenGlobalRegex =
            /^(\$?cdc_|__webdriver|__selenium|__fxdriver|__playwright|__camoufox|__camera_|__googleQrSmsHelper|__pw_)/i;
        const isForbiddenGlobal = (key) => forbiddenGlobalsSet.has(key) || forbiddenGlobalRegex.test(key);
        let automationGlobals = [];
        try {
            const winProps =
                typeof window !== 'undefined' ? Object.getOwnPropertyNames(window).filter(isForbiddenGlobal) : [];
            const docProps =
                typeof document !== 'undefined' ? Object.getOwnPropertyNames(document).filter(isForbiddenGlobal) : [];
            automationGlobals = Array.from(new Set([...winProps, ...docProps]));
        } catch {}

        let speechVoices = [];
        try {
            if (typeof speechSynthesis !== 'undefined' && typeof speechSynthesis.getVoices === 'function') {
                let rawVoices = speechSynthesis.getVoices();
                if (
                    (!Array.isArray(rawVoices) || rawVoices.length === 0) &&
                    typeof speechSynthesis.addEventListener === 'function'
                ) {
                    await new Promise((resolve) => {
                        let settled = false;
                        const finish = () => {
                            if (settled) return;
                            settled = true;
                            try {
                                speechSynthesis.removeEventListener?.('voiceschanged', finish);
                            } catch {}
                            resolve();
                        };
                        const timer = setTimeout(finish, 300);
                        try {
                            speechSynthesis.addEventListener('voiceschanged', () => {
                                clearTimeout(timer);
                                finish();
                            });
                        } catch {
                            clearTimeout(timer);
                            finish();
                        }
                    });
                    rawVoices = speechSynthesis.getVoices();
                }
                speechVoices = Array.isArray(rawVoices)
                    ? rawVoices.map((v) => ({
                          name: v.name,
                          lang: v.lang,
                          voiceURI: v.voiceURI,
                          default: Boolean(v.default)
                      }))
                    : [];
            }
        } catch {}

        const collectWebRtcLocalSurface = async () => {
            if (typeof RTCPeerConnection !== 'function') {
                return { available: false };
            }
            const candidateIps = [];
            const candidatePorts = [];
            const mdnsHostPorts = [];
            const mdnsCandidates = [];
            const rawCandidates = [];
            let privateIpLeaked = false;
            let pc = null;
            try {
                pc = new RTCPeerConnection({ iceServers: [] });
                if (typeof pc.createDataChannel === 'function') {
                    pc.createDataChannel('coherence');
                }
                await new Promise((resolve) => {
                    let settled = false;
                    const finish = () => {
                        if (settled) return;
                        settled = true;
                        resolve();
                    };
                    const timer = setTimeout(finish, 1400);
                    pc.onicecandidate = (ev) => {
                        const candStr = ev?.candidate?.candidate ? String(ev.candidate.candidate).trim() : '';
                        if (!candStr) {
                            clearTimeout(timer);
                            finish();
                            return;
                        }
                        rawCandidates.push(candStr);
                        // candidate:<foundation> <component> <transport> <priority> <addr> <port> typ <type> ...
                        const parts = candStr.split(/\s+/);
                        if (parts.length >= 8 && parts[6] === 'typ') {
                            const transport = String(parts[2] || '').toUpperCase();
                            const addr = String(parts[4] || '').trim();
                            const portNum = Number(parts[5]);
                            if (/\.local$/i.test(addr)) {
                                if (!mdnsCandidates.includes(addr)) mdnsCandidates.push(addr);
                                if (transport === 'UDP' && Number.isInteger(portNum) && portNum > 0) {
                                    mdnsHostPorts.push(portNum);
                                }
                            } else if (addr) {
                                if (!candidateIps.includes(addr)) candidateIps.push(addr);
                                if (transport === 'UDP' && Number.isInteger(portNum) && portNum > 0) {
                                    candidatePorts.push(portNum);
                                }
                                if (
                                    /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(addr) ||
                                    /^(::1|fe80:|fc[0-9a-f]{2}:|fd[0-9a-f]{2}:)/i.test(addr)
                                ) {
                                    privateIpLeaked = true;
                                }
                            }
                        }
                    };
                    pc.onicegatheringstatechange = () => {
                        if (pc.iceGatheringState === 'complete') {
                            clearTimeout(timer);
                            finish();
                        }
                    };
                    Promise.resolve(pc.createOffer())
                        .then((offer) => pc.setLocalDescription(offer))
                        .catch(() => {
                            clearTimeout(timer);
                            finish();
                        });
                });
                return {
                    available: true,
                    iceGatheringCompleted: true,
                    candidateIps,
                    candidatePorts,
                    mdnsHostPorts,
                    mdnsCandidates,
                    rawCandidates,
                    privateIpLeaked,
                    proxyRestricted: mdnsCandidates.length === 0 && candidateIps.length === 0
                };
            } catch (err) {
                return {
                    available: true,
                    iceGatheringCompleted: false,
                    error: String(err)
                };
            } finally {
                try {
                    if (pc && typeof pc.close === 'function') pc.close();
                } catch {}
            }
        };

        const webrtcInfo = await collectWebRtcLocalSurface();

        let fonts = [];
        let appleSystemFontMetrics = null;
        try {
            const probeFonts = [
                'Segoe UI',
                'Segoe UI Variable',
                'Segoe UI Variable Display',
                'Segoe UI Variable Small',
                'Segoe UI Variable Text',
                'Segoe Fluent Icons',
                'Sans Serif Collection',
                'Consolas',
                'Calibri',
                'Cambria',
                'Microsoft YaHei',
                'SimSun',
                'Malgun Gothic',
                'Yu Gothic',
                'SF Pro',
                'Helvetica Neue',
                'Menlo',
                'Monaco',
                'Lucida Grande',
                'Geneva',
                'PingFang SC',
                'PingFang TC',
                'PingFang HK',
                'Heiti SC',
                'Heiti TC',
                'GB18030 Bitmap',
                'Hiragino Sans',
                'Hiragino Sans GB',
                'Apple SD Gothic Neo',
                'Ubuntu',
                'Ubuntu Mono',
                'Cantarell',
                'Liberation Sans',
                'DejaVu Sans',
                'Arial',
                'Times New Roman'
            ];
            const probeText = 'mmmmmmmmmmlliWW1234567890中文日本語한글';
            const baseFamilies = ['monospace', 'sans-serif', 'serif'];
            const fontCanvas =
                typeof document !== 'undefined' && typeof document.createElement === 'function'
                    ? document.createElement('canvas')
                    : null;
            const fontCtx =
                fontCanvas && typeof fontCanvas.getContext === 'function'
                    ? fontCanvas.getContext('2d')
                    : null;

            if (fontCtx) {
                const baseWidths = {};
                for (const base of baseFamilies) {
                    fontCtx.font = `72px ${base}`;
                    baseWidths[base] = fontCtx.measureText(probeText).width;
                }
                for (const fontName of probeFonts) {
                    let detected = false;
                    for (const base of baseFamilies) {
                        fontCtx.font = `72px "${fontName}", ${base}`;
                        const width = fontCtx.measureText(probeText).width;
                        if (width !== baseWidths[base]) {
                            detected = true;
                            break;
                        }
                    }
                    if (detected) {
                        fonts.push(fontName);
                    }
                }
                fontCtx.font = '72px -apple-system, monospace';
                const appleSysMonoWidth = fontCtx.measureText(probeText).width;
                const appleSysMatchesMonospace =
                    Math.abs(appleSysMonoWidth - baseWidths.monospace) < 0.01;
                appleSystemFontMetrics = {
                    appleSystemMonospaceWidth: appleSysMonoWidth,
                    monospaceWidth: baseWidths.monospace,
                    sansSerifWidth: baseWidths['sans-serif'],
                    leaked: !appleSysMatchesMonospace
                };
            } else if (
                typeof document !== 'undefined' &&
                document.fonts &&
                typeof document.fonts.check === 'function'
            ) {
                const bogusAvailable = document.fonts.check('16px "__camoufox_nonexistent_font__"');
                if (!bogusAvailable) {
                    fonts = probeFonts.filter((fontName) => document.fonts.check(`16px "${fontName}"`));
                }
            }
        } catch {}

        // 8. Dynamic Same-Origin iframe (contentWindow) Parity Probe
        const collectIframeParity = () => {
            if (typeof document === 'undefined' || typeof document.createElement !== 'function') {
                return { ok: false, error: 'document.createElement unavailable' };
            }
            let ifr = null;
            try {
                ifr = document.createElement('iframe');
                ifr.style.display = 'none';
                const host = document.body || document.documentElement;
                if (!host) {
                    return { ok: false, error: 'document.body and document.documentElement unavailable' };
                }
                host.appendChild(ifr);
                const cw = ifr.contentWindow;
                if (!cw || !cw.navigator || !cw.screen) {
                    return { ok: false, error: 'iframe.contentWindow or navigator/screen unavailable' };
                }
                const ifrFnToString =
                    cw.Function &&
                    cw.Function.prototype &&
                    typeof cw.Function.prototype.toString === 'function'
                        ? cw.Function.prototype.toString
                        : fnToString;
                const ifrNav = cw.navigator;
                const ifrScr = cw.screen;
                const ifrNavProto = Object.getPrototypeOf(ifrNav);
                const ifrTypeError = typeof cw.TypeError === 'function' ? cw.TypeError : TypeError;
                const iframeOwnNavigatorOverrides =
                    typeof cw.Navigator === 'function' && ifrNav instanceof cw.Navigator
                        ? Object.getOwnPropertyNames(ifrNav)
                        : navCoreProps.filter((prop) => Object.prototype.hasOwnProperty.call(ifrNav, prop));
                const ifrNavigatorGetters = {};
                const descriptorAsymmetries = [];
                let navigatorGettersNative = true;
                for (const prop of navCoreProps) {
                    const topDesc = navigatorGetters[prop];
                    const ifrDesc = inspectGetter(ifrNavProto, prop, ifrFnToString, ifrTypeError);
                    ifrNavigatorGetters[prop] = ifrDesc;
                    if (ifrDesc.exists && !ifrDesc.isNative) {
                        navigatorGettersNative = false;
                    }
                    if (Boolean(topDesc?.exists) !== Boolean(ifrDesc.exists)) {
                        descriptorAsymmetries.push(
                            `Navigator.prototype.${prop} exists mismatch (main=${Boolean(topDesc?.exists)} vs iframe=${Boolean(ifrDesc.exists)})`
                        );
                    } else if (topDesc?.exists && ifrDesc.exists) {
                        if (topDesc.enumerable !== ifrDesc.enumerable) {
                            descriptorAsymmetries.push(
                                `Navigator.prototype.${prop} enumerable mismatch (main=${topDesc.enumerable} vs iframe=${ifrDesc.enumerable})`
                            );
                        }
                        if (topDesc.configurable !== ifrDesc.configurable) {
                            descriptorAsymmetries.push(
                                `Navigator.prototype.${prop} configurable mismatch (main=${topDesc.configurable} vs iframe=${ifrDesc.configurable})`
                            );
                        }
                        if (topDesc.getterName !== ifrDesc.getterName) {
                            descriptorAsymmetries.push(
                                `Navigator.prototype.${prop} getter.name mismatch (main="${topDesc.getterName}" vs iframe="${ifrDesc.getterName}")`
                            );
                        }
                        if (topDesc.hasPrototype !== ifrDesc.hasPrototype) {
                            descriptorAsymmetries.push(
                                `Navigator.prototype.${prop} prototype slot mismatch (main=${topDesc.hasPrototype} vs iframe=${ifrDesc.hasPrototype})`
                            );
                        }
                        if (topDesc.brandCheckThrowsTypeError !== ifrDesc.brandCheckThrowsTypeError) {
                            descriptorAsymmetries.push(
                                `Navigator.prototype.${prop} brand-check mismatch (main=${topDesc.brandCheckThrowsTypeError} vs iframe=${ifrDesc.brandCheckThrowsTypeError})`
                            );
                        }
                        if (topDesc.isNative !== ifrDesc.isNative) {
                            descriptorAsymmetries.push(
                                `Navigator.prototype.${prop} native integrity mismatch (main=${topDesc.isNative} vs iframe=${ifrDesc.isNative})`
                            );
                        }
                    }
                }
                const userAgentGetterNative = Boolean(ifrNavigatorGetters.userAgent?.isNative);
                const webdriverGetterNative = Boolean(ifrNavigatorGetters.webdriver?.isNative);
                let crossRealmToStringNative = true;
                try {
                    const parentTargets = [
                        typeof Function !== 'undefined' && Function.prototype
                            ? Function.prototype.toString
                            : null,
                        typeof Performance !== 'undefined' && Performance.prototype
                            ? Performance.prototype.now
                            : null,
                        typeof Date !== 'undefined' ? Date.now : null,
                        typeof Date !== 'undefined' ? Date : null,
                        typeof RTCPeerConnection !== 'undefined' ? RTCPeerConnection : null,
                        typeof RTCPeerConnection !== 'undefined' && RTCPeerConnection.prototype
                            ? RTCPeerConnection.prototype.setConfiguration
                            : null,
                        typeof WebGLRenderingContext !== 'undefined' && WebGLRenderingContext.prototype
                            ? WebGLRenderingContext.prototype.readPixels
                            : null
                    ].filter((fn) => typeof fn === 'function');
                    crossRealmToStringNative = parentTargets.every((fn) =>
                        nativeCodeRegex.test(ifrFnToString.call(fn))
                    );
                } catch {
                    crossRealmToStringNative = false;
                }
                let cwPerformanceNowNative = true;
                let performanceNowDriftMs = 0;
                let objectRealmToStringNative = true;
                try {
                    if (
                        cw.Performance &&
                        cw.Performance.prototype &&
                        typeof cw.Performance.prototype.now === 'function'
                    ) {
                        cwPerformanceNowNative = nativeCodeRegex.test(
                            ifrFnToString.call(cw.Performance.prototype.now)
                        );
                    }
                    if (
                        cw.performance &&
                        typeof cw.performance.now === 'function' &&
                        typeof performance !== 'undefined' &&
                        typeof performance.now === 'function'
                    ) {
                        const mainOrigin = Number(performance.timeOrigin);
                        const ifrOrigin = Number(cw.performance.timeOrigin);
                        if (Number.isFinite(mainOrigin) && Number.isFinite(ifrOrigin) && mainOrigin > 0 && ifrOrigin > 0) {
                            const mainEpoch = mainOrigin + performance.now();
                            const ifrEpoch = ifrOrigin + cw.performance.now();
                            performanceNowDriftMs = Math.abs(ifrEpoch - mainEpoch);
                        } else {
                            const mainNow = performance.now();
                            const ifrNow = cw.performance.now();
                            performanceNowDriftMs = Math.abs(ifrNow - mainNow);
                        }
                    }
                } catch {}
                try {
                    const idxIfr = document.createElement('iframe');
                    idxIfr.style.cssText = 'position:fixed;width:1px;height:1px;opacity:0;pointer-events:none;left:-9999px';
                    host.appendChild(idxIfr);
                    const idxWin = typeof window !== 'undefined' && typeof window.length === 'number' && window.length > 0
                        ? window[window.length - 1]
                        : null;
                    if (idxWin && idxWin.Function && idxWin.Function.prototype && typeof idxWin.Function.prototype.toString === 'function') {
                        const idxToStr = idxWin.Function.prototype.toString;
                        const checkFns = [
                            typeof Function !== 'undefined' && Function.prototype ? Function.prototype.toString : null,
                            typeof RTCPeerConnection !== 'undefined' ? RTCPeerConnection : null
                        ].filter((fn) => typeof fn === 'function');
                        objectRealmToStringNative = checkFns.every((fn) => nativeCodeRegex.test(idxToStr.call(fn)));
                    }
                    if (idxIfr.parentNode) idxIfr.parentNode.removeChild(idxIfr);

                    const objEl = document.createElement('object');
                    objEl.setAttribute('type', 'text/html');
                    objEl.setAttribute('data', 'about:blank');
                    objEl.style.cssText = 'position:fixed;width:1px;height:1px;opacity:0;pointer-events:none;left:-9999px';
                    host.appendChild(objEl);
                    const ow = objEl.contentWindow;
                    if (ow && ow.Function && ow.Function.prototype && typeof ow.Function.prototype.toString === 'function') {
                        const objToString = ow.Function.prototype.toString;
                        const checkFns = [
                            typeof Function !== 'undefined' && Function.prototype ? Function.prototype.toString : null,
                            typeof RTCPeerConnection !== 'undefined' ? RTCPeerConnection : null
                        ].filter((fn) => typeof fn === 'function');
                        objectRealmToStringNative = objectRealmToStringNative && checkFns.every((fn) => nativeCodeRegex.test(objToString.call(fn)));
                    }
                    if (objEl.parentNode) objEl.parentNode.removeChild(objEl);
                } catch {}
                return {
                    ok: true,
                    userAgent: ifrNav.userAgent,
                    appVersion: 'appVersion' in ifrNav ? ifrNav.appVersion : null,
                    platform: ifrNav.platform,
                    vendor: ifrNav.vendor || '',
                    oscpu: 'oscpu' in ifrNav ? ifrNav.oscpu : null,
                    hardwareConcurrency: ifrNav.hardwareConcurrency,
                    maxTouchPoints: typeof ifrNav.maxTouchPoints === 'number' ? ifrNav.maxTouchPoints : 0,
                    webdriver: ifrNav.webdriver,
                    language: ifrNav.language,
                    languages: Array.isArray(ifrNav.languages) ? [...ifrNav.languages] : [],
                    width: ifrScr.width,
                    height: ifrScr.height,
                    colorDepth: ifrScr.colorDepth,
                    pixelDepth: ifrScr.pixelDepth,
                    ownNavigatorOverrides: iframeOwnNavigatorOverrides,
                    navigatorGetters: ifrNavigatorGetters,
                    navigatorGettersNative,
                    descriptorAsymmetries,
                    userAgentGetterNative,
                    webdriverGetterNative,
                    crossRealmToStringNative,
                    objectRealmToStringNative,
                    cwPerformanceNowNative,
                    performanceNowDriftMs
                };
            } catch (err) {
                return { ok: false, error: String(err) };
            } finally {
                try {
                    if (ifr && ifr.parentNode) {
                        ifr.parentNode.removeChild(ifr);
                    } else if (ifr && typeof ifr.remove === 'function') {
                        ifr.remove();
                    }
                } catch {}
            }
        };

        const iframeParity = collectIframeParity();

        // 9. Gecko API Surface & High-Precision Timer Probe
        let performanceNowMonotonic = false;
        try {
            if (typeof performance !== 'undefined' && typeof performance.now === 'function') {
                const t1 = performance.now();
                const t2 = performance.now();
                performanceNowMonotonic = Number.isFinite(t1) && Number.isFinite(t2) && t2 >= t1;
            }
        } catch {}

        const geckoApiSurface = {
            hasDeviceMemory: 'deviceMemory' in navigator,
            hasGetBattery: 'getBattery' in navigator,
            hasBluetooth: 'bluetooth' in navigator,
            hasUsb: 'usb' in navigator,
            hasSerial: 'serial' in navigator,
            hasHid: 'hid' in navigator,
            hasOpenDatabase: typeof window !== 'undefined' && 'openDatabase' in window,
            hasMozInnerScreenX: typeof window !== 'undefined' && 'mozInnerScreenX' in window,
            performanceNowMonotonic
        };

        // 10. WebGPU Availability & Native Method Probe
        const hasWebGpu = typeof navigator !== 'undefined' && 'gpu' in navigator && Boolean(navigator.gpu);
        let requestAdapterNative = true;
        let webgpuAdapterAvailable = null;
        let webgpuLimits = null;
        let webgpuAdapterInfo = null;
        if (hasWebGpu) {
            try {
                const reqAdapter = navigator.gpu.requestAdapter;
                requestAdapterNative =
                    typeof reqAdapter === 'function' &&
                    nativeCodeRegex.test(fnToString.call(reqAdapter));
                if (typeof reqAdapter === 'function') {
                    const adapter = await Promise.race([
                        navigator.gpu.requestAdapter(),
                        new Promise((resolve) => setTimeout(() => resolve(undefined), 800))
                    ]);
                    if (adapter !== undefined) {
                        webgpuAdapterAvailable = Boolean(adapter);
                        if (adapter && adapter.limits) {
                            webgpuLimits = {
                                maxBufferSize: adapter.limits.maxBufferSize,
                                maxTextureDimension2D: adapter.limits.maxTextureDimension2D,
                                maxComputeWorkgroupSizeX: adapter.limits.maxComputeWorkgroupSizeX
                            };
                        }
                        if (adapter && adapter.info) {
                            webgpuAdapterInfo = {
                                vendor: adapter.info.vendor || '',
                                architecture: adapter.info.architecture || '',
                                device: adapter.info.device || '',
                                description: adapter.info.description || ''
                            };
                        }
                    }
                }
            } catch {
                requestAdapterNative = false;
            }
        }
        const webgpu = {
            available: hasWebGpu,
            requestAdapterNative,
            ...(webgpuAdapterAvailable !== null ? { adapterAvailable: webgpuAdapterAvailable } : {}),
            ...(webgpuLimits ? { limits: webgpuLimits } : {}),
            ...(webgpuAdapterInfo ? { adapterInfo: webgpuAdapterInfo } : {})
        };

        // 11. Error Stack Trace & MediaDevices Hygiene Probe
        const stackMarkerList = [
            '__puppeteer_evaluation_script__',
            '__playwright',
            'UtilityScript',
            'pptr:',
            'evaluateOnNewDocument',
            'juggler://',
            'webdriver'
        ];
        let rawStack = '';
        try {
            rawStack = String(new Error('probe').stack || '');
        } catch {}
        const hasAtSignFormat = /@/.test(rawStack) && !/^\s+at\s+/m.test(rawStack);
        const leakedStackMarkers = stackMarkerList.filter((marker) =>
            rawStack.toLowerCase().includes(marker.toLowerCase())
        );

        const isSecureContext =
            typeof window !== 'undefined' && typeof window.isSecureContext === 'boolean'
                ? window.isSecureContext
                : null;
        const mediaDevicesAvailable =
            typeof navigator !== 'undefined' &&
            typeof navigator.mediaDevices !== 'undefined' &&
            typeof navigator.mediaDevices?.enumerateDevices === 'function';
        let enumerateDevicesNative = true;
        if (typeof MediaDevices !== 'undefined' && MediaDevices.prototype) {
            enumerateDevicesNative = inspectMethod(MediaDevices.prototype, 'enumerateDevices').isNative;
        } else if (mediaDevicesAvailable) {
            try {
                enumerateDevicesNative = nativeCodeRegex.test(
                    fnToString.call(navigator.mediaDevices.enumerateDevices)
                );
            } catch {
                enumerateDevicesNative = false;
            }
        }

        // Probe unpermitted enumerateDevices() labels ONLY when Permissions API confirms camera & microphone
        // are not granted (eliminating 'not-tested' on real browsers while never touching permitted labels).
        let unpermittedLabelsLeaked = null;
        if (
            mediaDevicesAvailable &&
            typeof navigator.permissions !== 'undefined' &&
            typeof navigator.permissions?.query === 'function'
        ) {
            try {
                const mkPermDesc = (permName) => {
                    const raw = { name: permName };
                    if (typeof cloneInto === 'function' && typeof window !== 'undefined') {
                        try {
                            return cloneInto(raw, window);
                        } catch {
                            return raw;
                        }
                    }
                    return raw;
                };
                const [camPerm, micPerm] = await Promise.race([
                    Promise.all([
                        navigator.permissions.query(mkPermDesc('camera')).catch(() => null),
                        navigator.permissions.query(mkPermDesc('microphone')).catch(() => null)
                    ]),
                    new Promise((resolve) => setTimeout(() => resolve([null, null]), 400))
                ]);
                if (
                    camPerm &&
                    micPerm &&
                    camPerm.state !== 'granted' &&
                    micPerm.state !== 'granted'
                ) {
                    const devs = await Promise.race([
                        navigator.mediaDevices.enumerateDevices(),
                        new Promise((resolve) => setTimeout(() => resolve(null), 600))
                    ]);
                    if (Array.isArray(devs)) {
                        unpermittedLabelsLeaked = devs.some(
                            (d) => Boolean(d && typeof d.label === 'string' && d.label.trim().length > 0)
                        );
                    }
                }
            } catch {
                unpermittedLabelsLeaked = null;
            }
        }

        const stackAndMediaHygiene = {
            isSecureContext,
            hasAtSignFormat,
            leakedStackMarkers,
            enumerateDevicesNative,
            unpermittedLabelsLeaked,
            mediaDevices: {
                isSecureContext,
                available: mediaDevicesAvailable,
                enumerateDevicesNative,
                unpermittedLabelsLeaked
            }
        };

        // 12. Browser StorageManager Quota Probe (for Disk Size vs Storage Quota Coherence)
        let storageEstimate = null;
        if (
            typeof navigator !== 'undefined' &&
            navigator.storage &&
            typeof navigator.storage.estimate === 'function'
        ) {
            try {
                const est = await Promise.race([
                    navigator.storage.estimate(),
                    new Promise((resolve) => setTimeout(() => resolve(null), 500))
                ]);
                if (est && typeof est === 'object') {
                    storageEstimate = {
                        quotaBytes: typeof est.quota === 'number' ? est.quota : null,
                        usageBytes: typeof est.usage === 'number' ? est.usage : null
                    };
                }
            } catch {
                storageEstimate = null;
            }
        }

        return {
            navigator: navigatorInfo,
            prototypeIntegrity,
            worker: workerInfo,
            webgl: graphicsInfo.webgl,
            canvas2d: graphicsInfo.canvas2d,
            audio: audioInfo,
            mathPrecision,
            screen: screenInfo,
            intl: intlInfo,
            automationGlobals,
            speechVoices,
            webrtc: webrtcInfo,
            fonts,
            appleSystemFontMetrics,
            iframeParity,
            geckoApiSurface,
            webgpu,
            stackAndMediaHygiene,
            storageEstimate
        };
    });
}

let cachedDarwinHostPortRange = undefined;

function getDarwinHostKernelPortRange() {
    if (cachedDarwinHostPortRange !== undefined) return cachedDarwinHostPortRange;
    if (process.platform !== 'darwin') {
        cachedDarwinHostPortRange = null;
        return null;
    }
    try {
        const out = execFileSync('/usr/sbin/sysctl', ['-n', 'net.inet.ip.portrange.first', 'net.inet.ip.portrange.last'], {
            encoding: 'utf8',
            timeout: 1200,
            stdio: ['ignore', 'pipe', 'ignore']
        });
        const nums = String(out || '').trim().split(/\s+/).map((n) => Number.parseInt(n, 10));
        if (Number.isInteger(nums[0]) && Number.isInteger(nums[1]) && nums[0] > 0 && nums[1] >= nums[0]) {
            cachedDarwinHostPortRange = [nums[0], nums[1]];
            return cachedDarwinHostPortRange;
        }
    } catch {}
    cachedDarwinHostPortRange = null;
    return null;
}

function evidenceCheck(name, { issues, warnings = [], observed, success, unavailable }) {
    if (issues.length > 0) return { name, passed: false, status: 'failed', details: issues.join('; ') };
    if (!observed) return { name, passed: false, status: 'not-tested', details: unavailable };
    const warnSuffix = Array.isArray(warnings) && warnings.length > 0 ? ` [WARN: ${warnings.join('; ')}]` : '';
    return {
        name,
        passed: true,
        status: 'passed',
        ...(Array.isArray(warnings) && warnings.length > 0 ? { warnings } : {}),
        details: `${success}${warnSuffix}`
    };
}

export function summarizeCoherenceChecks(checks) {
    const testedChecks = checks.filter((check) => check.status !== 'not-tested');
    const passedCount = testedChecks.filter((check) => check.passed).length;
    if (testedChecks.length === 0) return { passed: false, status: 'not-tested', score: null, checks };
    const passed = passedCount === checks.length;
    const status = passed ? 'passed' : passedCount < testedChecks.length ? 'failed' : 'incomplete';
    const score = Math.round((passedCount / checks.length) * 100);
    return { passed, status, score, checks };
}

/**
 * Evaluate whether collected browser telemetry satisfies strict coherence requirements
 * across Google BotGuard, Arkose BDA, Meta Device Graph, ByteDance JSVMP, and Camoufox's
 * hardware/OS invariants.
 *
 * @param {object} telemetry Output of `collectBrowserFingerprint(page)`
 * @param {string} [expectedOs] Expected target OS ('win'/'windows', 'mac'/'macos', 'lin'/'linux')
 * @returns {{ passed: boolean, status: string, score: number | null, checks: Array<{ name: string, passed: boolean, status?: string, details: string }> }}
 */
const TYPED_ARRAY_PROTO = Object.getPrototypeOf(Uint8Array.prototype);

function isPrimitiveCoercionSafe(obj) {
    try {
        String(obj);
        Number(obj);
        return true;
    } catch {
        return false;
    }
}

function isStandardArrayBufferView(val) {
    if (!ArrayBuffer.isView(val)) return false;
    const validProto =
        TYPED_ARRAY_PROTO.isPrototypeOf(val) || DataView.prototype.isPrototypeOf(val);
    if (!validProto) return false;
    return (
        !Object.hasOwn(val, 'toString') &&
        !Object.hasOwn(val, 'valueOf') &&
        !Object.hasOwn(val, Symbol.toPrimitive)
    );
}

function rebuildStandardArrayBufferView(val) {
    try {
        const buf = val.buffer;
        const off = val.byteOffset;
        const len = val.byteLength;
        if (utilTypes.isUint8Array(val)) return new Uint8Array(buf, off, len);
        if (utilTypes.isUint8ClampedArray(val)) return new Uint8ClampedArray(buf, off, len);
        if (utilTypes.isInt8Array(val)) return new Int8Array(buf, off, len);
        if (utilTypes.isInt16Array(val)) return new Int16Array(buf, off, len / 2);
        if (utilTypes.isUint16Array(val)) return new Uint16Array(buf, off, len / 2);
        if (utilTypes.isInt32Array(val)) return new Int32Array(buf, off, len / 4);
        if (utilTypes.isUint32Array(val)) return new Uint32Array(buf, off, len / 4);
        if (utilTypes.isFloat32Array(val)) return new Float32Array(buf, off, len / 4);
        if (utilTypes.isFloat64Array(val)) return new Float64Array(buf, off, len / 8);
        if (utilTypes.isBigInt64Array(val)) return new BigInt64Array(buf, off, len / 8);
        if (utilTypes.isBigUint64Array(val)) return new BigUint64Array(buf, off, len / 8);
        if (utilTypes.isDataView(val)) return new DataView(buf, off, len);
        return new Uint8Array(buf, off, len);
    } catch {
        return new Uint8Array(0);
    }
}

function snapshotTelemetryValue(val, seen = new WeakMap()) {
    if (typeof val === 'symbol') {
        return val.description ? `Symbol(${val.description})` : 'Symbol()';
    }
    if (typeof val === 'function') {
        return isPrimitiveCoercionSafe(val) ? val : '[Function]';
    }
    if (!val || typeof val !== 'object') return val;
    if (seen.has(val)) return seen.get(val);

    if (ArrayBuffer.isView(val)) {
        if (isStandardArrayBufferView(val)) return val;
        const rebuilt = rebuildStandardArrayBufferView(val);
        seen.set(val, rebuilt);
        return rebuilt;
    }
    if (utilTypes.isAnyArrayBuffer(val)) {
        if (isPrimitiveCoercionSafe(val)) return val;
        try {
            const copy = new Uint8Array(val).slice().buffer;
            seen.set(val, copy);
            return copy;
        } catch {
            return new ArrayBuffer(0);
        }
    }
    if (utilTypes.isDate(val)) {
        if (isPrimitiveCoercionSafe(val)) return val;
        try {
            return new Date(Date.prototype.getTime.call(val));
        } catch {
            return new Date(NaN);
        }
    }
    if (utilTypes.isRegExp(val)) {
        if (isPrimitiveCoercionSafe(val)) return val;
        try {
            return new RegExp(
                RegExp.prototype.toString.call(val).replace(/^\/|\/[a-z]*$/g, ''),
                val.flags || ''
            );
        } catch {
            return /(?:)/;
        }
    }
    if (utilTypes.isMap(val)) {
        const clonedMap = new Map();
        seen.set(val, clonedMap);
        try {
            Map.prototype.forEach.call(val, (v, k) => {
                clonedMap.set(snapshotTelemetryValue(k, seen), snapshotTelemetryValue(v, seen));
            });
        } catch {
            // ignore corrupted Map iteration
        }
        return clonedMap;
    }
    if (utilTypes.isSet(val)) {
        const clonedSet = new Set();
        seen.set(val, clonedSet);
        try {
            Set.prototype.forEach.call(val, (v) => {
                clonedSet.add(snapshotTelemetryValue(v, seen));
            });
        } catch {
            // ignore corrupted Set iteration
        }
        return clonedSet;
    }
    if (val instanceof Error || utilTypes.isNativeError(val)) {
        if (isPrimitiveCoercionSafe(val)) return val;
        const safeErr = new Error('TelemetryError');
        seen.set(val, safeErr);
        return safeErr;
    }
    if (Array.isArray(val)) {
        const arr = [];
        seen.set(val, arr);
        for (let i = 0; i < val.length; i++) {
            let item;
            try {
                item = val[i];
            } catch {
                item = undefined;
            }
            arr.push(snapshotTelemetryValue(item, seen));
        }
        return arr;
    }

    const out = {};
    seen.set(val, out);
    let keys = [];
    try {
        keys = Object.keys(val);
    } catch {
        keys = [];
    }
    for (const k of keys) {
        if (k === '__proto__') continue;
        let childVal;
        try {
            childVal = val[k];
        } catch {
            childVal = undefined;
        }
        if ((k === 'toString' || k === 'valueOf') && typeof childVal !== 'function') {
            continue;
        }
        out[k] = snapshotTelemetryValue(childVal, seen);
    }
    if (!isPrimitiveCoercionSafe(out)) {
        delete out.toString;
        delete out.valueOf;
        delete out[Symbol.toPrimitive];
    }
    return out;
}

export function evaluatePlatformCoherence(rawTelemetry, expectedOs, options = {}) {
    if (!rawTelemetry || typeof rawTelemetry !== 'object') {
        throw new TypeError('evaluatePlatformCoherence requires a telemetry object');
    }
    const telemetry = snapshotTelemetryValue(rawTelemetry);

    const checks = [];
    const nav = telemetry.navigator || {};
    const proto = telemetry.prototypeIntegrity || {};
    const worker = telemetry.worker || {};
    const webgl = telemetry.webgl || {};
    const canvas2d = telemetry.canvas2d || {};
    const audio = telemetry.audio || {};
    const math = telemetry.mathPrecision || {};
    const scr = telemetry.screen || {};
    const mq = scr.mediaQueries || {};
    const intl = telemetry.intl || {};

    // Infer target OS if not explicitly provided
    let targetOs = normalizeTargetOs(expectedOs);
    if (!targetOs) {
        const p = String(nav.platform || '').toLowerCase();
        if (p.includes('win')) targetOs = 'win';
        else if (p.includes('mac')) targetOs = 'mac';
        else if (p.includes('linux')) targetOs = 'lin';
    }

    // Check 1: Webdriver Stealth & Native Prototype Integrity
    {
        const webdriverClean = nav.webdriver === false;
        const noOwnOverrides =
            Array.isArray(proto.ownNavigatorOverrides) && proto.ownNavigatorOverrides.length === 0;
        const validateNavGetterDesc = (descInfo, propName) => {
            if (!descInfo || typeof descInfo !== 'object') return [];
            const descIssues = [];
            if (!descInfo.isNative) {
                descIssues.push(`Navigator.prototype.${propName} getter is not [native code]`);
            }
            if (descInfo.enumerable !== undefined && descInfo.enumerable !== true) {
                descIssues.push(
                    `Navigator.prototype.${propName} getter enumerable=${String(descInfo.enumerable)} (WebIDL requires enumerable=true)`
                );
            }
            if (descInfo.configurable !== undefined && descInfo.configurable !== true) {
                descIssues.push(
                    `Navigator.prototype.${propName} getter configurable=${String(descInfo.configurable)} (WebIDL requires configurable=true)`
                );
            }
            if (descInfo.getterName !== undefined && descInfo.getterName !== `get ${propName}`) {
                descIssues.push(
                    `Navigator.prototype.${propName} getter.name="${String(descInfo.getterName)}" (expected "get ${propName}")`
                );
            }
            if (descInfo.hasPrototype === true) {
                descIssues.push(`Navigator.prototype.${propName} getter leaked own .prototype property`);
            }
            if (descInfo.brandCheckThrowsTypeError === false) {
                descIssues.push(
                    `Navigator.prototype.${propName} getter.call({}) did not throw WebIDL TypeError brand check`
                );
            }
            return descIssues;
        };

        const getterIssues = [];
        const checkedProps = new Set();
        if (proto.navigatorGetters && typeof proto.navigatorGetters === 'object') {
            for (const prop of CAMOUFOX_COHERENCE_CONSTANTS.navigatorCoreGetterProps) {
                const entry = proto.navigatorGetters[prop];
                if (entry && entry.exists !== false) {
                    checkedProps.add(prop);
                    getterIssues.push(...validateNavGetterDesc(entry, prop));
                }
            }
        }
        const legacyMap = [
            ['userAgent', proto.userAgentGetter, true],
            ['webdriver', proto.webdriverGetter, true],
            ['platform', proto.platformGetter, false],
            ['hardwareConcurrency', proto.hardwareConcurrencyGetter, false]
        ];
        for (const [prop, entry, required] of legacyMap) {
            if (checkedProps.has(prop)) continue;
            if (!entry) {
                if (required) getterIssues.push(`Navigator.prototype.${prop} getter is not [native code]`);
                continue;
            }
            if (entry.exists === false && !required) continue;
            getterIssues.push(...validateNavGetterDesc(entry, prop));
        }

        const webgl2GetterOk =
            proto.webgl2GetParameter && proto.webgl2GetParameter.exists !== false
                ? Boolean(proto.webgl2GetParameter.isNative)
                : true;
        const performanceNowOk =
            proto.performanceNow && proto.performanceNow.exists !== false
                ? Boolean(proto.performanceNow.isNative)
                : true;
        const webglReadPixelsOk =
            proto.webglReadPixels && proto.webglReadPixels.exists !== false
                ? Boolean(proto.webglReadPixels.isNative)
                : true;
        const webglDrawArraysOk =
            proto.webglDrawArrays && proto.webglDrawArrays.exists !== false
                ? Boolean(proto.webglDrawArrays.isNative)
                : true;
        const functionToStringOk =
            proto.functionToString !== undefined && proto.functionToString !== null
                ? typeof proto.functionToString === 'string'
                    ? /^function\s+toString\(\)\s*\{\s*\[native code\]\s*\}$/s.test(
                          proto.functionToString.trim()
                      )
                    : proto.functionToString.exists !== false
                      ? Boolean(proto.functionToString.isNative)
                      : true
                : true;
        const toStringOk = proto.toStringIntact !== false && functionToStringOk;
        const gettersNative =
            toStringOk &&
            getterIssues.length === 0 &&
            Boolean(proto.webglGetParameter?.isNative) &&
            webgl2GetterOk &&
            performanceNowOk &&
            webglReadPixelsOk &&
            webglDrawArraysOk;

        const issues = [];
        if (!webdriverClean) issues.push(`navigator.webdriver=${String(nav.webdriver)}`);
        if (!noOwnOverrides) {
            issues.push(
                `navigator own-property overrides detected: [${(proto.ownNavigatorOverrides || []).join(', ')}]`
            );
        }
        if (!toStringOk) issues.push('Function.prototype.toString tampered');
        issues.push(...getterIssues);
        if (!proto.webglGetParameter?.isNative) {
            issues.push('WebGLRenderingContext.prototype.getParameter is not [native code]');
        }
        if (!webgl2GetterOk) {
            issues.push('WebGL2RenderingContext.prototype.getParameter is not [native code]');
        }
        if (!performanceNowOk) {
            issues.push('Performance.prototype.now is not [native code] or has tampered name/length');
        }
        if (!webglReadPixelsOk) {
            issues.push('WebGLRenderingContext.prototype.readPixels is not [native code] or has tampered name/length');
        }
        if (!webglDrawArraysOk) {
            issues.push('WebGLRenderingContext.prototype.drawArrays is not [native code] or has tampered name/length');
        }

        const passed = webdriverClean && noOwnOverrides && gettersNative;
        checks.push({
            name: 'navigator-prototype-integrity',
            passed,
            details: passed
                ? 'navigator.webdriver is false and C++ WebIDL [native code] getters/methods are intact'
                : issues.join('; ')
        });
    }

    // Check 2: Main Thread vs. Dedicated Web Worker Parity
    {
        if (worker.ok) {
            const mismatches = [];
            if (worker.userAgent !== nav.userAgent) {
                mismatches.push(`userAgent mismatch (main=${nav.userAgent} vs worker=${worker.userAgent})`);
            }
            if (worker.platform !== nav.platform) {
                mismatches.push(`platform mismatch (main=${nav.platform} vs worker=${worker.platform})`);
            }
            if (worker.hardwareConcurrency !== nav.hardwareConcurrency) {
                mismatches.push(
                    `hardwareConcurrency mismatch (main=${nav.hardwareConcurrency} vs worker=${worker.hardwareConcurrency})`
                );
            }
            if ((worker.language || nav.language) && worker.language !== nav.language) {
                mismatches.push(`language mismatch (main=${nav.language} vs worker=${worker.language})`);
            }
            if (JSON.stringify(worker.languages) !== JSON.stringify(nav.languages)) {
                mismatches.push(
                    `languages mismatch (main=${JSON.stringify(nav.languages)} vs worker=${JSON.stringify(worker.languages)})`
                );
            }
            if (Boolean(worker.webdriver) !== Boolean(nav.webdriver)) {
                mismatches.push(`webdriver mismatch (main=${nav.webdriver} vs worker=${worker.webdriver})`);
            }
            if ((worker.timeZone || intl.timeZone) && worker.timeZone !== intl.timeZone) {
                mismatches.push(`timeZone mismatch (main=${intl.timeZone} vs worker=${worker.timeZone})`);
            }
            const mathKeys = ['sin1e6', 'cos1e6', 'tan1e6', 'powPi'];
            const optionalMathKeys = ['powPiNeg100', 'tanNeg1e300'];
            if (!worker.math || typeof worker.math !== 'object') {
                mismatches.push('IEEE-754 Math results missing from Dedicated Worker telemetry');
            } else {
                const divergentKeys = mathKeys.filter(
                    (k) =>
                        typeof worker.math[k] !== 'number' ||
                        !Number.isFinite(worker.math[k]) ||
                        !Object.is(worker.math[k], math[k])
                );
                for (const k of optionalMathKeys) {
                    if (worker.math[k] !== undefined && math[k] !== undefined) {
                        if (
                            typeof worker.math[k] !== 'number' ||
                            !Number.isFinite(worker.math[k]) ||
                            !Object.is(worker.math[k], math[k])
                        ) {
                            divergentKeys.push(k);
                        }
                    }
                }
                if (divergentKeys.length > 0) {
                    mismatches.push(
                        `IEEE-754 Math results differ between main thread and Web Worker (${divergentKeys.join(', ')})`
                    );
                }
            }

            const passed = mismatches.length === 0;
            checks.push({
                name: 'dedicated-worker-parity',
                passed,
                details: passed
                    ? 'WorkerNavigator, Intl timezone, and IEEE-754 math match main thread 100%'
                    : mismatches.join('; ')
            });
        } else {
            checks.push({
                name: 'dedicated-worker-parity',
                passed: false,
                details: `Dedicated Worker probe failed: ${worker.error || 'unknown error'}`
            });
        }
    }

    // Check 3: Firefox/Gecko Engine Coherence
    {
        const ua = String(nav.userAgent || '');
        const isGeckoFirefox =
            /^Mozilla\/5\.0\s+\([^)]+\)\s+Gecko\/20100101\s+Firefox\/\d+\.\d+/.test(ua) &&
            !ua.includes('Chrome/') &&
            !ua.includes('Safari/') &&
            !ua.includes('AppleWebKit/');
        const noClientHintsLeak = !nav.hasUserAgentData;
        const noWindowChromeLeak = !Boolean(
            nav.hasWindowChrome ||
                nav.chrome ||
                telemetry.hasWindowChrome ||
                telemetry.chrome ||
                telemetry.window?.chrome
        );
        const emptyVendor = !nav.vendor;

        const issues = [];
        if (!isGeckoFirefox) issues.push(`User-Agent is not authentic Firefox/Gecko: "${ua}"`);
        if (!noClientHintsLeak) issues.push('Chromium navigator.userAgentData leaked in Gecko context');
        if (!noWindowChromeLeak) issues.push('Chromium window.chrome object leaked in Gecko context');
        if (!emptyVendor) issues.push(`navigator.vendor should be empty in Firefox, got "${nav.vendor}"`);

        const passed = isGeckoFirefox && noClientHintsLeak && noWindowChromeLeak && emptyVendor;
        checks.push({
            name: 'engine-gecko-coherence',
            passed,
            details: passed
                ? `Authentic Gecko/Firefox engine signature verified (${ua})`
                : issues.join('; ')
        });
    }

    // Check 4: OS-to-Platform, Architecture & GPU Hardware Coherence (Camoufox rules)
    {
        const ua = String(nav.userAgent || '');
        const platform = String(nav.platform || '');
        const oscpu = String(nav.oscpu || '');
        const renderer = String(webgl.unmaskedRenderer || webgl.renderer || '');
        const cores = Number(nav.hardwareConcurrency);
        const issues = [];

        if (!Number.isInteger(cores) || cores < 1) {
            issues.push(`Invalid navigator.hardwareConcurrency=${String(nav.hardwareConcurrency)}`);
        }

        // Apple Silicon GPU vs core count coherence (applies whenever an Apple M-series GPU is claimed)
        if (renderer.includes('Apple M')) {
            if (!CAMOUFOX_COHERENCE_CONSTANTS.appleSiliconCores.has(cores)) {
                issues.push(
                    `Apple Silicon GPU "${renderer}" with hardwareConcurrency=${cores}; valid counts are [${[...CAMOUFOX_COHERENCE_CONSTANTS.appleSiliconCores].join(', ')}]`
                );
            }
        }

        if (!targetOs) {
            issues.push(`Unable to determine target OS from expectedOs="${expectedOs}" or platform="${platform}"`);
        } else if (targetOs === 'win') {
            if (platform !== 'Win32') issues.push(`Windows platform must be "Win32", got "${platform}"`);
            if (!ua.includes('Windows NT')) issues.push(`Windows UA missing "Windows NT": "${ua}"`);
            if (oscpu && !oscpu.includes('Windows NT')) {
                issues.push(`Windows navigator.oscpu mismatch: "${oscpu}"`);
            }
            if (!gpuFitsOs(renderer, 'win')) {
                issues.push(`Windows WebGL renderer must render through ANGLE, got "${renderer}"`);
            }
        } else if (targetOs === 'mac') {
            if (platform !== 'MacIntel') issues.push(`macOS platform must be "MacIntel", got "${platform}"`);
            if (!ua.includes('Macintosh; Intel Mac OS X')) {
                issues.push(`macOS UA missing "Macintosh; Intel Mac OS X": "${ua}"`);
            }
            if (oscpu && !oscpu.includes('Intel Mac OS X')) {
                issues.push(`macOS navigator.oscpu mismatch: "${oscpu}"`);
            }
            if (!gpuFitsOs(renderer, 'mac')) {
                issues.push(`macOS identity reports incompatible GPU renderer "${renderer}"`);
            }
            if (renderer && !renderer.includes('Apple M')) {
                const allowedCores = renderer.includes('Intel')
                    ? CAMOUFOX_COHERENCE_CONSTANTS.intelMacIgpCores
                    : CAMOUFOX_COHERENCE_CONSTANTS.intelMacDgpuCores;
                if (Number.isInteger(cores) && !allowedCores.has(cores)) {
                    issues.push(`Intel Mac GPU "${renderer}" with implausible hardwareConcurrency=${cores}`);
                }
                const panelKey = `${scr.width}x${scr.height}`;
                if (CAMOUFOX_COHERENCE_CONSTANTS.appleSiliconPanels.has(panelKey)) {
                    issues.push(
                        `Intel Mac GPU "${renderer}" behind notched Apple Silicon panel ${panelKey}`
                    );
                }
            }
        } else if (targetOs === 'lin') {
            if (!platform.startsWith('Linux')) {
                issues.push(`Linux platform must start with "Linux", got "${platform}"`);
            }
            if (!ua.includes('Linux')) issues.push(`Linux UA missing "Linux": "${ua}"`);
            if (oscpu && !oscpu.includes('Linux')) {
                issues.push(`Linux navigator.oscpu mismatch: "${oscpu}"`);
            }
            if (!gpuFitsOs(renderer, 'lin')) {
                issues.push(`Linux identity reports incompatible GPU renderer "${renderer}"`);
            }
        }

        // Cross-check x86 Intel-only hybrid core counts (10, 14, 18, 22, 28) vs AMD CPU/APU renderer contradictions
        if ((targetOs === 'win' || targetOs === 'lin') && !renderer.includes('Apple M')) {
            const isAmdApuRenderer = CAMOUFOX_COHERENCE_CONSTANTS.amdApuGpus.some((sig) =>
                renderer.includes(sig)
            );
            const isIntelIgpuRenderer =
                CAMOUFOX_COHERENCE_CONSTANTS.intelIgpus.some((sig) => renderer.includes(sig)) ||
                renderer.includes('Intel(R) UHD Graphics') ||
                renderer.includes('Intel(R) Iris');
            const claimedCpuMaker = String(telemetry.cpu?.manufacturer || nav.cpuManufacturer || '').toLowerCase();

            if (CAMOUFOX_COHERENCE_CONSTANTS.intelOnlyCoreCounts.has(cores)) {
                if (isAmdApuRenderer) {
                    issues.push(
                        `Intel-only hardwareConcurrency=${cores} contradicts AMD APU/iGPU renderer "${renderer}"`
                    );
                }
                if (claimedCpuMaker === 'amd') {
                    issues.push(
                        `Intel-only hardwareConcurrency=${cores} contradicts claimed AMD CPU manufacturer`
                    );
                }
            }
            if (claimedCpuMaker === 'amd' && isIntelIgpuRenderer) {
                issues.push(`Claimed AMD CPU manufacturer contradicts Intel integrated GPU "${renderer}"`);
            }
            if (claimedCpuMaker === 'intel' && isAmdApuRenderer) {
                issues.push(`Claimed Intel CPU manufacturer contradicts AMD APU/iGPU renderer "${renderer}"`);
            }
        }

        // Cross-check arch-agreement rule from Camoufox coherence.ts
        if (
            ua.includes('x86_64') &&
            (platform.includes('armv') ||
                oscpu.includes('armv') ||
                platform.includes('aarch64') ||
                oscpu.includes('aarch64'))
        ) {
            issues.push(`UA claims x86_64 while platform/oscpu say "${platform}" / "${oscpu}"`);
        }

        // Touch points check from Camoufox coherence.ts
        const touch = Number(nav.maxTouchPoints ?? 0);
        if (!Number.isInteger(touch) || touch < 0 || touch > CAMOUFOX_COHERENCE_CONSTANTS.maxPlausibleTouchPoints) {
            issues.push(
                `navigator.maxTouchPoints=${touch} exceeds consumer digitiser limit (${CAMOUFOX_COHERENCE_CONSTANTS.maxPlausibleTouchPoints})`
            );
        } else if (targetOs === 'mac' && touch > 0) {
            issues.push(`macOS identity reports maxTouchPoints=${touch}; no Mac has a touchscreen`);
        }

        // Gecko navigator.appVersion contract ("5.0 (Macintosh)" | "5.0 (Windows)" | "5.0 (X11)" | "5.0 (X11; Ubuntu)")
        if (typeof nav.appVersion === 'string' && nav.appVersion.length > 0 && targetOs) {
            const allowedAppVersions =
                targetOs === 'mac'
                    ? ['5.0 (Macintosh)']
                    : targetOs === 'win'
                      ? ['5.0 (Windows)']
                      : ua.includes('Ubuntu')
                        ? ['5.0 (X11)', '5.0 (X11; Ubuntu)']
                        : ['5.0 (X11)'];
            if (!allowedAppVersions.includes(nav.appVersion)) {
                issues.push(
                    `navigator.appVersion="${nav.appVersion}" violates Gecko contract (expected ${allowedAppVersions.map((v) => `"${v}"`).join(' or ')})`
                );
            }
        }

        const passed = issues.length === 0;
        checks.push({
            name: 'os-platform-gpu-coherence',
            passed,
            details: passed
                ? `OS (${targetOs}), platform (${platform}), CPU cores (${cores}), and GPU (${renderer}) are coherent`
                : issues.join('; ')
        });
    }

    // Check 5: Screen Geometry, Color Depth, DPR & CSS Media Query Parity
    {
        const issues = [];
        const width = Number(scr.width);
        const height = Number(scr.height);
        const availW = Number(scr.availWidth);
        const availH = Number(scr.availHeight);
        const colorDepth = Number(scr.colorDepth);
        const pixelDepth = Number(scr.pixelDepth);
        const dpr = Number(scr.devicePixelRatio);

        if (!(width >= 1024 && height > 0 && width >= height)) {
            issues.push(`Implausible desktop screen shape ${width}x${height} (must be landscape and >= 1024px wide)`);
        }
        if (!(availW > 0 && availH > 0) || availW > width || availH > height) {
            issues.push(`availBounds ${availW}x${availH} exceed screen bounds ${width}x${height}`);
        }
        if (
            Number.isFinite(scr.outerWidth) &&
            Number.isFinite(scr.innerWidth) &&
            scr.outerWidth > 0 &&
            scr.innerWidth > scr.outerWidth
        ) {
            issues.push(`window.innerWidth (${scr.innerWidth}) exceeds window.outerWidth (${scr.outerWidth})`);
        }
        if (
            Number.isFinite(scr.outerHeight) &&
            Number.isFinite(scr.innerHeight) &&
            scr.outerHeight > 0 &&
            scr.innerHeight > 0
        ) {
            if (scr.innerHeight > scr.outerHeight) {
                issues.push(`window.innerHeight (${scr.innerHeight}) exceeds window.outerHeight (${scr.outerHeight})`);
            } else {
                const chromeHeight = scr.outerHeight - scr.innerHeight;
                // SDK config enforces BROWSER_CHROME_HEIGHT (86px), while live Firefox/GTK
                // builds (e.g., Linux GTK Firefox 159 under Xvfb = 85px) legitimately span
                // browserChromeHeightRange[0]..browserChromeHeightRange[1] (74..92px).
                const minChromeHeight =
                    Array.isArray(CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeightRange) &&
                    Number.isFinite(CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeightRange[0])
                        ? CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeightRange[0]
                        : CAMOUFOX_COHERENCE_CONSTANTS.browserChromeHeight;
                if (chromeHeight < minChromeHeight) {
                    issues.push(
                        `window.outerHeight (${scr.outerHeight}) - window.innerHeight (${scr.innerHeight}) = ${chromeHeight}px is less than minimum Firefox browser chrome height (${minChromeHeight}px)`
                    );
                }
            }
        }
        if (Number.isFinite(scr.outerWidth) && scr.outerWidth > width) {
            issues.push(`window.outerWidth (${scr.outerWidth}) exceeds screen.width (${width})`);
        } else if (Number.isFinite(scr.outerWidth) && availW > 0 && scr.outerWidth > availW) {
            issues.push(`window.outerWidth (${scr.outerWidth}) exceeds screen.availWidth (${availW})`);
        }
        if (Number.isFinite(scr.outerHeight) && scr.outerHeight > height) {
            issues.push(`window.outerHeight (${scr.outerHeight}) exceeds screen.height (${height})`);
        } else if (Number.isFinite(scr.outerHeight) && availH > 0 && scr.outerHeight > availH) {
            issues.push(`window.outerHeight (${scr.outerHeight}) exceeds screen.availHeight (${availH})`);
        }
        if (Number.isFinite(scr.innerWidth) && scr.innerWidth > width) {
            issues.push(`window.innerWidth (${scr.innerWidth}) exceeds screen.width (${width})`);
        }
        if (Number.isFinite(scr.innerHeight) && scr.innerHeight > height) {
            issues.push(`window.innerHeight (${scr.innerHeight}) exceeds screen.height (${height})`);
        }
        if (!CAMOUFOX_COHERENCE_CONSTANTS.plausibleColorDepth.has(colorDepth)) {
            issues.push(`screen.colorDepth=${colorDepth} is not a valid Firefox value (24 or 30)`);
        }
        if (targetOs === 'mac' && colorDepth !== 30) {
            issues.push(`macOS identity has colorDepth=${colorDepth}; macOS Firefox defaults to 30`);
        }
        if (pixelDepth !== colorDepth) {
            issues.push(`screen.pixelDepth (${pixelDepth}) differs from screen.colorDepth (${colorDepth})`);
        }
        if (targetOs && CAMOUFOX_COHERENCE_CONSTANTS.plausibleDpr[targetOs]) {
            const allowedDprs = CAMOUFOX_COHERENCE_CONSTANTS.plausibleDpr[targetOs];
            if (!allowedDprs.includes(dpr)) {
                issues.push(
                    `devicePixelRatio=${dpr} is not a standard ${targetOs} scaling step ([${allowedDprs.join(', ')}])`
                );
            }
        }
        if (!mq.deviceWidthMatches || !mq.deviceHeightMatches) {
            issues.push(`screen ${width}x${height} does not match CSS (device-width)/(device-height) matchMedia`);
        }
        if (!mq.innerWidthMatches || !mq.innerHeightMatches) {
            issues.push(
                `viewport ${scr.innerWidth}x${scr.innerHeight} does not match CSS (width)/(height) matchMedia`
            );
        }
        if (!mq.dprResolutionMatches) {
            issues.push(`devicePixelRatio=${dpr} does not match CSS (resolution) matchMedia`);
        }
        if (!mq.orientationLandscape || mq.orientationPortrait === true) {
            issues.push('CSS matchMedia("(orientation: landscape)") evaluated to false on desktop profile');
        }
        if (mq.colorBitsAtLeast8 === false) {
            issues.push('CSS matchMedia("(min-color: 8)") evaluated to false');
        }
        if (targetOs === 'win' && Number.isFinite(scr.scrollbarWidth) && scr.scrollbarWidth === 0) {
            const observedFonts = Array.isArray(telemetry.fonts)
                ? telemetry.fonts
                : Array.isArray(telemetry.fonts?.available)
                  ? telemetry.fonts.available
                  : [];
            const win11MarkerSet = new Set(
                CAMOUFOX_COHERENCE_CONSTANTS.windows11MarkerFonts.map((f) => f.toLowerCase())
            );
            const hasWin11MarkerFonts = observedFonts.some((f) =>
                win11MarkerSet.has(String(f || '').trim().toLowerCase())
            );
            if (!hasWin11MarkerFonts) {
                issues.push(
                    'Windows identity reports 0px overlay scrollbar width without Windows 11 marker fonts (macOS overlay scrollbar leak; expected classic 15-17px Windows 10 scrollbar)'
                );
            }
        }

        const passed = issues.length === 0;
        checks.push({
            name: 'screen-media-query-parity',
            passed,
            details: passed
                ? `Screen ${width}x${height} @ ${dpr}x (${colorDepth}-bit) matches all CSS matchMedia queries`
                : issues.join('; ')
        });
    }

    // Check 6: WebGL, Canvas 2D, AudioContext & CPU Math Precision Integrity
    {
        const issues = [];
        const explicitEnforce =
            typeof options?.enforceDeterministicGraphics === 'boolean'
                ? options.enforceDeterministicGraphics
                : typeof options?.expectDeterministicCanvas === 'boolean'
                  ? options.expectDeterministicCanvas
                  : null;
        const explicitCanvasNoise =
            typeof options?.canvasNoise === 'boolean'
                ? options.canvasNoise
                : typeof options?.canvasNoiseActive === 'boolean'
                  ? options.canvasNoiseActive
                  : typeof telemetry.canvasNoise === 'boolean'
                    ? telemetry.canvasNoise
                    : typeof telemetry.canvasNoiseActive === 'boolean'
                      ? telemetry.canvasNoiseActive
                      : null;
        // Never silently disable deterministic Canvas/WebGL enforcement solely because WebGPU
        // is blocked; only waive when canvasNoise/FPP placeholder mode or explicit policy allows it.
        const enforceDeterministicGraphics =
            explicitEnforce !== null
                ? explicitEnforce
                : explicitCanvasNoise !== null
                  ? !explicitCanvasNoise
                  : true;
        if (!webgl.available || !webgl.unmaskedRenderer || !(webgl.extensionsCount > 0)) {
            issues.push(
                `WebGL context incomplete (available=${webgl.available}, renderer=${webgl.unmaskedRenderer}, extensions=${webgl.extensionsCount})`
            );
        }
        if (!canvas2d.available || !canvas2d.fnv1aHash || !(canvas2d.pixelSampleSum > 0)) {
            issues.push('Canvas 2D rendering failed or returned blank zero-filled buffer');
        }
        let missingDeterministicReadbackEvidence = false;
        const requireExplicitReadbackProof = explicitEnforce === true;
        if (enforceDeterministicGraphics) {
            const c2dDet = canvas2d.deterministicReadback;
            if (c2dDet === false) {
                issues.push(
                    'Canvas 2D toDataURL() returned randomized non-deterministic noise across consecutive reads (RFP/BFP canvas poisoning active)'
                );
            } else if (c2dDet === null || (c2dDet === undefined && requireExplicitReadbackProof)) {
                missingDeterministicReadbackEvidence = true;
            } else if (c2dDet !== undefined && c2dDet !== true) {
                issues.push(
                    `Canvas 2D deterministicReadback evidence is invalid (${typeof c2dDet})`
                );
            }

            const wglDet = webgl.readPixelsDeterministic;
            const wglClear = webgl.readPixelsMatchesClearColor;
            const wglDetInvalid =
                wglDet !== undefined && wglDet !== null && typeof wglDet !== 'boolean';
            const wglClearInvalid =
                wglClear !== undefined && wglClear !== null && typeof wglClear !== 'boolean';

            if (wglDet === false) {
                issues.push(
                    'WebGL readPixels() returned randomized non-deterministic bytes across consecutive reads (RFP/BFP canvas poisoning active)'
                );
            } else if (wglClear === false) {
                issues.push(
                    'WebGL readPixels() pixels/alpha diverged from solid clearColor(0.2, 0.4, 0.6, 1.0) (canvas noise corruption)'
                );
            }
            if (wglDetInvalid || wglClearInvalid) {
                issues.push('WebGL deterministic readPixels evidence is invalid');
            }
            if (
                wglDet === null ||
                wglClear === null ||
                (requireExplicitReadbackProof && (wglDet === undefined || wglClear === undefined))
            ) {
                missingDeterministicReadbackEvidence = true;
            }
        }
        if (!audio.available || !(audio.sampleRate >= 8000 && audio.sampleRate <= 192000)) {
            issues.push(`AudioContext invalid or unavailable (sampleRate=${audio.sampleRate})`);
        }
        const mathValues = [math.sin1e6, math.cos1e6, math.tan1e6, math.powPi];
        const mathFinite = mathValues.every((v) => typeof v === 'number' && Number.isFinite(v));
        if (!mathFinite) {
            issues.push('CPU IEEE-754 floating-point math probe produced non-finite values');
        } else if (targetOs && CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures) {
            const encodeFloat64Hex = (val) => {
                const buf = new ArrayBuffer(8);
                const view = new DataView(buf);
                view.setFloat64(0, val, false);
                const hi = view.getUint32(0, false).toString(16).padStart(8, '0');
                const lo = view.getUint32(4, false).toString(16).padStart(8, '0');
                return `0x${hi}${lo}`;
            };
            const hexMap = math.hex && typeof math.hex === 'object' ? math.hex : null;
            for (const [probeKey, osSigs] of Object.entries(CAMOUFOX_COHERENCE_CONSTANTS.mathPrecisionSignatures)) {
                const expectedHexes = osSigs?.[targetOs];
                if (!Array.isArray(expectedHexes) || expectedHexes.length === 0) continue;
                const rawHex = hexMap && typeof hexMap[probeKey] === 'string' ? hexMap[probeKey].trim() : '';
                const hasNumeric = typeof math[probeKey] === 'number' && Number.isFinite(math[probeKey]);
                if (!rawHex && !hasNumeric) continue;

                let normalizedHex = null;
                if (rawHex) {
                    if (!/^0x[0-9a-f]{16}$/i.test(rawHex)) {
                        issues.push(
                            `CPU math probe mathPrecision.hex.${probeKey}="${rawHex}" is not a valid 64-bit IEEE-754 hex signature`
                        );
                        continue;
                    }
                    normalizedHex = rawHex.toLowerCase();
                    if (hasNumeric) {
                        const encodedNum = encodeFloat64Hex(math[probeKey]);
                        if (encodedNum !== normalizedHex) {
                            issues.push(
                                `CPU math probe mathPrecision.hex.${probeKey}=${normalizedHex} disagrees with numeric value ${math[probeKey]} (${encodedNum})`
                            );
                            continue;
                        }
                    }
                } else if (hasNumeric) {
                    normalizedHex = encodeFloat64Hex(math[probeKey]);
                }

                if (normalizedHex && !expectedHexes.includes(normalizedHex)) {
                    const winSigs = osSigs.win || [];
                    const posixSigs = [...new Set([...(osSigs.mac || []), ...(osSigs.lin || [])])];
                    if (targetOs === 'win' && posixSigs.includes(normalizedHex)) {
                        issues.push(
                            `CPU math probe mathPrecision.hex.${probeKey}=${normalizedHex} matches POSIX/libm instead of Windows UCRT (expected [${expectedHexes.join(', ')}]; javascript.options.use_ucrt_math mismatch)`
                        );
                    } else if ((targetOs === 'mac' || targetOs === 'lin') && winSigs.includes(normalizedHex)) {
                        issues.push(
                            `CPU math probe mathPrecision.hex.${probeKey}=${normalizedHex} matches Windows UCRT instead of ${targetOs} POSIX/libm (expected [${expectedHexes.join(', ')}])`
                        );
                    } else {
                        issues.push(
                            `CPU math probe mathPrecision.hex.${probeKey}=${normalizedHex} does not match expected ${targetOs} IEEE-754 signature ([${expectedHexes.join(', ')}])`
                        );
                    }
                }
            }
        }

        if (issues.length === 0 && missingDeterministicReadbackEvidence) {
            checks.push(
                evidenceCheck('graphics-audio-math-integrity', {
                    issues,
                    observed: false,
                    success: '',
                    unavailable:
                        'Canvas 2D or WebGL deterministic readback evidence is unavailable (probe returned null)'
                })
            );
        } else {
            const passed = issues.length === 0;
            checks.push({
                name: 'graphics-audio-math-integrity',
                passed,
                details: passed
                    ? `WebGL (${webgl.extensionsCount} exts), Canvas 2D (${canvas2d.fnv1aHash}), Audio (${audio.sampleRate}Hz), and IEEE-754 Math (${math.hex?.sin1e6}) verified`
                    : issues.join('; ')
            });
        }
    }

    // Check 7: Intl & Timezone Coherence
    {
        const issues = [];
        if (!intl.timeZone || typeof intl.timeZone !== 'string' || intl.timeZone.length < 2) {
            issues.push(`Invalid Intl timeZone: "${intl.timeZone}"`);
        }
        if (!intl.locale || typeof intl.locale !== 'string') {
            issues.push(`Invalid Intl locale: "${intl.locale}"`);
        }
        if (!Array.isArray(nav.languages) || nav.languages.length === 0) {
            issues.push('navigator.languages is empty');
        }
        if (
            intl.timeZone &&
            typeof intl.timeZone === 'string' &&
            Number.isFinite(Number(intl.timezoneOffsetMinutes))
        ) {
            try {
                const computeTzOffsetMin = (d) => {
                    const parts = new Intl.DateTimeFormat('en-US', {
                        timeZone: intl.timeZone,
                        timeZoneName: 'shortOffset'
                    }).formatToParts(d);
                    const offStr = parts.find((p) => p.type === 'timeZoneName')?.value || '';
                    if (offStr === 'GMT' || offStr === 'UTC') return 0;
                    const m = offStr.match(/GMT([+-])(\d{1,2})(?::(\d{2}))?/);
                    if (!m) return null;
                    const sign = m[1] === '+' ? -1 : 1;
                    return sign * (Number(m[2]) * 60 + Number(m[3] || 0));
                };
                const validOffsets = new Set(
                    [
                        computeTzOffsetMin(new Date()),
                        computeTzOffsetMin(new Date(Date.UTC(2026, 0, 15, 12, 0, 0))),
                        computeTzOffsetMin(new Date(Date.UTC(2026, 6, 15, 12, 0, 0)))
                    ].filter((v) => v !== null)
                );
                if (validOffsets.size > 0 && !validOffsets.has(Number(intl.timezoneOffsetMinutes))) {
                    issues.push(
                        `Date.prototype.getTimezoneOffset() (${intl.timezoneOffsetMinutes}m) contradicts Intl timeZone "${intl.timeZone}" (expected one of [${[...validOffsets].join(', ')}]m)`
                    );
                }
            } catch {
                // Unknown/synthetic IANA zone in unit fixture
            }
        }

        const passed = issues.length === 0;
        checks.push({
            name: 'timezone-intl-coherence',
            passed,
            details: passed
                ? `Intl timeZone="${intl.timeZone}", locale="${intl.locale}", languages=[${(nav.languages || []).join(', ')}]`
                : issues.join('; ')
        });
    }

    // Check 8: Automation Globals Absence ($cdc_, __playwright, __puppeteer, _selenium, domAutomation)
    {
        const rawGlobals = telemetry.automationGlobals;
        const collected = [];
        if (Array.isArray(rawGlobals)) {
            collected.push(...rawGlobals);
        } else if (rawGlobals && typeof rawGlobals === 'object') {
            for (const key of ['window', 'document', 'windowGlobals', 'documentGlobals', 'detected', 'leaked']) {
                if (Array.isArray(rawGlobals[key])) {
                    collected.push(...rawGlobals[key]);
                }
            }
        }

        const forbiddenSet = new Set(CAMOUFOX_COHERENCE_CONSTANTS.forbiddenAutomationGlobals);
        const forbiddenRegex =
            /^(\$?cdc_|__webdriver|__selenium|__fxdriver|__playwright|__camoufox|__camera_|__googleQrSmsHelper|__pw_|__puppeteer|_selenium|callPhantom|_phantom|domAutomation|_WEBDRIVER_ELEM_CACHE)/i;
        const leaked = Array.from(
            new Set(
                collected
                    .map((g) => String(g || '').trim())
                    .filter((g) => g.length > 0 && (forbiddenSet.has(g) || forbiddenRegex.test(g)))
            )
        );

        const passed = leaked.length === 0;
        checks.push({
            name: 'automation-globals-absence',
            passed,
            details: passed
                ? 'Zero CDP/WebDriver/Playwright/Puppeteer automation globals detected on window or document'
                : `Leaked automation globals detected on window/document: [${leaked.join(', ')}]`
        });
    }

    // Check 9: WebRTC Network & Ephemeral Port Coherence
    {
        const webrtc = telemetry.webrtc;
        const issues = [];
        const checkIps = Boolean(webrtc?.expectedPublicIp) || webrtc?.blockPrivateIp !== false;
        const candidateIps = checkIps && Array.isArray(webrtc?.candidateIps)
            ? webrtc.candidateIps.filter((ip) => typeof ip === 'string').map((ip) => ip.trim()).filter((ip) => isIP(ip) !== 0)
            : [];
        const rawCandList = Array.isArray(webrtc?.rawCandidates)
            ? webrtc.rawCandidates
            : Array.isArray(webrtc?.candidates)
              ? webrtc.candidates
              : [];
        const extractedMdnsPorts = [];
        const extractedMdnsHosts = [];
        for (const rawLine of rawCandList) {
            const parts = String(rawLine || '').trim().split(/\s+/);
            if (parts.length >= 8 && parts[6] === 'typ') {
                const transport = String(parts[2] || '').toUpperCase();
                const addr = String(parts[4] || '').trim();
                const pNum = Number(parts[5]);
                if (/\.local$/i.test(addr)) {
                    extractedMdnsHosts.push(addr);
                    if (transport === 'UDP' && Number.isInteger(pNum) && pNum > 0) {
                        extractedMdnsPorts.push(pNum);
                    }
                }
            }
        }
        const candidatePorts = Array.isArray(webrtc?.candidatePorts) ? webrtc.candidatePorts : [];
        const mdnsHostPorts = Array.from(
            new Set([
                ...(Array.isArray(webrtc?.mdnsHostPorts) ? webrtc.mdnsHostPorts : []),
                ...extractedMdnsPorts
            ])
        );
        const portWarnings = [];
        const range = targetOs ? CAMOUFOX_COHERENCE_CONSTANTS.ephemeralPortRanges[targetOs] : null;

        const isRfc1918PrivateIpv4 = (ip) => {
            if (typeof ip !== 'string') return false;
            const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
            if (!match) return false;
            const a = Number(match[1]);
            const b = Number(match[2]);
            const c = Number(match[3]);
            const d = Number(match[4]);
            if (a > 255 || b > 255 || c > 255 || d > 255) return false;
            return (
                a === 10 ||
                (a === 192 && b === 168) ||
                (a === 172 && b >= 16 && b <= 31) ||
                a === 127 ||
                (a === 169 && b === 254)
            );
        };

        if (webrtc?.privateIpLeaked === true) {
            issues.push('WebRTC private LAN IP leak detected (privateIpLeaked=true)');
        }

        for (const ip of candidateIps) {
            const isPrivateCandidate =
                isRfc1918PrivateIpv4(ip) || (ip.includes(':') && isLocalOrPrivateTarget(ip).isLocalOrPrivate);
            if (isPrivateCandidate) {
                issues.push(`WebRTC leaked RFC1918 private LAN IP "${ip}" in ICE candidates`);
            } else if (webrtc.expectedPublicIp && ip !== webrtc.expectedPublicIp) {
                issues.push(
                    `WebRTC candidate IP "${ip}" does not match expected proxy public IP "${webrtc.expectedPublicIp}"`
                );
            }
        }

        if (range) {
            const [minPort, maxPort] = range;
            for (const port of candidatePorts) {
                const portNum = Number(port);
                if (!Number.isInteger(portNum) || portNum < minPort || portNum > maxPort) {
                    issues.push(
                        `WebRTC ICE candidate UDP port ${port} falls outside ${targetOs} ephemeral range [${minPort}–${maxPort}]`
                    );
                }
            }
            const strictEphemeral = options?.strictEphemeralPortRange === true;
            const hostKernelRange =
                Array.isArray(webrtc?.hostKernelEphemeralRange) && webrtc.hostKernelEphemeralRange.length === 2
                    ? webrtc.hostKernelEphemeralRange
                    : targetOs === 'mac' && process.platform === 'darwin'
                      ? getDarwinHostKernelPortRange()
                      : null;
            for (const port of mdnsHostPorts) {
                const portNum = Number(port);
                if (!Number.isInteger(portNum) || portNum < minPort || portNum > maxPort) {
                    if (
                        !strictEphemeral &&
                        targetOs === 'mac' &&
                        hostKernelRange &&
                        hostKernelRange[0] < minPort &&
                        Number.isInteger(portNum) &&
                        portNum >= hostKernelRange[0] &&
                        portNum <= Math.max(maxPort, hostKernelRange[1])
                    ) {
                        portWarnings.push(
                            `Host macOS sysctl net.inet.ip.portrange.first=${hostKernelRange[0]} (< ${minPort}) produced UDP .local host port ${portNum}; restore stock range via: sudo sysctl -w net.inet.ip.portrange.first=49152`
                        );
                    } else {
                        issues.push(
                            `WebRTC ICE candidate UDP port ${port} falls outside ${targetOs} ephemeral range [${minPort}–${maxPort}]`
                        );
                    }
                }
            }
        }

        const mdnsCandidates = Array.from(
            new Set([
                ...(Array.isArray(webrtc?.mdnsCandidates)
                    ? webrtc.mdnsCandidates.filter((h) => typeof h === 'string' && /\.local$/i.test(h.trim()))
                    : []),
                ...extractedMdnsHosts
            ])
        );
        const hasNumericEvidence = candidateIps.length > 0 && candidatePorts.length > 0 && Boolean(range);
        const hasMdnsOrProxySafeEvidence =
            Boolean(range) &&
            webrtc?.iceGatheringCompleted === true &&
            webrtc?.privateIpLeaked === false &&
            candidateIps.length === 0 &&
            (mdnsCandidates.length > 0 || webrtc?.proxyRestricted === true);

        checks.push(evidenceCheck('webrtc-network-coherence', {
            issues,
            warnings: portWarnings,
            observed: hasNumericEvidence || hasMdnsOrProxySafeEvidence,
            success: hasNumericEvidence
                ? 'Observed WebRTC ICE addresses and ports satisfy the IP and ephemeral port checks'
                : `WebRTC ICE gathering leaked 0 private/host IPs (${mdnsCandidates.length > 0 ? `${mdnsCandidates.length} mDNS .local obfuscated candidate(s)` : 'proxy-only ICE suppression active'})`,
            unavailable: 'WebRTC ICE address and port evidence is unavailable for this check'
        }));
    }

    // Check 10: SpeechSynthesis OS Voice Coherence
    {
        const voices = telemetry.speechVoices;
        const issues = [];
        let observed = false;

        if (Array.isArray(voices) && voices.length > 0 && targetOs) {
            const defaultVoices = [];
            for (const v of voices) {
                if (
                    v === null ||
                    v === undefined ||
                    (typeof v !== 'string' && typeof v !== 'object') ||
                    Array.isArray(v)
                ) {
                    observed = true;
                    issues.push('Malformed SpeechSynthesis voice entry (expected string or voice descriptor object)');
                    continue;
                }
                const name = typeof v === 'string' ? v.trim() : typeof v?.name === 'string' ? v.name.trim() : '';
                const uri =
                    typeof v === 'string'
                        ? v.trim()
                        : typeof v?.voiceURI === 'string'
                          ? v.voiceURI.trim()
                          : typeof v?.voiceUri === 'string'
                            ? v.voiceUri.trim()
                            : '';
                const combined = `${name} ${uri}`.trim();
                const isDefaultVoice =
                    typeof v === 'object'
                        ? v.default !== undefined
                            ? v.default === true
                            : v.isDefault === true
                        : false;
                if (!combined) {
                    if (typeof v === 'object') {
                        observed = true;
                        issues.push(
                            'Malformed SpeechSynthesis voice descriptor (missing non-empty string name/voiceURI)'
                        );
                        if (isDefaultVoice) {
                            defaultVoices.push({
                                name: '[invalid]',
                                lang: typeof v.lang === 'string' ? v.lang.trim() : '',
                                uri: ''
                            });
                        }
                    }
                    continue;
                }
                observed = true;
                const label = name || uri;
                if (isDefaultVoice) {
                    defaultVoices.push({
                        name: label,
                        lang: typeof v === 'object' && typeof v.lang === 'string' ? v.lang.trim() : '',
                        uri
                    });
                }

                if (targetOs === 'win') {
                    if (/com\.apple\.speech|urn:moz-tts:osx:|\bapple\b|\bsamantha\b|\bvictoria\b|\balex\b|\btingting\b|\bkyoko\b/i.test(combined)) {
                        issues.push(
                            `Windows identity leaked macOS/Apple SpeechSynthesis voice "${label}"`
                        );
                    } else if (/urn:moz-tts:speechd:|\bespeak\b/i.test(combined)) {
                        issues.push(
                            `Windows identity leaked Linux SpeechSynthesis voice "${label}"`
                        );
                    }
                } else if (targetOs === 'mac') {
                    if (/microsoft\s+(david|zira|mark|hazel|huihui|kangkang|haruka)|urn:moz-tts:sapi:|urn:moz-tts:speechd:|\bespeak\b/i.test(combined)) {
                        issues.push(
                            `macOS identity leaked Windows/Linux SpeechSynthesis voice "${label}"`
                        );
                    }
                } else if (targetOs === 'lin') {
                    if (/com\.apple\.speech|urn:moz-tts:osx:|urn:moz-tts:sapi:|\bapple\b|microsoft\s+(david|zira|mark|hazel|huihui|kangkang|haruka)|\btingting\b|\bkyoko\b/i.test(combined)) {
                        issues.push(
                            `Linux identity leaked macOS/Windows SpeechSynthesis voice "${label}"`
                        );
                    }
                }
            }

            if (defaultVoices.length > 1) {
                issues.push(
                    `Multiple SpeechSynthesis default voices detected (${defaultVoices.map((d) => `${d.name} [${d.lang || 'unknown'}]`).join(', ')}) — host OS default voice leak`
                );
            }
            const navPrimaryLangFamily = String(nav.language || '').trim().replace(/_/g, '-').split('-')[0].toLowerCase();
            if (defaultVoices.length > 0) {
                for (const dv of defaultVoices) {
                    if (!dv.lang || !/^[a-z]{2,3}(?:[-_][a-z0-9]{2,8})*$/i.test(dv.lang)) {
                        issues.push(
                            `SpeechSynthesis default voice "${dv.name}" has missing or invalid BCP-47 lang (${JSON.stringify(dv.lang)})`
                        );
                        continue;
                    }
                    if (!navPrimaryLangFamily) continue;
                    const dvFamily = dv.lang.replace(/_/g, '-').split('-')[0].toLowerCase();
                    // Stock macOS Camoufox `voice-manifests.json` always marks `Samantha (en-US)`
                    // as `isDefault: true` regardless of navigator.language; Windows/Linux stock
                    // backends have 0 default voices so an unrelated en-US default still fails there.
                    const isMacSystemDefaultSamantha =
                        targetOs === 'mac' &&
                        /^samantha$/i.test(String(dv.name || '').trim()) &&
                        dvFamily === 'en';
                    if (dvFamily && dvFamily !== navPrimaryLangFamily && !isMacSystemDefaultSamantha) {
                        issues.push(
                            `SpeechSynthesis default voice "${dv.name}" (${dv.lang}) conflicts with navigator.language "${nav.language}"`
                        );
                    }
                }
            }
        }

        checks.push(evidenceCheck('speech-voices-coherence', {
            issues,
            observed,
            success: 'Observed voices match the target OS speech engine catalog',
            unavailable: 'Speech voice evidence is unavailable'
        }));
    }

    // Check 11: Storage, PDF Viewer & OS Font Exclusive Signature Coherence
    {
        const issues = [];
        if (nav.pdfViewerEnabled === false) {
            issues.push(
                'navigator.pdfViewerEnabled=false (stock Desktop Firefox always reports pdfViewerEnabled=true)'
            );
        }
        if (nav.cookieEnabled === false) {
            issues.push('navigator.cookieEnabled=false (cookies must be enabled in Desktop Firefox)');
        }

        const rawFonts = Array.isArray(telemetry.fonts)
            ? telemetry.fonts
            : Array.isArray(telemetry.fonts?.available)
              ? telemetry.fonts.available
              : [];

        if (rawFonts.length > 0 && targetOs) {
            const winFontSet = new Set(
                CAMOUFOX_COHERENCE_CONSTANTS.windowsExclusiveFonts.map((f) => f.toLowerCase())
            );
            const macFontSet = new Set(
                CAMOUFOX_COHERENCE_CONSTANTS.macosExclusiveFonts.map((f) => f.toLowerCase())
            );
            const linFontSet = new Set(
                CAMOUFOX_COHERENCE_CONSTANTS.linuxExclusiveFonts.map((f) => f.toLowerCase())
            );
            const linMetricAliasSet = new Set(
                (CAMOUFOX_COHERENCE_CONSTANTS.linuxFontconfigMetricAliasFonts || []).map((f) => f.toLowerCase())
            );

            for (const rawFont of rawFonts) {
                const fontName = String(rawFont || '').trim();
                const lowerFont = fontName.toLowerCase();
                if (!lowerFont) continue;

                if (targetOs === 'win') {
                    if (macFontSet.has(lowerFont)) {
                        issues.push(`Windows identity leaked macOS-exclusive font "${fontName}"`);
                    } else if (linFontSet.has(lowerFont)) {
                        issues.push(`Windows identity leaked Linux-exclusive font "${fontName}"`);
                    }
                } else if (targetOs === 'mac') {
                    if (winFontSet.has(lowerFont)) {
                        issues.push(`macOS identity leaked Windows-exclusive font "${fontName}"`);
                    } else if (linFontSet.has(lowerFont)) {
                        issues.push(`macOS identity leaked Linux-exclusive font "${fontName}"`);
                    }
                } else if (targetOs === 'lin') {
                    if (winFontSet.has(lowerFont) && !linMetricAliasSet.has(lowerFont)) {
                        issues.push(`Linux identity leaked Windows-exclusive font "${fontName}"`);
                    } else if (macFontSet.has(lowerFont)) {
                        issues.push(`Linux identity leaked macOS-exclusive font "${fontName}"`);
                    }
                }
            }
        }

        const warnings = [];
        const appleSysMetrics = telemetry.appleSystemFontMetrics || telemetry.fonts?.appleSystemFontMetrics || null;
        if (targetOs && targetOs !== 'mac' && appleSysMetrics && typeof appleSysMetrics === 'object') {
            const appleSysLeaked =
                appleSysMetrics.leaked === true ||
                (Number.isFinite(appleSysMetrics.appleSystemMonospaceWidth) &&
                    Number.isFinite(appleSysMetrics.monospaceWidth) &&
                    Math.abs(appleSysMetrics.appleSystemMonospaceWidth - appleSysMetrics.monospaceWidth) >= 0.01);
            if (appleSysLeaked) {
                const msg = `Non-macOS (${targetOs}) identity leaked macOS CoreText -apple-system font metrics`;
                if (options?.strictAppleSystemFont === true) {
                    issues.push(msg);
                } else {
                    warnings.push(msg);
                }
            }
        }

        const passed = issues.length === 0;
        const warnSuffix = warnings.length > 0 ? ` [WARN: ${warnings.join('; ')}]` : '';
        checks.push({
            name: 'storage-pdf-fonts-coherence',
            passed,
            ...(warnings.length > 0 ? { warnings } : {}),
            details: passed
                ? `navigator.pdfViewerEnabled, navigator.cookieEnabled, and OS system font catalog are coherent${warnSuffix}`
                : issues.join('; ')
        });
    }

    // Check 12: Dynamic Same-Origin iframe (contentWindow) Parity
    {
        const iframeParity = telemetry.iframeParity;
        const issues = [];

        if (iframeParity && typeof iframeParity === 'object') {
            if (iframeParity.ok === false) {
                issues.push(`Dynamic iframe probe failed: ${iframeParity.error || 'unknown error'}`);
            } else {
                if (iframeParity.userAgent !== nav.userAgent) {
                    issues.push(
                        `iframe navigator.userAgent mismatch (main="${nav.userAgent}" vs iframe="${iframeParity.userAgent}")`
                    );
                }
                if (iframeParity.platform !== nav.platform) {
                    issues.push(
                        `iframe navigator.platform mismatch (main="${nav.platform}" vs iframe="${iframeParity.platform}")`
                    );
                }
                if (
                    iframeParity.oscpu !== undefined &&
                    nav.oscpu !== undefined &&
                    iframeParity.oscpu !== nav.oscpu
                ) {
                    issues.push(
                        `iframe navigator.oscpu mismatch (main="${nav.oscpu}" vs iframe="${iframeParity.oscpu}")`
                    );
                }
                if (iframeParity.hardwareConcurrency !== nav.hardwareConcurrency) {
                    issues.push(
                        `iframe navigator.hardwareConcurrency mismatch (main=${nav.hardwareConcurrency} vs iframe=${iframeParity.hardwareConcurrency})`
                    );
                }
                if (Boolean(iframeParity.webdriver) !== Boolean(nav.webdriver)) {
                    issues.push(
                        `iframe navigator.webdriver mismatch (main=${nav.webdriver} vs iframe=${iframeParity.webdriver})`
                    );
                }
                if (
                    iframeParity.language !== undefined &&
                    nav.language !== undefined &&
                    iframeParity.language !== nav.language
                ) {
                    issues.push(
                        `iframe navigator.language mismatch (main="${nav.language}" vs iframe="${iframeParity.language}")`
                    );
                }
                if (
                    Array.isArray(iframeParity.languages) &&
                    Array.isArray(nav.languages) &&
                    JSON.stringify(iframeParity.languages) !== JSON.stringify(nav.languages)
                ) {
                    issues.push(
                        `iframe navigator.languages mismatch (main=${JSON.stringify(nav.languages)} vs iframe=${JSON.stringify(iframeParity.languages)})`
                    );
                }
                if (iframeParity.width !== scr.width) {
                    issues.push(
                        `iframe screen.width mismatch (main=${scr.width} vs iframe=${iframeParity.width})`
                    );
                }
                if (iframeParity.height !== scr.height) {
                    issues.push(
                        `iframe screen.height mismatch (main=${scr.height} vs iframe=${iframeParity.height})`
                    );
                }
                if (iframeParity.colorDepth !== scr.colorDepth) {
                    issues.push(
                        `iframe screen.colorDepth mismatch (main=${scr.colorDepth} vs iframe=${iframeParity.colorDepth})`
                    );
                }
                if (
                    iframeParity.pixelDepth !== undefined &&
                    scr.pixelDepth !== undefined &&
                    iframeParity.pixelDepth !== scr.pixelDepth
                ) {
                    issues.push(
                        `iframe screen.pixelDepth mismatch (main=${scr.pixelDepth} vs iframe=${iframeParity.pixelDepth})`
                    );
                }
                if (iframeParity.userAgentGetterNative === false) {
                    issues.push('iframe Navigator.prototype.userAgent getter is not [native code]');
                }
                if (iframeParity.webdriverGetterNative === false) {
                    issues.push('iframe Navigator.prototype.webdriver getter is not [native code]');
                }
                if (iframeParity.navigatorGettersNative === false) {
                    issues.push('iframe Navigator.prototype contains non-native or tampered WebIDL getter descriptor(s)');
                }
                if (
                    Array.isArray(iframeParity.ownNavigatorOverrides) &&
                    iframeParity.ownNavigatorOverrides.length > 0
                ) {
                    issues.push(
                        `iframe navigator own-property overrides detected: [${iframeParity.ownNavigatorOverrides.join(', ')}]`
                    );
                }
                if (
                    iframeParity.appVersion !== undefined &&
                    iframeParity.appVersion !== null &&
                    nav.appVersion !== undefined &&
                    nav.appVersion !== null &&
                    iframeParity.appVersion !== nav.appVersion
                ) {
                    issues.push(
                        `iframe navigator.appVersion mismatch (main="${nav.appVersion}" vs iframe="${iframeParity.appVersion}")`
                    );
                }
                if (
                    iframeParity.vendor !== undefined &&
                    nav.vendor !== undefined &&
                    iframeParity.vendor !== nav.vendor
                ) {
                    issues.push(
                        `iframe navigator.vendor mismatch (main="${nav.vendor}" vs iframe="${iframeParity.vendor}")`
                    );
                }
                if (
                    iframeParity.maxTouchPoints !== undefined &&
                    nav.maxTouchPoints !== undefined &&
                    Number(iframeParity.maxTouchPoints) !== Number(nav.maxTouchPoints)
                ) {
                    issues.push(
                        `iframe navigator.maxTouchPoints mismatch (main=${nav.maxTouchPoints} vs iframe=${iframeParity.maxTouchPoints})`
                    );
                }
                if (
                    Array.isArray(iframeParity.descriptorAsymmetries) &&
                    iframeParity.descriptorAsymmetries.length > 0
                ) {
                    issues.push(...iframeParity.descriptorAsymmetries);
                }
                // Cross-check top-level prototypeIntegrity.navigatorGetters vs iframeParity.navigatorGetters when supplied
                if (
                    (!Array.isArray(iframeParity.descriptorAsymmetries) ||
                        iframeParity.descriptorAsymmetries.length === 0) &&
                    proto.navigatorGetters &&
                    typeof proto.navigatorGetters === 'object' &&
                    iframeParity.navigatorGetters &&
                    typeof iframeParity.navigatorGetters === 'object'
                ) {
                    for (const prop of CAMOUFOX_COHERENCE_CONSTANTS.navigatorCoreGetterProps) {
                        const tDesc = proto.navigatorGetters[prop];
                        const iDesc = iframeParity.navigatorGetters[prop];
                        if (!tDesc || !iDesc) continue;
                        if (
                            tDesc.enumerable !== iDesc.enumerable ||
                            tDesc.configurable !== iDesc.configurable ||
                            tDesc.getterName !== iDesc.getterName ||
                            tDesc.hasPrototype !== iDesc.hasPrototype ||
                            tDesc.isNative !== iDesc.isNative
                        ) {
                            issues.push(
                                `Top-level vs iframe Navigator.prototype.${prop} descriptor asymmetry detected`
                            );
                        }
                    }
                }
                if (iframeParity.crossRealmToStringNative === false) {
                    issues.push(
                        'iframe cross-realm Function.prototype.toString leaked non-native wrapper source on parent window methods'
                    );
                }
                if (iframeParity.objectRealmToStringNative === false) {
                    issues.push(
                        '<object> cross-realm Function.prototype.toString leaked non-native JS wrapper source'
                    );
                }
                if (iframeParity.cwPerformanceNowNative === false) {
                    issues.push('iframe Performance.prototype.now is not [native code]');
                }
                if (
                    iframeParity.performanceNowDriftMs !== undefined &&
                    iframeParity.performanceNowDriftMs !== null &&
                    (!Number.isFinite(Number(iframeParity.performanceNowDriftMs)) ||
                        Number(iframeParity.performanceNowDriftMs) > 25)
                ) {
                    issues.push(
                        `iframe performance.now() desynchronized from main window by ${Number(iframeParity.performanceNowDriftMs).toFixed(2)}ms`
                    );
                }
            }
        }

        const passed = issues.length === 0;
        checks.push({
            name: 'iframe-contentwindow-parity',
            passed,
            details: passed
                ? 'Dynamic same-origin iframe.contentWindow navigator, screen, and C++ WebIDL getters match top-level window 100%'
                : issues.join('; ')
        });
    }

    // Check 13: Gecko API Surface & High-Precision Timer Coherence
    {
        const geckoApiSurface = telemetry.geckoApiSurface;
        const issues = [];

        if (geckoApiSurface && typeof geckoApiSurface === 'object') {
            if (geckoApiSurface.hasDeviceMemory) {
                issues.push('Chromium navigator.deviceMemory leaked on Gecko');
            }
            if (geckoApiSurface.hasGetBattery) {
                issues.push('Chromium navigator.getBattery leaked on Gecko');
            }
            if (geckoApiSurface.hasBluetooth) {
                issues.push('Chromium navigator.bluetooth leaked on Gecko');
            }
            if (geckoApiSurface.hasUsb) {
                issues.push('Chromium navigator.usb leaked on Gecko');
            }
            const ffMajorMatch = /Firefox\/(\d+)/.exec(String(nav.userAgent || ''));
            const ffMajor = ffMajorMatch ? Number.parseInt(ffMajorMatch[1], 10) : null;
            if (geckoApiSurface.hasSerial && (ffMajor === null || ffMajor < 159)) {
                issues.push('Chromium navigator.serial leaked on Gecko');
            }
            if (geckoApiSurface.hasHid) {
                issues.push('Chromium navigator.hid leaked on Gecko');
            }
            if (geckoApiSurface.hasOpenDatabase) {
                issues.push('Chromium window.openDatabase WebSQL API leaked on Gecko');
            }
            if (geckoApiSurface.hasMozInnerScreenX === false) {
                issues.push('Firefox window.mozInnerScreenX property missing');
            }
            if (geckoApiSurface.performanceNowMonotonic === false) {
                issues.push('performance.now() high-precision timer is non-monotonic or invalid');
            }
        }

        const passed = issues.length === 0;
        checks.push({
            name: 'gecko-api-surface-coherence',
            passed,
            details: passed
                ? 'Zero Chromium-only APIs leaked on Gecko, window.mozInnerScreenX present, and performance.now() is monotonic'
                : issues.join('; ')
        });
    }

    // Check 14: WebGPU OS & GPU Architecture Coherence
    {
        const webgpu = telemetry.webgpu;
        const renderer = String(webgl.unmaskedRenderer || webgl.renderer || '');
        const issues = [];

        if (webgpu && typeof webgpu === 'object') {
            if (targetOs === 'lin' && webgpu.available === true) {
                issues.push(
                    'Linux identity exposes navigator.gpu (WebGPU is disabled by default on Linux Desktop Firefox/Camoufox)'
                );
            }
            if (webgpu.requestAdapterNative === false) {
                issues.push('navigator.gpu.requestAdapter is not [native code]');
            }
            if (targetOs === 'mac' && webgpu.available === true && renderer && !renderer.includes('Apple M')) {
                issues.push(
                    `macOS identity exposes navigator.gpu (WebGPU) on non-Apple-Silicon renderer "${renderer}" (Camoufox only enables WebGPU on Apple Silicon Macs)`
                );
            }
            if (targetOs === 'win' && webgpu.adapterInfo && String(webgpu.adapterInfo.vendor || '').toLowerCase() === 'apple') {
                issues.push(
                    'Windows identity leaked host Apple Metal WebGPU adapter via navigator.gpu.requestAdapter() (gfx.blacklist.webgpu not enforced)'
                );
            }
        }

        const passed = issues.length === 0;
        checks.push({
            name: 'webgpu-os-coherence',
            passed,
            details: passed
                ? 'navigator.gpu (WebGPU) availability and native requestAdapter signature match OS and GPU architecture rules'
                : issues.join('; ')
        });
    }

    // Check 15: Error Stack Trace & MediaDevices Hygiene
    {
        const hygiene = telemetry.stackAndMediaHygiene;
        const issues = [];

        if (hygiene && typeof hygiene === 'object') {
            let hasAtSignFormat = hygiene.hasAtSignFormat !== false;
            const markerSet = new Set(
                Array.isArray(hygiene.leakedStackMarkers) ? hygiene.leakedStackMarkers : []
            );

            if (typeof hygiene.stack === 'string' && hygiene.stack.length > 0) {
                if (!/@/.test(hygiene.stack) || /^\s+at\s+/m.test(hygiene.stack)) {
                    hasAtSignFormat = false;
                }
                for (const marker of CAMOUFOX_COHERENCE_CONSTANTS.forbiddenStackMarkers) {
                    if (hygiene.stack.toLowerCase().includes(marker.toLowerCase())) {
                        markerSet.add(marker);
                    }
                }
            }

            if (!hasAtSignFormat) {
                issues.push(
                    'Error.prototype.stack uses V8/Chromium "    at " format instead of SpiderMonkey/Firefox "fn@url:line:col" format'
                );
            }

            const leakedMarkers = Array.from(markerSet);
            if (leakedMarkers.length > 0) {
                issues.push(
                    `Error.prototype.stack leaked automation evaluation markers: [${leakedMarkers.join(', ')}]`
                );
            }

            const enumerateDevicesNative =
                hygiene.enumerateDevicesNative !== false &&
                hygiene.mediaDevices?.enumerateDevicesNative !== false;
            if (!enumerateDevicesNative) {
                issues.push('MediaDevices.prototype.enumerateDevices is not [native code]');
            }

            const unpermittedLabelsLeaked =
                hygiene.unpermittedLabelsLeaked === true ||
                hygiene.mediaDevices?.unpermittedLabelsLeaked === true;
            if (unpermittedLabelsLeaked) {
                issues.push(
                    'navigator.mediaDevices.enumerateDevices() leaked non-empty hardware device labels without active media permission'
                );
            }
        }

        const labelEvidence = [hygiene?.unpermittedLabelsLeaked, hygiene?.mediaDevices?.unpermittedLabelsLeaked];
        const stackObserved = typeof hygiene?.hasAtSignFormat === 'boolean' ||
            (typeof hygiene?.stack === 'string' && hygiene.stack.length > 0);
        const insecureContextUnavailable =
            stackObserved &&
            !labelEvidence.includes(false) &&
            (hygiene?.isSecureContext === false || hygiene?.mediaDevices?.isSecureContext === false);
        checks.push(evidenceCheck('stack-trace-and-mediadevices-hygiene', {
            issues,
            observed: stackObserved && labelEvidence.includes(false),
            success: 'Observed stack format and media device label checks pass',
            unavailable: insecureContextUnavailable
                ? 'Unpermitted media label evidence is unavailable in a non-secure context (isSecureContext=false; navigator.mediaDevices requires HTTPS/localhost)'
                : 'Stack or unpermitted media label evidence is unavailable'
        }));
    }

    // Check 16: Exact hardware SKU, browser version, and any supplied GPU fixture.
    {
        const skuValidation = validateHardwareModelSpec(telemetry, targetOs);
        const gpuPerfValidation = validateGpuPerformanceScalingCoherence(telemetry);
        const osVersion = telemetry.hardwareProfile?.osVersion || telemetry.osVersion || null;
        const cpuModel =
            telemetry.hardwareProfile?.cpuModel ||
            telemetry.cpu?.model ||
            skuValidation.matchedSku ||
            null;
        const versionFloorValidation =
            osVersion || cpuModel
                ? validateOsAndBrowserVersionMatch({
                      os: targetOs || expectedOs || 'windows',
                      osVersion,
                      browserVersion: nav.userAgent || telemetry.browserVersion || null,
                      cpuModel
                  })
                : { passed: true, issues: [] };
        const combinedIssues = [
            ...skuValidation.issues,
            ...gpuPerfValidation.issues,
            ...versionFloorValidation.issues
        ];
        const passed = combinedIssues.length === 0;
        const skuDesc = skuValidation.matchedSku ? ` [${skuValidation.matchedSku}]` : '';
        const gpuPerfMeasured = gpuPerfValidation.measured === true;
        const gpuPerfSuffix = gpuPerfMeasured ? '' : ' (GPU performance scaling not measured)';
        checks.push({
            name: 'exact-hardware-sku-model-coherence',
            passed,
            gpuPerformanceMeasured: gpuPerfMeasured,
            details: passed
                ? `Exact hardware model parameters${skuDesc} and supplied diagnostic fields are coherent${gpuPerfSuffix}`
                : combinedIssues.join('; ')
        });
    }

    // Check 17: Display Gamut/HDR, Touchscreen/Pointer & Audio Hardware Limits Coherence
    {
        const issues = [];
        const renderer = String(webgl.unmaskedRenderer || '').trim();

        // 1. Display Color Gamut (sRGB / Display-P3) vs ColorDepth & Gecko Engine Coherence
        if (mq.colorGamutSrgb === false) {
            issues.push('CSS (color-gamut: srgb) matchMedia returned false on a desktop/laptop display');
        }
        if (targetOs === 'mac') {
            if (scr.colorDepth !== 30) {
                issues.push(
                    `macOS Gecko identity must report screen.colorDepth=30, got ${scr.colorDepth}`
                );
            }
            if (mq.colorGamutP3 === true) {
                issues.push(
                    'macOS Gecko/Camoufox identity reports CSS (color-gamut: p3) === true (stock Gecko always evaluates color-gamut: p3 to false; Bugzilla #1422237)'
                );
            }
            if (mq.dynamicRangeHigh === true) {
                issues.push(
                    'macOS Gecko/Camoufox identity reports CSS (dynamic-range: high) === true (stock Gecko BFP/HDR defaults evaluate dynamic-range: high to false)'
                );
            }
        }
        if (mq.colorGamutP3 === true && Number.isFinite(scr.colorDepth) && scr.colorDepth < 24) {
            issues.push(`Display reports CSS (color-gamut: p3) === true with low colorDepth=${scr.colorDepth}`);
        }

        // 2. Touchscreen (navigator.maxTouchPoints) vs CSS Pointer/Hover & OS Coherence
        if (targetOs === 'mac' && Number(nav.maxTouchPoints) > 0) {
            issues.push(
                `macOS desktop/MacBook identity reports navigator.maxTouchPoints=${nav.maxTouchPoints} (macOS hardware has 0 touch points)`
            );
        }
        if (Number(nav.maxTouchPoints) === 0 && mq.pointerCoarse === true && mq.pointerFine === false) {
            issues.push(
                'navigator.maxTouchPoints is 0 but CSS matchMedia reports (pointer: coarse) without (pointer: fine)'
            );
        }
        if (Number(nav.maxTouchPoints) === 0 && mq.hoverSupported === false) {
            issues.push(
                'Desktop mouse/trackpad profile (maxTouchPoints=0) reports CSS (hover: hover) === false'
            );
        }

        // 3. AudioContext Hardware SampleRate & Channel Limits Coherence
        if (audio && audio.available) {
            const validDesktopSampleRates = [44100, 48000, 88200, 96000, 192000];
            if (
                audio.sampleRate !== null &&
                audio.sampleRate !== undefined &&
                !validDesktopSampleRates.includes(Number(audio.sampleRate))
            ) {
                issues.push(
                    `AudioContext sampleRate=${audio.sampleRate}Hz is non-standard for desktop OS audio hardware (expected 44100Hz or 48000Hz)`
                );
            }
            if (audio.maxChannelCount !== null && audio.maxChannelCount !== undefined) {
                const maxCh = Number(audio.maxChannelCount);
                if (!Number.isFinite(maxCh) || maxCh < 2 || maxCh > 64) {
                    issues.push(
                        `AudioContext destination.maxChannelCount=${audio.maxChannelCount} is invalid for desktop audio output (expected 2..64 channels)`
                    );
                }
            }
            if (
                Number.isFinite(audio.channelCount) &&
                Number.isFinite(audio.maxChannelCount) &&
                audio.channelCount > audio.maxChannelCount
            ) {
                issues.push(
                    `AudioContext destination.channelCount (${audio.channelCount}) exceeds maxChannelCount (${audio.maxChannelCount})`
                );
            }
            if (
                audio.state === 'suspended' &&
                Number.isFinite(audio.outputLatency) &&
                audio.outputLatency > 0
            ) {
                issues.push(
                    `AudioContext reports non-zero outputLatency=${audio.outputLatency} while state="suspended" (stock Gecko returns 0 until running)`
                );
            }
        }

        const passed = issues.length === 0;
        checks.push({
            name: 'display-gamut-touch-and-audio-coherence',
            passed,
            details: passed
                ? 'Display color gamut (sRGB/P3), pointer/hover/maxTouchPoints, and AudioContext hardware sampleRate/channels are 100% coherent'
                : issues.join('; ')
        });
    }

    return summarizeCoherenceChecks(checks);
}

function isEgressRequestEvent(event) {
    if (!event || typeof event !== 'object') return false;
    const type = event.type || event.eventType || event.direction || null;
    if (!type) {
        return Boolean(event.headers || event.headersArray || event.requestHeaders || event.egressWireBlock);
    }
    return type === 'egress' || type === 'request' || event.direction === 'egress';
}

function invalidCoherenceCapture() {
    return Object.assign(new Error('Traffic ledger contains an invalid record'), {
        code: 'ERR_COHERENCE_CAPTURE_INVALID'
    });
}

/** Read the ledger in a capture directory selected by the caller. */
export function readCoherenceCaptureEvents(trafficDir, { trustedLocal = false } = {}) {
    const raw = readCaptureFile(trafficDir, 'traffic.ndjson', {
        optional: true,
        trustedLocal,
        maxBytes: 128 * 1024 * 1024
    });
    if (!raw) return [];

    const events = [];
    for (const line of raw.toString('utf8').split('\n')) {
        const trimmed = line.trim();
        if (!trimmed) continue;
        let event;
        try {
            event = JSON.parse(trimmed);
        } catch {
            throw invalidCoherenceCapture();
        }
        if (!event || typeof event !== 'object' || Array.isArray(event)) {
            throw invalidCoherenceCapture();
        }
        if (isEgressRequestEvent(event)) events.push(event);
    }
    return events;
}

/**
 * Extract pre-TLS egress HTTP request events from an array of events, a summary object
 * (`{ egressEvents }`), or a live/stopped `CamoufoxTrafficRecorder` instance.
 *
 * @param {Array<object> | object | null | undefined} trafficEventsOrSummary
 * @returns {Array<object>}
 */
function extractEgressRequestEvents(trafficEventsOrSummary) {
    if (!trafficEventsOrSummary) {
        return [];
    }

    if (Array.isArray(trafficEventsOrSummary)) {
        return trafficEventsOrSummary.filter(isEgressRequestEvent);
    }

    if (typeof trafficEventsOrSummary === 'object') {
        if (Array.isArray(trafficEventsOrSummary.egressEvents)) {
            return trafficEventsOrSummary.egressEvents.filter((ev) => ev && typeof ev === 'object');
        }
        if (Array.isArray(trafficEventsOrSummary.events)) {
            return trafficEventsOrSummary.events.filter(isEgressRequestEvent);
        }
        if (Array.isArray(trafficEventsOrSummary.requests)) {
            return trafficEventsOrSummary.requests.filter((ev) => ev && typeof ev === 'object');
        }

        if (trafficEventsOrSummary.transactions) {
            const txIterable =
                trafficEventsOrSummary.transactions instanceof Map
                    ? Array.from(trafficEventsOrSummary.transactions.values())
                    : Array.isArray(trafficEventsOrSummary.transactions)
                      ? trafficEventsOrSummary.transactions
                      : typeof trafficEventsOrSummary.transactions === 'object'
                        ? Object.values(trafficEventsOrSummary.transactions)
                        : [];
            return txIterable.filter(
                (tx) =>
                    tx &&
                    typeof tx === 'object' &&
                    Boolean(tx.headers || tx.headersArray || tx.requestHeaders || tx.egressWireBlock)
            );
        }
    }

    return [];
}

/**
 * Normalize headers from an egress event (`headers`, `headersArray`, `requestHeaders`, or `egressWireBlock`)
 * into a uniform list of `{ name, lowerName, value }`.
 *
 * @param {object} event
 * @returns {Array<{ name: string, lowerName: string, value: string }>}
 */
function normalizeEgressHeaders(event) {
    if (!event || typeof event !== 'object') {
        return [];
    }

    const result = [];
    const seen = new Set();

    const pushHeader = (rawName, rawValue) => {
        const name = String(rawName ?? '').trim();
        if (!name) return;
        const lowerName = name.toLowerCase();
        const value = String(rawValue ?? '').trim();
        const dedupKey = `${lowerName}\u0000${value}`;
        if (seen.has(dedupKey)) return;
        seen.add(dedupKey);
        result.push({ name, lowerName, value });
    };

    if (Array.isArray(event.headersArray)) {
        for (const entry of event.headersArray) {
            if (entry && typeof entry === 'object') {
                pushHeader(entry.name, entry.value);
            }
        }
    }

    const headerObjs = [event.headers, event.requestHeaders];
    for (const hdrObj of headerObjs) {
        if (hdrObj && typeof hdrObj === 'object' && !Array.isArray(hdrObj)) {
            for (const [k, v] of Object.entries(hdrObj)) {
                pushHeader(k, v);
            }
        } else if (Array.isArray(hdrObj)) {
            for (const entry of hdrObj) {
                if (entry && typeof entry === 'object') {
                    pushHeader(entry.name, entry.value);
                }
            }
        }
    }

    if (result.length === 0 && typeof event.egressWireBlock === 'string') {
        const lines = event.egressWireBlock.split(/\r?\n/);
        let inHeaders = false;
        for (const line of lines) {
            const trimmed = line.trim();
            if (!inHeaders) {
                if (/^[A-Z]+\s+\S+\s+HTTP\/\d(?:\.\d)?$/i.test(trimmed)) {
                    inHeaders = true;
                }
                continue;
            }
            if (!trimmed || trimmed.startsWith('====')) {
                break;
            }
            const colonIdx = line.indexOf(':');
            if (colonIdx > 0) {
                const hName = line.slice(0, colonIdx).trim();
                const hVal = line.slice(colonIdx + 1).trim();
                pushHeader(hName, hVal);
            }
        }
    }

    return result;
}

/**
 * Cross-check in-browser DOM telemetry (`domTelemetry.navigator`) against recorded pre-TLS
 * egress HTTP request events supplied as data. Use readCoherenceCaptureEvents for a local ledger.
 *
 * @param {object} domTelemetry Output of `collectBrowserFingerprint(page)` (or object containing `.navigator`)
 * @param {Array<object> | object} trafficEventsOrSummary Array of egress events, `{ egressEvents }`, or `CamoufoxTrafficRecorder`
 * @param {string | null} [expectedOs=null] Optional expected OS ('win' | 'mac' | 'lin')
 * @param {object} [options]
 * @param {string | null} [options.traceId=null] Restrict observations to one known active trace
 * @returns {{
 *   passed: boolean,
 *   status: string,
 *   score: number | null,
 *   inspectedRequests: number,
 *   checks: Array<{ name: string, passed: boolean, status: string, details: string }>
 * }}
 */
export function evaluateWireToDomCoherence(domTelemetry, trafficEventsOrSummary, expectedOs = null, { traceId = null } = {}) {
    if (!domTelemetry || typeof domTelemetry !== 'object') {
        throw new TypeError('evaluateWireToDomCoherence requires a domTelemetry object');
    }

    const nav = domTelemetry.navigator || domTelemetry.telemetry?.navigator || domTelemetry || {};
    const domUa = String(nav.userAgent || '').trim();
    const domPrimaryLang = String(
        nav.language || (Array.isArray(nav.languages) && nav.languages[0]) || ''
    ).trim();
    const targetOs = normalizeTargetOs(expectedOs);

    const suppliedEvents = extractEgressRequestEvents(trafficEventsOrSummary);
    const egressEvents = traceId === null
        ? suppliedEvents
        : suppliedEvents.filter((event) => captureEventTraceId(event) === traceId);
    let inspectedRequests = 0;
    let requestsWithUserAgent = 0;
    let requestsWithAcceptLanguage = 0;

    const uaMismatches = [];
    const langMismatches = [];
    const clientHintsLeaks = [];
    const proxyHeaderLeaks = [];

    const proxyLeakRegex = /^(x-forwarded-for|via|x-real-ip|forwarded)$/i;

    for (let idx = 0; idx < egressEvents.length; idx += 1) {
        const ev = egressEvents[idx];
        const reqLabel = `request #${idx + 1}`;
        const headers = normalizeEgressHeaders(ev);
        if (headers.length === 0) continue;
        inspectedRequests += 1;
        let hasUserAgent = false;
        let hasAcceptLanguage = false;

        for (const h of headers) {
            if (h.lowerName === 'user-agent') {
                if (!h.value) continue;
                hasUserAgent = true;
                if (domUa && h.value !== domUa) {
                    uaMismatches.push(
                        `Wire User-Agent on ${reqLabel} does not match DOM navigator.userAgent`
                    );
                }
                if (targetOs === 'win' && !h.value.includes('Windows NT')) {
                    uaMismatches.push(
                        `Wire User-Agent on ${reqLabel} contradicts expected Windows OS`
                    );
                } else if (targetOs === 'mac' && !h.value.includes('Macintosh')) {
                    uaMismatches.push(
                        `Wire User-Agent on ${reqLabel} contradicts expected macOS`
                    );
                } else if (targetOs === 'lin' && !h.value.includes('Linux')) {
                    uaMismatches.push(
                        `Wire User-Agent on ${reqLabel} contradicts expected Linux OS`
                    );
                }
            } else if (h.lowerName === 'accept-language') {
                if (!h.value) continue;
                hasAcceptLanguage = true;
                if (domPrimaryLang) {
                    const wireValueLower = h.value.toLowerCase();
                    const domLangLower = domPrimaryLang.toLowerCase();
                    const wirePrimaryTag = wireValueLower.split(',')[0].split(';')[0].trim();
                    if (!wireValueLower.startsWith(domLangLower) || wirePrimaryTag !== domLangLower) {
                        langMismatches.push(
                            `Wire Accept-Language on ${reqLabel} does not start with DOM primary language`
                        );
                    }
                }
            } else if (h.lowerName.startsWith('sec-ch-ua')) {
                clientHintsLeaks.push(
                    `Sec-CH-UA Client Hint header observed on Gecko egress request (${reqLabel})`
                );
            } else if (proxyLeakRegex.test(h.lowerName)) {
                proxyHeaderLeaks.push(
                    `Proxy attribution header "${h.name}" detected on egress request (${reqLabel})`
                );
            }
        }
        if (hasUserAgent) requestsWithUserAgent += 1;
        if (hasAcceptLanguage) requestsWithAcceptLanguage += 1;
    }

    const haveRequestHeaders = inspectedRequests > 0 && inspectedRequests === egressEvents.length;
    const checks = [
        evidenceCheck('wire-ua-matches-dom-ua', {
            issues: uaMismatches,
            observed: haveRequestHeaders && Boolean(domUa) && requestsWithUserAgent === inspectedRequests,
            success: `All ${inspectedRequests} pre-TLS egress requests match DOM navigator.userAgent`,
            unavailable: 'DOM or captured request User-Agent evidence is missing'
        }),
        evidenceCheck('wire-accept-language-matches-dom', {
            issues: langMismatches,
            observed: haveRequestHeaders && Boolean(domPrimaryLang) && requestsWithAcceptLanguage > 0,
            success: `All ${requestsWithAcceptLanguage} pre-TLS egress requests carrying Accept-Language start with DOM primary language`,
            unavailable: 'DOM language or captured request Accept-Language evidence is missing'
        }),
        evidenceCheck('wire-no-chromium-client-hints', {
            issues: clientHintsLeaks,
            observed: haveRequestHeaders,
            success: 'No Chromium Client Hint headers were observed in captured request headers',
            unavailable: 'Captured request headers are missing'
        }),
        evidenceCheck('wire-no-proxy-leak-headers', {
            issues: proxyHeaderLeaks,
            observed: haveRequestHeaders,
            success: 'No proxy attribution headers were observed in captured request headers',
            unavailable: 'Captured request headers are missing'
        })
    ];

    return { ...summarizeCoherenceChecks(checks), inspectedRequests };
}

/**
 * Audit browser observations and return a report without raw measurements by default.
 *
 * @param {import('playwright').Page | import('puppeteer-core').Page} page
 * @param {string | object} [expectedOs] Expected OS, or an options object with expectedOs
 * @param {object} [options]
 * @param {boolean} [options.includeTelemetry=false] Explicitly return raw observations in memory
 * @returns {Promise<{
 *   passed: boolean,
 *   status: string,
 *   score: number | null,
 *   expectedOs: string | null,
 *   checks: Array<{ name: string, passed: boolean, status?: string, details: string }>,
 *   telemetry: object | null,
 *   reason?: string,
 *   timestamp: string
 * }>}
 */
export async function auditProfileCoherence(page, expectedOs, options = {}) {
    const opts =
        expectedOs && typeof expectedOs === 'object'
            ? expectedOs
            : options && typeof options === 'object'
              ? options
              : {};
    const rawExpectedOs =
        expectedOs && typeof expectedOs === 'object'
            ? expectedOs.expectedOs || expectedOs.os || null
            : expectedOs;
    const normalizedOs = normalizeTargetOs(rawExpectedOs);
    const collectedTelemetry = await collectBrowserFingerprint(page);
    const userAgent = collectedTelemetry?.navigator?.userAgent;
    if (typeof userAgent !== 'string' || !userAgent.trim()) {
        const reason = 'Browser navigator observations are unavailable';
        return {
            ...summarizeCoherenceChecks([]),
            expectedOs: normalizedOs || null,
            telemetry: null,
            reason,
            timestamp: new Date().toISOString()
        };
    }
    const telemetry = { ...collectedTelemetry };
    if (opts.profileId && !telemetry.profileId) {
        telemetry.profileId = opts.profileId;
    }
    if (!telemetry.hardwareProfile && opts.hardwareProfile && typeof opts.hardwareProfile === 'object') {
        telemetry.hardwareProfile = { ...opts.hardwareProfile };
    }
    if (opts.gpuPerformance && typeof opts.gpuPerformance === 'object') {
        telemetry.gpuPerformance = { ...opts.gpuPerformance };
    }

    const evaluation = evaluatePlatformCoherence(telemetry, normalizedOs || rawExpectedOs, opts);
    return {
        ...evaluation,
        expectedOs: normalizedOs || null,
        checks: evaluation.checks.map(({ name, passed, status, details }) => ({
            name,
            passed,
            status: status ?? (passed ? 'passed' : 'failed'),
            details: status === 'not-tested'
                ? details
                : passed ? 'Observed evidence passed this check' : 'Observed evidence failed this check'
        })),
        telemetry: opts.includeTelemetry === true ? telemetry : null,
        timestamp: new Date().toISOString()
    };
}

export default {
    CAMOUFOX_COHERENCE_CONSTANTS,
    APPLE_SILICON_SKU_CATALOG,
    INTEL_MAC_SKU_CATALOG,
    QUALCOMM_SNAPDRAGON_SKU_CATALOG,
    OEM_DEVICE_MODEL_CATALOG,
    PC_CPU_SKU_CATALOG,
    PC_GPU_SKU_CATALOG,
    PCI_DEVICE_ID_CATALOG,
    PCI_VENDOR_ID_BY_GPU_VENDOR,
    parseAppleSiliconSkuName,
    lookupIntelMacSku,
    lookupSnapdragonSku,
    lookupOemDeviceSku,
    lookupPcCpuSku,
    lookupPcGpuSku,
    validateHardwareModelSpec,
    OS_FONT_CATALOG,
    LOCALE_FALLBACK_CHAINS,
    COUNTRY_GEO_PROFILE_CATALOG,
    OS_SPEECH_VOICES_CATALOG,
    OS_MEDIA_DEVICES_CATALOG,
    USABLE_DEVICE_PRESET_CATALOG,
    normalizePresetOs,
    listUsableDevicePresets,
    expandCompatibleLanguages,
    buildAcceptLanguageHeader,
    resolveCountryGeoProfile,
    selectCoherentSpeechVoices,
    createCoherentMediaDevices,
    resolveDeterministicDeviceProfile,
    sanitizeAdsPowerProfileToCoherentPreset,
    sanitizeZiniaoProfileToCoherentPreset,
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
    attachZiniaoSecurityGuardsToContext,
    GPU_PERFORMANCE_SPEC_CATALOG,
    lookupGpuPerformanceSpec,
    computeGpuPerformanceScalingWeights,
    scaleGpuExecutionDurationMs,
    validateGpuPerformanceScalingCoherence,
    normalizeTargetOs,
    gpuFitsOs,
    collectBrowserFingerprint,
    evaluatePlatformCoherence,
    evaluateWireToDomCoherence,
    auditProfileCoherence
};
