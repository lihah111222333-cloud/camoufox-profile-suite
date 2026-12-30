/**
 * Camoufox Launch Profile Builder — Single Source of Truth (SSOT)
 *
 * Pure, SDK-aligned builder and fail-closed validator shared by:
 *   - `fingerprint/src/camoufox/client.js`
 *   - `fingerprint/desktop/server.mjs`
 *   - `fingerprint/src/camoufox/device-presets.js`
 *   - `fingerprint/src/camoufox/profile.js`
 *
 * Reads authoritative constants directly from the installed `camoufox` SDK
 * (`launcher-constants.json`, `browser-pin.json`, `coherence.js`, `webgl.js`)
 * so presets, overrides, BFP geometry, WebGL donors, CPU identity, and
 * `canvas_noise` policy never diverge from the running Camoufox binary.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createRequire } from 'node:module';
import { usesHostDisplay } from './display-mode.js';
import * as camouCoherence from 'camoufox/dist/coherence.js';
import { firefoxGpus as sdkFirefoxGpus } from 'camoufox/dist/webgl.js';
import { installedVerStr as sdkInstalledVerStr } from 'camoufox/dist/pkgman.js';
import {
    resolveVerstr as sdkResolveVerstr,
    cpuIdentityPref as sdkCpuIdentityPref
} from 'camoufox/dist/utils.js';

const require = createRequire(import.meta.url);

function loadSdkJson(subpath) {
    const resolved = require.resolve(subpath);
    return JSON.parse(fs.readFileSync(resolved, 'utf-8'));
}

function deepFreeze(value) {
    if (!value || typeof value !== 'object') return value;
    for (const child of Object.values(value)) {
        deepFreeze(child);
    }
    return Object.freeze(value);
}

/**
 * Authoritative Camoufox launcher constants loaded directly from
 * `camoufox/dist/data-files/launcher-constants.json`.
 */
export const SDK_LAUNCHER_CONSTANTS = deepFreeze(
    loadSdkJson('camoufox/dist/data-files/launcher-constants.json')
);

const SDK_BROWSER_PIN = (() => {
    try {
        return loadSdkJson('camoufox/dist/data-files/browser-pin.json');
    } catch {
        return null;
    }
})();

export const BROWSER_CHROME_HEIGHT = Number(camouCoherence.BROWSER_CHROME_HEIGHT) || 86;
export const QUOTA_FIXED_LIMIT_PREF = 'dom.quotaManager.temporaryStorage.fixedLimit';
const QUOTA_INT32_MAX_KB = 2147483647;

/**
 * Exempt payment & KYC anti-fraud frames (Stripe Radar m.stripe.network / Persona KYC) from
 * Gecko Shavar fingerprinting URLClassifier blocking (`NS_ERROR_FINGERPRINTING_URI`) while
 * keeping stock Firefox 159 Standard ETP active across all general third-party trackers.
 */
export const ANTIFRAUD_FINGERPRINTING_SKIP_URLS =
    '*://*.stripe.network/*,*://*.stripe.com/*,*://*.withpersona.com/*';
export const ANTIFRAUD_ETP_EXEMPTION_PREFS = Object.freeze({
    'urlclassifier.features.fingerprinting.skipURLs': ANTIFRAUD_FINGERPRINTING_SKIP_URLS,
    'urlclassifier.features.fingerprinting.annotate.skipURLs': ANTIFRAUD_FINGERPRINTING_SKIP_URLS
});

/**
 * Peripheral & host screen-capture isolation prefs shared across Studio, Vault, and Farm profiles.
 */
export const CROSS_PLATFORM_PERIPHERAL_ISOLATION_PREFS = Object.freeze({
    'dom.webserial.enabled': false,
    'dom.battery.enabled': false,
    'dom.vibrator.enabled': false,
    'dom.vr.enabled': false,
    'dom.webxr.enabled': false,
    'media.getdisplaymedia.screencapturekit.enabled': false,
    'media.getdisplaymedia.screencapturekit.picker.enabled': false
});

/**
 * Enable Camoufox's spoofed `OSPreferences` (`CAMOU_CONFIG['locale:language/region']`) for
 * Gecko regional & SpiderMonkey default `Intl.*` negotiation so locales absent from Firefox's
 * packaged UI `res/multilocale.txt` (e.g. `lo-LA`, `fil-PH`, `ml-IN`, `am`, `sw`) resolve to
 * the profile's primary locale instead of falling back to `en-US`, without reading host `LANG`.
 */
export const REGIONAL_INTL_LOCALE_COHERENCE_PREFS = Object.freeze({
    'intl.regional_prefs.use_os_locales': true
});

export const INERT_GEOLOCATION_PROVIDER_URL = 'data:application/json,{}';

/**
 * Disable native OS location providers (`CoreLocation`, Windows Location, `gpsd`, `GeoClue`)
 * and always pin Firefox's network geolocation provider to a spoofed `data:application/json`
 * payload (or inert `data:application/json,{}` when coords are null) so even interactive
 * user-approved prompts while `permissions.default.geo === 0` never query Google/MLS or
 * host hardware location services.
 *
 * @param {{ latitude?: number, longitude?: number, accuracy?: number } | null | undefined} [coords]
 * @returns {Record<string, boolean | string>}
 */
export function buildSpoofedGeolocationProviderPrefs(coords = null) {
    const lat = Number(coords?.latitude);
    const lng = Number(coords?.longitude);
    const hasCoords = Number.isFinite(lat) && Number.isFinite(lng);
    const acc = Number.isFinite(Number(coords?.accuracy)) ? Number(coords.accuracy) : 35;
    return {
        'geo.enabled': true,
        'geo.provider.use_corelocation': false,
        'geo.provider.ms-windows-location': false,
        'geo.provider.use_gpsd': false,
        'geo.provider.use_geoclue': false,
        'geo.provider.network.url': hasCoords
            ? `data:application/json,${encodeURIComponent(
                  JSON.stringify({
                      status: 'OK',
                      location: { lat, lng },
                      accuracy: acc
                  })
              )}`
            : INERT_GEOLOCATION_PROVIDER_URL
    };
}

/**
 * Deterministically compute Gecko's `dom.quotaManager.temporaryStorage.fixedLimit` (in KiB)
 * from the spoofed hardware SKU's `storageGb` instead of `fs.statfsSync(os.homedir())`,
 * preventing the host partition's block capacity from leaking into `CAMOU_PREFS_*` / `user.js`
 * and keeping `navigator.storage.estimate().quota` coherent with `storageGb`.
 *
 * @param {number | null | undefined} storageGb
 * @param {number} [fallbackStorageGb=512]
 * @returns {number}
 */
export function computeSpoofedQuotaFixedLimitKb(storageGb, fallbackStorageGb = 512) {
    const raw = Number(storageGb);
    const fallback = Number(fallbackStorageGb);
    const effectiveGb =
        Number.isFinite(raw) && raw > 0
            ? raw
            : Number.isFinite(fallback) && fallback > 0
              ? fallback
              : 512;
    // Gecko GetTemporaryStorageLimit() halves total volume capacity in KiB (1 GiB = 1048576 KiB -> half = 524288 KiB)
    const halfKb = Math.floor(effectiveGb * 524288);
    return Math.max(1024, Math.min(halfKb, QUOTA_INT32_MAX_KB));
}

const APPLE_SILICON_CORES_SET = new Set(SDK_LAUNCHER_CONSTANTS.appleSiliconCores || []);
const PLAUSIBLE_CORE_COUNTS_SET = new Set(SDK_LAUNCHER_CONSTANTS.plausibleCoreCounts || []);
const INTEL_ONLY_CORE_COUNTS_SET = new Set(SDK_LAUNCHER_CONSTANTS.intelOnlyCoreCounts || []);
const INTEL_MAC_IGP_CORES_SET = new Set(SDK_LAUNCHER_CONSTANTS.intelMacIgpCores || []);
const INTEL_MAC_DGPU_CORES_SET = new Set([
    ...(SDK_LAUNCHER_CONSTANTS.intelMacIgpCores || []),
    ...(SDK_LAUNCHER_CONSTANTS.intelMacDgpuExtraCores || [])
]);

/**
 * Fallback set of verified `(vendor, renderer)` pairs from Camoufox's fpgen
 * Firefox corpus (`firefoxGpus(shortOs)`), used ONLY if the local fpgen model
 * cache has not been downloaded yet in an offline unit test environment.
 * Whenever the fpgen model IS installed, live `firefoxGpus(shortOs)` is authoritative.
 */
const FALLBACK_VERIFIED_FIREFOX_GPUS = Object.freeze({
    mac: Object.freeze([
        Object.freeze(['Apple', 'Apple M1, or similar']),
        Object.freeze(['Intel Inc.', 'Intel(R) HD Graphics 400, or similar']),
        Object.freeze(['Intel Inc.', 'Intel(R) HD Graphics, or similar']),
        Object.freeze(['ATI Technologies Inc.', 'Radeon R9 200 Series, or similar'])
    ]),
    win: Object.freeze([
        Object.freeze([
            'Google Inc. (NVIDIA)',
            'ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0), or similar'
        ]),
        Object.freeze([
            'Google Inc. (Intel)',
            'ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
        ]),
        Object.freeze([
            'Google Inc. (Intel)',
            'ANGLE (Intel, Intel(R) HD Graphics 400 Direct3D11 vs_5_0 ps_5_0), or similar'
        ]),
        Object.freeze([
            'Google Inc. (AMD)',
            'ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar'
        ]),
        Object.freeze([
            'Google Inc. (AMD)',
            'ANGLE (AMD, Radeon HD 3200 Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
        ])
    ]),
    lin: Object.freeze([
        Object.freeze(['NVIDIA Corporation', 'NVIDIA GeForce GTX 980, or similar']),
        Object.freeze(['Intel', 'Intel(R) HD Graphics 400, or similar']),
        Object.freeze(['Intel', 'Intel(R) HD Graphics, or similar']),
        Object.freeze(['AMD', 'Radeon R9 200 Series, or similar']),
        Object.freeze(['AMD', 'Radeon HD 3200 Graphics, or similar'])
    ])
});

const firefoxGpuCache = new Map();
let cachedDefaultMajorVersion = null;

function toNumeric(value) {
    if (value === null || value === undefined || value === '' || typeof value === 'boolean') {
        return NaN;
    }
    if (typeof value === 'object' && 'value' in value) {
        return Number(value.value);
    }
    return Number(value);
}

function parseMajorVersion(raw) {
    const match = String(raw || '').trim().match(/^v?(\d+)/i);
    if (!match) return null;
    const major = Number.parseInt(match[1], 10);
    return Number.isInteger(major) && major >= 100 ? major : null;
}

/**
 * Dynamically resolve the installed Camoufox / Firefox major version (e.g. `159`).
 * Reads from `executablePath`'s `application.ini` when given, then from the active
 * Camoufox install (`installedVerStr()`), then from `camoufox/dist/data-files/browser-pin.json`.
 * Never falls back to hardcoded legacy versions (`135` / `146`).
 *
 * @param {string | null} [executablePath]
 * @returns {number}
 */
export function getInstalledCamoufoxMajorVersion(executablePath = null) {
    if (executablePath && typeof executablePath === 'string' && executablePath.trim()) {
        const trimmed = executablePath.trim();
        try {
            const major = parseMajorVersion(sdkResolveVerstr(trimmed));
            if (major !== null) return major;
        } catch {
            // Fall through to directory version.json / active install
        }
        try {
            const major = parseMajorVersion(sdkInstalledVerStr(path.dirname(trimmed)));
            if (major !== null) return major;
        } catch {
            // Fall through to active install / browser-pin.json
        }
    }

    if (cachedDefaultMajorVersion !== null) {
        return cachedDefaultMajorVersion;
    }

    try {
        const major = parseMajorVersion(sdkInstalledVerStr());
        if (major !== null) {
            cachedDefaultMajorVersion = major;
            return major;
        }
    } catch {
        // Binary may not be downloaded in headless CI; read SDK browser-pin.json
    }

    const pinMajor =
        parseMajorVersion(SDK_BROWSER_PIN?.version) ??
        parseMajorVersion(SDK_BROWSER_PIN?.tag);
    if (pinMajor !== null) {
        cachedDefaultMajorVersion = pinMajor;
        return pinMajor;
    }

    throw new Error(
        'Unable to determine installed Camoufox major version from binary or camoufox browser-pin.json'
    );
}

/**
 * Normalize OS input to Camoufox short OS key: `'mac' | 'win' | 'lin'`.
 *
 * @param {string | null | undefined} osInput
 * @returns {'mac' | 'win' | 'lin'}
 */
export function normalizeShortOs(osInput) {
    if (osInput === undefined || osInput === null || String(osInput).trim() === '') {
        if (process.platform === 'darwin') return 'mac';
        if (process.platform === 'win32') return 'win';
        return 'lin';
    }
    const cleaned = String(osInput).trim().toLowerCase();
    if (
        cleaned === 'mac' ||
        cleaned === 'macos' ||
        cleaned === 'darwin' ||
        cleaned === 'osx' ||
        cleaned === 'macintel' ||
        cleaned.includes('mac os') ||
        cleaned.includes('macintosh')
    ) {
        return 'mac';
    }
    if (
        cleaned === 'win' ||
        cleaned === 'win32' ||
        cleaned === 'win64' ||
        cleaned === 'windows' ||
        cleaned.startsWith('windows')
    ) {
        return 'win';
    }
    if (
        cleaned === 'lin' ||
        cleaned === 'linux' ||
        cleaned === 'ubuntu' ||
        cleaned.startsWith('linux') ||
        cleaned.startsWith('x11')
    ) {
        return 'lin';
    }
    throw new Error(
        `Unsupported target OS "${osInput}". Expected one of: macos/mac/darwin, windows/win/win32, linux/lin.`
    );
}

/**
 * Normalize OS input to Camoufox launcher OS name: `'macos' | 'windows' | 'linux'`.
 *
 * @param {string | null | undefined} osInput
 * @returns {'macos' | 'windows' | 'linux'}
 */
export function normalizeCamoufoxOs(osInput) {
    const shortOs = normalizeShortOs(osInput);
    if (shortOs === 'mac') return 'macos';
    if (shortOs === 'win') return 'windows';
    return 'linux';
}

function getRecordedFirefoxGpus(shortOs) {
    if (firefoxGpuCache.has(shortOs)) {
        return firefoxGpuCache.get(shortOs);
    }
    try {
        const gpus = sdkFirefoxGpus(shortOs);
        if (Array.isArray(gpus) && gpus.length > 0) {
            const entry = { gpus, liveModel: true };
            firefoxGpuCache.set(shortOs, entry);
            return entry;
        }
    } catch {
        // Offline / fpgen model not yet downloaded
    }
    return {
        gpus: FALLBACK_VERIFIED_FIREFOX_GPUS[shortOs] || [],
        liveModel: false
    };
}

function isSoftwareGpuText(text) {
    return /\b(llvmpipe|softpipe|swiftshader|basic\s+render|generic\s+renderer)\b/i.test(
        String(text || '')
    );
}

function isAppleSiliconText(vendor, renderer, gpuModel, cpuModel) {
    const combined = `${vendor || ''} ${renderer || ''} ${gpuModel || ''}`;
    return (
        /^apple$/i.test(String(vendor || '').trim()) ||
        /\bapple\s+m\d/i.test(combined) ||
        /\bapple\s+gpu\b/i.test(combined) ||
        /\bapple\s+m\d/i.test(String(cpuModel || ''))
    );
}

function isQualcommArmText(vendor, renderer, gpuModel, cpuModel) {
    const combined = `${vendor || ''} ${renderer || ''} ${gpuModel || ''} ${cpuModel || ''}`;
    return /\b(qualcomm|adreno|snapdragon)\b/i.test(combined);
}

function buildDonorCandidates(shortOs, rawVendor, rawRenderer, gpuModel) {
    const v = String(rawVendor || '');
    const r = String(rawRenderer || '');
    const g = String(gpuModel || '');
    const combined = `${v} ${r} ${g}`;

    if (shortOs === 'mac') {
        if (/^apple$/i.test(v.trim()) || /\bapple\s+(?:m\d|gpu)\b/i.test(combined)) {
            return [['Apple', 'Apple M1, or similar']];
        }
        if (/\b(?:ati|amd|radeon)\b/i.test(combined)) {
            return [['ATI Technologies Inc.', 'Radeon R9 200 Series, or similar']];
        }
        return [
            ['Intel Inc.', 'Intel(R) HD Graphics 400, or similar'],
            ['Intel Inc.', 'Intel(R) HD Graphics, or similar']
        ];
    }

    if (shortOs === 'win') {
        if (/\b(?:nvidia|geforce|rtx|gtx|quadro)\b/i.test(combined)) {
            return [
                [
                    'Google Inc. (NVIDIA)',
                    'ANGLE (NVIDIA, NVIDIA GeForce GTX 980 Direct3D11 vs_5_0 ps_5_0), or similar'
                ]
            ];
        }
        if (/\barc\b.*\b[ab]\d{3}\b/i.test(combined)) {
            return [
                [
                    'Google Inc. (Intel)',
                    'ANGLE (Intel, Intel(R) Arc(TM) A750 Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
                ],
                [
                    'Google Inc. (Intel)',
                    'ANGLE (Intel, Intel(R) HD Graphics 400 Direct3D11 vs_5_0 ps_5_0), or similar'
                ],
                [
                    'Google Inc. (Intel)',
                    'ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
                ]
            ];
        }
        if (/\b(?:iris|arc)\b/i.test(combined)) {
            return [
                [
                    'Google Inc. (Intel)',
                    'ANGLE (Intel, Intel(R) HD Graphics 400 Direct3D11 vs_5_0 ps_5_0), or similar'
                ],
                [
                    'Google Inc. (Intel)',
                    'ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
                ]
            ];
        }
        if (/\b(?:amd|radeon)\b/i.test(combined)) {
            const isAmdApu =
                /\b(?:780m|680m|890m|880m|760m|740m|660m|vega)\b/i.test(combined) ||
                /radeon(?:\(tm\))?\s+graphics\b/i.test(combined);
            if (isAmdApu) {
                return [
                    [
                        'Google Inc. (AMD)',
                        'ANGLE (AMD, Radeon HD 3200 Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
                    ],
                    [
                        'Google Inc. (AMD)',
                        'ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar'
                    ]
                ];
            }
            return [
                [
                    'Google Inc. (AMD)',
                    'ANGLE (AMD, Radeon R9 200 Series Direct3D11 vs_5_0 ps_5_0), or similar'
                ]
            ];
        }
        return [
            [
                'Google Inc. (Intel)',
                'ANGLE (Intel, Intel(R) HD Graphics Direct3D11 vs_5_0 ps_5_0), or similar'
            ],
            [
                'Google Inc. (Intel)',
                'ANGLE (Intel, Intel(R) HD Graphics 400 Direct3D11 vs_5_0 ps_5_0), or similar'
            ]
        ];
    }

    // Linux
    if (/\b(?:nvidia|geforce|rtx|gtx|quadro)\b/i.test(combined)) {
        return [['NVIDIA Corporation', 'NVIDIA GeForce GTX 980, or similar']];
    }
    if (/\b(?:amd|radeon)\b/i.test(combined)) {
        const isAmdApu =
            /\b(?:780m|680m|890m|880m|760m|740m|660m|vega)\b/i.test(combined) ||
            /radeon(?:\(tm\))?\s+graphics\b/i.test(combined);
        if (isAmdApu) {
            return [
                ['AMD', 'Radeon HD 3200 Graphics, or similar'],
                ['AMD', 'Radeon R9 200 Series, or similar']
            ];
        }
        return [['AMD', 'Radeon R9 200 Series, or similar']];
    }
    return [
        ['Intel', 'Intel(R) HD Graphics 400, or similar'],
        ['Intel', 'Intel(R) HD Graphics, or similar']
    ];
}

/**
 * Map a supported preset (or GPU descriptor) to an exact `[vendor, renderer]`
 * donor tuple verified against `camoufox/dist/webgl.js` `firefoxGpus(shortOs)`
 * (preserving `, or similar` intact), together with its coherent CPU identity.
 *
 * Fails closed (throws Error) for unsupported hardware such as Windows ARM64 /
 * Qualcomm Adreno (0 recorded pairs in `firefoxGpus('win')`) or cross-OS GPUs.
 *
 * @param {object} preset
 * @param {string} [targetOs]
 * @returns {{
 *   vendor: string,
 *   renderer: string,
 *   webgl_config: [string, string],
 *   tuple: [string, string],
 *   cpuArch: 'x86' | 'arm',
 *   cpuManufacturer: string,
 *   cpu: { arch: 'x86' | 'arm', manufacturer: string },
 *   cpuIdentityPref: number,
 *   verifiedAgainstFpgen: boolean
 * }}
 */
export function resolveCanonicalWebglDonor(preset, targetOs) {
    const shortOs = normalizeShortOs(targetOs ?? preset?.os);
    if (preset?.supportedByCamoufox === false) {
        throw new Error(
            `Preset "${preset.presetId || preset.deviceModel || 'unknown'}" is marked unsupported by Camoufox (supportedByCamoufox: false).`
        );
    }

    const rawVendor = String(
        preset?.webgl?.unmaskedVendor ?? preset?.unmaskedVendor ?? preset?.vendor ?? ''
    ).trim();
    const rawRenderer = String(
        preset?.webgl?.unmaskedRenderer ?? preset?.unmaskedRenderer ?? preset?.renderer ?? ''
    ).trim();
    const gpuModel = String(preset?.gpuModel ?? '').trim();
    const cpuModel = String(preset?.cpuModel ?? '').trim();
    const declaredArch = String(preset?.architecture ?? '').trim().toLowerCase();
    const combinedGpu = `${rawVendor} ${rawRenderer} ${gpuModel}`;

    // Fail-closed guards for unsupported / cross-OS hardware
    if (shortOs === 'win') {
        if (declaredArch === 'arm' || isQualcommArmText(rawVendor, rawRenderer, gpuModel, cpuModel)) {
            throw new Error(
                `Unsupported Windows ARM64 / Qualcomm GPU "${rawRenderer || gpuModel || cpuModel}": Camoufox firefoxGpus('win') has 0 recorded Qualcomm/Adreno WebGL entries.`
            );
        }
        if (/\bapple\s+m\d/i.test(combinedGpu) || /^apple$/i.test(rawVendor)) {
            throw new Error(`Unsupported Apple GPU "${rawRenderer || gpuModel}" on Windows.`);
        }
    } else if (shortOs === 'mac') {
        if (
            /\b(?:nvidia|geforce|rtx|gtx|quadro|qualcomm|adreno)\b/i.test(combinedGpu) ||
            isSoftwareGpuText(combinedGpu)
        ) {
            throw new Error(
                `Unsupported GPU "${rawRenderer || gpuModel}" on macOS (only Apple Silicon, Intel iGPU, or ATI/AMD Radeon are valid on macOS).`
            );
        }
        if (/\b(?:direct3d|d3d11|angle\s*\()/i.test(rawRenderer)) {
            throw new Error(`Windows ANGLE renderer "${rawRenderer}" cannot be used on macOS.`);
        }
    } else if (shortOs === 'lin') {
        if (/\bapple\s+m\d/i.test(combinedGpu) || /^apple$/i.test(rawVendor)) {
            throw new Error(`Apple Silicon GPU "${rawRenderer || gpuModel}" is unsupported on Linux x86_64.`);
        }
        if (isQualcommArmText(rawVendor, rawRenderer, gpuModel, cpuModel)) {
            throw new Error(
                `Qualcomm Adreno GPU "${rawRenderer || gpuModel}" has no hardware WebGL entry in firefoxGpus('lin').`
            );
        }
        if (/\b(?:direct3d|d3d11|angle\s*\()/i.test(rawRenderer)) {
            throw new Error(`Windows ANGLE renderer "${rawRenderer}" cannot be used on Linux.`);
        }
    }

    const { gpus, liveModel } = getRecordedFirefoxGpus(shortOs);
    const hasExactPair = (v, r) =>
        gpus.some(([gv, gr]) => gv === v && gr === r) && camouCoherence.gpuFitsOs(r, shortOs);

    let chosen = null;
    if (rawVendor && rawRenderer && hasExactPair(rawVendor, rawRenderer)) {
        chosen = [rawVendor, rawRenderer];
    } else {
        const candidates = buildDonorCandidates(shortOs, rawVendor, rawRenderer, gpuModel);
        for (const [candV, candR] of candidates) {
            if (hasExactPair(candV, candR)) {
                chosen = [candV, candR];
                break;
            }
        }
    }

    if (!chosen) {
        throw new Error(
            `No verified Camoufox firefoxGpus('${shortOs}') donor matches vendor="${rawVendor}" renderer="${rawRenderer}" gpuModel="${gpuModel}".`
        );
    }

    const [vendor, renderer] = chosen;
    const [gpuArch, gpuMakers] = camouCoherence.gpuCpu(renderer, shortOs);
    const cpuArch = gpuArch === 'arm' ? 'arm' : 'x86';

    let cpuManufacturer;
    if (gpuMakers.length === 1) {
        cpuManufacturer = gpuMakers[0];
    } else if (cpuArch === 'arm' && shortOs === 'mac') {
        cpuManufacturer = 'apple';
    } else if (/\b(?:amd|ryzen|epyc|threadripper)\b/i.test(cpuModel)) {
        cpuManufacturer = 'amd';
    } else {
        cpuManufacturer = 'intel';
    }

    if (!camouCoherence.gpuFitsCpu(renderer, shortOs, cpuArch, cpuManufacturer)) {
        throw new Error(
            `Resolved WebGL donor "${renderer}" on ${shortOs} contradicts CPU ${cpuManufacturer} ${cpuArch}.`
        );
    }

    const cpuConfig = {
        'cpu:arch': cpuArch,
        'cpu:manufacturer': cpuManufacturer
    };
    const cpuIdentity = sdkCpuIdentityPref(cpuConfig);

    return {
        vendor,
        renderer,
        webgl_config: [vendor, renderer],
        tuple: [vendor, renderer],
        cpuArch,
        cpuManufacturer,
        cpu: { arch: cpuArch, manufacturer: cpuManufacturer },
        cpuIdentityPref: cpuIdentity,
        verifiedAgainstFpgen: liveModel
    };
}

function nearestFromSet(target, allowedValues) {
    const sorted = [...allowedValues].sort((a, b) => a - b);
    if (sorted.length === 0) return target;
    let best = sorted[0];
    for (const candidate of sorted.slice(1)) {
        const diffC = Math.abs(candidate - target);
        const diffB = Math.abs(best - target);
        if (diffC < diffB || (diffC === diffB && candidate < best)) {
            best = candidate;
        }
    }
    return best;
}

function collapseTouchPoints(rawTouchPoints, shortOs) {
    if (shortOs === 'mac') return 0;
    const n = Number(rawTouchPoints ?? 0);
    if (!Number.isFinite(n) || n <= 0) return 0;
    const baselineMulti = Number(SDK_LAUNCHER_CONSTANTS.baselineMultiTouchPoints) || 5;
    return n > 1 ? baselineMulti : 1;
}

/**
 * Recompute effective CPU/GPU/core/touch hardware specification from a base
 * preset and optional overrides (`overrides.gpu`, `overrides.gpuPreset`,
 * `overrides.cores`, `overrides.screen`).
 *
 * Guarantees `cpuArch`, `cpuManufacturer`, `cpuIdentityPref`, and `webglDonor`
 * stay in lockstep with `overrides.gpu`, validates/constrains `cores` against
 * Camoufox's `appleSiliconCores` / `intelOnlyCoreCounts` / `plausibleCoreCounts`,
 * and fails closed on impossible hardware combinations (e.g., AMD CPU + Intel-only
 * core counts, Intel Mac + Apple Silicon GPU, cross-OS GPU override, Windows ARM).
 *
 * @param {object} preset
 * @param {object} [overrides]
 * @param {string} [targetOs]
 * @returns {object}
 */
export function resolveEffectiveHardwareSpec(preset, overrides = {}, targetOs) {
    const shortOs = normalizeShortOs(targetOs ?? preset?.os);
    const camoufoxOs = normalizeCamoufoxOs(shortOs);
    const strict = Boolean(overrides?.strict);

    if (preset?.supportedByCamoufox === false) {
        throw new Error(
            `Preset "${preset.presetId || preset.deviceModel || 'unknown'}" is unsupported by Camoufox.`
        );
    }

    // Resolve GPU override source (gpuPreset object, presetId in presetCatalog, tuple, or descriptor)
    let gpuPreset = null;
    let rawGpuOverrideObj = null;
    if (overrides?.gpuPreset && typeof overrides.gpuPreset === 'object') {
        gpuPreset = overrides.gpuPreset;
    } else if (overrides?.gpu !== undefined && overrides?.gpu !== null && overrides?.gpu !== '') {
        if (Array.isArray(overrides.gpu) && overrides.gpu.length >= 2) {
            rawGpuOverrideObj = {
                os: camoufoxOs,
                webgl: {
                    unmaskedVendor: String(overrides.gpu[0]),
                    unmaskedRenderer: String(overrides.gpu[1])
                },
                gpuModel: String(overrides.gpu[1])
            };
        } else if (typeof overrides.gpu === 'object') {
            if (overrides.gpu.presetId || overrides.gpu.webgl || overrides.gpu.gpuModel) {
                gpuPreset = overrides.gpu;
            } else if (overrides.gpu.vendor || overrides.gpu.renderer) {
                rawGpuOverrideObj = {
                    os: camoufoxOs,
                    webgl: {
                        unmaskedVendor: String(overrides.gpu.vendor || ''),
                        unmaskedRenderer: String(overrides.gpu.renderer || '')
                    },
                    gpuModel: String(overrides.gpu.renderer || '')
                };
            }
        } else if (typeof overrides.gpu === 'string') {
            const needle = overrides.gpu.trim();
            if (Array.isArray(overrides.presetCatalog)) {
                const matched = overrides.presetCatalog.find((p) => p?.presetId === needle);
                if (matched) {
                    gpuPreset = matched;
                }
            }
            if (!gpuPreset) {
                rawGpuOverrideObj = {
                    os: camoufoxOs,
                    webgl: {
                        unmaskedVendor: '',
                        unmaskedRenderer: needle
                    },
                    gpuModel: needle
                };
            }
        }
    }

    if (gpuPreset) {
        if (gpuPreset.supportedByCamoufox === false) {
            throw new Error(
                `GPU override preset "${gpuPreset.presetId || gpuPreset.gpuModel}" is unsupported by Camoufox.`
            );
        }
        if (gpuPreset.os && normalizeShortOs(gpuPreset.os) !== shortOs) {
            throw new Error(
                `GPU override "${gpuPreset.presetId || gpuPreset.gpuModel}" (${gpuPreset.os}) conflicts with target OS (${camoufoxOs}).`
            );
        }
    }

    const effectiveGpuSource = gpuPreset || rawGpuOverrideObj || preset || {};

    // Reject impossible Intel Mac <-> Apple Silicon GPU swaps when a base macOS preset is given
    if (shortOs === 'mac' && preset && (gpuPreset || rawGpuOverrideObj)) {
        const baseIsApple =
            preset.architecture === 'arm' ||
            isAppleSiliconText(
                preset.webgl?.unmaskedVendor,
                preset.webgl?.unmaskedRenderer,
                preset.gpuModel,
                preset.cpuModel
            );
        const overrideIsApple =
            effectiveGpuSource.architecture === 'arm' ||
            isAppleSiliconText(
                effectiveGpuSource.webgl?.unmaskedVendor,
                effectiveGpuSource.webgl?.unmaskedRenderer,
                effectiveGpuSource.gpuModel,
                effectiveGpuSource.cpuModel
            );
        if (!baseIsApple && overrideIsApple) {
            throw new Error(
                `Incompatible macOS hardware override: Intel Mac preset "${preset.presetId || preset.deviceModel}" cannot be paired with Apple Silicon GPU "${effectiveGpuSource.gpuModel || effectiveGpuSource.webgl?.unmaskedRenderer}".`
            );
        }
        if (baseIsApple && !overrideIsApple) {
            throw new Error(
                `Incompatible macOS hardware override: Apple Silicon preset "${preset.presetId || preset.deviceModel}" cannot be paired with Intel/AMD x86 Mac GPU "${effectiveGpuSource.gpuModel || effectiveGpuSource.webgl?.unmaskedRenderer}".`
            );
        }
    }

    // Build donor lookup descriptor: if gpuPreset specifies an integrated GPU (or different arch),
    // its cpuModel takes precedence so CPU maker stays consistent with the GPU.
    const donorProbe = {
        os: camoufoxOs,
        supportedByCamoufox: effectiveGpuSource.supportedByCamoufox ?? preset?.supportedByCamoufox,
        architecture: effectiveGpuSource.architecture ?? preset?.architecture,
        cpuModel: gpuPreset?.cpuModel ?? preset?.cpuModel ?? '',
        gpuModel: effectiveGpuSource.gpuModel ?? preset?.gpuModel ?? '',
        webgl: effectiveGpuSource.webgl ?? preset?.webgl ?? {}
    };

    // For discrete Win/Lin GPU overrides, preserve the base preset's CPU vendor unless the GPU itself forces a vendor.
    if (shortOs !== 'mac' && gpuPreset && preset?.cpuModel) {
        const tentativeDonor = resolveCanonicalWebglDonor(donorProbe, shortOs);
        const [, forcedMakers] = camouCoherence.gpuCpu(tentativeDonor.renderer, shortOs);
        if (forcedMakers.length === 0) {
            donorProbe.cpuModel = preset.cpuModel;
        }
    }

    const webglDonor = resolveCanonicalWebglDonor(donorProbe, shortOs);

    // Determine effective CPU model aligned with resolved cpuManufacturer
    let effectiveCpuModel = preset?.cpuModel || gpuPreset?.cpuModel || null;
    if (gpuPreset) {
        const [, forcedMakers] = camouCoherence.gpuCpu(webglDonor.renderer, shortOs);
        if (forcedMakers.length === 1) {
            effectiveCpuModel = gpuPreset.cpuModel || effectiveCpuModel;
        }
    }

    // Validate & constrain cores against SDK coherence rules
    const explicitCores =
        overrides?.cores !== undefined && overrides?.cores !== null
            ? Number(overrides.cores)
            : overrides?.hardwareConcurrency !== undefined && overrides?.hardwareConcurrency !== null
              ? Number(overrides.hardwareConcurrency)
              : null;
    const rawCores = explicitCores ?? Number(preset?.hardwareConcurrency ?? gpuPreset?.hardwareConcurrency ?? 8);
    if (!Number.isFinite(rawCores) || rawCores < 1) {
        throw new Error(`Invalid hardwareConcurrency / cores value: ${rawCores}`);
    }
    const roundedCores = Math.round(rawCores);

    let effectiveCores = roundedCores;
    if (shortOs === 'mac' && webglDonor.cpuArch === 'arm') {
        if (!APPLE_SILICON_CORES_SET.has(roundedCores)) {
            if (strict) {
                throw new Error(
                    `Invalid Apple Silicon core count ${roundedCores}; Camoufox allows [${SDK_LAUNCHER_CONSTANTS.appleSiliconCores.join(', ')}].`
                );
            }
            effectiveCores = nearestFromSet(roundedCores, APPLE_SILICON_CORES_SET);
        }
    } else if (shortOs === 'mac' && webglDonor.cpuArch === 'x86') {
        const allowedIntelMacCores = webglDonor.renderer.includes('Intel')
            ? INTEL_MAC_IGP_CORES_SET
            : INTEL_MAC_DGPU_CORES_SET;
        if (!allowedIntelMacCores.has(roundedCores)) {
            if (strict) {
                throw new Error(
                    `Invalid Intel Mac core count ${roundedCores} for GPU "${webglDonor.renderer}"; allowed: [${[...allowedIntelMacCores].sort((a, b) => a - b).join(', ')}].`
                );
            }
            effectiveCores = nearestFromSet(roundedCores, allowedIntelMacCores);
        }
    } else {
        // Windows / Linux x86
        if (
            webglDonor.cpuArch === 'x86' &&
            webglDonor.cpuManufacturer === 'amd' &&
            INTEL_ONLY_CORE_COUNTS_SET.has(roundedCores)
        ) {
            throw new Error(
                `Incompatible AMD x86 CPU core count ${roundedCores}: Camoufox classifies [${SDK_LAUNCHER_CONSTANTS.intelOnlyCoreCounts.join(', ')}] as Intel-only hybrid core counts.`
            );
        }
        if (!PLAUSIBLE_CORE_COUNTS_SET.has(roundedCores)) {
            if (strict) {
                throw new Error(
                    `Implausible core count ${roundedCores}; Camoufox allows [${SDK_LAUNCHER_CONSTANTS.plausibleCoreCounts.join(', ')}].`
                );
            }
            const candidatePool =
                webglDonor.cpuManufacturer === 'amd'
                    ? [...PLAUSIBLE_CORE_COUNTS_SET].filter((c) => !INTEL_ONLY_CORE_COUNTS_SET.has(c))
                    : [...PLAUSIBLE_CORE_COUNTS_SET];
            effectiveCores = nearestFromSet(roundedCores, candidatePool);
        }
    }

    // Check Intel Mac vs Apple Silicon notched panels if screen is known
    const effectiveScreen = overrides?.screen || preset?.screen || null;
    if (
        shortOs === 'mac' &&
        effectiveScreen &&
        Number.isFinite(Number(effectiveScreen.width)) &&
        Number.isFinite(Number(effectiveScreen.height))
    ) {
        if (
            !camouCoherence.gpuFitsMachine(
                webglDonor.renderer,
                shortOs,
                effectiveCores,
                Number(effectiveScreen.width),
                Number(effectiveScreen.height)
            )
        ) {
            throw new Error(
                `Incompatible macOS hardware combination: GPU "${webglDonor.renderer}" cannot drive ${effectiveScreen.width}x${effectiveScreen.height} with ${effectiveCores} cores.`
            );
        }
    }

    const effectiveTouchPoints = collapseTouchPoints(
        overrides?.maxTouchPoints ?? preset?.maxTouchPoints ?? 0,
        shortOs
    );
    const rawRamGb = Number(
        overrides?.memory_gb ?? overrides?.ramGb ?? effectiveGpuSource?.ramGb ?? preset?.ramGb
    );
    const effectiveRamGb = Number.isFinite(rawRamGb) && rawRamGb > 0 ? rawRamGb : null;
    const rawStorageGb = Number(
        overrides?.storage_gb ??
            overrides?.storageGb ??
            effectiveGpuSource?.storageGb ??
            preset?.storageGb
    );
    const effectiveStorageGb =
        Number.isFinite(rawStorageGb) && rawStorageGb > 0 ? rawStorageGb : 512;
    const quotaFixedLimitKb = computeSpoofedQuotaFixedLimitKb(effectiveStorageGb);

    return {
        os: camoufoxOs,
        shortOs,
        presetId: preset?.presetId ?? null,
        gpuPresetId: gpuPreset?.presetId ?? preset?.presetId ?? null,
        deviceModel: preset?.deviceModel ?? effectiveGpuSource?.deviceModel ?? null,
        osVersion: preset?.osVersion ?? effectiveGpuSource?.osVersion ?? null,
        cpuModel: effectiveCpuModel,
        gpuModel: effectiveGpuSource.gpuModel ?? preset?.gpuModel ?? webglDonor.renderer,
        ramGb: effectiveRamGb,
        vramGb: effectiveGpuSource?.vramGb ?? preset?.vramGb ?? null,
        storageGb: effectiveStorageGb,
        quotaFixedLimitKb,
        cpuArch: webglDonor.cpuArch,
        cpuManufacturer: webglDonor.cpuManufacturer,
        cpu: {
            arch: webglDonor.cpuArch,
            manufacturer: webglDonor.cpuManufacturer
        },
        cpuIdentityPref: webglDonor.cpuIdentityPref,
        cores: effectiveCores,
        hardwareConcurrency: effectiveCores,
        webglDonor,
        webgl_config: webglDonor.webgl_config,
        maxTouchPoints: effectiveTouchPoints,
        architecture: webglDonor.cpuArch,
        webgpuAdapterInfo:
            effectiveGpuSource.webgl?.GPUAdapterInfo ??
            preset?.webgl?.GPUAdapterInfo ??
            null
    };
}

function parseAppleSiliconChipSpec(text) {
    const m = String(text || '').match(/\bApple\s+M(\d+)(?:\s+(Pro|Max|Ultra))?\b/i);
    if (!m) return { gen: null, tier: null };
    return {
        gen: Number.parseInt(m[1], 10),
        tier: String(m[2] || 'base').toLowerCase()
    };
}

function classifyGpuVendorFamily(text) {
    const s = String(text || '');
    if (/\bapple\b/i.test(s)) return 'apple';
    if (/\b(?:nvidia|geforce|rtx|gtx|quadro)\b/i.test(s)) return 'nvidia';
    if (/\b(?:amd|ati|radeon)\b/i.test(s)) return 'amd';
    if (/\b(?:intel|iris|uhd|arc)\b/i.test(s)) return 'intel';
    if (/\b(?:qualcomm|adreno)\b/i.test(s)) return 'qualcomm';
    return null;
}

/**
 * Policy Option A for `canvas_noise` (including Cross-OS + Cross-Device + Headless `tp5` Linux):
 * - Explicit override (`true`/`'noise'` or `false`/`'real'`) ALWAYS wins.
 * - Pure headless, virtual displays and cloud mode default to `true`.
 * - Cross-OS or heterogeneous GPU defaults to `true`.
 * - Linux server/software rendering (`hostPlatform === 'linux'` without a verified matching hardware `hostGpu`)
 *   defaults to `true` even for `targetOs === 'linux'` so server/llvmpipe hashes never leak or collide.
 * - Same-OS + headed + compatible real host GPU defaults to `false`.
 *
 * @param {{
 *   targetOs?: string,
 *   hostPlatform?: string,
 *   hostCpuModel?: string,
 *   hostGpu?: string | [string, string] | { vendor?: string, renderer?: string } | null,
 *   webglDonor?: string | [string, string] | { vendor?: string, renderer?: string } | null,
 *   headless?: import('./display-mode.js').HeadlessMode,
 *   cloudMode?: boolean,
 *   explicitCanvasMode?: boolean | 'noise' | 'real' | 'on' | 'off' | null
 * }} [params]
 * @returns {boolean}
 */
export const DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS = Object.freeze({
    'privacy.fingerprintingProtection': true,
    'privacy.fingerprintingProtection.overrides': '-AllTargets,+CanvasRandomization'
});

const BFP_OVERRIDES_PREF = 'privacy.baselineFingerprintingProtection.overrides';
const CAMOUFOX_BFP_CANVAS_PLACEHOLDER_TARGETS = new Set([
    '+CanvasImageExtractionPrompt',
    '+CanvasExtractionBeforeUserInputIsBlocked',
    '+CanvasExtractionFromThirdPartiesIsBlocked'
]);

function isDeterministicCanvasNoiseEnabled(value) {
    if (value === true) return true;
    if (typeof value === 'string') {
        const mode = value.trim().toLowerCase();
        return mode === 'noise' || mode === 'true' || mode === 'on' || mode === '1';
    }
    return false;
}

/**
 * Attach Gecko's native per-session/per-site deterministic CanvasRandomization FPP prefs
 * whenever `canvas_noise` is enabled, superseding Camoufox's per-read BFP placeholder
 * (`CanvasImageExtractionPrompt`) while preserving cross-OS/GPU pixel masking and
 * stripping the superseded BFP canvas placeholder tokens so they never conflict on
 * future Gecko upgrades.
 */
export function applyDeterministicCanvasNoisePrefs(prefs, canvasNoiseEnabled) {
    const next = {};
    if (prefs && typeof prefs === 'object' && !Array.isArray(prefs)) {
        for (const [k, v] of Object.entries(prefs)) {
            if (k !== '__proto__') {
                next[k] = v;
            }
        }
    }
    if (!isDeterministicCanvasNoiseEnabled(canvasNoiseEnabled)) {
        return next;
    }
    if (!Object.hasOwn(next, 'privacy.fingerprintingProtection')) {
        next['privacy.fingerprintingProtection'] =
            DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection'];
    }
    if (!Object.hasOwn(next, 'privacy.fingerprintingProtection.overrides')) {
        next['privacy.fingerprintingProtection.overrides'] =
            DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS['privacy.fingerprintingProtection.overrides'];
    }
    // Strip superseded Camoufox BFP per-read placeholder tokens once FPP CanvasRandomization is active,
    // preserving any unrelated custom BFP override tokens a caller may have supplied.
    if (
        next['privacy.fingerprintingProtection'] !== false &&
        typeof next[BFP_OVERRIDES_PREF] === 'string'
    ) {
        const remainingBfpTokens = next[BFP_OVERRIDES_PREF]
            .split(',')
            .map((t) => t.trim())
            .filter((t) => t && !CAMOUFOX_BFP_CANVAS_PLACEHOLDER_TARGETS.has(t));
        if (remainingBfpTokens.length > 0) {
            next[BFP_OVERRIDES_PREF] = remainingBfpTokens.join(',');
        } else {
            delete next[BFP_OVERRIDES_PREF];
        }
    }
    return next;
}

export function resolveDefaultCanvasNoise({
    targetOs,
    hostPlatform = process.platform,
    hostCpuModel,
    hostGpu = null,
    webglDonor = null,
    headless = false,
    cloudMode = false,
    explicitCanvasMode = undefined
} = {}) {
    if (explicitCanvasMode === true) return true;
    if (explicitCanvasMode === false) return false;
    if (typeof explicitCanvasMode === 'string') {
        const mode = explicitCanvasMode.trim().toLowerCase();
        if (mode === 'noise' || mode === 'true' || mode === 'on' || mode === '1') return true;
        if (mode === 'real' || mode === 'false' || mode === 'off' || mode === '0') return false;
    }

    if (!usesHostDisplay(headless, cloudMode)) {
        return true;
    }

    const targetShort = normalizeShortOs(targetOs);
    const hostShort = normalizeShortOs(hostPlatform);

    // Cross-OS always requires canvas placeholder to hide host OS rendering stack
    if (targetShort !== hostShort) {
        return true;
    }

    const donorText = Array.isArray(webglDonor)
        ? `${webglDonor[0] || ''} ${webglDonor[1] || ''}`
        : webglDonor && typeof webglDonor === 'object'
          ? `${webglDonor.vendor || ''} ${webglDonor.renderer || ''}`
          : String(webglDonor || '');

    if (isSoftwareGpuText(donorText)) {
        return true;
    }

    const hostGpuText = Array.isArray(hostGpu)
        ? `${hostGpu[0] || ''} ${hostGpu[1] || ''}`
        : hostGpu && typeof hostGpu === 'object'
          ? `${hostGpu.vendor || ''} ${hostGpu.renderer || ''}`
          : String(hostGpu || '');

    if (hostGpuText && isSoftwareGpuText(hostGpuText)) {
        return true;
    }

    // On Linux servers (e.g. tp5 headless/Xvfb without a verified real desktop GPU),
    // default to canvas_noise: true even when targetOs === 'linux' so llvmpipe/server
    // software renders never leak or collide across profiles.
    if (hostShort === 'lin') {
        if (!hostGpuText.trim()) {
            return true;
        }
        if (donorText.trim()) {
            const hostFamily = classifyGpuVendorFamily(hostGpuText);
            const donorFamily = classifyGpuVendorFamily(donorText);
            if (!hostFamily || (donorFamily && hostFamily !== donorFamily)) {
                return true;
            }
        }
        return false;
    }

    const resolvedHostCpu =
        hostCpuModel !== undefined && hostCpuModel !== null
            ? String(hostCpuModel)
            : hostPlatform === process.platform
              ? String(os.cpus()?.[0]?.model || '')
              : '';

    if (targetShort === 'mac') {
        const hostIsAppleSilicon =
            /\bapple\s+m\d/i.test(resolvedHostCpu) ||
            (resolvedHostCpu === '' && hostPlatform === 'darwin' && process.arch === 'arm64') ||
            /\bapple\b/i.test(hostGpuText);
        if (donorText.trim()) {
            const donorIsAppleSilicon = /\bapple\b/i.test(donorText);
            if (hostIsAppleSilicon !== donorIsAppleSilicon) {
                return true;
            }
        }
        // Enable Gecko's deterministic per-session/per-site CanvasRandomization FPP on
        // same-host Apple Silicon profiles so distinct profiles do not share identical
        // raw Metal Canvas 2D hashes (explicit false/'real' opt-out is honored above).
        if (hostIsAppleSilicon) {
            return true;
        }
        return false;
    }

    if (hostGpuText && donorText.trim()) {
        const hostFamily = classifyGpuVendorFamily(hostGpuText);
        const donorFamily = classifyGpuVendorFamily(donorText);
        if (hostFamily && donorFamily && hostFamily !== donorFamily) {
            return true;
        }
    } else if (resolvedHostCpu && donorText.trim()) {
        const donorLower = donorText.toLowerCase();
        const hostIsIntel = /\bintel\b/i.test(resolvedHostCpu);
        const hostIsAmd = /\b(?:amd|ryzen|epyc|threadripper)\b/i.test(resolvedHostCpu);
        if (hostIsIntel && /radeon\s+hd\s+3200/i.test(donorLower)) return true;
        if (hostIsAmd && /intel\(r\)\s+hd\s+graphics/i.test(donorLower)) return true;
    }

    return false;
}

/**
 * Compute BFP-compliant `screen.*` and `window.*` geometry and synchronized
 * `layout.css.devPixelsPerPx` pref.
 *
 * Guarantees:
 * - `screen.availWidth === screen.width`
 * - `screen.availHeight === screen.height - baselineTaskbarHeight[shortOs]` (`mac: -76, win: -48, lin: 0`)
 * - `screen.availTop === 0`, `screen.availLeft === 0`
 * - `screen.colorDepth === (shortOs === 'mac' ? 30 : 24)` (matches `coherence.js` macOS deep-colour rule)
 * - `screen.pixelDepth === screen.colorDepth`
 * - `window.outerWidth <= screen.availWidth`, `window.outerHeight <= screen.availHeight`
 * - `window.innerWidth <= window.outerWidth`, `window.outerHeight - window.innerHeight >= 86`
 * - `0 <= screenX <= width - outerWidth`, `0 <= screenY <= height - outerHeight`
 * - In `cloudMode` (96-DPI virtual display): `devicePixelRatio = 1`, `layout.css.devPixelsPerPx = '1.0'`,
 *   and 1x-compatible geometry clamped to `maxDisplayWidth`/`maxDisplayHeight` when supplied.
 *
 * @param {{
 *   screen?: { width?: number, height?: number, colorDepth?: number, devicePixelRatio?: number, device_pixel_ratio?: number },
 *   window?: [number, number] | { outerWidth?: number, outerHeight?: number, innerWidth?: number, innerHeight?: number, screenX?: number, screenY?: number, devicePixelRatio?: number, chromeHeight?: number },
 *   targetOs?: string,
 *   dpr?: number,
 *   headless?: import('./display-mode.js').HeadlessMode,
 *   cloudMode?: boolean,
 *   maxDisplayWidth?: number,
 *   maxDisplayHeight?: number
 * }} [params]
 * @returns {object}
 */
export function buildCoherentBfpGeometry({
    screen = {},
    window: windowSpec = {},
    targetOs,
    dpr,
    headless = false,
    cloudMode = false,
    maxDisplayWidth,
    maxDisplayHeight
} = {}) {
    const shortOs = normalizeShortOs(targetOs);
    const taskbarHeight = Number(SDK_LAUNCHER_CONSTANTS.baselineTaskbarHeight?.[shortOs] ?? 0);
    const plausibleDprs = SDK_LAUNCHER_CONSTANTS.plausibleDpr?.[shortOs] || [1];

    // macOS defaults to 30-bit deep colour (enforced by camoufox coherence.js); Windows/Linux use 24
    const colorDepth = shortOs === 'mac' ? 30 : 24;
    const pixelDepth = colorDepth;

    let width = Math.round(toNumeric(screen?.width));
    let height = Math.round(toNumeric(screen?.height));
    if (!Number.isFinite(width) || width <= 0) width = 1920;
    if (!Number.isFinite(height) || height <= 0) height = 1080;

    // Desktop panels are always landscape and >= 1024px wide (coherence.js checkScreenShape)
    if (height > width) {
        [width, height] = [height, width];
    }
    if (width < 1024) {
        width = 1366;
        height = Math.max(height, 768);
    }

    // Cloud bounds describe the stream. A private virtual display has no host monitor limit.
    const applyDisplayLimits = cloudMode || usesHostDisplay(headless);
    const capW = applyDisplayLimits ? toNumeric(maxDisplayWidth) : NaN;
    const capH = applyDisplayLimits ? toNumeric(maxDisplayHeight) : NaN;
    const hasCapW = Number.isFinite(capW) && capW >= 1024;
    const hasCapH = Number.isFinite(capH) && capH >= 600;

    // Resolve DPR:
    // - 96-DPI cloudMode (Xvnc) forces 1x so window.devicePixelRatio === matchMedia(resolution)
    // - Pure headless (no Xvnc 96-DPI lock) preserves the preset's real DPR (1, 1.25, 1.5, 2)
    //   and synchronizes layout.css.devPixelsPerPx = String(dpr) so matchMedia('(resolution)') matches.
    let effectiveDpr;
    if (cloudMode) {
        effectiveDpr = 1;
        if (hasCapW && width > Math.floor(capW)) {
            width = Math.floor(capW);
        }
        if (hasCapH && height > Math.floor(capH)) {
            height = Math.floor(capH);
        }
        if (height > width) {
            height = Math.min(height, width);
        }
    } else {
        const rawDpr = toNumeric(
            dpr ??
                screen?.devicePixelRatio ??
                screen?.device_pixel_ratio ??
                (Array.isArray(windowSpec) ? undefined : windowSpec?.devicePixelRatio) ??
                (shortOs === 'mac' ? 2 : 1)
        );
        if (Number.isFinite(rawDpr) && rawDpr > 0) {
            effectiveDpr = nearestFromSet(rawDpr, plausibleDprs);
        } else {
            effectiveDpr = plausibleDprs[0];
        }
    }

    const devPixelsPerPx = effectiveDpr === 1 ? '1.0' : String(effectiveDpr);

    const availWidth = width;
    const availHeight = Math.max(BROWSER_CHROME_HEIGHT + 120, height - taskbarHeight);
    const availTop = 0;
    const availLeft = 0;

    const maxOuterW = hasCapW ? Math.min(availWidth, Math.floor(capW)) : availWidth;
    const maxOuterH = hasCapH ? Math.min(availHeight, Math.floor(capH)) : availHeight;

    const reqOuterW = Array.isArray(windowSpec)
        ? toNumeric(windowSpec[0])
        : toNumeric(windowSpec?.outerWidth);
    const reqOuterH = Array.isArray(windowSpec)
        ? toNumeric(windowSpec[1])
        : toNumeric(windowSpec?.outerHeight);

    const outerWidth =
        Number.isFinite(reqOuterW) && reqOuterW > 0
            ? Math.max(Math.min(800, maxOuterW), Math.min(Math.round(reqOuterW), maxOuterW))
            : maxOuterW;
    const outerHeight =
        Number.isFinite(reqOuterH) && reqOuterH > 0
            ? Math.max(
                  Math.min(BROWSER_CHROME_HEIGHT + 200, maxOuterH),
                  Math.min(Math.round(reqOuterH), maxOuterH)
              )
            : maxOuterH;

    const reqChrome = Array.isArray(windowSpec) ? NaN : toNumeric(windowSpec?.chromeHeight);
    // Default to 88px (within real Firefox [74, 92] chrome range) so 1-2px GTK/Xvfb/fractional-DPR
    // rounding of window.outerHeight still preserves outerHeight - innerHeight >= 86.
    const defaultChromeHeight = Math.max(88, BROWSER_CHROME_HEIGHT + 2);
    const chromeHeight =
        Number.isFinite(reqChrome) && reqChrome >= BROWSER_CHROME_HEIGHT
            ? Math.round(reqChrome)
            : defaultChromeHeight;

    const reqInnerW = Array.isArray(windowSpec) ? NaN : toNumeric(windowSpec?.innerWidth);
    const reqInnerH = Array.isArray(windowSpec) ? NaN : toNumeric(windowSpec?.innerHeight);

    const innerWidth =
        Number.isFinite(reqInnerW) && reqInnerW > 0
            ? Math.max(1, Math.min(Math.round(reqInnerW), outerWidth))
            : outerWidth;
    const maxInnerH = Math.max(1, outerHeight - BROWSER_CHROME_HEIGHT);
    const innerHeight =
        Number.isFinite(reqInnerH) && reqInnerH > 0
            ? Math.max(1, Math.min(Math.round(reqInnerH), maxInnerH))
            : Math.max(1, outerHeight - chromeHeight);

    const reqScreenX = Array.isArray(windowSpec) ? NaN : toNumeric(windowSpec?.screenX);
    const reqScreenY = Array.isArray(windowSpec) ? NaN : toNumeric(windowSpec?.screenY);
    const maxScreenX = Math.max(0, width - outerWidth);
    const maxScreenY = Math.max(0, height - outerHeight);

    const screenX =
        Number.isFinite(reqScreenX) && reqScreenX >= 0
            ? Math.min(Math.round(reqScreenX), maxScreenX)
            : 0;
    const screenY =
        Number.isFinite(reqScreenY) && reqScreenY >= 0
            ? Math.min(Math.round(reqScreenY), maxScreenY)
            : 0;

    const screenOut = {
        width,
        height,
        availWidth,
        availHeight,
        availTop,
        availLeft,
        colorDepth,
        pixelDepth
    };
    const windowOut = {
        outerWidth,
        outerHeight,
        innerWidth,
        innerHeight,
        screenX,
        screenY,
        devicePixelRatio: effectiveDpr
    };
    const config = {
        'screen.width': width,
        'screen.height': height,
        'screen.availWidth': availWidth,
        'screen.availHeight': availHeight,
        'screen.availTop': availTop,
        'screen.availLeft': availLeft,
        'screen.colorDepth': colorDepth,
        'screen.pixelDepth': pixelDepth,
        'window.outerWidth': outerWidth,
        'window.outerHeight': outerHeight,
        'window.innerWidth': innerWidth,
        'window.innerHeight': innerHeight,
        'window.screenX': screenX,
        'window.screenY': screenY,
        'window.devicePixelRatio': effectiveDpr
    };

    return {
        shortOs,
        screen: screenOut,
        window: windowOut,
        config,
        devPixelsPerPx,
        firefox_user_prefs: {
            'layout.css.devPixelsPerPx': devPixelsPerPx
        }
    };
}

/**
 * Validate a final `CAMOU_CONFIG` object against Camoufox's own
 * `coherence.validate(finalConfig, shortOs)` plus geometry & DPR invariants:
 * - `window.outerWidth <= screen.availWidth` (and `<= screen.width`)
 * - `window.outerHeight <= screen.availHeight` (and `<= screen.height`)
 * - `window.innerWidth <= window.outerWidth`
 * - `window.outerHeight - window.innerHeight >= 86`
 * - `window.devicePixelRatio === Number(layout.css.devPixelsPerPx)` when both are set
 *
 * @param {object} finalConfig
 * @param {string} shortOs
 * @param {{ firefoxUserPrefs?: object, devPixelsPerPx?: string | number }} [options]
 * @returns {{ ok: boolean, violations: Array<{ rule: string, detail: string }> }}
 */
export function validateFinalCamouConfig(finalConfig, shortOs, options = {}) {
    const osKey = normalizeShortOs(shortOs);
    if (!finalConfig || typeof finalConfig !== 'object') {
        return {
            ok: false,
            violations: [{ rule: 'config-missing', detail: 'finalConfig must be a non-null object' }]
        };
    }

    const sdkViolations = camouCoherence.validate(finalConfig, osKey) || [];
    const violations = sdkViolations.map((v) => ({
        rule: String(v.rule || 'coherence'),
        detail: String(v.detail || v)
    }));

    const screenW = toNumeric(finalConfig['screen.width']);
    const screenH = toNumeric(finalConfig['screen.height']);
    const availW = toNumeric(finalConfig['screen.availWidth']);
    const availH = toNumeric(finalConfig['screen.availHeight']);
    const outerW = toNumeric(finalConfig['window.outerWidth']);
    const outerH = toNumeric(finalConfig['window.outerHeight']);
    const innerW = toNumeric(finalConfig['window.innerWidth']);
    const innerH = toNumeric(finalConfig['window.innerHeight']);

    const maxW = Number.isFinite(availW) && availW > 0 ? availW : screenW;
    const maxH = Number.isFinite(availH) && availH > 0 ? availH : screenH;

    if (Number.isFinite(outerW) && Number.isFinite(maxW) && outerW > maxW) {
        violations.push({
            rule: 'window-outer-bounds',
            detail: `window.outerWidth ${outerW} exceeds available screen width ${maxW}`
        });
    }
    if (Number.isFinite(outerH) && Number.isFinite(maxH) && outerH > maxH) {
        violations.push({
            rule: 'window-outer-bounds',
            detail: `window.outerHeight ${outerH} exceeds available screen height ${maxH}`
        });
    }
    if (Number.isFinite(innerW) && Number.isFinite(outerW) && innerW > outerW) {
        violations.push({
            rule: 'window-inner-bounds',
            detail: `window.innerWidth ${innerW} exceeds window.outerWidth ${outerW}`
        });
    }
    if (Number.isFinite(innerH) && Number.isFinite(outerH)) {
        const chrome = outerH - innerH;
        const alreadyReportedChrome = violations.some((v) => v.rule === 'window-chrome');
        if (chrome < BROWSER_CHROME_HEIGHT && !alreadyReportedChrome) {
            violations.push({
                rule: 'window-chrome',
                detail: `window.outerHeight ${outerH} - innerHeight ${innerH} = ${chrome} is less than required ${BROWSER_CHROME_HEIGHT}px browser chrome`
            });
        }
    }

    const rawDevPixels =
        options?.devPixelsPerPx ?? options?.firefoxUserPrefs?.['layout.css.devPixelsPerPx'];
    const devPixels = toNumeric(rawDevPixels);
    const dpr = toNumeric(finalConfig['window.devicePixelRatio']);
    if (Number.isFinite(devPixels) && devPixels > 0 && Number.isFinite(dpr) && dpr > 0) {
        if (Math.abs(devPixels - dpr) > 1e-6) {
            violations.push({
                rule: 'dpr-dev-pixels-mismatch',
                detail: `window.devicePixelRatio (${dpr}) disagrees with layout.css.devPixelsPerPx (${rawDevPixels})`
            });
        }
    }

    return {
        ok: violations.length === 0,
        violations
    };
}

/**
 * Fail-closed gate wrapper around `validateFinalCamouConfig`: throws an Error
 * with `.code = 'CAMOUFOX_COHERENCE_VIOLATION'` and `.violations` on any failure.
 *
 * @param {object} finalConfig
 * @param {string} shortOs
 * @param {{ firefoxUserPrefs?: object, devPixelsPerPx?: string | number }} [options]
 * @returns {{ ok: true, violations: [] }}
 */
export function assertCoherentCamouConfig(finalConfig, shortOs, options = {}) {
    const result = validateFinalCamouConfig(finalConfig, shortOs, options);
    if (!result.ok) {
        const summary = result.violations.map((v) => `[${v.rule}] ${v.detail}`).join('; ');
        const err = new Error(`Camoufox coherence validation failed (${normalizeShortOs(shortOs)}): ${summary}`);
        err.code = 'CAMOUFOX_COHERENCE_VIOLATION';
        err.violations = result.violations;
        throw err;
    }
    return result;
}

/**
 * Atomically assemble a coherent Camoufox launch specification from a hardware
 * preset, overrides, host environment, and locale/timezone/geo options.
 *
 * @param {{
 *   preset?: object,
 *   overrides?: object,
 *   targetOs?: string,
 *   os?: string,
 *   hostPlatform?: string,
 *   hostCpuModel?: string,
 *   hostGpu?: string | [string, string] | { vendor?: string, renderer?: string } | null,
 *   headless?: import('./display-mode.js').HeadlessMode,
 *   cloudMode?: boolean,
 *   maxDisplayWidth?: number,
 *   maxDisplayHeight?: number,
 *   window?: [number, number] | object,
 *   locale?: string | string[] | null,
 *   timezone?: string | null,
 *   timezoneId?: string | null,
 *   geolocation?: { latitude: number, longitude: number, accuracy?: number } | null,
 *   explicitCanvasMode?: boolean | 'noise' | 'real' | 'on' | 'off' | null,
 *   canvas_noise?: boolean | null,
 *   config?: object,
 *   firefox_user_prefs?: object
 * }} [opts]
 * @returns {{
 *   os: 'macos' | 'windows' | 'linux',
 *   shortOs: 'mac' | 'win' | 'lin',
 *   webgl_config: [string, string],
 *   cpu: { arch: 'x86' | 'arm', manufacturer: string },
 *   locale: string | string[] | null,
 *   config: object,
 *   firefox_user_prefs: object,
 *   canvas_noise: boolean,
 *   resolvedHardware: object,
 *   geometry: object
 * }}
 */
export function buildCoherentLaunchSpec(opts = {}) {
    const {
        preset = null,
        overrides = {},
        targetOs,
        os: osOption,
        hostPlatform = process.platform,
        hostCpuModel,
        hostGpu = null,
        headless = false,
        cloudMode = false,
        maxDisplayWidth,
        maxDisplayHeight,
        window: windowOpt,
        locale = null,
        timezone = null,
        timezoneId = null,
        geolocation = null,
        spoofedGeolocation = null,
        explicitCanvasMode,
        canvas_noise: explicitCanvasNoise,
        config: extraConfig = {},
        firefox_user_prefs: extraPrefs = {}
    } = opts;

    const resolvedHardware = resolveEffectiveHardwareSpec(
        preset,
        overrides,
        targetOs ?? osOption ?? preset?.os
    );

    const screenInput = overrides?.screen
        ? {
              ...(preset?.screen || {}),
              ...overrides.screen,
              devicePixelRatio:
                  overrides.screen.devicePixelRatio ??
                  overrides.screen.device_pixel_ratio ??
                  preset?.screen?.devicePixelRatio
          }
        : preset?.screen || {};

    const geometry = buildCoherentBfpGeometry({
        screen: screenInput,
        window: overrides?.window ?? windowOpt,
        targetOs: resolvedHardware.shortOs,
        dpr: screenInput.devicePixelRatio,
        headless,
        cloudMode: Boolean(cloudMode),
        maxDisplayWidth,
        maxDisplayHeight
    });

    // Re-check machine compatibility against final BFP screen geometry (e.g., Intel Mac vs notched panel)
    if (
        !camouCoherence.gpuFitsMachine(
            resolvedHardware.webglDonor.renderer,
            resolvedHardware.shortOs,
            resolvedHardware.cores,
            geometry.screen.width,
            geometry.screen.height
        )
    ) {
        throw new Error(
            `Final screen ${geometry.screen.width}x${geometry.screen.height} with ${resolvedHardware.cores} cores is incompatible with GPU "${resolvedHardware.webglDonor.renderer}" on ${resolvedHardware.os}.`
        );
    }

    const canvasNoise = resolveDefaultCanvasNoise({
        targetOs: resolvedHardware.shortOs,
        hostPlatform,
        hostCpuModel,
        hostGpu,
        webglDonor: resolvedHardware.webglDonor,
        headless,
        cloudMode: Boolean(cloudMode),
        explicitCanvasMode:
            explicitCanvasMode !== undefined
                ? explicitCanvasMode
                : explicitCanvasNoise !== undefined
                  ? explicitCanvasNoise
                  : overrides?.canvas
    });

    const hostShort = normalizeShortOs(hostPlatform);
    const resolvedHostCpu =
        hostCpuModel !== undefined && hostCpuModel !== null
            ? String(hostCpuModel)
            : hostPlatform === process.platform
              ? String(os.cpus()?.[0]?.model || '')
              : '';
    const hostGpuText = Array.isArray(hostGpu)
        ? `${hostGpu[0] || ''} ${hostGpu[1] || ''}`
        : hostGpu && typeof hostGpu === 'object'
          ? `${hostGpu.vendor || ''} ${hostGpu.renderer || ''}`
          : String(hostGpu || '');
    const targetAppleSpec = parseAppleSiliconChipSpec(
        `${resolvedHardware.gpuModel || ''} ${resolvedHardware.cpuModel || ''} ${resolvedHardware.webglDonor?.renderer || ''}`
    );
    const hostAppleSpec = parseAppleSiliconChipSpec(`${resolvedHostCpu} ${hostGpuText}`);
    const isAppleSiliconTarget =
        resolvedHardware.shortOs === 'mac' &&
        (resolvedHardware.cpuArch === 'arm' || Number.isInteger(targetAppleSpec.gen));
    const appleSiliconChipMismatch =
        isAppleSiliconTarget &&
        !(
            hostShort === 'mac' &&
            Number.isInteger(hostAppleSpec.gen) &&
            Number.isInteger(targetAppleSpec.gen) &&
            hostAppleSpec.gen === targetAppleSpec.gen &&
            hostAppleSpec.tier === targetAppleSpec.tier
        );
    const shouldBlockWebgpu =
        !usesHostDisplay(headless, cloudMode) ||
        Boolean(canvasNoise) ||
        resolvedHardware.shortOs !== hostShort ||
        (hostShort === 'lin' && !hostGpu) ||
        appleSiliconChipMismatch;
    const rawColorScheme = String(overrides?.colorScheme || '').trim().toLowerCase();
    const useDarkTheme = rawColorScheme === 'dark';

    const resolvedTz = timezone || timezoneId || null;

    const config = {
        ...geometry.config,
        'navigator.hardwareConcurrency': resolvedHardware.cores,
        'navigator.maxTouchPoints': resolvedHardware.maxTouchPoints,
        // Ensure AudioContext reports real desktop stereo 48kHz even on headless Linux servers
        // without audio hardware / PulseAudio (where stock Gecko otherwise reports maxChannelCount=0).
        'AudioContext:sampleRate': 48000,
        'AudioContext:maxChannelCount': 2,
        ...(resolvedTz ? { timezone: String(resolvedTz) } : {}),
        ...(geolocation &&
        Number.isFinite(Number(geolocation.latitude)) &&
        Number.isFinite(Number(geolocation.longitude))
            ? {
                  'geolocation:latitude': Number(geolocation.latitude),
                  'geolocation:longitude': Number(geolocation.longitude),
                  'geolocation:accuracy': Number.isFinite(Number(geolocation.accuracy))
                      ? Number(geolocation.accuracy)
                      : 35
              }
            : {}),
        ...(extraConfig && typeof extraConfig === 'object' && !Array.isArray(extraConfig)
            ? extraConfig
            : {})
    };

    // 禁止全局开启 media.navigator.permission.disabled / permissions.default.camera=1，
    // 否则会破坏 WebRTC mDNS 隐藏（泄漏宿主机局域网/TUN IPv6）并触发未授权媒体权限异常。
    const firefoxUserPrefs = applyDeterministicCanvasNoisePrefs(
        {
            ...ANTIFRAUD_ETP_EXEMPTION_PREFS,
            ...CROSS_PLATFORM_PERIPHERAL_ISOLATION_PREFS,
            ...REGIONAL_INTL_LOCALE_COHERENCE_PREFS,
            ...buildSpoofedGeolocationProviderPrefs(spoofedGeolocation || geolocation),
            ...geometry.firefox_user_prefs,
            [QUOTA_FIXED_LIMIT_PREF]: resolvedHardware.quotaFixedLimitKb,
            // Pin OS/content color-scheme deterministically per profile (default light) so host Dark Mode never leaks
            'ui.systemUsesDarkTheme': useDarkTheme ? 1 : 0,
            'layout.css.prefers-color-scheme.content-override': useDarkTheme ? 0 : 1,
            ...(resolvedHardware.cpuIdentityPref
                ? { 'general.cpu_identity': resolvedHardware.cpuIdentityPref }
                : {}),
            ...(shouldBlockWebgpu ? { 'dom.webgpu.enabled': false, 'gfx.blacklist.webgpu': 4 } : {}),
            ...(extraPrefs && typeof extraPrefs === 'object' && !Array.isArray(extraPrefs)
                ? extraPrefs
                : {})
        },
        canvasNoise
    );

    // Fail-closed validation on assembled launch config before returning
    const validationSnapshot = {
        ...config,
        'webGl:vendor': resolvedHardware.webglDonor.vendor,
        'webGl:renderer': resolvedHardware.webglDonor.renderer,
        'cpu:arch': resolvedHardware.cpuArch,
        'cpu:manufacturer': resolvedHardware.cpuManufacturer
    };
    assertCoherentCamouConfig(validationSnapshot, resolvedHardware.shortOs, {
        firefoxUserPrefs
    });

    let normalizedLocale = null;
    if (Array.isArray(locale)) {
        const cleaned = locale.map((l) => String(l || '').trim()).filter(Boolean);
        normalizedLocale = cleaned.length > 0 ? cleaned : null;
    } else if (typeof locale === 'string' && locale.trim()) {
        normalizedLocale = locale.trim();
    }

    return {
        os: resolvedHardware.os,
        shortOs: resolvedHardware.shortOs,
        webgl_config: resolvedHardware.webglDonor.webgl_config,
        cpu: resolvedHardware.cpu,
        locale: normalizedLocale,
        config,
        firefox_user_prefs: firefoxUserPrefs,
        canvas_noise: canvasNoise,
        resolvedHardware,
        geometry
    };
}

function detectAppleSiliconGen(text) {
    const match = String(text || '').match(/\bapple\s+m(\d+)\b/i);
    return match ? Number.parseInt(match[1], 10) : null;
}

function detectX86CpuVendor(text) {
    const s = String(text || '');
    if (/\b(?:amd|ryzen|epyc|threadripper|athlon)\b/i.test(s)) return 'amd';
    if (/\b(?:intel|core|xeon|celeron|pentium)\b/i.test(s)) return 'intel';
    return null;
}

/**
 * Filter/rank an eligible device preset pool by host architecture affinity
 * when using the host display.
 *
 * - Always excludes `supportedByCamoufox === false` and `excludeFromRandomPool === true`.
 * - Filters by `targetOs` when provided.
 * - Cloud, virtual and pure headless modes use the full eligible pool.
 * - On the host display:
 *   - `darwin` + `arm64` targeting `macos`: prefers Apple Silicon (`arm`) presets, and if host Apple M
 *     generation is detectable (`M1/M2` `common-3` vs `M3/M4/M5` `metal-3`), further prefers the
 *     matching WebGPU/generation tier.
 *   - `darwin` + `x64` targeting `macos`: prefers Intel (`x86`) Mac presets.
 *   - `x64` Windows/Linux hosts targeting x86 OS: prefers `x86` presets and matching CPU vendor
 *     (`intel` vs `amd`) when available in the target OS pool.
 *   - Always falls back gracefully to the full eligible target-OS pool if any affinity subset is empty.
 *
 * @param {Array<object>} presets
 * @param {{
 *   targetOs?: string | null,
 *   hostPlatform?: string,
 *   hostArch?: string,
 *   hostCpuModel?: string | null,
 *   cloudMode?: boolean,
 *   headless?: import('./display-mode.js').HeadlessMode
 * }} [options]
 * @returns {Array<object>}
 */
export function selectHostAffinityPresetPool(
    presets,
    {
        targetOs = null,
        hostPlatform = process.platform,
        hostArch = process.arch,
        hostCpuModel,
        cloudMode = false,
        headless = false
    } = {}
) {
    if (!Array.isArray(presets) || presets.length === 0) return [];

    let eligible = presets.filter(
        (p) => p && p.supportedByCamoufox !== false && p.excludeFromRandomPool !== true
    );
    if (targetOs) {
        const targetNorm = normalizeCamoufoxOs(targetOs);
        eligible = eligible.filter((p) => !p.os || normalizeCamoufoxOs(p.os) === targetNorm);
    }
    if (eligible.length === 0) return [];

    // Cloud / headless execution (e.g. tp5 Linux server) keeps the full cross-OS / cross-device pool
    if (!usesHostDisplay(headless, cloudMode)) {
        return eligible;
    }

    const hostShort = normalizeShortOs(hostPlatform);
    const targetShort = targetOs ? normalizeShortOs(targetOs) : null;
    const normHostArch = String(hostArch || '').trim().toLowerCase();
    const resolvedCpuModel =
        hostCpuModel !== undefined && hostCpuModel !== null
            ? String(hostCpuModel)
            : hostPlatform === process.platform
              ? String(os.cpus()?.[0]?.model || '')
              : '';

    const hostIsArm =
        normHostArch === 'arm64' ||
        normHostArch === 'aarch64' ||
        normHostArch === 'arm' ||
        /\bapple\s+m\d/i.test(resolvedCpuModel);

    // 1. Local macOS host targeting macOS
    if (hostShort === 'mac' && (!targetShort || targetShort === 'mac')) {
        if (hostIsArm) {
            const appleSiliconPool = eligible.filter(
                (p) =>
                    normalizeShortOs(p.os) === 'mac' &&
                    (p.architecture === 'arm' || /\bapple\s+m\d/i.test(String(p.cpuModel || '')))
            );
            if (appleSiliconPool.length > 0) {
                const hostGen = detectAppleSiliconGen(resolvedCpuModel);
                if (hostGen !== null) {
                    const hostTierIsMetal3 = hostGen >= 3;
                    const sameGenTier = appleSiliconPool.filter((p) => {
                        const presetGen = detectAppleSiliconGen(p.cpuModel || p.gpuModel || '');
                        if (presetGen === null) return false;
                        return (presetGen >= 3) === hostTierIsMetal3;
                    });
                    if (sameGenTier.length > 0) {
                        return sameGenTier;
                    }
                }
                return appleSiliconPool;
            }
        } else {
            const intelMacPool = eligible.filter(
                (p) => normalizeShortOs(p.os) === 'mac' && p.architecture === 'x86'
            );
            if (intelMacPool.length > 0) {
                return intelMacPool;
            }
        }
    }

    // 2. Local x64 Windows/Linux host (or cross-OS x86 target) -> prefer x86 + matching CPU vendor
    if (!hostIsArm) {
        const x86Pool = eligible.filter((p) => p.architecture === 'x86');
        if (x86Pool.length > 0) {
            const hostVendor = detectX86CpuVendor(resolvedCpuModel);
            if (hostVendor) {
                const sameVendor = x86Pool.filter(
                    (p) => detectX86CpuVendor(p.cpuModel) === hostVendor
                );
                if (sameVendor.length > 0) {
                    return sameVendor;
                }
            }
            return x86Pool;
        }
    }

    return eligible;
}

export default {
    SDK_LAUNCHER_CONSTANTS,
    BROWSER_CHROME_HEIGHT,
    ANTIFRAUD_FINGERPRINTING_SKIP_URLS,
    ANTIFRAUD_ETP_EXEMPTION_PREFS,
    CROSS_PLATFORM_PERIPHERAL_ISOLATION_PREFS,
    getInstalledCamoufoxMajorVersion,
    normalizeShortOs,
    normalizeCamoufoxOs,
    resolveCanonicalWebglDonor,
    resolveEffectiveHardwareSpec,
    DETERMINISTIC_CANVAS_RANDOMIZATION_PREFS,
    applyDeterministicCanvasNoisePrefs,
    resolveDefaultCanvasNoise,
    buildCoherentBfpGeometry,
    buildCoherentLaunchSpec,
    selectHostAffinityPresetPool,
    validateFinalCamouConfig,
    assertCoherentCamouConfig
};
