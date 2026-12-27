// SPDX-License-Identifier: AGPL-3.0-or-later
// PostgreSQL + Encrypted Blob Store repository for Account Vault.

import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import {
    ALL_VAULT_SCOPES,
    DEFAULT_GRANT_MAX_SESSION_MINUTES,
    DEFAULT_LEASE_TTL_SEC,
    GOOD_STATE_MIN_LOGIN_COOKIES,
    MACHINE_TOKEN_PREFIX,
    MAX_GRANT_MAX_SESSION_MINUTES,
    MAX_LEASE_TTL_SEC,
    MIN_GRANT_MAX_SESSION_MINUTES,
    MIN_LEASE_TTL_SEC,
    PROFILE_SPEC_SCHEMA_VERSION,
    VAULT_CRED_TYPES,
    VAULT_ERROR_CODES,
    VAULT_GRANT_EXECUTION_MODES,
    VAULT_GRANT_PERMS,
    VAULT_REVEAL_FIELDS,
    VAULT_STORAGE_MODES,
    VAULT_WORKSPACE_REVEAL_FIELDS,
    buildSafeProxyOverrideMeta,
    buildVaultAad,
    computeProfileIdentitySha256,
    normalizeAndValidateProxyOverride,
    redactUrlForAudit
} from './account-vault-contract.mjs';
import {
    assertNoSecretKeys,
    generateTotpCode,
    hmacFingerprint,
    openBlobBuffer,
    openField,
    redactText,
    rewrapDek,
    sealBlobBuffer,
    sealField,
    stripSecretKeys
} from './account-vault-crypto.mjs';

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const DEVICE_ID_RE = /^[a-zA-Z0-9._-]{3,128}$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;
const DEFAULT_RESOURCE_LEASE_TTL_SEC = 600;
const MAX_RESOURCE_LEASE_KEYS = 64;
const MAX_RESOURCE_KEY_LEN = 256;
const RELEASED_LEASE_TOKEN_HASH = '0'.repeat(64);

const GOOGLE_LOGIN_COOKIE_NAMES = new Set([
    'SID',
    'HSID',
    'SSID',
    'APISID',
    'SAPISID',
    '__Secure-1PSID',
    '__Secure-3PSID',
    '__Secure-1PAPISID',
    '__Secure-3PAPISID',
    '__Secure-1PSIDTS',
    '__Secure-3PSIDTS',
    'SIDCC',
    '__Secure-1PSIDCC',
    '__Secure-3PSIDCC'
]);

const VALID_SCOPE_SET = new Set(ALL_VAULT_SCOPES);
const VALID_GRANT_PERM_SET = new Set(VAULT_GRANT_PERMS);
const VALID_GRANT_EXECUTION_MODE_SET = new Set(VAULT_GRANT_EXECUTION_MODES);
export const VAULT_EXECUTION_POLICIES = Object.freeze(['cloud_only', 'local_sync', 'hybrid']);
export const VAULT_MIGRATION_FILES = Object.freeze([
    '001-account-vault.sql',
    '002-device-identity-and-resource-leases.sql',
    '003-account-grants-and-cloud-sessions.sql',
    '004-grant-proxy-overrides.sql',
    '005-execution-policy-and-tenants.sql',
    '006-generic-tenant-payload.sql'
]);
const VALID_EXECUTION_POLICY_SET = new Set(VAULT_EXECUTION_POLICIES);
const DEFAULT_TENANT_ID = 'default';
const DEFAULT_PRODUCT_ID = 'platform-studio';
const DEFAULT_PLATFORM_TYPE = 'google';
const MAX_ACCOUNT_PAYLOAD_BYTES = 8 * 1024;
const UNSAFE_ACCOUNT_PAYLOAD_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const DEFAULT_GRANT_PERMS_LEAST_PRIV = Object.freeze(['view', 'launch_cloud']);
const VALID_WORKSPACE_REVEAL_FIELD_SET = new Set(VAULT_WORKSPACE_REVEAL_FIELDS);
const VALID_CLOUD_STREAM_STATUS_SET = new Set(['starting', 'running', 'stopping', 'stopped', 'failed']);
const PROXY_GCM_IV_LEN = 12;
const PROXY_GCM_TAG_LEN = 16;
const __storeDirname = path.dirname(fileURLToPath(import.meta.url));

const FALLBACK_WINDOWS_DEVICE_SKUS = Object.freeze([
    Object.freeze({
        presetId: 'win-dell-xps13-9340-ultra7-32g',
        deviceModel: 'Dell XPS 13 9340',
        deviceNamePrefix: 'LAPTOP-',
        macOui: '8C:8D:28',
        cpuModel: 'Intel Core Ultra 7 155H',
        gpuModel: 'Intel(R) Arc(TM) Graphics',
        ramGb: 32,
        vramGb: null,
        storageGb: 1024,
        architecture: 'x86',
        osVersion: '10.0.26100',
        webgpuAdapterInfo: Object.freeze({ vendor: 'intel', architecture: 'xe-lpg' })
    }),
    Object.freeze({
        presetId: 'win-thinkpad-x1c-gen12-ultra7-32g',
        deviceModel: 'Lenovo ThinkPad X1 Carbon Gen 12',
        deviceNamePrefix: 'LAPTOP-',
        macOui: '38:F3:AB',
        cpuModel: 'Intel Core Ultra 7 165U',
        gpuModel: 'Intel(R) Graphics',
        ramGb: 32,
        vramGb: null,
        storageGb: 1024,
        architecture: 'x86',
        osVersion: '10.0.26100',
        webgpuAdapterInfo: Object.freeze({ vendor: 'intel', architecture: 'xe-lpg' })
    }),
    Object.freeze({
        presetId: 'win-desktop-r7-7800x3d-rtx4080-32g',
        deviceModel: 'Custom Gaming Desktop (AMD Ryzen 7 7800X3D + RTX 4080)',
        deviceNamePrefix: 'DESKTOP-',
        macOui: '04:42:1A',
        cpuModel: 'AMD Ryzen 7 7800X3D 8-Core Processor',
        gpuModel: 'NVIDIA GeForce RTX 4080',
        ramGb: 32,
        vramGb: 16,
        storageGb: 2048,
        architecture: 'x86',
        osVersion: '10.0.26100',
        webgpuAdapterInfo: Object.freeze({ vendor: 'nvidia', architecture: 'ada-lovelace' })
    }),
    Object.freeze({
        presetId: 'win-surface-pro9-i7-16g',
        deviceModel: 'Microsoft Surface Pro 9',
        deviceNamePrefix: 'DESKTOP-',
        macOui: '60:45:BD',
        cpuModel: '12th Gen Intel(R) Core(TM) i7-1255U',
        gpuModel: 'Intel(R) Iris(R) Xe Graphics',
        ramGb: 16,
        vramGb: null,
        storageGb: 512,
        architecture: 'x86',
        osVersion: '10.0.22631',
        webgpuAdapterInfo: Object.freeze({ vendor: 'intel', architecture: 'gen-12lp' })
    })
]);

const FALLBACK_COUNTRY_TIMEZONES = Object.freeze({
    US: { timezone: 'America/New_York', city: 'New York', lat: 40.7128, lon: -74.006 },
    VN: { timezone: 'Asia/Ho_Chi_Minh', city: 'Ho Chi Minh City', lat: 10.8231, lon: 106.6297 },
    SG: { timezone: 'Asia/Singapore', city: 'Singapore', lat: 1.3521, lon: 103.8198 },
    JP: { timezone: 'Asia/Tokyo', city: 'Tokyo', lat: 35.6762, lon: 139.6503 },
    KR: { timezone: 'Asia/Seoul', city: 'Seoul', lat: 37.5665, lon: 126.978 },
    HK: { timezone: 'Asia/Hong_Kong', city: 'Hong Kong', lat: 22.3193, lon: 114.1694 },
    TW: { timezone: 'Asia/Taipei', city: 'Taipei', lat: 25.033, lon: 121.5654 },
    GB: { timezone: 'Europe/London', city: 'London', lat: 51.5072, lon: -0.1276 },
    DE: { timezone: 'Europe/Berlin', city: 'Berlin', lat: 52.52, lon: 13.405 },
    FR: { timezone: 'Europe/Paris', city: 'Paris', lat: 48.8566, lon: 2.3522 },
    NL: { timezone: 'Europe/Amsterdam', city: 'Amsterdam', lat: 52.3676, lon: 4.9041 },
    CA: { timezone: 'America/Toronto', city: 'Toronto', lat: 43.6532, lon: -79.3832 },
    AU: { timezone: 'Australia/Sydney', city: 'Sydney', lat: -33.8688, lon: 151.2093 },
    BR: { timezone: 'America/Sao_Paulo', city: 'Sao Paulo', lat: -23.5505, lon: -46.6333 },
    IN: { timezone: 'Asia/Kolkata', city: 'Mumbai', lat: 19.076, lon: 72.8777 },
    TH: { timezone: 'Asia/Bangkok', city: 'Bangkok', lat: 13.7563, lon: 100.5018 },
    ID: { timezone: 'Asia/Jakarta', city: 'Jakarta', lat: -6.2088, lon: 106.8456 },
    MY: { timezone: 'Asia/Kuala_Lumpur', city: 'Kuala Lumpur', lat: 3.139, lon: 101.6869 },
    PH: { timezone: 'Asia/Manila', city: 'Manila', lat: 14.5995, lon: 120.9842 }
});

const REQUIRED_VAULT_PARITY_PREFS = Object.freeze({
    'privacy.purge_trackers.enabled': false,
    'privacy.bounceTrackingProtection.mode': 0,
    'network.proxy.socks_remote_dns': true,
    'network.proxy.failover_direct': false,
    'network.trr.mode': 5
});

let _cachedDevicePresetsModPromise = null;
async function loadDevicePresetsModuleBestEffort() {
    if (_cachedDevicePresetsModPromise) return _cachedDevicePresetsModPromise;
    _cachedDevicePresetsModPromise = (async () => {
        const candidates = [
            path.resolve(__storeDirname, '../src/camoufox/device-presets.js'),
            path.resolve(__storeDirname, '../../fingerprint/src/camoufox/device-presets.js')
        ];
        for (const candidate of candidates) {
            if (!fs.existsSync(candidate)) continue;
            try {
                return await import(pathToFileURL(candidate).href);
            } catch {
                // try next candidate or built-in fallback
            }
        }
        return null;
    })();
    return _cachedDevicePresetsModPromise;
}

function parseProxyUsernameCountryHint(rawUsername) {
    const s = String(rawUsername || '').trim();
    if (!s) return null;
    const patterns = [
        /(?:^|[;._-])cr\.([a-z]{2})(?:$|[;._-])/i,
        /(?:^|[;._-])(?:country|cc)[._-]([a-z]{2})(?:$|[;._-])/i,
        /(?:^|[;._-])region[._-]([a-z]{2})(?:$|[;._-])/i
    ];
    for (const re of patterns) {
        const m = re.exec(s);
        if (m && m[1]) return m[1].toUpperCase();
    }
    return null;
}

const VAULT_TZ_OWNING_COUNTRY = Object.freeze({
    'America/New_York': 'US', 'America/Chicago': 'US', 'America/Denver': 'US', 'America/Los_Angeles': 'US',
    'America/Phoenix': 'US', 'America/Anchorage': 'US', 'Pacific/Honolulu': 'US',
    'America/Toronto': 'CA', 'America/Vancouver': 'CA', 'America/Sao_Paulo': 'BR', 'America/Mexico_City': 'MX',
    'Asia/Tokyo': 'JP', 'Asia/Seoul': 'KR', 'Asia/Shanghai': 'CN', 'Asia/Taipei': 'TW', 'Asia/Hong_Kong': 'HK',
    'Asia/Singapore': 'SG', 'Asia/Kuala_Lumpur': 'MY', 'Asia/Bangkok': 'TH',
    'Asia/Ho_Chi_Minh': 'VN', 'Asia/Saigon': 'VN', 'Asia/Phnom_Penh': 'KH', 'Asia/Vientiane': 'LA',
    'Asia/Yangon': 'MM', 'Asia/Jakarta': 'ID', 'Asia/Manila': 'PH', 'Asia/Kolkata': 'IN', 'Asia/Calcutta': 'IN',
    'Asia/Dubai': 'AE', 'Asia/Riyadh': 'SA', 'Asia/Jerusalem': 'IL',
    'Europe/London': 'GB', 'Europe/Dublin': 'IE', 'Europe/Berlin': 'DE', 'Europe/Vienna': 'AT',
    'Europe/Zurich': 'CH', 'Europe/Paris': 'FR', 'Europe/Brussels': 'BE', 'Europe/Amsterdam': 'NL',
    'Europe/Madrid': 'ES', 'Europe/Lisbon': 'PT', 'Europe/Rome': 'IT', 'Europe/Warsaw': 'PL',
    'Europe/Moscow': 'RU', 'Europe/Istanbul': 'TR', 'Europe/Kyiv': 'UA', 'Europe/Kiev': 'UA',
    'Australia/Sydney': 'AU', 'Australia/Melbourne': 'AU', 'Pacific/Auckland': 'NZ'
});

function isPublicRoutableIpv4(ipStr) {
    const clean = String(ipStr || '').trim();
    if (net.isIP(clean) !== 4) return false;
    const parts = clean.split('.').map((n) => Number(n));
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return false;
    const [a, b, c] = parts;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
    if (a === 100 && b >= 64 && b <= 127) return false; // RFC 6598 CGNAT
    if (a === 169 && b === 254) return false; // link-local
    if (a === 172 && b >= 16 && b <= 31) return false; // RFC 1918
    if (a === 192 && b === 168) return false; // RFC 1918
    if (a === 192 && b === 0 && c === 2) return false; // TEST-NET-1
    if (a === 198 && (b === 18 || b === 19)) return false; // benchmark
    if (a === 198 && b === 51 && c === 100) return false; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return false; // TEST-NET-3
    return true;
}

export function extractIpv4FromExitHint(...candidates) {
    for (const raw of candidates) {
        if (!raw) continue;
        const s = String(raw).trim();
        if (!s) continue;
        if (isPublicRoutableIpv4(s)) return s;
        // Extract embedded IPv4 from exit_sn such as "socks-103.156.4.101" or proxy URLs
        const m = /(?:^|[^0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?:$|[^0-9.])/.exec(s);
        if (m && m[1] && isPublicRoutableIpv4(m[1])) {
            return m[1];
        }
    }
    return null;
}

let _cachedVaultMmdbReaderPromise = null;
async function getVaultOfflineMmdbReader() {
    if (_cachedVaultMmdbReaderPromise) return _cachedVaultMmdbReaderPromise;
    _cachedVaultMmdbReaderPromise = (async () => {
        try {
            const candidatePaths = [];
            if (process.env.CAMOUFOX_GEOIP_MMDB_PATH && fs.existsSync(process.env.CAMOUFOX_GEOIP_MMDB_PATH)) {
                candidatePaths.push(path.resolve(process.env.CAMOUFOX_GEOIP_MMDB_PATH));
            }
            const home = os.homedir();
            const candidateDirs = [
                process.env.CAMOUFOX_GEOIP_MMDB_DIR ? path.resolve(process.env.CAMOUFOX_GEOIP_MMDB_DIR) : null,
                home ? path.join(home, '.cache', 'camoufox', 'geoip', 'mmdb') : null,
                home ? path.join(home, 'Library', 'Caches', 'camoufox', 'geoip', 'mmdb') : null,
                path.resolve(__storeDirname, '../.cache/camoufox/geoip/mmdb'),
                path.resolve(__storeDirname, '../browser-home/.cache/camoufox/geoip/mmdb'),
                path.resolve(__storeDirname, '../../runtime/camoufox/geoip/mmdb'),
                '/root/.cache/camoufox/geoip/mmdb'
            ].filter(Boolean);
            for (const dir of candidateDirs) {
                try {
                    if (!fs.existsSync(dir)) continue;
                    for (const f of fs.readdirSync(dir)) {
                        if (f.endsWith('.mmdb')) candidatePaths.push(path.join(dir, f));
                    }
                } catch {
                    // ignore inaccessible directory (e.g. non-root systemd service)
                }
            }
            if (candidatePaths.length === 0) return null;
            let maxmindMod = null;
            try {
                maxmindMod = await import('maxmind');
            } catch {
                try {
                    const req = createRequire(import.meta.url);
                    const searchBases = [
                        __storeDirname,
                        path.resolve(__storeDirname, '../../fingerprint/desktop'),
                        path.resolve(__storeDirname, '../desktop')
                    ];
                    for (const base of searchBases) {
                        try {
                            const resolved = req.resolve('maxmind', { paths: [base] });
                            maxmindMod = await import(pathToFileURL(resolved).href);
                            if (maxmindMod) break;
                        } catch {
                            // try next base
                        }
                    }
                } catch {
                    return null;
                }
            }
            const ReaderCtor = maxmindMod?.Reader || maxmindMod?.default?.Reader;
            if (!ReaderCtor) return null;
            for (const mmdbPath of candidatePaths) {
                try {
                    const buf = fs.readFileSync(mmdbPath);
                    if (buf && buf.length > 0) {
                        return new ReaderCtor(buf);
                    }
                } catch {
                    // try next candidate
                }
            }
            return null;
        } catch {
            return null;
        }
    })();
    return _cachedVaultMmdbReaderPromise;
}

export async function lookupIpGeoInVaultMmdb(ip) {
    const cleanIp = String(ip || '').trim();
    if (!isPublicRoutableIpv4(cleanIp)) return null;
    try {
        const reader = await getVaultOfflineMmdbReader();
        if (!reader) return null;
        const rec = reader.get(cleanIp);
        if (!rec) return null;
        const rawCountry = rec?.country?.iso_code || rec?.registered_country?.iso_code || null;
        const country = rawCountry && /^[A-Za-z]{2}$/.test(String(rawCountry).trim())
            ? String(rawCountry).trim().toUpperCase()
            : null;
        const timezone = rec?.location?.time_zone ? String(rec.location.time_zone).trim() : null;
        const city = rec?.city?.names?.en ? String(rec.city.names.en).trim() : null;
        return { ip: cleanIp, country, timezone, city };
    } catch {
        return null;
    }
}

export function inferGeoHintForAutoDevice(acctRow, grantRow = null, proxyGeoHint = null, mmdbGeo = null) {
    const normCc = (raw) => {
        const c = String(raw || '').trim().toUpperCase();
        return /^[A-Z]{2}$/.test(c) ? c : null;
    };
    const meta = (grantRow?.proxy_override_meta_json && typeof grantRow.proxy_override_meta_json === 'object')
        ? grantRow.proxy_override_meta_json
        : null;
    const probe = (meta?.lastProbe && typeof meta.lastProbe === 'object') ? meta.lastProbe : null;
    const country = normCc(proxyGeoHint?.country)
        || normCc(probe?.country)
        || parseProxyUsernameCountryHint(proxyGeoHint?.username || meta?.usernamePreview)
        || normCc(acctRow?.exit_country)
        || normCc(mmdbGeo?.country)
        || 'US';
    let timezone = pickNonEmptyString(
        proxyGeoHint?.timezone ?? proxyGeoHint?.timeZone ?? probe?.timezone ?? mmdbGeo?.timezone,
        null
    );
    if (
        timezone
        && country
        && VAULT_TZ_OWNING_COUNTRY[timezone]
        && VAULT_TZ_OWNING_COUNTRY[timezone] !== country
    ) {
        timezone = FALLBACK_COUNTRY_TIMEZONES[country]?.timezone || null;
    }
    const city = pickNonEmptyString(
        proxyGeoHint?.city ?? probe?.city ?? acctRow?.exit_city ?? mmdbGeo?.city,
        null
    );
    return { country, timezone, city };
}

async function buildAutoProvisionedVaultProfileSpec({
    deviceId,
    email = '',
    country = 'US',
    timezone = null,
    city = null,
    nowIso = null
}) {
    const cleanId = String(deviceId || '').trim();
    const safeTitle = (`acct_${String(email || cleanId).trim().replace(/[^a-zA-Z0-9._-]/g, '_')}`).slice(0, 60);
    const cleanCountry = /^[A-Z]{2}$/.test(String(country || '').trim().toUpperCase())
        ? String(country).trim().toUpperCase()
        : 'US';
    const ts = nowIso || new Date().toISOString();

    const presetsMod = await loadDevicePresetsModuleBestEffort();
    if (presetsMod && typeof presetsMod.resolveDeterministicDeviceProfile === 'function') {
        const resolved = presetsMod.resolveDeterministicDeviceProfile(cleanId, {
            os: 'windows',
            preferHostAffinity: false,
            country: cleanCountry,
            language: 'en-US',
            ...(timezone ? { timeZone: timezone } : {})
        });
        const resolvedGeo = (resolved.geolocation && typeof resolved.geolocation === 'object')
            ? {
                ...resolved.geolocation,
                country: resolved.geolocation.country || cleanCountry,
                ...(city ? { city } : {})
            }
            : null;
        return {
            id: cleanId,
            profileId: cleanId,
            title: safeTitle,
            os: 'windows',
            targetOs: 'windows',
            browserFamily: 'firefox',
            proxy: null,
            geoip: false,
            humanize: false,
            headless: false,
            useSharedBrowser: false,
            profileDir: '',
            storageStatePath: '',
            locale: null,
            timezoneId: null,
            country: null,
            webrtc_ip: null,
            geolocation: null,
            ff_version: null,
            window: [1360, 900],
            preset: null,
            presetId: resolved.presetId,
            deviceModel: resolved.hardwareProfile.deviceModel,
            deviceName: resolved.deviceName,
            macAddress: resolved.macAddress,
            resolvedLocale: resolved.language || 'en-US',
            resolvedLanguages: Array.isArray(resolved.languages) && resolved.languages.length > 0
                ? resolved.languages
                : ['en-US', 'en'],
            acceptLanguage: resolved.acceptLanguage || 'en-US,en;q=0.9',
            resolvedTimezoneId: timezone || resolved.timeZone || 'America/New_York',
            resolvedGeolocation: resolvedGeo,
            renderingPolicy: {
                canvasNoise: true,
                blockWebgpu: true
            },
            firefox_user_prefs: { ...REQUIRED_VAULT_PARITY_PREFS },
            securityPolicy: resolved.securityPolicy,
            hardwareProfile: resolved.hardwareProfile,
            seeds: resolved.seeds,
            _autoProvisioned: true,
            createdAt: ts,
            updatedAt: ts
        };
    }

    // Self-contained deterministic fallback when device-presets.js is absent
    const md5Hex = crypto.createHash('md5').update(cleanId).digest('hex');
    const seedInt = Number.parseInt(md5Hex.slice(0, 8), 16);
    const sku = FALLBACK_WINDOWS_DEVICE_SKUS[seedInt % FALLBACK_WINDOWS_DEVICE_SKUS.length];
    const deviceName = `${sku.deviceNamePrefix}${md5Hex.slice(0, 7).toUpperCase()}`;
    const macAddress = `${sku.macOui}:${[md5Hex.slice(16, 18), md5Hex.slice(18, 20), md5Hex.slice(20, 22)].map((b) => b.toUpperCase()).join(':')}`;
    let charSum = 0;
    let hash32 = 0;
    for (let i = 0; i < cleanId.length; i += 1) {
        const code = cleanId.charCodeAt(i);
        charSum += code;
        hash32 = (Math.imul(31, hash32) + code) | 0;
    }
    const seeds = {
        audioFp: (charSum % 2000) - 1000 || 1,
        clientRectFp: (Math.abs(hash32) % 20000) - 10000 || 1,
        canvasMark: Number.parseInt(md5Hex.slice(8, 16), 16) % 10000
    };
    const fallbackGeo = FALLBACK_COUNTRY_TIMEZONES[cleanCountry] || FALLBACK_COUNTRY_TIMEZONES.US;
    const jitterLat = Number((fallbackGeo.lat + (((seedInt % 1000) - 500) * 0.00004)).toFixed(6));
    const jitterLon = Number((fallbackGeo.lon + ((((seedInt >>> 10) % 1000) - 500) * 0.00004)).toFixed(6));
    return {
        id: cleanId,
        profileId: cleanId,
        title: safeTitle,
        os: 'windows',
        targetOs: 'windows',
        browserFamily: 'firefox',
        proxy: null,
        geoip: false,
        humanize: false,
        headless: false,
        useSharedBrowser: false,
        profileDir: '',
        storageStatePath: '',
        locale: null,
        timezoneId: null,
        country: null,
        webrtc_ip: null,
        geolocation: null,
        ff_version: null,
        window: [1360, 900],
        preset: null,
        presetId: sku.presetId,
        deviceModel: sku.deviceModel,
        deviceName,
        macAddress,
        resolvedLocale: 'en-US',
        resolvedLanguages: ['en-US', 'en'],
        acceptLanguage: 'en-US,en;q=0.9',
        resolvedTimezoneId: timezone || fallbackGeo.timezone,
        resolvedGeolocation: {
            country: cleanCountry,
            city: city || fallbackGeo.city,
            latitude: jitterLat,
            longitude: jitterLon,
            accuracy: 25
        },
        renderingPolicy: {
            canvasNoise: true,
            blockWebgpu: true
        },
        firefox_user_prefs: { ...REQUIRED_VAULT_PARITY_PREFS },
        securityPolicy: {
            portScanProtection: { enabled: true, allowedPorts: [] },
            canvasSkipHosts: [
                'canva.com', 'www.canva.com', 'figma.com', 'www.figma.com',
                'photopea.com', 'www.photopea.com', 'docs.google.com',
                'sheets.google.com', 'slides.google.com', 'excalidraw.com', 'miro.com'
            ],
            skipCpuSoftwareCanvasMask: true
        },
        hardwareProfile: {
            deviceModel: sku.deviceModel,
            deviceName,
            productType: deviceName,
            cpuModel: sku.cpuModel,
            gpuModel: sku.gpuModel,
            ramGb: sku.ramGb,
            vramGb: sku.vramGb,
            storageGb: sku.storageGb,
            architecture: sku.architecture,
            osVersion: sku.osVersion,
            macAddress,
            webgpuAdapterInfo: { ...sku.webgpuAdapterInfo }
        },
        seeds,
        _autoProvisioned: true,
        createdAt: ts,
        updatedAt: ts
    };
}

function sha256Hex(input) {
    const data = Buffer.isBuffer(input) ? input : Buffer.from(String(input ?? ''), 'utf8');
    return crypto.createHash('sha256').update(data).digest('hex');
}

function normalizeEmail(raw) {
    return String(raw || '').trim().toLowerCase();
}

function profileIdForAccount(email) {
    const h = crypto.createHash('sha1').update(String(email || '')).digest('hex').slice(0, 12);
    return `acct-${h}`;
}

function toIso(val) {
    if (!val) return null;
    if (val instanceof Date) return Number.isFinite(val.getTime()) ? val.toISOString() : null;
    const d = new Date(val);
    return Number.isFinite(d.getTime()) ? d.toISOString() : null;
}

function pickNonEmptyString(next, prev = null) {
    if (next === null || next === undefined) return prev;
    const s = String(next).trim();
    return s ? s : prev;
}

function maskPhone(rawPhone) {
    const s = String(rawPhone || '').trim();
    if (!s) return null;
    if (s.length <= 4) return '***';
    const prefix = s.startsWith('+') ? s.slice(0, Math.min(4, s.length - 4)) : s.slice(0, Math.min(3, s.length - 4));
    return `${prefix}***${s.slice(-4)}`;
}

function parseSignupSnFromProxyUsername(username) {
    const m = /scanner\+([A-Z0-9]+)/i.exec(String(username || ''));
    return m ? m[1] : null;
}

function extractTotpSecret(secretOrUri) {
    let secret = String(secretOrUri || '').trim();
    if (secret.startsWith('otpauth://')) {
        try {
            secret = new URL(secret).searchParams.get('secret') || '';
        } catch {
            secret = '';
        }
    }
    return secret.trim();
}

function normalizeIp(rawIp) {
    const s = String(rawIp || '').trim();
    if (!s) return '';
    if (s.startsWith('::ffff:')) return s.slice(7);
    return s;
}

function parseOptionalTimestamp(raw, fieldName = 'timestamp') {
    if (raw === null || raw === undefined || raw === '') return null;
    if (raw instanceof Date) {
        if (!Number.isFinite(raw.getTime())) {
            throw makeError(`Invalid ${fieldName} timestamp`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        return raw.toISOString();
    }
    if (typeof raw === 'number') {
        if (!Number.isFinite(raw)) {
            throw makeError(`Invalid ${fieldName} timestamp`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const ms = Math.abs(raw) < 1e12 ? Math.trunc(raw * 1000) : Math.trunc(raw);
        const d = new Date(ms);
        if (!Number.isFinite(d.getTime())) {
            throw makeError(`Invalid ${fieldName} timestamp`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        return d.toISOString();
    }
    const s = String(raw).trim();
    if (!s) return null;
    if (/^-?\d+(\.\d+)?$/.test(s)) {
        const num = Number(s);
        if (!Number.isFinite(num)) {
            throw makeError(`Invalid ${fieldName} timestamp`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const ms = Math.abs(num) < 1e12 ? Math.trunc(num * 1000) : Math.trunc(num);
        const d = new Date(ms);
        if (!Number.isFinite(d.getTime())) {
            throw makeError(`Invalid ${fieldName} timestamp`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        return d.toISOString();
    }
    const d = new Date(s);
    if (!Number.isFinite(d.getTime())) {
        throw makeError(`Invalid ${fieldName} timestamp`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    return d.toISOString();
}

function parseOptionalPid(pid) {
    if (pid === null || pid === undefined || pid === '' || typeof pid === 'boolean') return null;
    const n = Number(pid);
    if (!Number.isInteger(n) || n <= 0) return null;
    return n;
}

function ipv4ToInt(ip) {
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let num = 0;
    for (const part of parts) {
        if (!/^\d{1,3}$/.test(part)) return null;
        const n = Number(part);
        if (n < 0 || n > 255) return null;
        num = (num << 8) | n;
    }
    return num >>> 0;
}

function ipv6ToBigInt(rawIp) {
    const ip = String(rawIp || '').trim().toLowerCase();
    if (!net.isIPv6(ip)) return null;
    const zoneIdx = ip.indexOf('%');
    const clean = zoneIdx >= 0 ? ip.slice(0, zoneIdx) : ip;
    const halves = clean.split('::');
    if (halves.length > 2) return null;

    const parseGroupList = (str) => {
        if (!str) return [];
        const parts = str.split(':');
        const out = [];
        for (let i = 0; i < parts.length; i += 1) {
            const p = parts[i];
            if (p.includes('.') && i === parts.length - 1) {
                const v4 = ipv4ToInt(p);
                if (v4 === null) return null;
                out.push((v4 >>> 16) & 0xffff, v4 & 0xffff);
            } else {
                if (!/^[0-9a-f]{1,4}$/.test(p)) return null;
                out.push(parseInt(p, 16));
            }
        }
        return out;
    };

    const left = parseGroupList(halves[0]);
    const right = halves.length === 2 ? parseGroupList(halves[1]) : [];
    if (left === null || right === null) return null;

    let groups;
    if (halves.length === 2) {
        const missing = 8 - (left.length + right.length);
        if (missing < 0) return null;
        groups = [...left, ...new Array(missing).fill(0), ...right];
    } else {
        if (left.length !== 8) return null;
        groups = left;
    }

    let result = 0n;
    for (const g of groups) {
        result = (result << 16n) | BigInt(g);
    }
    return result;
}

function isValidCidrOrIp(raw) {
    const target = normalizeIp(raw);
    if (!target) return false;
    if (!target.includes('/')) {
        return net.isIP(target) !== 0;
    }
    const parts = target.split('/');
    if (parts.length !== 2) return false;
    const [netAddr, prefixStr] = parts;
    if (!/^\d{1,3}$/.test(prefixStr)) return false;
    const prefix = Number(prefixStr);
    if (net.isIPv4(netAddr)) return prefix >= 0 && prefix <= 32;
    if (net.isIPv6(netAddr)) return prefix >= 0 && prefix <= 128;
    return false;
}

function ipMatchesCidr(rawIp, cidrOrIp) {
    const ip = normalizeIp(rawIp);
    const target = normalizeIp(cidrOrIp);
    if (!ip || !target) return false;
    if (!target.includes('/')) {
        if (net.isIPv4(ip) && net.isIPv4(target)) {
            return ipv4ToInt(ip) === ipv4ToInt(target);
        }
        if (net.isIPv6(ip) && net.isIPv6(target)) {
            return ipv6ToBigInt(ip) === ipv6ToBigInt(target);
        }
        return false;
    }
    const parts = target.split('/');
    if (parts.length !== 2) return false;
    const [netAddr, prefixStr] = parts;
    if (!/^\d{1,3}$/.test(prefixStr)) return false;
    const prefix = Number(prefixStr);
    if (net.isIPv4(ip) && net.isIPv4(netAddr) && prefix >= 0 && prefix <= 32) {
        const mask = prefix === 0 ? 0 : (~0 << (32 - prefix)) >>> 0;
        return (ipv4ToInt(ip) & mask) === (ipv4ToInt(netAddr) & mask);
    }
    if (net.isIPv6(ip) && net.isIPv6(netAddr) && prefix >= 0 && prefix <= 128) {
        const ipBig = ipv6ToBigInt(ip);
        const netBig = ipv6ToBigInt(netAddr);
        if (ipBig === null || netBig === null) return false;
        if (prefix === 0) return true;
        const shift = BigInt(128 - prefix);
        return (ipBig >> shift) === (netBig >> shift);
    }
    return false;
}

function makeError(message, statusCode, code, extra = {}) {
    return Object.assign(new Error(redactText(message)), { statusCode, code, ...extra });
}

function parseAccountPayloadRow(raw) {
    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
        return stripSecretKeys(raw);
    }
    if (typeof raw === 'string' && raw.trim()) {
        try {
            const parsed = JSON.parse(raw);
            if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
                return stripSecretKeys(parsed);
            }
        } catch {
            return {};
        }
    }
    return {};
}

function sanitizePlainAccountPayloadObject(node, depth = 0) {
    if (depth > 8) {
        throw makeError('payload nesting depth exceeds limit', 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    if (node === null || node === undefined) return null;
    if (typeof node === 'string') {
        assertNoNullByte(node, 'payload');
        return node;
    }
    if (typeof node === 'number') {
        return Number.isFinite(node) ? node : null;
    }
    if (typeof node === 'boolean') return node;
    if (Array.isArray(node)) {
        return node.map((item) => sanitizePlainAccountPayloadObject(item, depth + 1));
    }
    if (typeof node === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(node)) {
            if (UNSAFE_ACCOUNT_PAYLOAD_KEYS.has(k)) continue;
            assertNoNullByte(k, 'payload key');
            if (v === undefined) continue;
            out[k] = sanitizePlainAccountPayloadObject(v, depth + 1);
        }
        return out;
    }
    return null;
}

function validateAndNormalizeAccountPayload(rawPayload, { maxBytes = MAX_ACCOUNT_PAYLOAD_BYTES } = {}) {
    if (rawPayload === undefined || rawPayload === null) return null;
    if (typeof rawPayload !== 'object' || Array.isArray(rawPayload)) {
        throw makeError('payload must be a plain JSON object', 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    assertNoSecretKeys(rawPayload);
    let rawSerialized;
    try {
        rawSerialized = JSON.stringify(rawPayload);
    } catch {
        throw makeError('payload must be JSON-serializable', 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    if (typeof rawSerialized !== 'string') {
        throw makeError('payload must be a plain JSON object', 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    if (Buffer.byteLength(rawSerialized, 'utf8') > maxBytes) {
        throw makeError(`payload exceeds maximum size of ${maxBytes} bytes`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    const clean = sanitizePlainAccountPayloadObject(rawPayload, 0);
    const cleanSerialized = JSON.stringify(clean);
    if (Buffer.byteLength(cleanSerialized, 'utf8') > maxBytes) {
        throw makeError(`payload exceeds maximum size of ${maxBytes} bytes`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    return clean;
}

function assertNoNullByte(val, label = 'input') {
    if (typeof val === 'string' && val.includes('\0')) {
        throw makeError(`Invalid ${label}: null byte rejected`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
}

function parseStorageStateInput(input) {
    if (input === null || input === undefined) return null;
    if (typeof input === 'string') {
        const trimmed = input.trim();
        if (!trimmed) return null;
        try {
            return JSON.parse(trimmed);
        } catch {
            throw makeError('Invalid storageState JSON', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
    }
    if (typeof input === 'object') return input;
    throw makeError('Invalid storageState format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
}

function extractCookiesArray(storageState) {
    const parsed = typeof storageState === 'string'
        ? (() => { try { return JSON.parse(storageState); } catch { return null; } })()
        : storageState;
    if (!parsed) return [];
    if (Array.isArray(parsed)) return parsed;
    if (Array.isArray(parsed.cookies)) return parsed.cookies;
    return [];
}

const GOOGLE_AUTH_COOKIE_DOMAIN_RE = /(^|\.)(google\.com|youtube\.com)$/i;

export function countGoogleLoginCookies(storageState, nowMs = Date.now()) {
    const cookies = extractCookiesArray(storageState);
    const nowSec = nowMs / 1000;
    const seen = new Set();
    for (const c of cookies) {
        const name = String(c?.name || '').trim();
        if (!name || !GOOGLE_LOGIN_COOKIE_NAMES.has(name)) continue;
        if (c?.value === undefined || c?.value === null || String(c.value) === '') continue;
        const rawDomain = String(c?.domain || '').trim().toLowerCase();
        if (rawDomain && !GOOGLE_AUTH_COOKIE_DOMAIN_RE.test(rawDomain)) continue;
        const rawExp = c?.expires ?? c?.expirationDate;
        if (rawExp !== undefined && rawExp !== null && rawExp !== '' && rawExp !== -1) {
            const expNum = Number(rawExp);
            if (Number.isFinite(expNum) && expNum > 0) {
                const expSec = expNum > 1e12 ? expNum / 1000 : expNum;
                if (expSec <= nowSec) continue;
            }
        }
        seen.add(`${rawDomain || '.google.com'}::${name}`);
    }
    return seen.size;
}

function resolveSpecSchemaVersion(spec) {
    if (!spec || typeof spec !== 'object' || Array.isArray(spec)) return 1;
    const explicit = Number(spec.schemaVersion);
    if (Number.isInteger(explicit) && explicit >= 1) return explicit;
    if (spec.immutable && typeof spec.immutable === 'object' && !Array.isArray(spec.immutable)) {
        return PROFILE_SPEC_SCHEMA_VERSION;
    }
    return 1;
}

function normalizeOptionalSha256(raw, fieldName = 'sha256') {
    if (raw === null || raw === undefined) return null;
    const s = String(raw).trim().toLowerCase();
    if (!s) return null;
    if (!SHA256_HEX_RE.test(s)) {
        throw makeError(`Invalid ${fieldName} format`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    return s;
}

export function stripMachinePathsFromProfileSpec(profileSpec) {
    if (!profileSpec || typeof profileSpec !== 'object' || Array.isArray(profileSpec)) {
        throw makeError('profileSpec must be an object', 400, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    const cloned = JSON.parse(JSON.stringify(profileSpec));
    cloned.profileDir = '';
    cloned.storageStatePath = '';
    return cloned;
}

function redactStringsDeep(value, depth = 0) {
    if (depth > 16 || value === null || value === undefined) return value;
    if (typeof value === 'string') return redactText(value);
    if (Array.isArray(value)) return value.map((item) => redactStringsDeep(item, depth + 1));
    if (typeof value === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(value)) {
            out[k] = redactStringsDeep(v, depth + 1);
        }
        return out;
    }
    return value;
}

function sanitizeAuditDetail(detail) {
    if (!detail || typeof detail !== 'object') return {};
    const stripped = stripSecretKeys(detail);
    return redactStringsDeep(stripped);
}

function getGrantProxyKekBuffer(kekRing, version) {
    const ver = Number(version);
    const hex = kekRing?.keys?.[ver];
    if (!Number.isInteger(ver) || ver < 1 || !hex || !/^[a-f0-9]{64}$/i.test(String(hex).trim())) {
        throw makeError(`KEK version ${ver} not found in key ring`, 500, 'vault_kek_version_missing');
    }
    return Buffer.from(String(hex).trim(), 'hex');
}

function encryptGrantProxyOverride(kekRing, proxyObj, { accountId, grantId }) {
    const kekVersion = Number(kekRing?.activeVersion);
    const kekBuf = getGrantProxyKekBuffer(kekRing, kekVersion);
    const iv = crypto.randomBytes(PROXY_GCM_IV_LEN);
    const aad = buildVaultAad({
        table: 'account_grants_proxy',
        entityId: accountId,
        recordId: grantId,
        kekVersion
    });
    const plainBuf = Buffer.from(JSON.stringify(proxyObj), 'utf8');
    const cipher = crypto.createCipheriv('aes-256-gcm', kekBuf, iv);
    cipher.setAAD(aad);
    const ciphertext = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
    const authTag = cipher.getAuthTag();
    return {
        encBuf: Buffer.concat([iv, authTag, ciphertext]),
        kekVersion
    };
}

function decryptGrantProxyOverride(kekRing, encRaw, { accountId, grantId, kekVersion }) {
    const buf = Buffer.isBuffer(encRaw) ? encRaw : Buffer.from(encRaw || '');
    if (buf.length < PROXY_GCM_IV_LEN + PROXY_GCM_TAG_LEN) {
        throw makeError('Corrupted proxy override ciphertext', 500, VAULT_ERROR_CODES.INVALID_INPUT);
    }
    const ver = Number(kekVersion);
    const kekBuf = getGrantProxyKekBuffer(kekRing, ver);
    const iv = buf.subarray(0, PROXY_GCM_IV_LEN);
    const authTag = buf.subarray(PROXY_GCM_IV_LEN, PROXY_GCM_IV_LEN + PROXY_GCM_TAG_LEN);
    const ciphertext = buf.subarray(PROXY_GCM_IV_LEN + PROXY_GCM_TAG_LEN);
    const aad = buildVaultAad({
        table: 'account_grants_proxy',
        entityId: accountId,
        recordId: grantId,
        kekVersion: ver
    });
    const decipher = crypto.createDecipheriv('aes-256-gcm', kekBuf, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(authTag);
    const plainJson = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
    return JSON.parse(plainJson);
}

function sanitizeSafeRotationError(rawErr) {
    if (!rawErr) return null;
    return redactText(String(rawErr))
        .replace(/(https?:\/\/[^\s"'`?]+)\?[^\s"'`#]+/gi, '$1?[REDACTED]')
        .slice(0, 300);
}

function mapSafeProxyOverrideSummary(metaJson, updatedAt = null, updatedBy = null) {
    if (!metaJson || typeof metaJson !== 'object' || Array.isArray(metaJson)) {
        return null;
    }
    const clean = stripSecretKeys(metaJson);
    const rawRot = clean.lastRotationStatus && typeof clean.lastRotationStatus === 'object' && !Array.isArray(clean.lastRotationStatus)
        ? stripSecretKeys(clean.lastRotationStatus)
        : null;
    const rawRotStatus = rawRot ? (rawRot.status ?? rawRot.httpStatus) : null;
    const rotStatusNum = rawRotStatus !== null && rawRotStatus !== undefined && rawRotStatus !== ''
        ? Number(rawRotStatus)
        : null;
    const safeLastRotationStatus = rawRot
        ? {
            ok: Boolean(rawRot.ok),
            status: Number.isFinite(rotStatusNum) ? Math.trunc(rotStatusNum) : null,
            rotatedAt: toIso(rawRot.rotatedAt) ?? (rawRot.rotatedAt ? String(rawRot.rotatedAt).trim() || null : null),
            error: sanitizeSafeRotationError(rawRot.error)
        }
        : null;
    return {
        ...clean,
        enabled: clean.enabled !== false,
        lastRotatedAt: toIso(clean.lastRotatedAt) ?? (clean.lastRotatedAt ? String(clean.lastRotatedAt).trim() || null : null),
        lastRotationStatus: safeLastRotationStatus,
        updatedAt: toIso(updatedAt) ?? clean.updatedAt ?? null,
        updatedBy: updatedBy || clean.updatedBy || null
    };
}

export function createAccountVaultStore({
    db,
    kekRing,
    blobStore,
    nowFn = null,
    logger = null,
    defaultExecutionPolicy = 'cloud_only',
    defaultTenantId = DEFAULT_TENANT_ID,
    defaultProductId = DEFAULT_PRODUCT_ID,
    defaultIncludeRevealCredentials = false
}) {
    if (!db || typeof db.query !== 'function') {
        throw new Error('createAccountVaultStore requires a db client with query()');
    }
    if (!kekRing || typeof kekRing !== 'object') {
        throw new Error('createAccountVaultStore requires kekRing');
    }
    if (!blobStore || typeof blobStore.putBlob !== 'function' || typeof blobStore.getBlob !== 'function') {
        throw new Error('createAccountVaultStore requires blobStore');
    }

    const normalizeExecutionPolicyInput = (raw, fallback = 'cloud_only') => {
        assertNoNullByte(raw, 'executionPolicy');
        if (raw === null || raw === undefined || String(raw).trim() === '') return fallback;
        const clean = String(raw).trim().toLowerCase();
        if (!VALID_EXECUTION_POLICY_SET.has(clean)) {
            throw makeError(`Invalid executionPolicy: ${clean}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        return clean;
    };

    const normalizeScopeIdentifier = (raw, fallback, label) => {
        assertNoNullByte(raw, label);
        if (raw === null || raw === undefined) return fallback;
        const clean = String(raw).trim();
        if (!clean) return fallback;
        if (clean.length > 128 || !/^[a-zA-Z0-9._:@/-]{1,128}$/.test(clean)) {
            throw makeError(`Invalid ${label}: ${clean}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        return clean;
    };

    const storeDefaultExecutionPolicy = normalizeExecutionPolicyInput(defaultExecutionPolicy, 'cloud_only');
    const storeDefaultTenantId = normalizeScopeIdentifier(defaultTenantId, DEFAULT_TENANT_ID, 'tenantId');
    const storeDefaultProductId = normalizeScopeIdentifier(defaultProductId, DEFAULT_PRODUCT_ID, 'productId');
    const storeDefaultIncludeReveal = Boolean(defaultIncludeRevealCredentials);

    const useDbClock = typeof nowFn !== 'function';
    const clockFn = typeof nowFn === 'function' ? nowFn : () => new Date();

    async function resolveTxNow(client) {
        if (!useDbClock) {
            return clockFn();
        }
        try {
            const { rows } = await client.query('SELECT NOW() AS db_now');
            const raw = rows?.[0]?.db_now;
            if (raw) {
                const d = raw instanceof Date ? raw : new Date(raw);
                if (Number.isFinite(d.getTime())) return d;
            }
        } catch {
            // Fallback for minimal mock DB drivers in isolated unit tests
        }
        return clockFn();
    }

    async function withTx(fn) {
        if (typeof db.withTransaction === 'function') {
            return db.withTransaction(fn);
        }
        if (typeof db.pool?.connect === 'function' || typeof db.connect === 'function') {
            const connector = typeof db.connect === 'function' ? db : db.pool;
            const client = await connector.connect();
            try {
                await client.query('BEGIN');
                const res = await fn(client);
                await client.query('COMMIT');
                return res;
            } catch (err) {
                try { await client.query('ROLLBACK'); } catch { /* ignore */ }
                throw err;
            } finally {
                client.release();
            }
        }
        await db.query('BEGIN');
        try {
            const res = await fn(db);
            await db.query('COMMIT');
            return res;
        } catch (err) {
            try { await db.query('ROLLBACK'); } catch { /* ignore */ }
            throw err;
        }
    }

    async function writeAudit(client, {
        action,
        actor = 'system',
        actorType = 'system',
        tokenId = null,
        machineId = null,
        accountId = null,
        deviceId = null,
        ip = null,
        ok = true,
        detail = {}
    }) {
        const cleanDetail = sanitizeAuditDetail(detail);
        const safeTokenId = tokenId && UUID_RE.test(String(tokenId)) ? String(tokenId) : null;
        const safeAccountId = accountId && UUID_RE.test(String(accountId)) ? String(accountId) : null;
        await client.query(
            `INSERT INTO vault.audit_logs (
                action, actor, actor_type, token_id, machine_id, account_id, device_id, ip, ok, detail_json
            ) VALUES ($1, $2, $3, $4::uuid, $5, $6::uuid, $7, $8, $9, $10::jsonb)`,
            [
                String(action || 'unknown'),
                redactText(String(actor || 'system')),
                String(actorType || 'system'),
                safeTokenId,
                machineId ? String(machineId) : null,
                safeAccountId,
                deviceId ? String(deviceId) : null,
                ip ? normalizeIp(ip) : null,
                Boolean(ok),
                JSON.stringify(cleanDetail)
            ]
        );
    }

    async function resolveAccountRow(client, accountIdOrEmail, { forUpdate = false } = {}) {
        assertNoNullByte(accountIdOrEmail, 'accountIdOrEmail');
        const raw = String(accountIdOrEmail || '').trim();
        if (!raw) return null;
        const lockSql = forUpdate ? ' FOR UPDATE' : '';
        if (UUID_RE.test(raw)) {
            const { rows } = await client.query(
                `SELECT * FROM vault.accounts WHERE id = $1::uuid${lockSql}`,
                [raw]
            );
            return rows[0] || null;
        }
        const lower = raw.toLowerCase();
        if (lower.includes('@')) {
            const { rows } = await client.query(
                `SELECT * FROM vault.accounts WHERE lower(email) = $1${lockSql}`,
                [lower]
            );
            return rows[0] || null;
        }
        const { rows } = await client.query(
            `SELECT * FROM vault.accounts WHERE acct_id = $1 OR lower(email) = $2${lockSql}`,
            [raw, lower]
        );
        return rows[0] || null;
    }

    async function runMigrations() {
        let v1Ready = false;
        let v2Ready = false;
        let v3Ready = false;
        let v4Ready = false;
        let v5Ready = false;
        let v5ProbeSupported = true;
        let v6Ready = false;
        let v6ProbeSupported = true;
        try {
            const probe = await db.query(
                `SELECT
                    (
                        to_regclass('vault.accounts') IS NOT NULL
                        AND to_regclass('vault.account_leases') IS NOT NULL
                        AND to_regclass('vault.audit_logs') IS NOT NULL
                        AND to_regclass('vault.machine_tokens') IS NOT NULL
                    ) AS v1_ready,
                    (
                        to_regclass('vault.resource_leases') IS NOT NULL
                        AND EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_attribute
                            WHERE attrelid = to_regclass('vault.devices')
                              AND attname = 'identity_sha256'
                              AND attnum > 0
                              AND NOT attisdropped
                        )
                        AND EXISTS (
                            SELECT 1
                            FROM pg_catalog.pg_attribute
                            WHERE attrelid = to_regclass('vault.devices')
                              AND attname = 'spec_schema_version'
                              AND attnum > 0
                              AND NOT attisdropped
                        )
                    ) AS v2_ready,
                    (
                        to_regclass('vault.account_grants') IS NOT NULL
                        AND to_regclass('vault.cloud_stream_sessions') IS NOT NULL
                    ) AS v3_ready,
                    (
                        EXISTS (
                            SELECT 1
                            FROM information_schema.columns
                            WHERE table_schema = 'vault'
                              AND table_name = 'account_grants'
                              AND column_name = 'proxy_override_meta_json'
                        )
                    ) AS v4_ready,
                    (
                        EXISTS (
                            SELECT 1
                            FROM information_schema.columns
                            WHERE table_schema = 'vault'
                              AND table_name = 'account_grants'
                              AND column_name = 'execution_policy'
                        )
                        AND EXISTS (
                            SELECT 1
                            FROM information_schema.columns
                            WHERE table_schema = 'vault'
                              AND table_name = 'accounts'
                              AND column_name = 'tenant_id'
                        )
                        AND EXISTS (
                            SELECT 1
                            FROM information_schema.columns
                            WHERE table_schema = 'vault'
                              AND table_name = 'cloud_stream_sessions'
                              AND column_name = 'tenant_id'
                        )
                    ) AS v5_ready,
                    (
                        EXISTS (
                            SELECT 1
                            FROM information_schema.columns
                            WHERE table_schema = 'vault'
                              AND table_name = 'accounts'
                              AND column_name = 'platform_type'
                        )
                        AND EXISTS (
                            SELECT 1
                            FROM information_schema.columns
                            WHERE table_schema = 'vault'
                              AND table_name = 'accounts'
                              AND column_name = 'payload_jsonb'
                        )
                    ) AS v6_ready`
            );
            const probeRow = probe.rows[0] || {};
            v1Ready = probeRow.v1_ready === true;
            v2Ready = probeRow.v2_ready === true;
            v3Ready = probeRow.v3_ready === true;
            v4Ready = probeRow.v4_ready === true;
            v5ProbeSupported = Object.prototype.hasOwnProperty.call(probeRow, 'v5_ready');
            v5Ready = v5ProbeSupported ? probeRow.v5_ready === true : true;
            v6ProbeSupported = Object.prototype.hasOwnProperty.call(probeRow, 'v6_ready');
            v6Ready = v6ProbeSupported ? probeRow.v6_ready === true : true;
        } catch {
            // Fall through to full migration on fresh databases
            v5ProbeSupported = true;
            v5Ready = false;
            v6ProbeSupported = true;
            v6Ready = false;
        }
        if (v1Ready && v2Ready && v3Ready && v4Ready && v5Ready && v6Ready) {
            await db.query('SELECT 1 FROM vault.accounts LIMIT 0');
            await db.query('SELECT 1 FROM vault.resource_leases LIMIT 0');
            await db.query('SELECT 1 FROM vault.account_grants LIMIT 0');
            await db.query('SELECT proxy_override_meta_json FROM vault.account_grants LIMIT 0');
            await db.query('SELECT 1 FROM vault.cloud_stream_sessions LIMIT 0');
            if (v5ProbeSupported) {
                await db.query('SELECT execution_policy, tenant_id, product_id FROM vault.account_grants LIMIT 0');
            }
            if (v6ProbeSupported) {
                await db.query('SELECT platform_type, payload_jsonb FROM vault.accounts LIMIT 0');
            }
            return { ok: true, skippedExisting: true };
        }
        if (!v1Ready) {
            const sql001 = fs.readFileSync(new URL('./migrations/001-account-vault.sql', import.meta.url), 'utf8');
            await db.query(sql001);
        }
        if (!v2Ready) {
            const sql002 = fs.readFileSync(
                new URL('./migrations/002-device-identity-and-resource-leases.sql', import.meta.url),
                'utf8'
            );
            await db.query(sql002);
        }
        if (!v3Ready) {
            const sql003 = fs.readFileSync(
                new URL('./migrations/003-account-grants-and-cloud-sessions.sql', import.meta.url),
                'utf8'
            );
            await db.query(sql003);
        }
        if (!v4Ready) {
            const sql004 = fs.readFileSync(
                new URL('./migrations/004-grant-proxy-overrides.sql', import.meta.url),
                'utf8'
            );
            await db.query(sql004);
        }
        if (!v5Ready) {
            const sql005 = fs.readFileSync(
                new URL('./migrations/005-execution-policy-and-tenants.sql', import.meta.url),
                'utf8'
            );
            await db.query(sql005);
        }
        if (!v6Ready) {
            const sql006 = fs.readFileSync(
                new URL('./migrations/006-generic-tenant-payload.sql', import.meta.url),
                'utf8'
            );
            await db.query(sql006);
        }
        return { ok: true };
    }

    async function createMachineToken({
        name,
        machineId,
        scopes,
        ownerUserId = null,
        allowedCidrs = null,
        expiresAt = null,
        actor = 'system',
        ip = null
    } = {}) {
        const cleanName = String(name || '').trim();
        const cleanMachineId = String(machineId || '').trim();
        assertNoNullByte(cleanName, 'token name');
        assertNoNullByte(cleanMachineId, 'machineId');
        if (!cleanName) throw makeError('Token name is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        if (!cleanMachineId) throw makeError('machineId is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        if (!Array.isArray(scopes) || scopes.length === 0) {
            throw makeError('At least one scope is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const normalizedScopes = [];
        for (const s of scopes) {
            const sc = String(s || '').trim();
            if (!VALID_SCOPE_SET.has(sc)) {
                throw makeError(`Invalid vault scope: ${sc}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            if (!normalizedScopes.includes(sc)) normalizedScopes.push(sc);
        }
        const normalizedCidrs = Array.isArray(allowedCidrs) && allowedCidrs.length > 0
            ? allowedCidrs.map((c) => String(c).trim()).filter(Boolean)
            : null;
        if (normalizedCidrs) {
            for (const cidr of normalizedCidrs) {
                if (!isValidCidrOrIp(cidr)) {
                    throw makeError(`Invalid CIDR or IP in allowedCidrs: ${cidr}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
                }
            }
        }
        const parsedExpiresIso = parseOptionalTimestamp(expiresAt, 'expiresAt');

        const prefixHex = crypto.randomBytes(4).toString('hex');
        const secret = crypto.randomBytes(32).toString('base64url');
        const token = `${MACHINE_TOKEN_PREFIX}${prefixHex}_${secret}`;
        const tokenPrefix = `${MACHINE_TOKEN_PREFIX}${prefixHex}`;
        const tokenHash = sha256Hex(token);
        const id = crypto.randomUUID();
        const now = clockFn();

        const record = await withTx(async (client) => {
            const { rows } = await client.query(
                `INSERT INTO vault.machine_tokens (
                    id, name, machine_id, token_prefix, token_hash, scopes,
                    owner_user_id, allowed_cidrs, expires_at, created_at
                ) VALUES ($1::uuid, $2, $3, $4, $5, $6::text[], $7, $8::text[], $9::timestamptz, $10::timestamptz)
                RETURNING id, name, machine_id, token_prefix, scopes, owner_user_id,
                    allowed_cidrs, expires_at, revoked_at, last_used_at, last_used_ip, created_at`,
                [
                    id,
                    cleanName,
                    cleanMachineId,
                    tokenPrefix,
                    tokenHash,
                    normalizedScopes,
                    ownerUserId ? String(ownerUserId) : null,
                    normalizedCidrs,
                    parsedExpiresIso,
                    now.toISOString()
                ]
            );
            const row = rows[0];
            await writeAudit(client, {
                action: 'machine_token.create',
                actor,
                actorType: 'admin',
                tokenId: row.id,
                machineId: cleanMachineId,
                ip,
                ok: true,
                detail: { name: cleanName, scopes: normalizedScopes, tokenPrefix }
            });
            return {
                id: row.id,
                name: row.name,
                machineId: row.machine_id,
                tokenPrefix: row.token_prefix,
                scopes: row.scopes,
                ownerUserId: row.owner_user_id,
                allowedCidrs: row.allowed_cidrs,
                expiresAt: toIso(row.expires_at),
                revokedAt: toIso(row.revoked_at),
                lastUsedAt: toIso(row.last_used_at),
                lastUsedIp: row.last_used_ip,
                createdAt: toIso(row.created_at)
            };
        });

        return { token, record };
    }

    async function verifyMachineToken(rawToken, { ip = null } = {}) {
        const raw = String(rawToken || '').trim();
        if (!raw || raw.includes('\0') || !raw.startsWith(MACHINE_TOKEN_PREFIX)) return null;
        const tokenHash = sha256Hex(raw);
        const { rows } = await db.query(
            `SELECT id, name, machine_id, scopes, owner_user_id, allowed_cidrs, expires_at, revoked_at
             FROM vault.machine_tokens
             WHERE token_hash = $1`,
            [tokenHash]
        );
        const row = rows[0];
        if (!row) return null;
        if (row.revoked_at !== null && row.revoked_at !== undefined) return null;
        const now = clockFn();
        if (row.expires_at && new Date(row.expires_at).getTime() <= now.getTime()) return null;
        if (Array.isArray(row.allowed_cidrs) && row.allowed_cidrs.length > 0) {
            if (!ip || !row.allowed_cidrs.some((cidr) => ipMatchesCidr(ip, cidr))) {
                return null;
            }
        }
        await db.query(
            `UPDATE vault.machine_tokens
             SET last_used_at = $2::timestamptz, last_used_ip = $3
             WHERE id = $1::uuid`,
            [row.id, now.toISOString(), ip ? normalizeIp(ip) : null]
        );
        return {
            id: row.id,
            name: row.name,
            machineId: row.machine_id,
            scopes: Array.isArray(row.scopes) ? row.scopes : [],
            ownerUserId: row.owner_user_id || null
        };
    }

    async function listMachineTokens() {
        const { rows } = await db.query(
            `SELECT id, name, machine_id, token_prefix, scopes, owner_user_id,
                    allowed_cidrs, expires_at, revoked_at, last_used_at, last_used_ip, created_at
             FROM vault.machine_tokens
             ORDER BY created_at DESC`
        );
        return rows.map((row) => ({
            id: row.id,
            name: row.name,
            machineId: row.machine_id,
            tokenPrefix: row.token_prefix,
            scopes: Array.isArray(row.scopes) ? row.scopes : [],
            ownerUserId: row.owner_user_id || null,
            allowedCidrs: row.allowed_cidrs || null,
            expiresAt: toIso(row.expires_at),
            revokedAt: toIso(row.revoked_at),
            lastUsedAt: toIso(row.last_used_at),
            lastUsedIp: row.last_used_ip || null,
            createdAt: toIso(row.created_at)
        }));
    }

    async function revokeMachineToken(id, { actor = 'system', ip = null } = {}) {
        const cleanId = String(id || '').trim();
        if (!UUID_RE.test(cleanId)) {
            throw makeError('Invalid machine token id', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const now = clockFn();
        return withTx(async (client) => {
            const { rows } = await client.query(
                `UPDATE vault.machine_tokens
                 SET revoked_at = COALESCE(revoked_at, $2::timestamptz)
                 WHERE id = $1::uuid
                 RETURNING id, name, machine_id, revoked_at`,
                [cleanId, now.toISOString()]
            );
            const row = rows[0];
            if (!row) {
                throw makeError('Machine token not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            await writeAudit(client, {
                action: 'machine_token.revoke',
                actor,
                actorType: 'admin',
                tokenId: row.id,
                machineId: row.machine_id,
                ip,
                ok: true,
                detail: { name: row.name }
            });
            return {
                ok: true,
                id: row.id,
                revokedAt: toIso(row.revoked_at)
            };
        });
    }

    function mapAccountRowToItem(row, nowMs) {
        const cooldownUntil = toIso(row.cooldown_until);
        const cooldownTs = cooldownUntil ? Date.parse(cooldownUntil) : NaN;
        const inCooldown = Boolean(Number.isFinite(cooldownTs) && cooldownTs > nowMs);
        const cooldownRemainingMs = inCooldown ? Math.max(0, cooldownTs - nowMs) : 0;

        const hasPassword = Boolean(row.has_password);
        const has2fa = Boolean(row.has_2fa);
        const hasRt = Boolean(row.has_rt);

        let remoteLease = null;
        let leaseStatus = 'idle';
        let leasePid = null;
        if (row.lease_status) {
            const expiresAtIso = toIso(row.lease_expires_at);
            const expiresAtMs = expiresAtIso ? Date.parse(expiresAtIso) : 0;
            const effectiveStatus = (row.lease_status === 'active' && expiresAtMs <= nowMs)
                ? 'expired'
                : row.lease_status;
            if (effectiveStatus === 'active') {
                leaseStatus = 'active';
                leasePid = row.lease_holder_pid ?? null;
            }
            remoteLease = {
                status: effectiveStatus,
                holderMachineId: row.lease_holder_machine_id,
                holderHostname: row.lease_holder_hostname || null,
                holderPid: row.lease_holder_pid ?? null,
                holderActor: row.lease_holder_actor,
                acquiredAt: toIso(row.lease_acquired_at),
                lastHeartbeatAt: toIso(row.lease_last_heartbeat_at),
                expiresAt: expiresAtIso,
                fencingToken: Number(row.lease_fencing_token),
                uncleanExitFlag: Boolean(row.lease_unclean_exit_flag)
            };
        }

        const primaryDeviceId = row.effective_device_id || null;
        const hasDevice = Boolean(primaryDeviceId);
        const canLaunch = Boolean(hasDevice || has2fa);
        const launchDisabledReason = canLaunch
            ? null
            : '该账号既无本地浏览器设备也未绑定 2FA，暂不可直接启动';

        const loginCookieCount = Number(row.latest_login_cookie_count || 0);
        const goodCookieCount = Number(row.good_login_cookie_count || 0);
        const hasGoodState = Boolean(row.good_snapshot_id);
        const hasStorageState = Boolean(row.latest_snapshot_id || hasGoodState);
        const sourcePayload = parseAccountPayloadRow(row.payload_jsonb);
        const sourceOperator = pickNonEmptyString(
            sourcePayload.operatorId ?? sourcePayload.promoUsername,
            null
        );

        return {
            id: row.id,
            email: normalizeEmail(row.email),
            acctId: row.acct_id,
            tenantId: pickNonEmptyString(row.tenant_id, DEFAULT_TENANT_ID),
            productId: pickNonEmptyString(row.product_id, DEFAULT_PRODUCT_ID),
            platformType: pickNonEmptyString(row.platform_type, DEFAULT_PLATFORM_TYPE),
            sourceOperator,
            sourcePayload,
            createdAt: toIso(row.created_at),
            stage: row.stage || null,
            lastEvent: row.last_event || null,
            gmailOk: row.gmail_ok === null || row.gmail_ok === undefined ? null : Boolean(row.gmail_ok),
            hasPassword,
            has2fa,
            hasRt,
            eligibility: row.eligibility || null,
            validationRequired: Boolean(row.validation_required),
            projectId: row.project_id || null,
            modelsCount: row.models_count === null || row.models_count === undefined ? null : Number(row.models_count),
            recoveryPhone: row.recovery_phone_mask || null,
            recoveryEmail: row.recovery_email || null,
            device: {
                primaryNativeProfileId: primaryDeviceId,
                matchedCount: hasDevice ? 1 : 0,
                selectionSource: hasDevice ? 'server' : 'none',
                hasProfileJson: hasDevice,
                hasStorageState,
                hasGoodState,
                loginCookieCount,
                goodCookieCount,
                deviceModel: row.device_model || null,
                leaseStatus,
                leasePid,
                activeJobId: null
            },
            remoteLease,
            exit: {
                sn: row.exit_sn || null,
                ip: row.exit_ip || null,
                org: row.exit_org || null,
                city: row.exit_city || null,
                country: row.exit_country || null,
                tunnelLost: Boolean(row.tunnel_lost_since),
                tunnelLostSince: toIso(row.tunnel_lost_since)
            },
            oauthMeta: hasRt ? {
                provider: 'antigravity',
                scope: row.oauth_scope || null,
                tierId: row.oauth_tier_id || null,
                expiresAt: toIso(row.oauth_expires_at)
            } : null,
            risk: row.risk || null,
            riskFlags: Array.isArray(row.risk_flags) ? row.risk_flags : [],
            cooldownUntil,
            inCooldown,
            cooldownRemainingMs,
            requiresLaunchConfirm: Boolean(inCooldown || row.risk),
            canLaunch,
            launchDisabledReason,
            lastCheckedAt: toIso(row.last_checked_at),
            rowVersion: Number(row.row_version || 1)
        };
    }

    const ACCOUNT_LIST_SQL = `
        SELECT
            a.id,
            a.email,
            a.acct_id,
            a.tenant_id,
            a.product_id,
            a.platform_type,
            a.payload_jsonb,
            a.created_at,
            a.stage,
            a.last_event,
            a.gmail_ok,
            a.primary_device_id,
            a.exit_sn,
            a.exit_ip,
            a.exit_org,
            a.exit_city,
            a.exit_country,
            a.tunnel_lost_since,
            a.recovery_phone_mask,
            a.recovery_email,
            COALESCE(ot.eligibility, a.eligibility) AS eligibility,
            (a.validation_required OR COALESCE(ot.validation_required, FALSE)) AS validation_required,
            COALESCE(ot.project_id, a.project_id) AS project_id,
            COALESCE(ot.models_count, a.models_count) AS models_count,
            a.risk,
            a.risk_flags,
            a.cooldown_until,
            a.last_checked_at,
            a.row_version,
            EXISTS (
                SELECT 1 FROM vault.account_credentials c
                WHERE c.account_id = a.id AND c.cred_type = 'password' AND c.is_current
            ) AS has_password,
            EXISTS (
                SELECT 1 FROM vault.account_credentials c
                WHERE c.account_id = a.id AND c.cred_type IN ('totp_secret', 'otpauth_uri') AND c.is_current
            ) AS has_2fa,
            (ot.id IS NOT NULL) AS has_rt,
            ot.scope AS oauth_scope,
            ot.tier_id AS oauth_tier_id,
            ot.expires_at AS oauth_expires_at,
            d.device_id AS effective_device_id,
            d.device_model,
            d.latest_snapshot_id,
            d.good_snapshot_id,
            ls.login_cookie_count AS latest_login_cookie_count,
            gs.login_cookie_count AS good_login_cookie_count,
            l.status AS lease_status,
            l.holder_machine_id AS lease_holder_machine_id,
            l.holder_hostname AS lease_holder_hostname,
            l.holder_pid AS lease_holder_pid,
            l.holder_actor AS lease_holder_actor,
            l.acquired_at AS lease_acquired_at,
            l.last_heartbeat_at AS lease_last_heartbeat_at,
            l.expires_at AS lease_expires_at,
            l.fencing_token AS lease_fencing_token,
            l.unclean_exit_flag AS lease_unclean_exit_flag
        FROM vault.accounts a
        LEFT JOIN vault.account_oauth_tokens ot
            ON ot.account_id = a.id AND ot.provider = 'antigravity' AND ot.is_current
        LEFT JOIN vault.devices d
            ON d.device_id = COALESCE(
                a.primary_device_id,
                (SELECT d2.device_id FROM vault.devices d2 WHERE d2.account_id = a.id ORDER BY d2.updated_at DESC LIMIT 1)
            )
            AND (d.account_id IS NULL OR d.account_id = a.id)
        LEFT JOIN vault.device_snapshots ls ON ls.id = d.latest_snapshot_id
        LEFT JOIN vault.device_snapshots gs ON gs.id = d.good_snapshot_id
        LEFT JOIN vault.account_leases l ON l.account_id = a.id
    `;

    async function listAccounts({
        stage = null,
        search = null,
        query = null,
        filter = null,
        productId = null,
        tenantId = null,
        operator = null
    } = {}) {
        const now = await resolveTxNow(db);
        const nowMs = now.getTime();
        const { rows } = await db.query(ACCOUNT_LIST_SQL);
        const allItems = rows.map((row) => mapAccountRowToItem(row, nowMs));

        allItems.sort((a, b) => {
            const score = (x) =>
                (x.device.leaseStatus === 'active' ? 1000 : 0) +
                (x.hasRt ? 200 : 0) +
                (x.device.hasGoodState || x.device.loginCookieCount >= 6 ? 100 : 0) +
                (x.has2fa ? 50 : 0) +
                (x.device.primaryNativeProfileId ? 20 : 0);
            const diff = score(b) - score(a);
            if (diff !== 0) return diff;
            const ta = a.lastCheckedAt ? Date.parse(a.lastCheckedAt) : 0;
            const tb = b.lastCheckedAt ? Date.parse(b.lastCheckedAt) : 0;
            if (Number.isFinite(ta) && Number.isFinite(tb) && tb !== ta) return tb - ta;
            return a.email.localeCompare(b.email);
        });

        const byProduct = {};
        const byTenant = {};
        for (const item of allItems) {
            const pKey = item.productId || DEFAULT_PRODUCT_ID;
            const tKey = item.tenantId || DEFAULT_TENANT_ID;
            byProduct[pKey] = (byProduct[pKey] || 0) + 1;
            byTenant[tKey] = (byTenant[tKey] || 0) + 1;
        }

        const summary = {
            total: allItems.length,
            withPassword: allItems.filter((x) => x.hasPassword).length,
            with2fa: allItems.filter((x) => x.has2fa).length,
            withRt: allItems.filter((x) => x.hasRt).length,
            readyCount: allItems.filter((x) => x.eligibility === 'ready' || x.gmailOk === true).length,
            withDevice: allItems.filter((x) => Boolean(x.device.primaryNativeProfileId)).length,
            withRisk: allItems.filter((x) => Boolean(x.risk || x.inCooldown)).length,
            tunnelLost: allItems.filter((x) => x.exit.tunnelLost).length,
            activeLeases: allItems.filter((x) => x.device.leaseStatus === 'active').length,
            byProduct,
            byTenant
        };

        let items = allItems;
        const cleanStage = stage ? String(stage).trim().toLowerCase() : '';
        if (cleanStage && cleanStage !== 'all') {
            items = items.filter((x) => String(x.stage || '').toLowerCase() === cleanStage);
        }

        const cleanProductId = productId ? String(productId).trim().toLowerCase() : '';
        if (cleanProductId && cleanProductId !== 'all') {
            items = items.filter((x) => String(x.productId || DEFAULT_PRODUCT_ID).toLowerCase() === cleanProductId);
        }

        const cleanTenantId = tenantId ? String(tenantId).trim().toLowerCase() : '';
        if (cleanTenantId && cleanTenantId !== 'all') {
            items = items.filter((x) => String(x.tenantId || DEFAULT_TENANT_ID).toLowerCase() === cleanTenantId);
        }

        const cleanOperator = operator ? String(operator).trim().toLowerCase() : '';
        if (cleanOperator && cleanOperator !== 'all') {
            items = items.filter((x) => String(x.sourceOperator || '').toLowerCase() === cleanOperator);
        }

        const f = filter ? String(filter).trim().toLowerCase() : '';
        if (f && f !== 'all') {
            if (f === 'has_2fa') items = items.filter((x) => x.has2fa);
            else if (f === 'has_rt') items = items.filter((x) => x.hasRt);
            else if (f === 'has_device') items = items.filter((x) => Boolean(x.device.primaryNativeProfileId));
            else if (f === 'good_login') items = items.filter((x) => x.device.hasGoodState || x.device.loginCookieCount >= 6);
            else if (f === 'risk') items = items.filter((x) => Boolean(x.risk || x.inCooldown));
            else if (f === 'tunnel_lost') items = items.filter((x) => x.exit.tunnelLost);
            else if (f === 'running') items = items.filter((x) => x.device.leaseStatus === 'active');
        }

        const q = String(search ?? query ?? '').trim().toLowerCase();
        if (q) {
            items = items.filter((x) =>
                x.email.includes(q) ||
                x.acctId.toLowerCase().includes(q) ||
                String(x.device.primaryNativeProfileId || '').toLowerCase().includes(q) ||
                String(x.exit.sn || '').toLowerCase().includes(q) ||
                String(x.exit.ip || '').toLowerCase().includes(q) ||
                String(x.exit.org || '').toLowerCase().includes(q) ||
                String(x.exit.city || '').toLowerCase().includes(q) ||
                String(x.recoveryPhone || '').toLowerCase().includes(q) ||
                String(x.stage || '').toLowerCase().includes(q) ||
                String(x.productId || '').toLowerCase().includes(q) ||
                String(x.tenantId || '').toLowerCase().includes(q) ||
                String(x.sourceOperator || '').toLowerCase().includes(q) ||
                String(x.platformType || '').toLowerCase().includes(q) ||
                String(x.sourcePayload?.note || '').toLowerCase().includes(q)
            );
        }

        return {
            configured: true,
            mode: 'server',
            generatedAt: now.toISOString(),
            summary,
            items
        };
    }

    async function getAccount(accountIdOrEmail) {
        assertNoNullByte(accountIdOrEmail, 'accountIdOrEmail');
        const raw = String(accountIdOrEmail || '').trim();
        if (!raw) return null;
        const nowMs = (await resolveTxNow(db)).getTime();
        let sql;
        let params;
        if (UUID_RE.test(raw)) {
            sql = `${ACCOUNT_LIST_SQL} WHERE a.id = $1::uuid`;
            params = [raw];
        } else {
            const lower = raw.toLowerCase();
            sql = `${ACCOUNT_LIST_SQL} WHERE lower(a.email) = $1 OR a.acct_id = $2`;
            params = [lower, raw];
        }
        const { rows } = await db.query(sql, params);
        return rows[0] ? mapAccountRowToItem(rows[0], nowMs) : null;
    }

    async function ingestAccount({
        email,
        acctId = null,
        tenantId = undefined,
        productId = undefined,
        platformType = undefined,
        payload = undefined,
        expectedSourceOperator = undefined,
        expectedPromoUserId = undefined,
        allowOriginReassign = false,
        credentials = null,
        oauthToken = null,
        event = null,
        accountPatch = null,
        phoneUsage = null,
        historicalEventOnly = false,
        rotate = false,
        machineId = null,
        actor = 'system',
        ip = null
    } = {}) {
        assertNoNullByte(email, 'email');
        assertNoNullByte(acctId, 'acctId');
        assertNoNullByte(machineId, 'machineId');
        assertNoNullByte(expectedSourceOperator, 'expectedSourceOperator');
        assertNoNullByte(expectedPromoUserId, 'expectedPromoUserId');
        const normEmail = normalizeEmail(email);
        if (!normEmail || !normEmail.includes('@')) {
            throw makeError('Valid email is required for ingestAccount', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const cleanExpectedSourceOperator = pickNonEmptyString(expectedSourceOperator, null);
        const cleanExpectedPromoUserId = pickNonEmptyString(expectedPromoUserId, null);
        const canReassignOrigin = allowOriginReassign === true;

        if (event !== null && event !== undefined) {
            assertNoSecretKeys(event);
        }
        if (accountPatch !== null && accountPatch !== undefined) {
            assertNoSecretKeys(accountPatch);
        }
        if (phoneUsage !== null && phoneUsage !== undefined) {
            assertNoSecretKeys(phoneUsage);
        }

        const patchObj = (accountPatch && typeof accountPatch === 'object' && !Array.isArray(accountPatch))
            ? accountPatch
            : {};
        const rawTenantId = tenantId !== undefined ? tenantId : (patchObj.tenantId ?? patchObj.tenant_id);
        const rawProductId = productId !== undefined ? productId : (patchObj.productId ?? patchObj.product_id);
        const rawPlatformType = platformType !== undefined ? platformType : (patchObj.platformType ?? patchObj.platform_type);
        const rawPayload = payload !== undefined
            ? payload
            : (patchObj.payload !== undefined ? patchObj.payload : patchObj.payload_jsonb);

        const hasExplicitTenantId = rawTenantId !== undefined && rawTenantId !== null && String(rawTenantId).trim() !== '';
        const explicitTenantId = hasExplicitTenantId
            ? normalizeScopeIdentifier(rawTenantId, storeDefaultTenantId, 'tenantId')
            : null;
        const hasExplicitProductId = rawProductId !== undefined && rawProductId !== null && String(rawProductId).trim() !== '';
        const explicitProductId = hasExplicitProductId
            ? normalizeScopeIdentifier(rawProductId, storeDefaultProductId, 'productId')
            : null;
        const hasExplicitPlatformType = rawPlatformType !== undefined && rawPlatformType !== null && String(rawPlatformType).trim() !== '';
        const explicitPlatformType = hasExplicitPlatformType
            ? normalizeScopeIdentifier(rawPlatformType, DEFAULT_PLATFORM_TYPE, 'platformType')
            : null;
        const cleanIncomingPayload = validateAndNormalizeAccountPayload(rawPayload);

        const resolvedAcctId = String(acctId || '').trim() || profileIdForAccount(normEmail);

        return withTx(async (client) => {
            let account = await resolveAccountRow(client, normEmail, { forUpdate: true });
            const accountExistedBefore = Boolean(account);
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();
            const patch = patchObj;
            const evObj = (event && typeof event === 'object') ? event : null;

            const patchStage = pickNonEmptyString(patch.stage ?? evObj?.stage, null);
            const patchLastEvent = pickNonEmptyString(
                patch.lastEvent ?? evObj?.eventType ?? evObj?.event_type ?? evObj?.event ?? patchStage,
                null
            );

            const insertTenantId = explicitTenantId || storeDefaultTenantId;
            const insertProductId = explicitProductId || storeDefaultProductId;
            const insertPlatformType = explicitPlatformType || DEFAULT_PLATFORM_TYPE;
            const insertPayload = cleanIncomingPayload || {};

            if (!account) {
                const newId = crypto.randomUUID();
                const { rows } = await client.query(
                    `INSERT INTO vault.accounts (
                        id, email, acct_id, stage, last_event, created_at, updated_at,
                        tenant_id, product_id, platform_type, payload_jsonb
                    ) VALUES ($1::uuid, $2, $3, $4, $5, $6::timestamptz, $6::timestamptz, $7, $8, $9, $10::jsonb)
                    RETURNING *`,
                    [
                        newId,
                        normEmail,
                        resolvedAcctId,
                        patchStage || 'created',
                        patchLastEvent,
                        nowIso,
                        insertTenantId,
                        insertProductId,
                        insertPlatformType,
                        JSON.stringify(insertPayload)
                    ]
                );
                account = rows[0];
            }

            // Build account projection update (skip clobbering newer state when replaying historical ledger events)
            const nextStage = historicalEventOnly
                ? account.stage
                : pickNonEmptyString(patch.stage ?? evObj?.stage, account.stage);
            const nextLastEvent = historicalEventOnly
                ? account.last_event
                : pickNonEmptyString(
                    patch.lastEvent ?? evObj?.eventType ?? evObj?.event_type ?? evObj?.event,
                    account.last_event
                );
            const gmailOkVal = historicalEventOnly
                ? account.gmail_ok
                : (typeof patch.gmailOk === 'boolean'
                    ? patch.gmailOk
                    : (typeof evObj?.gmailOk === 'boolean' ? evObj.gmailOk : account.gmail_ok));

            const nextExitSn = pickNonEmptyString(patch.exitSn ?? patch.exit ?? evObj?.exit, account.exit_sn);
            const nextExitIp = pickNonEmptyString(patch.exitIp ?? patch.exit_ip ?? evObj?.exitIp ?? evObj?.exit_ip, account.exit_ip);
            const nextExitOrg = pickNonEmptyString(patch.exitOrg ?? patch.exit_org ?? evObj?.exitOrg ?? evObj?.exit_org, account.exit_org);
            const nextExitCity = pickNonEmptyString(patch.exitCity ?? patch.exit_city ?? evObj?.exitCity ?? evObj?.exit_city, account.exit_city);
            const nextExitCountry = pickNonEmptyString(patch.exitCountry ?? patch.exit_country ?? evObj?.exitCountry ?? evObj?.exit_country, account.exit_country);
            const nextExitCarrier = pickNonEmptyString(patch.exitCarrier ?? patch.exit_carrier ?? evObj?.exitCarrier, account.exit_carrier);

            let nextTunnelLostSince = account.tunnel_lost_since;
            if (Object.prototype.hasOwnProperty.call(patch, 'tunnelLostSince')) {
                nextTunnelLostSince = parseOptionalTimestamp(patch.tunnelLostSince, 'tunnelLostSince');
            } else if (typeof patch.tunnelLost === 'boolean') {
                nextTunnelLostSince = patch.tunnelLost ? (account.tunnel_lost_since || nowIso) : null;
            }

            const nextRecoveryEmail = pickNonEmptyString(patch.recoveryEmail ?? patch.recovery_email ?? evObj?.recoveryEmail, account.recovery_email);
            const nextEligibility = pickNonEmptyString(
                patch.eligibility ?? oauthToken?.eligibility ?? evObj?.eligibility,
                account.eligibility
            );
            const nextValidationRequired = typeof patch.validationRequired === 'boolean'
                ? patch.validationRequired
                : (typeof oauthToken?.validationRequired === 'boolean'
                    ? oauthToken.validationRequired
                    : (typeof oauthToken?.validation_required === 'boolean'
                        ? oauthToken.validation_required
                        : (nextEligibility === 'ready'
                            ? false
                            : (nextEligibility === 'verification' ? true : account.validation_required))));
            const nextProjectId = pickNonEmptyString(
                patch.projectId ?? patch.project_id ?? oauthToken?.projectId ?? oauthToken?.project_id ?? evObj?.projectId,
                account.project_id
            );
            const nextModelsCount = typeof patch.modelsCount === 'number'
                ? patch.modelsCount
                : (typeof oauthToken?.modelsCount === 'number'
                    ? oauthToken.modelsCount
                    : (typeof oauthToken?.models_count === 'number' ? oauthToken.models_count : account.models_count));

            let nextRisk = account.risk;
            if (!historicalEventOnly) {
                if (Object.prototype.hasOwnProperty.call(patch, 'risk')) {
                    nextRisk = patch.risk ? String(patch.risk).trim() : null;
                } else if (evObj?.eventType === 'risk-cleared' || evObj?.event === 'risk-cleared') {
                    nextRisk = null;
                } else if (evObj?.risk) {
                    nextRisk = String(evObj.risk).trim();
                }
            }

            const nextRiskFlags = (!historicalEventOnly && Array.isArray(patch.riskFlags))
                ? patch.riskFlags
                : (Array.isArray(account.risk_flags) ? account.risk_flags : []);

            let nextCooldownUntil = account.cooldown_until;
            if (!historicalEventOnly) {
                if (Object.prototype.hasOwnProperty.call(patch, 'cooldownUntil')) {
                    nextCooldownUntil = parseOptionalTimestamp(patch.cooldownUntil, 'cooldownUntil');
                } else if (evObj && Object.prototype.hasOwnProperty.call(evObj, 'cooldownUntil')) {
                    nextCooldownUntil = parseOptionalTimestamp(evObj.cooldownUntil, 'cooldownUntil');
                }
            }

            const nextLastCheckedAt = historicalEventOnly
                ? (account.last_checked_at ? toIso(account.last_checked_at) : nowIso)
                : (parseOptionalTimestamp(
                    patch.lastCheckedAt ?? evObj?.occurredAt ?? evObj?.occurred_at,
                    'lastCheckedAt'
                ) || nowIso);

            let recoveryEnc = account.recovery_phone_enc;
            let recoveryIv = account.recovery_phone_iv;
            let recoveryTag = account.recovery_phone_auth_tag;
            let recoveryDek = account.recovery_phone_wrapped_dek;
            let recoveryKekVer = account.recovery_phone_kek_version;
            let recoveryMask = account.recovery_phone_mask;
            const rawRecoveryPhone = patch.recoveryPhone ?? patch.recovery_phone ?? phoneUsage?.phoneE164 ?? phoneUsage?.phone;
            if (rawRecoveryPhone) {
                const sealedPhone = sealField(kekRing, String(rawRecoveryPhone).trim(), {
                    table: 'accounts',
                    entityId: account.id,
                    recordId: account.id
                });
                recoveryEnc = sealedPhone.ciphertext;
                recoveryIv = sealedPhone.iv;
                recoveryTag = sealedPhone.authTag;
                recoveryDek = sealedPhone.wrappedDek;
                recoveryKekVer = sealedPhone.kekVersion;
                recoveryMask = maskPhone(rawRecoveryPhone);
            }

            let nextPrimaryDeviceId = account.primary_device_id;
            const candidatePrimaryDev = pickNonEmptyString(patch.primaryDeviceId ?? patch.primary_device_id, null);
            if (candidatePrimaryDev) {
                assertNoNullByte(candidatePrimaryDev, 'primaryDeviceId');
                if (DEVICE_ID_RE.test(candidatePrimaryDev)) {
                    const devCheck = await client.query(
                        'SELECT device_id, account_id FROM vault.devices WHERE device_id = $1',
                        [candidatePrimaryDev]
                    );
                    const devRow = devCheck.rows[0];
                    if (devRow) {
                        if (devRow.account_id && devRow.account_id !== account.id) {
                            throw makeError(
                                '设备已归属其他账号，拒绝跨账号绑定 primaryDeviceId',
                                409,
                                VAULT_ERROR_CODES.LEASE_CONFLICT
                            );
                        }
                        nextPrimaryDeviceId = candidatePrimaryDev;
                    }
                }
            }

            const existingTenantId = pickNonEmptyString(account.tenant_id, null) || storeDefaultTenantId;
            const existingProductId = pickNonEmptyString(account.product_id, null) || storeDefaultProductId;
            const existingPlatformType = pickNonEmptyString(account.platform_type, null) || DEFAULT_PLATFORM_TYPE;
            const existingPayload = parseAccountPayloadRow(account.payload_jsonb);

            if (accountExistedBefore && !canReassignOrigin) {
                if (hasExplicitProductId && existingProductId !== explicitProductId) {
                    throw makeError(
                        'Account already exists under a different product origin',
                        409,
                        'account_origin_conflict'
                    );
                }
                if (hasExplicitTenantId && existingTenantId !== explicitTenantId) {
                    throw makeError(
                        'Account already exists under a different tenant origin',
                        409,
                        'account_origin_conflict'
                    );
                }
                const existingPromoUserId = pickNonEmptyString(existingPayload.promoUserId, null);
                if (cleanExpectedPromoUserId && existingPromoUserId && existingPromoUserId !== cleanExpectedPromoUserId) {
                    throw makeError(
                        'Account already belongs to another promo operator',
                        409,
                        'account_origin_conflict'
                    );
                }
                const existingSourceOperator = pickNonEmptyString(
                    existingPayload.operatorId ?? existingPayload.promoUsername,
                    null
                );
                if (cleanExpectedSourceOperator && existingSourceOperator && existingSourceOperator !== cleanExpectedSourceOperator) {
                    throw makeError(
                        'Account already belongs to another source operator',
                        409,
                        'account_origin_conflict'
                    );
                }
            }

            const nextTenantId = (!historicalEventOnly && hasExplicitTenantId)
                ? explicitTenantId
                : existingTenantId;
            const nextProductId = (!historicalEventOnly && hasExplicitProductId)
                ? explicitProductId
                : existingProductId;
            const nextPlatformType = (!historicalEventOnly && hasExplicitPlatformType)
                ? explicitPlatformType
                : existingPlatformType;
            const nextPayload = (!historicalEventOnly && cleanIncomingPayload)
                ? { ...existingPayload, ...cleanIncomingPayload }
                : existingPayload;
            const nextPayloadJson = JSON.stringify(nextPayload);
            if (Buffer.byteLength(nextPayloadJson, 'utf8') > MAX_ACCOUNT_PAYLOAD_BYTES) {
                throw makeError(
                    `merged payload exceeds maximum size of ${MAX_ACCOUNT_PAYLOAD_BYTES} bytes`,
                    400,
                    VAULT_ERROR_CODES.INVALID_INPUT
                );
            }

            await client.query(
                `UPDATE vault.accounts SET
                    stage = $2,
                    last_event = $3,
                    gmail_ok = $4,
                    primary_device_id = $5,
                    exit_sn = $6,
                    exit_ip = $7,
                    exit_org = $8,
                    exit_city = $9,
                    exit_country = $10,
                    exit_carrier = $11,
                    tunnel_lost_since = $12::timestamptz,
                    recovery_phone_enc = $13,
                    recovery_phone_iv = $14,
                    recovery_phone_auth_tag = $15,
                    recovery_phone_wrapped_dek = $16,
                    recovery_phone_kek_version = $17,
                    recovery_phone_mask = $18,
                    recovery_email = $19,
                    eligibility = $20,
                    validation_required = $21,
                    project_id = $22,
                    models_count = $23,
                    risk = $24,
                    risk_flags = $25::jsonb,
                    cooldown_until = $26::timestamptz,
                    last_checked_at = $27::timestamptz,
                    row_version = row_version + 1,
                    updated_at = $28::timestamptz,
                    tenant_id = $29,
                    product_id = $30,
                    platform_type = $31,
                    payload_jsonb = $32::jsonb
                 WHERE id = $1::uuid`,
                [
                    account.id,
                    nextStage,
                    nextLastEvent,
                    gmailOkVal,
                    nextPrimaryDeviceId,
                    nextExitSn,
                    nextExitIp,
                    nextExitOrg,
                    nextExitCity,
                    nextExitCountry,
                    nextExitCarrier,
                    nextTunnelLostSince,
                    recoveryEnc,
                    recoveryIv,
                    recoveryTag,
                    recoveryDek,
                    recoveryKekVer,
                    recoveryMask,
                    nextRecoveryEmail,
                    nextEligibility,
                    Boolean(nextValidationRequired),
                    nextProjectId,
                    nextModelsCount,
                    nextRisk,
                    JSON.stringify(nextRiskFlags),
                    nextCooldownUntil,
                    nextLastCheckedAt,
                    nowIso,
                    nextTenantId,
                    nextProductId,
                    nextPlatformType,
                    nextPayloadJson
                ]
            );

            let credentialsWritten = 0;
            let idempotentReplay = false;
            let sawCredInput = false;
            let allCredsMatchedExisting = true;

            if (credentials && typeof credentials === 'object') {
                const sourceVia = pickNonEmptyString(credentials.via ?? credentials.sourceVia, null);
                const credEntries = [
                    ['password', credentials.password],
                    ['totp_secret', credentials.totpSecret ?? credentials.totp_secret],
                    ['otpauth_uri', credentials.otpauthUri ?? credentials.otpauth_uri]
                ];
                for (const [credType, rawVal] of credEntries) {
                    if (!VAULT_CRED_TYPES.includes(credType)) continue;
                    const val = rawVal !== undefined && rawVal !== null ? String(rawVal) : '';
                    if (!val) continue;
                    sawCredInput = true;
                    const fp = hmacFingerprint(kekRing, val);
                    const { rows: curRows } = await client.query(
                        `SELECT id, version, fingerprint_sha256
                         FROM vault.account_credentials
                         WHERE account_id = $1::uuid AND cred_type = $2 AND is_current = TRUE
                         FOR UPDATE`,
                        [account.id, credType]
                    );
                    const cur = curRows[0];
                    if (cur) {
                        if (cur.fingerprint_sha256 === fp) {
                            continue;
                        }
                        allCredsMatchedExisting = false;
                        if (rotate === true) {
                            await client.query(
                                'UPDATE vault.account_credentials SET is_current = FALSE WHERE id = $1::uuid',
                                [cur.id]
                            );
                            const newCredId = crypto.randomUUID();
                            const sealed = sealField(kekRing, val, {
                                table: 'account_credentials',
                                entityId: account.id,
                                recordId: newCredId
                            });
                            await client.query(
                                `INSERT INTO vault.account_credentials (
                                    id, account_id, cred_type, version, is_current,
                                    ciphertext, iv, auth_tag, wrapped_dek, kek_version,
                                    fingerprint_sha256, source_via, created_at
                                ) VALUES ($1::uuid, $2::uuid, $3, $4, TRUE, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz)`,
                                [
                                    newCredId,
                                    account.id,
                                    credType,
                                    cur.version + 1,
                                    sealed.ciphertext,
                                    sealed.iv,
                                    sealed.authTag,
                                    sealed.wrappedDek,
                                    sealed.kekVersion,
                                    fp,
                                    sourceVia,
                                    nowIso
                                ]
                            );
                            credentialsWritten += 1;
                            await writeAudit(client, {
                                action: 'cred.rotate',
                                actor,
                                actorType: machineId ? 'machine' : 'system',
                                machineId,
                                accountId: account.id,
                                ip,
                                ok: true,
                                detail: { credType, version: cur.version + 1 }
                            });
                        }
                        // Iron rule: if rotate !== true and existing credential is non-empty, do NOT silently overwrite
                    } else {
                        allCredsMatchedExisting = false;
                        const { rows: maxRows } = await client.query(
                            `SELECT COALESCE(MAX(version), 0) AS max_v
                             FROM vault.account_credentials
                             WHERE account_id = $1::uuid AND cred_type = $2`,
                            [account.id, credType]
                        );
                        const nextVer = Number(maxRows[0]?.max_v || 0) + 1;
                        const newCredId = crypto.randomUUID();
                        const sealed = sealField(kekRing, val, {
                            table: 'account_credentials',
                            entityId: account.id,
                            recordId: newCredId
                        });
                        await client.query(
                            `INSERT INTO vault.account_credentials (
                                id, account_id, cred_type, version, is_current,
                                ciphertext, iv, auth_tag, wrapped_dek, kek_version,
                                fingerprint_sha256, source_via, created_at
                            ) VALUES ($1::uuid, $2::uuid, $3, $4, TRUE, $5, $6, $7, $8, $9, $10, $11, $12::timestamptz)`,
                            [
                                newCredId,
                                account.id,
                                credType,
                                nextVer,
                                sealed.ciphertext,
                                sealed.iv,
                                sealed.authTag,
                                sealed.wrappedDek,
                                sealed.kekVersion,
                                fp,
                                sourceVia,
                                nowIso
                            ]
                        );
                        credentialsWritten += 1;
                        await writeAudit(client, {
                            action: 'cred.write',
                            actor,
                            actorType: machineId ? 'machine' : 'system',
                            machineId,
                            accountId: account.id,
                            ip,
                            ok: true,
                            detail: { credType, version: nextVer }
                        });
                    }
                }
            }

            const hasOauthMetaPatch = (
                patch.eligibility !== undefined
                || typeof patch.validationRequired === 'boolean'
                || patch.projectId !== undefined
                || patch.project_id !== undefined
                || typeof patch.modelsCount === 'number'
                || evObj?.eligibility !== undefined
                || evObj?.projectId !== undefined
                || Boolean(oauthToken && typeof oauthToken === 'object')
            );

            if (oauthToken && typeof oauthToken === 'object') {
                const refreshToken = oauthToken.refresh_token ?? oauthToken.refreshToken ?? '';
                const accessToken = oauthToken.access_token ?? oauthToken.accessToken ?? '';
                const idToken = oauthToken.id_token ?? oauthToken.idToken ?? '';
                const provider = String(oauthToken.provider || 'antigravity').trim() || 'antigravity';
                const tokMeta = [
                    oauthToken.scope ? String(oauthToken.scope) : null,
                    oauthToken.tier_id ?? oauthToken.tierId ?? null,
                    pickNonEmptyString(oauthToken.project_id ?? oauthToken.projectId, nextProjectId),
                    pickNonEmptyString(oauthToken.eligibility, nextEligibility),
                    Boolean(
                        typeof oauthToken.validation_required === 'boolean'
                            ? oauthToken.validation_required
                            : (typeof oauthToken.validationRequired === 'boolean'
                                ? oauthToken.validationRequired
                                : nextValidationRequired)
                    ),
                    typeof (oauthToken.models_count ?? oauthToken.modelsCount) === 'number'
                        ? (oauthToken.models_count ?? oauthToken.modelsCount)
                        : (typeof nextModelsCount === 'number' ? nextModelsCount : null),
                    parseOptionalTimestamp(oauthToken.expires_at ?? oauthToken.expiresAt, 'oauthToken.expiresAt')
                ];
                if (refreshToken || accessToken || idToken) {
                    const payloadObj = {
                        refresh_token: refreshToken ? String(refreshToken) : '',
                        access_token: accessToken ? String(accessToken) : '',
                        id_token: idToken ? String(idToken) : ''
                    };
                    const payloadJson = JSON.stringify(payloadObj);
                    const fp = hmacFingerprint(kekRing, payloadJson);
                    const { rows: tokRows } = await client.query(
                        `SELECT id, version, fingerprint_sha256
                         FROM vault.account_oauth_tokens
                         WHERE account_id = $1::uuid AND provider = $2 AND is_current = TRUE
                         FOR UPDATE`,
                        [account.id, provider]
                    );
                    const curTok = tokRows[0];
                    if (curTok && (curTok.fingerprint_sha256 === fp || rotate !== true)) {
                        await client.query(
                            `UPDATE vault.account_oauth_tokens
                             SET scope = COALESCE($2, scope),
                                 tier_id = COALESCE($3, tier_id),
                                 project_id = COALESCE($4, project_id),
                                 eligibility = COALESCE($5, eligibility),
                                 validation_required = $6,
                                 models_count = COALESCE($7, models_count),
                                 expires_at = COALESCE($8::timestamptz, expires_at),
                                 updated_at = $9::timestamptz
                             WHERE id = $1::uuid`,
                            [curTok.id, ...tokMeta, nowIso]
                        );
                    } else if (!curTok || rotate === true) {
                        let nextVer = 1;
                        if (curTok) {
                            await client.query(
                                'UPDATE vault.account_oauth_tokens SET is_current = FALSE WHERE id = $1::uuid',
                                [curTok.id]
                            );
                            nextVer = curTok.version + 1;
                        } else {
                            const { rows: maxTok } = await client.query(
                                `SELECT COALESCE(MAX(version), 0) AS max_v
                                 FROM vault.account_oauth_tokens
                                 WHERE account_id = $1::uuid AND provider = $2`,
                                [account.id, provider]
                            );
                            nextVer = Number(maxTok[0]?.max_v || 0) + 1;
                        }
                        const tokId = crypto.randomUUID();
                        const sealed = sealField(kekRing, payloadJson, {
                            table: 'account_oauth_tokens',
                            entityId: account.id,
                            recordId: tokId
                        });
                        await client.query(
                            `INSERT INTO vault.account_oauth_tokens (
                                id, account_id, provider, version, is_current,
                                payload_enc, iv, auth_tag, wrapped_dek, kek_version,
                                fingerprint_sha256, scope, tier_id, project_id, eligibility,
                                validation_required, models_count, expires_at, created_at, updated_at
                            ) VALUES (
                                $1::uuid, $2::uuid, $3, $4, TRUE,
                                $5, $6, $7, $8, $9,
                                $10, $11, $12, $13, $14,
                                $15, $16, $17::timestamptz, $18::timestamptz, $18::timestamptz
                            )`,
                            [
                                tokId,
                                account.id,
                                provider,
                                nextVer,
                                sealed.ciphertext,
                                sealed.iv,
                                sealed.authTag,
                                sealed.wrappedDek,
                                sealed.kekVersion,
                                fp,
                                ...tokMeta,
                                nowIso
                            ]
                        );
                        credentialsWritten += 1;
                        await writeAudit(client, {
                            action: curTok ? 'cred.rotate' : 'cred.write',
                            actor,
                            actorType: machineId ? 'machine' : 'system',
                            machineId,
                            accountId: account.id,
                            ip,
                            ok: true,
                            detail: { credType: `oauth:${provider}`, version: nextVer }
                        });
                    }
                } else {
                    const { rows: tokRows } = await client.query(
                        `SELECT id, version, fingerprint_sha256
                         FROM vault.account_oauth_tokens
                         WHERE account_id = $1::uuid AND provider = $2 AND is_current = TRUE
                         FOR UPDATE`,
                        [account.id, provider]
                    );
                    const curTok = tokRows[0];
                    if (curTok) {
                        await client.query(
                            `UPDATE vault.account_oauth_tokens
                             SET scope = COALESCE($2, scope),
                                 tier_id = COALESCE($3, tier_id),
                                 project_id = COALESCE($4, project_id),
                                 eligibility = COALESCE($5, eligibility),
                                 validation_required = $6,
                                 models_count = COALESCE($7, models_count),
                                 expires_at = COALESCE($8::timestamptz, expires_at),
                                 updated_at = $9::timestamptz
                             WHERE id = $1::uuid`,
                            [curTok.id, ...tokMeta, nowIso]
                        );
                    }
                }
            } else if (hasOauthMetaPatch) {
                const { rows: tokRows } = await client.query(
                    `SELECT id, version, fingerprint_sha256
                     FROM vault.account_oauth_tokens
                     WHERE account_id = $1::uuid AND provider = $2 AND is_current = TRUE
                     FOR UPDATE`,
                    [account.id, 'antigravity']
                );
                const curTok = tokRows[0];
                if (curTok) {
                    const syncTokMeta = [
                        null,
                        null,
                        nextProjectId,
                        nextEligibility,
                        Boolean(nextValidationRequired),
                        typeof nextModelsCount === 'number' ? nextModelsCount : null,
                        null
                    ];
                    await client.query(
                        `UPDATE vault.account_oauth_tokens
                         SET scope = COALESCE($2, scope),
                             tier_id = COALESCE($3, tier_id),
                             project_id = COALESCE($4, project_id),
                             eligibility = COALESCE($5, eligibility),
                             validation_required = $6,
                             models_count = COALESCE($7, models_count),
                             expires_at = COALESCE($8::timestamptz, expires_at),
                             updated_at = $9::timestamptz
                         WHERE id = $1::uuid`,
                        [curTok.id, ...syncTokMeta, nowIso]
                    );
                }
            }

            let eventRecorded = false;
            if (evObj) {
                const clientEventId = pickNonEmptyString(evObj.clientEventId ?? evObj.client_event_id, null);
                const eventType = String(evObj.eventType ?? evObj.event_type ?? evObj.event ?? 'account_event').trim();
                const evStage = pickNonEmptyString(evObj.stage, nextStage);
                const rawPayload = (evObj.payload && typeof evObj.payload === 'object') ? evObj.payload : evObj;
                const cleanPayload = stripSecretKeys(rawPayload);
                const occurredAt = parseOptionalTimestamp(evObj.occurredAt ?? evObj.occurred_at, 'event.occurredAt') || nowIso;

                if (clientEventId) {
                    const { rows: evRows } = await client.query(
                        `INSERT INTO vault.account_events (
                            account_id, client_event_id, event_type, stage, payload_json,
                            machine_id, occurred_at, ingested_at
                        ) VALUES ($1::uuid, $2, $3, $4, $5::jsonb, $6, $7::timestamptz, $8::timestamptz)
                        ON CONFLICT (client_event_id) DO NOTHING
                        RETURNING id`,
                        [
                            account.id,
                            clientEventId,
                            eventType,
                            evStage,
                            JSON.stringify(cleanPayload),
                            machineId ? String(machineId) : null,
                            occurredAt,
                            nowIso
                        ]
                    );
                    if (evRows.length > 0) {
                        eventRecorded = true;
                    } else if (credentialsWritten === 0) {
                        idempotentReplay = true;
                    }
                } else {
                    await client.query(
                        `INSERT INTO vault.account_events (
                            account_id, event_type, stage, payload_json, machine_id, occurred_at, ingested_at
                        ) VALUES ($1::uuid, $2, $3, $4::jsonb, $5, $6::timestamptz, $7::timestamptz)`,
                        [
                            account.id,
                            eventType,
                            evStage,
                            JSON.stringify(cleanPayload),
                            machineId ? String(machineId) : null,
                            occurredAt,
                            nowIso
                        ]
                    );
                    eventRecorded = true;
                }
            }

            if (phoneUsage && typeof phoneUsage === 'object') {
                const phoneE164 = String(phoneUsage.phoneE164 ?? phoneUsage.phone_e164 ?? phoneUsage.phone ?? '').trim();
                if (phoneE164) {
                    const puClientEventId = pickNonEmptyString(phoneUsage.clientEventId ?? phoneUsage.client_event_id, null);
                    const puKind = String(phoneUsage.kind || 'recovery-phone').trim();
                    const puDeviceId = pickNonEmptyString(phoneUsage.deviceId ?? phoneUsage.device_id, null);
                    const puCarrier = pickNonEmptyString(phoneUsage.carrier, null);
                    const puOk = phoneUsage.ok === undefined ? true : Boolean(phoneUsage.ok);
                    const puDetail = stripSecretKeys(phoneUsage.detail ?? phoneUsage.detail_json ?? {});
                    const puOccurred = parseOptionalTimestamp(phoneUsage.occurredAt ?? phoneUsage.occurred_at, 'phoneUsage.occurredAt') || nowIso;
                    if (puClientEventId) {
                        await client.query(
                            `INSERT INTO vault.phone_usage_events (
                                client_event_id, phone_e164, account_id, kind, device_id,
                                carrier, ok, detail_json, occurred_at, ingested_at
                            ) VALUES ($1, $2, $3::uuid, $4, $5, $6, $7, $8::jsonb, $9::timestamptz, $10::timestamptz)
                            ON CONFLICT (client_event_id) DO NOTHING`,
                            [
                                puClientEventId,
                                phoneE164,
                                account.id,
                                puKind,
                                puDeviceId,
                                puCarrier,
                                puOk,
                                JSON.stringify(puDetail),
                                puOccurred,
                                nowIso
                            ]
                        );
                    } else {
                        await client.query(
                            `INSERT INTO vault.phone_usage_events (
                                phone_e164, account_id, kind, device_id, carrier,
                                ok, detail_json, occurred_at, ingested_at
                            ) VALUES ($1, $2::uuid, $3, $4, $5, $6, $7::jsonb, $8::timestamptz, $9::timestamptz)`,
                            [
                                phoneE164,
                                account.id,
                                puKind,
                                puDeviceId,
                                puCarrier,
                                puOk,
                                JSON.stringify(puDetail),
                                puOccurred,
                                nowIso
                            ]
                        );
                    }
                }
            }

            if (!evObj && sawCredInput && allCredsMatchedExisting && credentialsWritten === 0) {
                idempotentReplay = true;
            }

            return {
                accountId: account.id,
                email: normEmail,
                tenantId: nextTenantId,
                productId: nextProductId,
                platformType: nextPlatformType,
                idempotentReplay,
                credentialsWritten,
                eventRecorded
            };
        });
    }

    async function decryptAccountField(account, wantField) {
        if (wantField === 'password') {
            const { rows } = await db.query(
                `SELECT id, ciphertext, iv, auth_tag, wrapped_dek, kek_version
                 FROM vault.account_credentials
                 WHERE account_id = $1::uuid AND cred_type = 'password' AND is_current = TRUE`,
                [account.id]
            );
            const row = rows[0];
            if (!row) {
                throw makeError('Password not found for account', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            const plain = openField(kekRing, row, {
                table: 'account_credentials',
                entityId: account.id,
                recordId: row.id
            }).toString('utf8');
            return { email: normalizeEmail(account.email), field: wantField, value: plain };
        }

        if (wantField === 'otpauth_uri' || wantField === 'totp_secret' || wantField === 'totp_code') {
            const credTypes = wantField === 'otpauth_uri'
                ? ['otpauth_uri']
                : ['totp_secret', 'otpauth_uri'];
            const { rows } = await db.query(
                `SELECT id, cred_type, ciphertext, iv, auth_tag, wrapped_dek, kek_version
                 FROM vault.account_credentials
                 WHERE account_id = $1::uuid AND cred_type = ANY($2::text[]) AND is_current = TRUE
                 ORDER BY CASE WHEN cred_type = 'totp_secret' THEN 0 ELSE 1 END
                 LIMIT 1`,
                [account.id, credTypes]
            );
            const row = rows[0];
            if (!row) {
                throw makeError('TOTP credential not found for account', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            const rawPlain = openField(kekRing, row, {
                table: 'account_credentials',
                entityId: account.id,
                recordId: row.id
            }).toString('utf8');

            if (wantField === 'otpauth_uri') {
                return { email: normalizeEmail(account.email), field: wantField, value: rawPlain };
            }

            const secret = extractTotpSecret(rawPlain);
            if (!secret) {
                throw makeError('Empty TOTP secret', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            if (wantField === 'totp_secret') {
                return { email: normalizeEmail(account.email), field: wantField, value: secret };
            }

            const totp = generateTotpCode(secret, { nowMs: clockFn().getTime() });
            return {
                email: normalizeEmail(account.email),
                field: wantField,
                value: totp.code,
                remainingSec: totp.remainingSec,
                periodSec: totp.periodSec
            };
        }

        if (wantField === 'recovery_phone') {
            if (!account.recovery_phone_enc || !account.recovery_phone_iv || !account.recovery_phone_auth_tag || !account.recovery_phone_wrapped_dek) {
                throw makeError('Recovery phone not found for account', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            const plainPhone = openField(kekRing, {
                ciphertext: account.recovery_phone_enc,
                iv: account.recovery_phone_iv,
                auth_tag: account.recovery_phone_auth_tag,
                wrapped_dek: account.recovery_phone_wrapped_dek,
                kek_version: account.recovery_phone_kek_version
            }, {
                table: 'accounts',
                entityId: account.id,
                recordId: account.id
            }).toString('utf8');
            return { email: normalizeEmail(account.email), field: wantField, value: plainPhone };
        }

        // refresh_token, access_token, or id_token
        const { rows } = await db.query(
            `SELECT id, payload_enc, iv, auth_tag, wrapped_dek, kek_version
             FROM vault.account_oauth_tokens
             WHERE account_id = $1::uuid AND provider = 'antigravity' AND is_current = TRUE`,
            [account.id]
        );
        const tokRow = rows[0];
        if (!tokRow) {
            throw makeError('OAuth token not found for account', 404, VAULT_ERROR_CODES.NOT_FOUND);
        }
        const jsonText = openField(kekRing, {
            ciphertext: tokRow.payload_enc,
            iv: tokRow.iv,
            auth_tag: tokRow.auth_tag,
            wrapped_dek: tokRow.wrapped_dek,
            kek_version: tokRow.kek_version
        }, {
            table: 'account_oauth_tokens',
            entityId: account.id,
            recordId: tokRow.id
        }).toString('utf8');
        const parsed = JSON.parse(jsonText);
        const value = String(parsed?.[wantField] || '');
        if (!value) {
            throw makeError(`${wantField} not present for account`, 404, VAULT_ERROR_CODES.NOT_FOUND);
        }
        return { email: normalizeEmail(account.email), field: wantField, value };
    }

    async function revealSecret({
        accountIdOrEmail,
        field,
        actor = 'system',
        actorType = 'admin',
        tokenId = null,
        machineId = null,
        ip = null
    } = {}) {
        const wantField = String(field || '').trim();
        if (!VAULT_REVEAL_FIELDS.includes(wantField)) {
            throw makeError(`Unsupported reveal field: ${wantField}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const account = await resolveAccountRow(db, accountIdOrEmail);
        if (!account) {
            throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
        }

        const auditBase = {
            action: 'cred.reveal',
            actor,
            actorType,
            tokenId,
            machineId,
            accountId: account.id,
            ip
        };

        try {
            const revealed = await decryptAccountField(account, wantField);
            await writeAudit(db, { ...auditBase, ok: true, detail: { field: wantField } });
            return revealed;
        } catch (err) {
            try {
                await writeAudit(db, {
                    ...auditBase,
                    ok: false,
                    detail: { field: wantField, code: err?.code || 'error' }
                });
            } catch (auditErr) {
                logger?.warn?.('Audit write failed during revealSecret', redactText(String(auditErr?.message || '')));
            }
            throw err;
        }
    }

    async function revealWorkspaceCredentials({
        userId = null,
        accountId,
        fields,
        reason = '',
        actor = null,
        ip = null,
        isAdmin = false
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(reason, 'reason');
        assertNoNullByte(actor, 'actor');

        const cleanAccountId = String(accountId || '').trim();
        if (!cleanAccountId) {
            throw makeError('accountId is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        if (!Array.isArray(fields) || fields.length === 0) {
            throw makeError('fields must be a non-empty array', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const normalizedFields = [];
        for (const rawField of fields) {
            assertNoNullByte(rawField, 'field');
            const f = String(rawField || '').trim();
            if (!VALID_WORKSPACE_REVEAL_FIELD_SET.has(f)) {
                throw makeError(`Unsupported workspace reveal field: ${f}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            if (!normalizedFields.includes(f)) {
                normalizedFields.push(f);
            }
        }

        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';
        const cleanReason = String(reason || '').trim().slice(0, 200);
        const cleanActor = String(actor || (isAdmin ? 'admin' : cleanUserId) || 'system').trim() || 'system';

        let account = null;
        if (!isAdmin) {
            if (!cleanUserId) {
                throw makeError('Account grant required', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
            }
            const check = await checkUserAccountGrant({
                userId: cleanUserId,
                accountId: cleanAccountId,
                requiredPerm: 'reveal_credentials'
            });
            if (!check.allowed) {
                if (check.code === VAULT_ERROR_CODES.GRANT_EXPIRED) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
                throw makeError(
                    'Account grant does not permit credential reveal',
                    403,
                    check.code || VAULT_ERROR_CODES.GRANT_FORBIDDEN
                );
            }
            account = await resolveAccountRow(db, check.account.id);
        } else {
            account = await resolveAccountRow(db, cleanAccountId);
        }

        if (!account) {
            throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
        }

        const auditBase = {
            action: 'workspace.credentials.reveal',
            actor: cleanActor,
            actorType: isAdmin ? 'admin' : 'user',
            accountId: account.id,
            ip
        };

        try {
            const revealedFields = {};
            let totpSecondsRemaining = null;
            let totpPeriodSec = null;

            for (const wantField of normalizedFields) {
                try {
                    const decrypted = await decryptAccountField(account, wantField);
                    revealedFields[wantField] = decrypted.value;
                    if (wantField === 'totp_code') {
                        totpSecondsRemaining = decrypted.remainingSec;
                        totpPeriodSec = decrypted.periodSec;
                    }
                } catch (fieldErr) {
                    if (fieldErr?.statusCode === 404 || fieldErr?.code === VAULT_ERROR_CODES.NOT_FOUND) {
                        revealedFields[wantField] = null;
                    } else {
                        throw fieldErr;
                    }
                }
            }

            await writeAudit(db, {
                ...auditBase,
                ok: true,
                detail: {
                    targetType: 'account',
                    targetId: account.id,
                    userId: cleanUserId || null,
                    fields: normalizedFields,
                    reason: cleanReason
                }
            });

            const out = {
                accountId: account.id,
                email: normalizeEmail(account.email),
                fields: revealedFields
            };
            if (totpSecondsRemaining !== null) {
                out.totpSecondsRemaining = totpSecondsRemaining;
                out.totpPeriodSec = totpPeriodSec;
            }
            return out;
        } catch (err) {
            try {
                await writeAudit(db, {
                    ...auditBase,
                    ok: false,
                    detail: {
                        targetType: 'account',
                        targetId: account.id,
                        userId: cleanUserId || null,
                        fields: normalizedFields,
                        reason: cleanReason,
                        code: err?.code || 'error'
                    }
                });
            } catch (auditErr) {
                logger?.warn?.(
                    'Audit write failed during revealWorkspaceCredentials',
                    redactText(String(auditErr?.message || ''))
                );
            }
            throw err;
        }
    }

    async function acquireLease({
        accountIdOrEmail,
        deviceId = null,
        machineId,
        hostname = null,
        pid = null,
        actor = 'system',
        ttlSec = DEFAULT_LEASE_TTL_SEC,
        leaseToken = null,
        ip = null
    } = {}) {
        const cleanMachineId = String(machineId || '').trim();
        assertNoNullByte(cleanMachineId, 'machineId');
        assertNoNullByte(deviceId, 'deviceId');
        assertNoNullByte(hostname, 'hostname');
        if (!cleanMachineId) {
            throw makeError('machineId is required to acquire lease', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const ttl = Number(ttlSec);
        if (!Number.isFinite(ttl) || ttl < MIN_LEASE_TTL_SEC || ttl > MAX_LEASE_TTL_SEC) {
            throw makeError(
                `ttlSec must be between ${MIN_LEASE_TTL_SEC} and ${MAX_LEASE_TTL_SEC}`,
                400,
                VAULT_ERROR_CODES.INVALID_INPUT
            );
        }

        const cleanPid = parseOptionalPid(pid);

        return withTx(async (client) => {
            const account = await resolveAccountRow(client, accountIdOrEmail, { forUpdate: true });
            if (!account) {
                throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }

            const { rows: leaseRows } = await client.query(
                'SELECT * FROM vault.account_leases WHERE account_id = $1::uuid FOR UPDATE',
                [account.id]
            );
            const existing = leaseRows[0] || null;
            const now = await resolveTxNow(client);
            const nowMs = now.getTime();
            const expiresAt = new Date(nowMs + ttl * 1000);

            if (existing && existing.status === 'active') {
                const existingExpiresMs = new Date(existing.expires_at).getTime();
                if (existingExpiresMs > nowMs) {
                    if (
                        leaseToken &&
                        existing.lease_token_hash === sha256Hex(leaseToken) &&
                        existing.holder_machine_id === cleanMachineId
                    ) {
                        await client.query(
                            `UPDATE vault.account_leases
                             SET last_heartbeat_at = $2::timestamptz,
                                 expires_at = $3::timestamptz,
                                 holder_pid = COALESCE($4, holder_pid)
                             WHERE account_id = $1::uuid`,
                            [
                                account.id,
                                now.toISOString(),
                                expiresAt.toISOString(),
                                cleanPid
                            ]
                        );
                        return {
                            leaseToken,
                            fencingToken: Number(existing.fencing_token),
                            accountId: account.id,
                            deviceId: existing.device_id,
                            expiresAt: expiresAt.toISOString(),
                            previousLeaseExpiredUncleanly: Boolean(existing.unclean_exit_flag)
                        };
                    }

                    throw makeError('账号正被其他机器占用', 409, VAULT_ERROR_CODES.LEASE_CONFLICT, {
                        holder: {
                            machineId: existing.holder_machine_id,
                            hostname: existing.holder_hostname || null,
                            pid: existing.holder_pid ?? null,
                            actor: existing.holder_actor,
                            acquiredAt: toIso(existing.acquired_at),
                            lastHeartbeatAt: toIso(existing.last_heartbeat_at),
                            expiresAt: toIso(existing.expires_at),
                            fencingToken: Number(existing.fencing_token)
                        }
                    });
                }
            }

            const previousLeaseExpiredUncleanly = Boolean(
                existing &&
                existing.status === 'active' &&
                new Date(existing.expires_at).getTime() <= nowMs
            );

            const newLeaseToken = crypto.randomBytes(24).toString('base64url');
            const newTokenHash = sha256Hex(newLeaseToken);
            const nextFencing = existing ? Number(existing.fencing_token) + 1 : 1;
            const resolvedDeviceId = pickNonEmptyString(
                deviceId,
                existing?.device_id || account.primary_device_id || account.acct_id
            );

            await client.query(
                `INSERT INTO vault.account_leases (
                    account_id, device_id, lease_token_hash, fencing_token,
                    holder_machine_id, holder_hostname, holder_pid, holder_actor,
                    status, acquired_at, last_heartbeat_at, expires_at, released_at, unclean_exit_flag
                ) VALUES (
                    $1::uuid, $2, $3, $4,
                    $5, $6, $7, $8,
                    'active', $9::timestamptz, $9::timestamptz, $10::timestamptz, NULL, $11
                )
                ON CONFLICT (account_id) DO UPDATE SET
                    device_id = EXCLUDED.device_id,
                    lease_token_hash = EXCLUDED.lease_token_hash,
                    fencing_token = EXCLUDED.fencing_token,
                    holder_machine_id = EXCLUDED.holder_machine_id,
                    holder_hostname = EXCLUDED.holder_hostname,
                    holder_pid = EXCLUDED.holder_pid,
                    holder_actor = EXCLUDED.holder_actor,
                    status = 'active',
                    acquired_at = EXCLUDED.acquired_at,
                    last_heartbeat_at = EXCLUDED.last_heartbeat_at,
                    expires_at = EXCLUDED.expires_at,
                    released_at = NULL,
                    unclean_exit_flag = EXCLUDED.unclean_exit_flag`,
                [
                    account.id,
                    resolvedDeviceId,
                    newTokenHash,
                    nextFencing,
                    cleanMachineId,
                    hostname ? String(hostname) : null,
                    cleanPid,
                    String(actor || 'system'),
                    now.toISOString(),
                    expiresAt.toISOString(),
                    previousLeaseExpiredUncleanly
                ]
            );

            await writeAudit(client, {
                action: 'lease.acquire',
                actor,
                actorType: 'machine',
                machineId: cleanMachineId,
                accountId: account.id,
                deviceId: resolvedDeviceId,
                ip,
                ok: true,
                detail: { fencingToken: nextFencing, ttlSec: ttl, previousLeaseExpiredUncleanly }
            });

            return {
                leaseToken: newLeaseToken,
                fencingToken: nextFencing,
                accountId: account.id,
                deviceId: resolvedDeviceId,
                expiresAt: expiresAt.toISOString(),
                previousLeaseExpiredUncleanly
            };
        });
    }

    async function heartbeatLease({
        accountIdOrEmail,
        leaseToken,
        fencingToken,
        pid = null,
        machineId = null,
        ttlSec = DEFAULT_LEASE_TTL_SEC
    } = {}) {
        const ttl = Number(ttlSec);
        if (!Number.isFinite(ttl) || ttl < MIN_LEASE_TTL_SEC || ttl > MAX_LEASE_TTL_SEC) {
            throw makeError('Invalid ttlSec', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        if (!leaseToken) {
            throw makeError('leaseToken is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        assertNoNullByte(machineId, 'machineId');

        const cleanPid = parseOptionalPid(pid);

        return withTx(async (client) => {
            const account = await resolveAccountRow(client, accountIdOrEmail);
            if (!account) {
                throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            const { rows } = await client.query(
                'SELECT * FROM vault.account_leases WHERE account_id = $1::uuid FOR UPDATE',
                [account.id]
            );
            const row = rows[0];
            const now = await resolveTxNow(client);
            const nowMs = now.getTime();
            const nextExpiresAt = new Date(nowMs + ttl * 1000);
            if (
                !row ||
                row.status !== 'active' ||
                new Date(row.expires_at).getTime() <= nowMs ||
                row.lease_token_hash !== sha256Hex(leaseToken) ||
                Number(row.fencing_token) !== Number(fencingToken) ||
                (machineId && row.holder_machine_id !== String(machineId).trim())
            ) {
                throw makeError('租约已失效或已被其他管理员接管', 409, VAULT_ERROR_CODES.LEASE_REVOKED);
            }

            await client.query(
                `UPDATE vault.account_leases
                 SET last_heartbeat_at = $2::timestamptz,
                     expires_at = $3::timestamptz,
                     holder_pid = COALESCE($4, holder_pid)
                 WHERE account_id = $1::uuid`,
                [account.id, now.toISOString(), nextExpiresAt.toISOString(), cleanPid]
            );

            return {
                ok: true,
                expiresAt: nextExpiresAt.toISOString(),
                fencingToken: Number(row.fencing_token)
            };
        });
    }

    async function releaseLease({
        accountIdOrEmail,
        leaseToken,
        fencingToken,
        machineId = null,
        actor = 'system',
        ip = null
    } = {}) {
        if (!leaseToken) {
            throw makeError('leaseToken is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        assertNoNullByte(machineId, 'machineId');

        return withTx(async (client) => {
            const account = await resolveAccountRow(client, accountIdOrEmail);
            if (!account) {
                throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            const { rows } = await client.query(
                'SELECT * FROM vault.account_leases WHERE account_id = $1::uuid FOR UPDATE',
                [account.id]
            );
            const row = rows[0];
            const now = await resolveTxNow(client);
            const nowMs = now.getTime();
            if (
                !row ||
                row.status !== 'active' ||
                row.lease_token_hash !== sha256Hex(leaseToken) ||
                Number(row.fencing_token) !== Number(fencingToken) ||
                (machineId && row.holder_machine_id !== String(machineId).trim())
            ) {
                throw makeError('租约已失效或已被接管', 409, VAULT_ERROR_CODES.LEASE_REVOKED);
            }

            await client.query(
                `UPDATE vault.account_leases
                 SET status = 'released',
                     lease_token_hash = NULL,
                     released_at = $2::timestamptz,
                     unclean_exit_flag = FALSE
                 WHERE account_id = $1::uuid`,
                [account.id, now.toISOString()]
            );

            await writeAudit(client, {
                action: 'lease.release',
                actor,
                actorType: machineId ? 'machine' : 'system',
                machineId: machineId || row.holder_machine_id,
                accountId: account.id,
                deviceId: row.device_id,
                ip,
                ok: true,
                detail: {
                    fencingToken: Number(row.fencing_token),
                    wasExpired: new Date(row.expires_at).getTime() <= nowMs
                }
            });

            return { ok: true };
        });
    }

    async function forceReleaseLease({
        accountIdOrEmail,
        reason,
        actor = 'admin',
        ip = null
    } = {}) {
        const cleanReason = String(reason || '').trim();
        assertNoNullByte(cleanReason, 'reason');
        if (!cleanReason) {
            throw makeError('强制释放租约必须提供原因 reason', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        return withTx(async (client) => {
            const account = await resolveAccountRow(client, accountIdOrEmail, { forUpdate: true });
            if (!account) {
                throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            const { rows } = await client.query(
                'SELECT * FROM vault.account_leases WHERE account_id = $1::uuid FOR UPDATE',
                [account.id]
            );
            const existing = rows[0];
            const now = await resolveTxNow(client);
            const nextFencing = existing ? Number(existing.fencing_token) + 1 : 1;
            const targetDeviceId = existing?.device_id || account.primary_device_id || account.acct_id;

            await client.query(
                `INSERT INTO vault.account_leases (
                    account_id, device_id, lease_token_hash, fencing_token,
                    holder_machine_id, holder_hostname, holder_pid, holder_actor,
                    status, acquired_at, last_heartbeat_at, expires_at, released_at, unclean_exit_flag
                ) VALUES (
                    $1::uuid, $2, NULL, $3,
                    'admin-force-release', NULL, NULL, $4,
                    'force_released', $5::timestamptz, $5::timestamptz, $5::timestamptz, $5::timestamptz, FALSE
                )
                ON CONFLICT (account_id) DO UPDATE SET
                    status = 'force_released',
                    fencing_token = $3,
                    lease_token_hash = NULL,
                    released_at = $5::timestamptz,
                    unclean_exit_flag = FALSE`,
                [account.id, targetDeviceId, nextFencing, String(actor || 'admin'), now.toISOString()]
            );

            await writeAudit(client, {
                action: 'lease.force_release',
                actor,
                actorType: 'admin',
                machineId: existing?.holder_machine_id || null,
                accountId: account.id,
                deviceId: targetDeviceId,
                ip,
                ok: true,
                detail: {
                    reason: cleanReason,
                    fencingToken: nextFencing,
                    previousStatus: existing?.status || null,
                    previousHolderMachineId: existing?.holder_machine_id || null
                }
            });

            return {
                ok: true,
                fencingToken: nextFencing
            };
        });
    }

    async function pushDeviceBundle({
        accountIdOrEmail = null,
        deviceId,
        profileSpec = null,
        storageState = null,
        goodStorageState = null,
        storageMode = 'snapshot',
        leaseToken = null,
        fencingToken = null,
        baseRevision = null,
        forceOverwrite = false,
        requireLease = false,
        allowIdentityMigration = false,
        identitySha256 = null,
        camoufoxVersion = null,
        rejectOnGoodDowngrade = false,
        machineId = 'unknown',
        actor = 'system',
        ip = null
    } = {}) {
        const cleanDeviceId = String(deviceId || '').trim();
        if (!DEVICE_ID_RE.test(cleanDeviceId)) {
            throw makeError('Invalid deviceId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const cleanMode = String(storageMode || 'snapshot').trim();
        if (!VAULT_STORAGE_MODES.includes(cleanMode)) {
            throw makeError(`Invalid storageMode: ${cleanMode}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const explicitIdentitySha = normalizeOptionalSha256(identitySha256, 'identitySha256');
        const explicitCamoufoxVersion = pickNonEmptyString(camoufoxVersion, null);
        const parsedStorage = parseStorageStateInput(storageState);
        const parsedGoodStorage = parseStorageStateInput(goodStorageState);
        const createdBlobKeys = [];

        try {
            return await withTx(async (client) => {
                // Global lock ordering: accounts -> devices -> account_leases (prevents AB-BA deadlocks)
                let targetAccountLookup = accountIdOrEmail;
                if (!targetAccountLookup) {
                    const { rows: peekRows } = await client.query(
                        'SELECT account_id FROM vault.devices WHERE device_id = $1',
                        [cleanDeviceId]
                    );
                    if (peekRows[0]?.account_id) {
                        targetAccountLookup = peekRows[0].account_id;
                    }
                }

                let account = null;
                if (targetAccountLookup) {
                    account = await resolveAccountRow(client, targetAccountLookup, { forUpdate: true });
                    if (!account && accountIdOrEmail) {
                        throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
                    }
                }

                const { rows: devRows } = await client.query(
                    'SELECT * FROM vault.devices WHERE device_id = $1 FOR UPDATE',
                    [cleanDeviceId]
                );
                const existingDevice = devRows[0] || null;

                // S1: Prevent cross-account device hijacking & lease bypass
                if (existingDevice && existingDevice.account_id && account && existingDevice.account_id !== account.id) {
                    throw makeError(
                        '设备已归属其他账号，拒绝跨账号覆盖或抢占',
                        409,
                        VAULT_ERROR_CODES.LEASE_CONFLICT
                    );
                }

                const effectiveAccountId = account?.id || existingDevice?.account_id || null;
                if (!account && effectiveAccountId) {
                    account = await resolveAccountRow(client, effectiveAccountId, { forUpdate: true });
                }

                // Lease + fencing enforcement (evaluated against post-lock DB NOW())
                let now = await resolveTxNow(client);
                let nowMs = now.getTime();
                let nowIso = now.toISOString();

                const hasLeaseCredentials = (
                    (leaseToken !== null && leaseToken !== undefined && String(leaseToken) !== '') ||
                    (fencingToken !== null && fencingToken !== undefined)
                );
                if (effectiveAccountId) {
                    const { rows: leaseRows } = await client.query(
                        'SELECT * FROM vault.account_leases WHERE account_id = $1::uuid FOR UPDATE',
                        [effectiveAccountId]
                    );
                    const lease = leaseRows[0] || null;
                    now = await resolveTxNow(client);
                    nowMs = now.getTime();
                    nowIso = now.toISOString();
                    const activeLease = Boolean(
                        lease &&
                        lease.status === 'active' &&
                        new Date(lease.expires_at).getTime() > nowMs
                    );
                    const expiredActiveLease = Boolean(
                        lease &&
                        lease.status === 'active' &&
                        new Date(lease.expires_at).getTime() <= nowMs
                    );

                    if (hasLeaseCredentials) {
                        if (
                            !activeLease ||
                            !leaseToken ||
                            lease.lease_token_hash !== sha256Hex(leaseToken) ||
                            Number(lease.fencing_token) !== Number(fencingToken)
                        ) {
                            throw makeError('租约或 fencing_token 已失效，拒绝覆盖上传', 409, VAULT_ERROR_CODES.LEASE_REVOKED);
                        }
                    } else if (activeLease) {
                        throw makeError('账号当前持有活跃租约，上传必须携带匹配的 leaseToken 与 fencingToken', 409, VAULT_ERROR_CODES.LEASE_CONFLICT, {
                            holder: {
                                machineId: lease.holder_machine_id,
                                hostname: lease.holder_hostname || null,
                                pid: lease.holder_pid ?? null,
                                actor: lease.holder_actor,
                                expiresAt: toIso(lease.expires_at),
                                fencingToken: Number(lease.fencing_token)
                            }
                        });
                    } else if (
                        existingDevice &&
                        !forceOverwrite &&
                        lease &&
                        (lease.status === 'force_released' || expiredActiveLease)
                    ) {
                        // S2: After force-release or unclean expiry, unleased overwrites are rejected unless admin forceOverwrite
                        throw makeError(
                            '账号租约曾被强制释放或异常过期，未携带有效租约时拒绝覆盖上传',
                            409,
                            VAULT_ERROR_CODES.LEASE_REVOKED
                        );
                    } else if (requireLease) {
                        throw makeError('上传快照需要有效租约', 409, VAULT_ERROR_CODES.LEASE_REQUIRED);
                    }
                } else if (requireLease) {
                    throw makeError('上传快照需要关联账号并持有有效租约', 409, VAULT_ERROR_CODES.LEASE_REQUIRED);
                }

                const { rows: revRows } = await client.query(
                    'SELECT COALESCE(MAX(revision), 0) AS max_rev FROM vault.device_snapshots WHERE device_id = $1',
                    [cleanDeviceId]
                );
                const currentMaxRev = Number(revRows[0]?.max_rev || 0);

                if (baseRevision !== null && baseRevision !== undefined && !forceOverwrite) {
                    if (Number(baseRevision) !== currentMaxRev) {
                        throw makeError(
                            `Device revision conflict: expected ${baseRevision}, current ${currentMaxRev}`,
                            409,
                            VAULT_ERROR_CODES.VERSION_CONFLICT,
                            {
                                expectedRevision: Number(baseRevision),
                                actualRevision: currentMaxRev
                            }
                        );
                    }
                }

                if (!existingDevice && (!profileSpec || typeof profileSpec !== 'object')) {
                    throw makeError('profileSpec is required when creating a new device', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                }

                // Immutable identity drift enforcement
                const hasProfileSpec = Boolean(profileSpec && typeof profileSpec === 'object' && !Array.isArray(profileSpec));
                const cleanSpec = hasProfileSpec ? stripMachinePathsFromProfileSpec(profileSpec) : null;
                const incomingIdentitySha = explicitIdentitySha || (cleanSpec ? computeProfileIdentitySha256(cleanSpec) : null);

                let expectedIdentitySha = existingDevice?.identity_sha256
                    ? String(existingDevice.identity_sha256).trim().toLowerCase()
                    : null;
                let existingStoredSpec = null;
                if (existingDevice && existingDevice.profile_spec_enc && (!expectedIdentitySha || currentMaxRev === 0)) {
                    try {
                        const existingSpecBuf = openField(kekRing, {
                            ciphertext: existingDevice.profile_spec_enc,
                            iv: existingDevice.iv,
                            auth_tag: existingDevice.auth_tag,
                            wrapped_dek: existingDevice.wrapped_dek,
                            kek_version: existingDevice.kek_version
                        }, {
                            table: 'devices',
                            entityId: existingDevice.device_id,
                            recordId: existingDevice.device_id
                        });
                        existingStoredSpec = JSON.parse(existingSpecBuf.toString('utf8'));
                        if (!expectedIdentitySha) {
                            expectedIdentitySha = computeProfileIdentitySha256(existingStoredSpec);
                        }
                    } catch {
                        // Fall through if legacy spec could not be parsed
                    }
                }
                const canAdoptInitialIdentityOverAutoProvisioned = Boolean(
                    existingDevice
                    && currentMaxRev === 0
                    && existingStoredSpec?._autoProvisioned === true
                    && cleanSpec?._autoProvisioned !== true
                );

                if (
                    existingDevice &&
                    incomingIdentitySha &&
                    expectedIdentitySha &&
                    incomingIdentitySha !== expectedIdentitySha &&
                    allowIdentityMigration !== true &&
                    !canAdoptInitialIdentityOverAutoProvisioned
                ) {
                    throw makeError(
                        '设备指纹身份发生漂移，拒绝静默覆盖（需显式 allowIdentityMigration=true）',
                        409,
                        VAULT_ERROR_CODES.IDENTITY_DRIFT,
                        {
                            expectedIdentitySha256: expectedIdentitySha,
                            incomingIdentitySha256: incomingIdentitySha
                        }
                    );
                }

                // F6: Idempotent dedup for migration/resume when spec & snapshot hashes are already identical
                const candidateSpecJson = cleanSpec ? JSON.stringify(cleanSpec) : null;
                const candidateSpecSha = candidateSpecJson ? sha256Hex(candidateSpecJson) : (existingDevice?.spec_sha256 || null);
                const candidateStorageSha = parsedStorage ? sha256Hex(JSON.stringify(parsedStorage)) : null;
                const candidateGoodSha = parsedGoodStorage ? sha256Hex(JSON.stringify(parsedGoodStorage)) : null;

                let existingLatestSnap = null;
                let existingGoodSnap = null;
                if (existingDevice?.latest_snapshot_id) {
                    const { rows: lsRows } = await client.query(
                        'SELECT id, content_sha256, login_cookie_count FROM vault.device_snapshots WHERE id = $1::uuid',
                        [existingDevice.latest_snapshot_id]
                    );
                    existingLatestSnap = lsRows[0] || null;
                }
                if (existingDevice?.good_snapshot_id) {
                    if (existingLatestSnap && existingDevice.good_snapshot_id === existingLatestSnap.id) {
                        existingGoodSnap = existingLatestSnap;
                    } else {
                        const { rows: gsRows } = await client.query(
                            'SELECT id, content_sha256, login_cookie_count FROM vault.device_snapshots WHERE id = $1::uuid',
                            [existingDevice.good_snapshot_id]
                        );
                        existingGoodSnap = gsRows[0] || null;
                    }
                }

                const existingGoodCount = Number(existingGoodSnap?.login_cookie_count || 0);
                const incomingStorageCount = parsedStorage ? countGoogleLoginCookies(parsedStorage, nowMs) : null;
                const incomingGoodCount = parsedGoodStorage ? countGoogleLoginCookies(parsedGoodStorage, nowMs) : null;

                if (existingDevice?.good_snapshot_id && rejectOnGoodDowngrade === true) {
                    const candidateCountForGuard = parsedGoodStorage
                        ? incomingGoodCount
                        : (parsedStorage ? incomingStorageCount : null);
                    if (
                        candidateCountForGuard !== null &&
                        (candidateCountForGuard === 0 || candidateCountForGuard < existingGoodCount)
                    ) {
                        throw makeError(
                            '拒绝用更弱登录态覆盖有效 good_snapshot',
                            409,
                            VAULT_ERROR_CODES.GOOD_STATE_DOWNGRADE,
                            {
                                existingGoodCookieCount: existingGoodCount,
                                incomingCookieCount: candidateCountForGuard
                            }
                        );
                    }
                }

                const identityChangedExplicitly = Boolean(
                    existingDevice &&
                    incomingIdentitySha &&
                    expectedIdentitySha &&
                    incomingIdentitySha !== expectedIdentitySha
                );

                if (
                    existingDevice &&
                    !identityChangedExplicitly &&
                    (!candidateSpecJson || candidateSpecSha === existingDevice.spec_sha256) &&
                    (!candidateStorageSha || candidateStorageSha === existingLatestSnap?.content_sha256) &&
                    (!candidateGoodSha || candidateGoodSha === existingGoodSnap?.content_sha256) &&
                    (candidateSpecJson || candidateStorageSha || candidateGoodSha)
                ) {
                    return {
                        ok: true,
                        deduplicated: true,
                        deviceId: cleanDeviceId,
                        revision: currentMaxRev,
                        specSha256: existingDevice.spec_sha256 || null,
                        identitySha256: existingDevice.identity_sha256
                            ? String(existingDevice.identity_sha256).trim().toLowerCase()
                            : (expectedIdentitySha || incomingIdentitySha || null),
                        specSchemaVersion: Number(existingDevice.spec_schema_version || 1),
                        camoufoxVersion: existingDevice.camoufox_version || null,
                        snapshotSha256: existingLatestSnap?.content_sha256 || existingGoodSnap?.content_sha256 || null,
                        loginCookieCount: Number(existingLatestSnap?.login_cookie_count || 0),
                        goodCookieCount: existingGoodCount,
                        goodPromoted: false,
                        preservedGoodSnapshot: false,
                        warning: null
                    };
                }

                let specSha256 = existingDevice?.spec_sha256 || null;
                let effectiveIdentitySha = incomingIdentitySha || expectedIdentitySha || null;
                let effectiveSpecSchemaVersion = Number(existingDevice?.spec_schema_version || 1);
                let effectiveCamoufoxVersion = explicitCamoufoxVersion || existingDevice?.camoufox_version || null;

                if (cleanSpec) {
                    const specJson = candidateSpecJson;
                    specSha256 = sha256Hex(specJson);
                    effectiveSpecSchemaVersion = resolveSpecSchemaVersion(cleanSpec);
                    const sealedSpec = sealField(kekRing, specJson, {
                        table: 'devices',
                        entityId: cleanDeviceId,
                        recordId: cleanDeviceId
                    });
                    const deviceModel = cleanSpec.deviceModel
                        || cleanSpec.hardwareProfile?.deviceModel
                        || cleanSpec.hardwareProfile?.model
                        || null;
                    const osName = cleanSpec.os || cleanSpec.targetOs || cleanSpec.immutable?.targetOs || null;
                    const resolvedLocale = cleanSpec.resolvedLocale
                        || cleanSpec.immutable?.locale
                        || (Array.isArray(cleanSpec.locale) ? cleanSpec.locale[0] : cleanSpec.locale)
                        || null;
                    const resolvedTimezone = cleanSpec.resolvedTimezoneId
                        || cleanSpec.immutable?.timezoneId
                        || cleanSpec.timezoneId
                        || null;
                    const exitSnOrigin = parseSignupSnFromProxyUsername(cleanSpec.proxy?.username) || null;
                    const specCamoufoxVersion = pickNonEmptyString(
                        explicitCamoufoxVersion,
                        pickNonEmptyString(
                            cleanSpec.camoufoxVersion
                            ?? cleanSpec.camoufoxRelease
                            ?? cleanSpec.immutable?.camoufoxRelease,
                            null
                        )
                    );
                    effectiveCamoufoxVersion = specCamoufoxVersion || effectiveCamoufoxVersion;

                    if (existingDevice) {
                        await client.query(
                            `UPDATE vault.devices
                             SET account_id = COALESCE(account_id, $2::uuid),
                                 storage_mode = $3,
                                 device_model = COALESCE($4, device_model),
                                 os = COALESCE($5, os),
                                 resolved_locale = COALESCE($6, resolved_locale),
                                 resolved_timezone = COALESCE($7, resolved_timezone),
                                 exit_sn_origin = COALESCE($8, exit_sn_origin),
                                 camoufox_version = COALESCE($9, camoufox_version),
                                 profile_spec_enc = $10,
                                 iv = $11,
                                 auth_tag = $12,
                                 wrapped_dek = $13,
                                 kek_version = $14,
                                 spec_sha256 = $15,
                                 spec_version = spec_version + 1,
                                 identity_sha256 = COALESCE($17, identity_sha256),
                                 spec_schema_version = $18,
                                 updated_at = $16::timestamptz
                             WHERE device_id = $1`,
                            [
                                cleanDeviceId,
                                effectiveAccountId,
                                cleanMode,
                                deviceModel,
                                osName,
                                Array.isArray(resolvedLocale) ? String(resolvedLocale[0] || '') || null : (resolvedLocale ? String(resolvedLocale) : null),
                                resolvedTimezone ? String(resolvedTimezone) : null,
                                exitSnOrigin,
                                specCamoufoxVersion,
                                sealedSpec.ciphertext,
                                sealedSpec.iv,
                                sealedSpec.authTag,
                                sealedSpec.wrappedDek,
                                sealedSpec.kekVersion,
                                specSha256,
                                nowIso,
                                effectiveIdentitySha,
                                effectiveSpecSchemaVersion
                            ]
                        );
                    } else {
                        await client.query(
                            `INSERT INTO vault.devices (
                                device_id, account_id, storage_mode, device_model, os,
                                resolved_locale, resolved_timezone, exit_sn_origin, camoufox_version,
                                profile_spec_enc, iv, auth_tag, wrapped_dek, kek_version,
                                spec_sha256, spec_version, identity_sha256, spec_schema_version,
                                created_at, updated_at
                            ) VALUES (
                                $1, $2::uuid, $3, $4, $5,
                                $6, $7, $8, $9,
                                $10, $11, $12, $13, $14,
                                $15, 1, $17, $18,
                                $16::timestamptz, $16::timestamptz
                            )`,
                            [
                                cleanDeviceId,
                                effectiveAccountId,
                                cleanMode,
                                deviceModel,
                                osName,
                                Array.isArray(resolvedLocale) ? String(resolvedLocale[0] || '') || null : (resolvedLocale ? String(resolvedLocale) : null),
                                resolvedTimezone ? String(resolvedTimezone) : null,
                                exitSnOrigin,
                                specCamoufoxVersion,
                                sealedSpec.ciphertext,
                                sealedSpec.iv,
                                sealedSpec.authTag,
                                sealedSpec.wrappedDek,
                                sealedSpec.kekVersion,
                                specSha256,
                                nowIso,
                                effectiveIdentitySha,
                                effectiveSpecSchemaVersion
                            ]
                        );
                    }
                }

                if (effectiveAccountId) {
                    await client.query(
                        `UPDATE vault.accounts
                         SET primary_device_id = COALESCE(primary_device_id, $2),
                             updated_at = $3::timestamptz
                         WHERE id = $1::uuid`,
                        [effectiveAccountId, cleanDeviceId, nowIso]
                    );
                }

                let nextRevision = currentMaxRev;
                let latestSnapshotId = existingDevice?.latest_snapshot_id || null;
                let goodSnapshotId = existingDevice?.good_snapshot_id || null;
                let snapshotSha256 = existingLatestSnap?.content_sha256 || null;
                let loginCookieCount = Number(existingLatestSnap?.login_cookie_count || 0);
                let goodCookieCount = existingGoodCount;
                let goodPromoted = false;
                let preservedGoodSnapshot = false;
                let warning = null;

                async function persistSnapshot(stateObj, kind, stateLoginCookies) {
                    const rawJson = JSON.stringify(stateObj);
                    const rawBuf = Buffer.from(rawJson, 'utf8');
                    const totalCookies = extractCookiesArray(stateObj).length;
                    const snapId = crypto.randomUUID();
                    const sealed = sealBlobBuffer(kekRing, rawBuf, {
                        table: 'device_snapshots',
                        entityId: cleanDeviceId,
                        recordId: snapId
                    });
                    const blobSha = sha256Hex(sealed.cipherBuf);
                    const putRes = blobStore.putBlob(blobSha, sealed.cipherBuf);
                    const { blobKey } = putRes;
                    if (putRes.created) {
                        createdBlobKeys.push(blobKey);
                    }
                    nextRevision += 1;

                    await client.query(
                        `INSERT INTO vault.device_snapshots (
                            id, device_id, revision, snapshot_kind, blob_key,
                            content_sha256, raw_bytes, cipher_bytes,
                            wrapped_dek, iv, auth_tag, kek_version,
                            total_cookie_count, login_cookie_count,
                            uploaded_by_machine_id, lease_fencing_token, created_at
                        ) VALUES (
                            $1::uuid, $2, $3, $4, $5,
                            $6, $7, $8,
                            $9, $10, $11, $12,
                            $13, $14,
                            $15, $16, $17::timestamptz
                        )`,
                        [
                            snapId,
                            cleanDeviceId,
                            nextRevision,
                            kind,
                            blobKey,
                            sealed.contentSha256,
                            sealed.rawBytes,
                            sealed.cipherBytes,
                            sealed.wrappedDek,
                            sealed.iv,
                            sealed.authTag,
                            sealed.kekVersion,
                            totalCookies,
                            stateLoginCookies,
                            String(machineId || 'unknown'),
                            fencingToken !== null && fencingToken !== undefined ? Number(fencingToken) : null,
                            nowIso
                        ]
                    );
                    return { snapId, contentSha256: sealed.contentSha256 };
                }

                if (parsedStorage) {
                    loginCookieCount = incomingStorageCount;
                    const saved = await persistSnapshot(parsedStorage, 'storage_state', loginCookieCount);
                    latestSnapshotId = saved.snapId;
                    snapshotSha256 = saved.contentSha256;

                    if (!parsedGoodStorage) {
                        if (
                            loginCookieCount > 0 &&
                            loginCookieCount >= GOOD_STATE_MIN_LOGIN_COOKIES &&
                            (!goodSnapshotId || loginCookieCount >= existingGoodCount)
                        ) {
                            goodSnapshotId = saved.snapId;
                            goodCookieCount = loginCookieCount;
                            goodPromoted = true;
                        } else if (goodSnapshotId && (loginCookieCount === 0 || loginCookieCount < existingGoodCount)) {
                            preservedGoodSnapshot = true;
                            warning = 'preserved_previous_good_snapshot';
                        }
                    }
                }

                if (parsedGoodStorage) {
                    const candidateGoodCount = incomingGoodCount;
                    if (
                        candidateGoodCount > 0 &&
                        candidateGoodCount >= GOOD_STATE_MIN_LOGIN_COOKIES &&
                        (!goodSnapshotId || candidateGoodCount >= existingGoodCount)
                    ) {
                        const candidateSha = sha256Hex(JSON.stringify(parsedGoodStorage));
                        if (latestSnapshotId && snapshotSha256 === candidateSha) {
                            goodSnapshotId = latestSnapshotId;
                        } else if (existingGoodSnap && existingGoodSnap.content_sha256 === candidateSha) {
                            goodSnapshotId = existingGoodSnap.id;
                        } else {
                            const savedGood = await persistSnapshot(parsedGoodStorage, 'good_storage_state', candidateGoodCount);
                            goodSnapshotId = savedGood.snapId;
                            if (!latestSnapshotId) {
                                latestSnapshotId = savedGood.snapId;
                                snapshotSha256 = savedGood.contentSha256;
                                loginCookieCount = candidateGoodCount;
                            }
                        }
                        goodCookieCount = candidateGoodCount;
                        goodPromoted = true;
                    } else if (goodSnapshotId) {
                        preservedGoodSnapshot = true;
                        warning = 'preserved_previous_good_snapshot';
                    }
                }

                await client.query(
                    `UPDATE vault.devices
                     SET latest_snapshot_id = $2::uuid,
                         good_snapshot_id = $3::uuid,
                         identity_sha256 = COALESCE($5, identity_sha256),
                         camoufox_version = COALESCE($6, camoufox_version),
                         updated_at = $4::timestamptz
                     WHERE device_id = $1`,
                    [
                        cleanDeviceId,
                        latestSnapshotId,
                        goodSnapshotId,
                        nowIso,
                        effectiveIdentitySha,
                        explicitCamoufoxVersion
                    ]
                );

                await writeAudit(client, {
                    action: 'device.push',
                    actor,
                    actorType: 'machine',
                    machineId,
                    accountId: effectiveAccountId,
                    deviceId: cleanDeviceId,
                    ip,
                    ok: true,
                    detail: {
                        revision: nextRevision,
                        loginCookieCount,
                        goodCookieCount,
                        goodPromoted,
                        preservedGoodSnapshot,
                        identitySha256: effectiveIdentitySha,
                        specSchemaVersion: effectiveSpecSchemaVersion,
                        warning
                    }
                });

                return {
                    ok: true,
                    deviceId: cleanDeviceId,
                    revision: nextRevision,
                    specSha256,
                    identitySha256: effectiveIdentitySha,
                    specSchemaVersion: effectiveSpecSchemaVersion,
                    camoufoxVersion: effectiveCamoufoxVersion,
                    snapshotSha256,
                    loginCookieCount,
                    goodCookieCount,
                    goodPromoted,
                    preservedGoodSnapshot,
                    warning
                };
            });
        } catch (err) {
            // S5: Remove any newly created blob files if the DB transaction rolled back
            if (typeof blobStore.deleteBlob === 'function') {
                for (const blobKey of createdBlobKeys) {
                    try {
                        blobStore.deleteBlob(blobKey);
                    } catch {
                        // Best-effort cleanup
                    }
                }
            }
            throw err;
        }
    }

    async function pullDeviceBundle({
        accountIdOrEmail = null,
        deviceId = null,
        ifNoneMatch = null,
        machineId = 'unknown',
        actor = 'system',
        ip = null
    } = {}) {
        assertNoNullByte(deviceId, 'deviceId');
        assertNoNullByte(accountIdOrEmail, 'accountIdOrEmail');

        let device = null;
        if (deviceId !== null && deviceId !== undefined && String(deviceId).trim() !== '') {
            const cleanDev = String(deviceId).trim();
            if (!DEVICE_ID_RE.test(cleanDev)) {
                throw makeError('Invalid deviceId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            const { rows } = await db.query('SELECT * FROM vault.devices WHERE device_id = $1', [cleanDev]);
            device = rows[0] || null;
            if (accountIdOrEmail !== null && accountIdOrEmail !== undefined && String(accountIdOrEmail).trim() !== '') {
                const account = await resolveAccountRow(db, accountIdOrEmail);
                if (device && device.account_id && (!account || device.account_id !== account.id)) {
                    throw makeError(
                        '设备已归属其他账号，拒绝跨账号拉取设备快照',
                        409,
                        VAULT_ERROR_CODES.LEASE_CONFLICT
                    );
                }
            }
        } else if (accountIdOrEmail !== null && accountIdOrEmail !== undefined && String(accountIdOrEmail).trim() !== '') {
            const account = await resolveAccountRow(db, accountIdOrEmail);
            if (!account) {
                throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            if (account.primary_device_id) {
                const { rows } = await db.query(
                    'SELECT * FROM vault.devices WHERE device_id = $1 AND (account_id IS NULL OR account_id = $2::uuid)',
                    [account.primary_device_id, account.id]
                );
                device = rows[0] || null;
            }
            if (!device) {
                const { rows } = await db.query(
                    'SELECT * FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1',
                    [account.id]
                );
                device = rows[0] || null;
            }
        }

        if (!device) {
            throw makeError('Device not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
        }

        let latestSnap = null;
        let goodSnap = null;
        if (device.latest_snapshot_id) {
            const { rows } = await db.query(
                'SELECT * FROM vault.device_snapshots WHERE id = $1::uuid',
                [device.latest_snapshot_id]
            );
            latestSnap = rows[0] || null;
        }
        if (device.good_snapshot_id) {
            if (latestSnap && device.good_snapshot_id === latestSnap.id) {
                goodSnap = latestSnap;
            } else {
                const { rows } = await db.query(
                    'SELECT * FROM vault.device_snapshots WHERE id = $1::uuid',
                    [device.good_snapshot_id]
                );
                goodSnap = rows[0] || null;
            }
        }

        const revision = Math.max(
            Number(latestSnap?.revision || 0),
            Number(goodSnap?.revision || 0)
        );
        const snapshotSha256 = latestSnap?.content_sha256 || goodSnap?.content_sha256 || null;
        const goodSha = goodSnap?.content_sha256 || '';
        const etag = `"${device.device_id}:${revision}:${device.spec_sha256}:${snapshotSha256 || ''}:${goodSha}"`;

        if (ifNoneMatch) {
            const normHeader = String(ifNoneMatch).trim().replace(/^W\//, '').replace(/^"|"$/g, '');
            const normEtag = etag.replace(/^"|"$/g, '');
            if (ifNoneMatch === etag || normHeader === normEtag) {
                return { notModified: true, etag };
            }
        }

        const specBuf = openField(kekRing, {
            ciphertext: device.profile_spec_enc,
            iv: device.iv,
            auth_tag: device.auth_tag,
            wrapped_dek: device.wrapped_dek,
            kek_version: device.kek_version
        }, {
            table: 'devices',
            entityId: device.device_id,
            recordId: device.device_id
        });
        const profileSpec = JSON.parse(specBuf.toString('utf8'));

        function decryptSnapshot(snap) {
            if (!snap) return null;
            const cipherBuf = blobStore.getBlob(snap.blob_key);
            const rawBuf = openBlobBuffer(kekRing, {
                cipherBuf,
                iv: snap.iv,
                auth_tag: snap.auth_tag,
                wrapped_dek: snap.wrapped_dek,
                kek_version: snap.kek_version,
                content_sha256: snap.content_sha256
            }, {
                table: 'device_snapshots',
                entityId: device.device_id,
                recordId: snap.id
            });
            return JSON.parse(rawBuf.toString('utf8'));
        }

        const storageState = decryptSnapshot(latestSnap);
        const goodStorageState = (goodSnap && latestSnap && goodSnap.id === latestSnap.id)
            ? storageState
            : decryptSnapshot(goodSnap);

        const loginCookieCount = latestSnap ? Number(latestSnap.login_cookie_count) : 0;
        const goodCookieCount = goodSnap ? Number(goodSnap.login_cookie_count) : 0;

        const computedIdentitySha = device.identity_sha256
            ? String(device.identity_sha256).trim().toLowerCase()
            : computeProfileIdentitySha256(profileSpec);
        const specSchemaVersion = Number(device.spec_schema_version || resolveSpecSchemaVersion(profileSpec));
        const camoufoxVersion = device.camoufox_version
            || profileSpec?.camoufoxVersion
            || profileSpec?.camoufoxRelease
            || profileSpec?.immutable?.camoufoxRelease
            || null;

        await writeAudit(db, {
            action: 'device.pull',
            actor,
            actorType: 'machine',
            machineId,
            accountId: device.account_id,
            deviceId: device.device_id,
            ip,
            ok: true,
            detail: { revision, loginCookieCount, goodCookieCount }
        });

        return {
            notModified: false,
            etag,
            deviceId: device.device_id,
            revision,
            specSha256: device.spec_sha256,
            identitySha256: computedIdentitySha,
            specSchemaVersion,
            camoufoxVersion,
            snapshotSha256,
            goodSnapshotSha256: goodSnap?.content_sha256 || null,
            storageMode: device.storage_mode,
            profileSpec,
            storageState,
            goodStorageState,
            loginCookieCount,
            goodCookieCount
        };
    }

    function normalizeResourceKeysOrThrow(keys) {
        if (!Array.isArray(keys) || keys.length === 0) {
            throw makeError('keys must be a non-empty array', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const unique = new Set();
        for (const raw of keys) {
            const key = String(raw || '').trim();
            if (!key || key.length > MAX_RESOURCE_KEY_LEN) {
                throw makeError('Invalid resource key', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            unique.add(key);
        }
        if (unique.size === 0 || unique.size > MAX_RESOURCE_LEASE_KEYS) {
            throw makeError(
                `Resource key count must be between 1 and ${MAX_RESOURCE_LEASE_KEYS}`,
                400,
                VAULT_ERROR_CODES.INVALID_INPUT
            );
        }
        return [...unique].sort();
    }

    function normalizeResourceLeaseEntriesOrThrow(leases, { allowEmpty = false } = {}) {
        if (!Array.isArray(leases)) {
            throw makeError('leases must be an array', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        if (leases.length === 0) {
            if (allowEmpty) return [];
            throw makeError('leases must be a non-empty array', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        if (leases.length > MAX_RESOURCE_LEASE_KEYS) {
            throw makeError(`Too many leases (max ${MAX_RESOURCE_LEASE_KEYS})`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const byKey = new Map();
        for (const entry of leases) {
            if (!entry || typeof entry !== 'object') {
                throw makeError('Invalid resource lease entry', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            const resourceKey = String(entry.resourceKey ?? entry.key ?? '').trim();
            const leaseToken = String(entry.leaseToken ?? '').trim();
            if (!resourceKey || resourceKey.length > MAX_RESOURCE_KEY_LEN || !leaseToken) {
                throw makeError('Each lease entry requires resourceKey and leaseToken', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            const rawFencing = entry.fencingToken;
            let fencingToken = null;
            if (rawFencing !== null && rawFencing !== undefined && rawFencing !== '') {
                const n = Number(rawFencing);
                if (!Number.isInteger(n) || n <= 0) {
                    throw makeError('Invalid fencingToken', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                }
                fencingToken = n;
            }
            const prev = byKey.get(resourceKey);
            if (prev && (prev.leaseToken !== leaseToken || prev.fencingToken !== fencingToken)) {
                throw makeError(`Duplicate conflicting lease entry for ${resourceKey}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            byKey.set(resourceKey, { resourceKey, leaseToken, fencingToken });
        }
        return [...byKey.values()].sort((a, b) => a.resourceKey.localeCompare(b.resourceKey));
    }

    async function acquireResourceLeases({
        keys,
        ttlSec = DEFAULT_RESOURCE_LEASE_TTL_SEC,
        holderMachineId = null,
        machineId = null,
        holderHostname = null,
        hostname = null,
        holderPid = null,
        pid = null,
        holderActor = null,
        actor = null,
        meta = {},
        ip = null
    } = {}) {
        const sortedKeys = normalizeResourceKeysOrThrow(keys);
        const cleanMachineId = String(holderMachineId ?? machineId ?? '').trim();
        if (!cleanMachineId) {
            throw makeError('holderMachineId is required to acquire resource leases', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const ttl = Number(ttlSec);
        if (!Number.isFinite(ttl) || ttl < MIN_LEASE_TTL_SEC || ttl > MAX_LEASE_TTL_SEC) {
            throw makeError(
                `ttlSec must be between ${MIN_LEASE_TTL_SEC} and ${MAX_LEASE_TTL_SEC}`,
                400,
                VAULT_ERROR_CODES.INVALID_INPUT
            );
        }
        if (meta !== null && meta !== undefined) {
            if (typeof meta !== 'object' || Array.isArray(meta)) {
                throw makeError('meta must be a plain object', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            assertNoSecretKeys(meta);
        }
        const cleanMetaJson = JSON.stringify(sanitizeAuditDetail(meta || {}));
        const cleanHostname = pickNonEmptyString(holderHostname ?? hostname, null);
        const cleanPid = parseOptionalPid(holderPid ?? pid);
        const cleanActor = pickNonEmptyString(holderActor ?? actor, 'system');

        return withTx(async (client) => {
            const txNow = useDbClock ? null : await resolveTxNow(client);
            const txNowIso = txNow ? txNow.toISOString() : null;
            const txExpiresIso = txNow ? new Date(txNow.getTime() + ttl * 1000).toISOString() : null;
            const acquired = [];

            for (const key of sortedKeys) {
                const newLeaseToken = crypto.randomBytes(24).toString('base64url');
                const newTokenHash = sha256Hex(newLeaseToken);

                const upsertRes = useDbClock
                    ? await client.query(
                        `INSERT INTO vault.resource_leases (
                            resource_key, lease_token_hash, fencing_token,
                            holder_machine_id, holder_hostname, holder_pid, holder_actor,
                            meta_json, acquired_at, last_heartbeat_at, expires_at
                        ) VALUES (
                            $1, $2, 1,
                            $3, $4, $5, $6,
                            $7::jsonb, NOW(), NOW(), NOW() + make_interval(secs => $8::double precision)
                        )
                        ON CONFLICT (resource_key) DO UPDATE SET
                            lease_token_hash = EXCLUDED.lease_token_hash,
                            fencing_token = vault.resource_leases.fencing_token + 1,
                            holder_machine_id = EXCLUDED.holder_machine_id,
                            holder_hostname = EXCLUDED.holder_hostname,
                            holder_pid = EXCLUDED.holder_pid,
                            holder_actor = EXCLUDED.holder_actor,
                            meta_json = EXCLUDED.meta_json,
                            acquired_at = NOW(),
                            last_heartbeat_at = NOW(),
                            expires_at = NOW() + make_interval(secs => $8::double precision)
                        WHERE vault.resource_leases.expires_at <= NOW()
                        RETURNING resource_key, fencing_token, expires_at, holder_machine_id`,
                        [key, newTokenHash, cleanMachineId, cleanHostname, cleanPid, cleanActor, cleanMetaJson, ttl]
                    )
                    : await client.query(
                        `INSERT INTO vault.resource_leases (
                            resource_key, lease_token_hash, fencing_token,
                            holder_machine_id, holder_hostname, holder_pid, holder_actor,
                            meta_json, acquired_at, last_heartbeat_at, expires_at
                        ) VALUES (
                            $1, $2, 1,
                            $3, $4, $5, $6,
                            $7::jsonb, $8::timestamptz, $8::timestamptz, $9::timestamptz
                        )
                        ON CONFLICT (resource_key) DO UPDATE SET
                            lease_token_hash = EXCLUDED.lease_token_hash,
                            fencing_token = vault.resource_leases.fencing_token + 1,
                            holder_machine_id = EXCLUDED.holder_machine_id,
                            holder_hostname = EXCLUDED.holder_hostname,
                            holder_pid = EXCLUDED.holder_pid,
                            holder_actor = EXCLUDED.holder_actor,
                            meta_json = EXCLUDED.meta_json,
                            acquired_at = EXCLUDED.acquired_at,
                            last_heartbeat_at = EXCLUDED.last_heartbeat_at,
                            expires_at = EXCLUDED.expires_at
                        WHERE vault.resource_leases.expires_at <= $8::timestamptz
                        RETURNING resource_key, fencing_token, expires_at, holder_machine_id`,
                        [key, newTokenHash, cleanMachineId, cleanHostname, cleanPid, cleanActor, cleanMetaJson, txNowIso, txExpiresIso]
                    );

                const row = upsertRes.rows[0];
                if (!row) {
                    const { rows: curRows } = await client.query(
                        'SELECT * FROM vault.resource_leases WHERE resource_key = $1',
                        [key]
                    );
                    const existing = curRows[0] || null;
                    throw makeError(
                        `资源租约冲突：${key} 正被其他进程占用`,
                        409,
                        VAULT_ERROR_CODES.RESOURCE_LEASE_CONFLICT,
                        {
                            conflictKey: key,
                            holder: existing ? {
                                machineId: existing.holder_machine_id,
                                hostname: existing.holder_hostname || null,
                                pid: existing.holder_pid ?? null,
                                actor: existing.holder_actor,
                                acquiredAt: toIso(existing.acquired_at),
                                lastHeartbeatAt: toIso(existing.last_heartbeat_at),
                                expiresAt: toIso(existing.expires_at),
                                fencingToken: Number(existing.fencing_token),
                                meta: existing.meta_json || {}
                            } : null
                        }
                    );
                }

                acquired.push({
                    resourceKey: row.resource_key,
                    leaseToken: newLeaseToken,
                    fencingToken: Number(row.fencing_token),
                    expiresAt: toIso(row.expires_at),
                    holderMachineId: row.holder_machine_id
                });
            }

            await writeAudit(client, {
                action: 'resource_lease.acquire',
                actor: cleanActor,
                actorType: 'machine',
                machineId: cleanMachineId,
                ip,
                ok: true,
                detail: { keys: sortedKeys, ttlSec: ttl }
            });

            return {
                ok: true,
                leases: acquired
            };
        });
    }

    async function heartbeatResourceLeases({
        leases,
        ttlSec = DEFAULT_RESOURCE_LEASE_TTL_SEC,
        holderMachineId = null,
        machineId = null
    } = {}) {
        const normalized = normalizeResourceLeaseEntriesOrThrow(leases);
        const ttl = Number(ttlSec);
        if (!Number.isFinite(ttl) || ttl < MIN_LEASE_TTL_SEC || ttl > MAX_LEASE_TTL_SEC) {
            throw makeError(
                `ttlSec must be between ${MIN_LEASE_TTL_SEC} and ${MAX_LEASE_TTL_SEC}`,
                400,
                VAULT_ERROR_CODES.INVALID_INPUT
            );
        }
        const cleanMachineId = pickNonEmptyString(holderMachineId ?? machineId, null);

        return withTx(async (client) => {
            const txNow = useDbClock ? null : await resolveTxNow(client);
            const txNowIso = txNow ? txNow.toISOString() : null;
            const txExpiresIso = txNow ? new Date(txNow.getTime() + ttl * 1000).toISOString() : null;
            const updated = [];

            for (const entry of normalized) {
                const tokenHash = sha256Hex(entry.leaseToken);
                const { rows } = useDbClock
                    ? await client.query(
                        `UPDATE vault.resource_leases
                         SET last_heartbeat_at = NOW(),
                             expires_at = NOW() + make_interval(secs => $5::double precision)
                         WHERE resource_key = $1
                           AND lease_token_hash = $2
                           AND expires_at > NOW()
                           AND ($3::bigint IS NULL OR fencing_token = $3::bigint)
                           AND ($4::text IS NULL OR holder_machine_id = $4::text)
                         RETURNING resource_key, fencing_token, expires_at, holder_machine_id`,
                        [entry.resourceKey, tokenHash, entry.fencingToken, cleanMachineId, ttl]
                    )
                    : await client.query(
                        `UPDATE vault.resource_leases
                         SET last_heartbeat_at = $5::timestamptz,
                             expires_at = $6::timestamptz
                         WHERE resource_key = $1
                           AND lease_token_hash = $2
                           AND expires_at > $5::timestamptz
                           AND ($3::bigint IS NULL OR fencing_token = $3::bigint)
                           AND ($4::text IS NULL OR holder_machine_id = $4::text)
                         RETURNING resource_key, fencing_token, expires_at, holder_machine_id`,
                        [entry.resourceKey, tokenHash, entry.fencingToken, cleanMachineId, txNowIso, txExpiresIso]
                    );

                const row = rows[0];
                if (!row) {
                    throw makeError(
                        `资源租约续期失败：${entry.resourceKey} 已过期或被接管`,
                        409,
                        VAULT_ERROR_CODES.LEASE_REVOKED,
                        { conflictKey: entry.resourceKey }
                    );
                }

                updated.push({
                    resourceKey: row.resource_key,
                    fencingToken: Number(row.fencing_token),
                    expiresAt: toIso(row.expires_at),
                    holderMachineId: row.holder_machine_id
                });
            }

            return {
                ok: true,
                leases: updated
            };
        });
    }

    async function releaseResourceLeases({
        leases,
        holderMachineId = null,
        machineId = null,
        holderActor = null,
        actor = null,
        ip = null
    } = {}) {
        const normalized = normalizeResourceLeaseEntriesOrThrow(leases, { allowEmpty: true });
        if (normalized.length === 0) {
            return { ok: true, released: 0, releasedKeys: [] };
        }
        const cleanMachineId = pickNonEmptyString(holderMachineId ?? machineId, null);
        const cleanActor = pickNonEmptyString(holderActor ?? actor, 'system');

        return withTx(async (client) => {
            const txNow = useDbClock ? null : await resolveTxNow(client);
            const expiredPastIso = txNow ? new Date(txNow.getTime() - 1000).toISOString() : null;
            const releasedKeys = [];

            for (const entry of normalized) {
                const tokenHash = sha256Hex(entry.leaseToken);
                // Keep row with expired timestamp + scrubbed hash so fencing_token remains strictly monotonic
                const { rows } = useDbClock
                    ? await client.query(
                        `UPDATE vault.resource_leases
                         SET lease_token_hash = $5,
                             expires_at = to_timestamp(0)
                         WHERE resource_key = $1
                           AND lease_token_hash = $2
                           AND ($3::bigint IS NULL OR fencing_token = $3::bigint)
                           AND ($4::text IS NULL OR holder_machine_id = $4::text)
                         RETURNING resource_key`,
                        [entry.resourceKey, tokenHash, entry.fencingToken, cleanMachineId, RELEASED_LEASE_TOKEN_HASH]
                    )
                    : await client.query(
                        `UPDATE vault.resource_leases
                         SET lease_token_hash = $5,
                             expires_at = $6::timestamptz
                         WHERE resource_key = $1
                           AND lease_token_hash = $2
                           AND ($3::bigint IS NULL OR fencing_token = $3::bigint)
                           AND ($4::text IS NULL OR holder_machine_id = $4::text)
                         RETURNING resource_key`,
                        [entry.resourceKey, tokenHash, entry.fencingToken, cleanMachineId, RELEASED_LEASE_TOKEN_HASH, expiredPastIso]
                    );

                if (rows[0]?.resource_key) {
                    releasedKeys.push(rows[0].resource_key);
                }
            }

            if (releasedKeys.length > 0) {
                await writeAudit(client, {
                    action: 'resource_lease.release',
                    actor: cleanActor,
                    actorType: cleanMachineId ? 'machine' : 'system',
                    machineId: cleanMachineId,
                    ip,
                    ok: true,
                    detail: { keys: releasedKeys }
                });
            }

            return {
                ok: true,
                released: releasedKeys.length,
                releasedKeys
            };
        });
    }

    async function reconcileDigest() {
        const { rows } = await db.query(`
            SELECT
                a.id AS account_id,
                lower(a.email) AS email,
                a.primary_device_id,
                a.last_checked_at,
                pw.fingerprint_sha256 AS password_fp,
                COALESCE(totp.fingerprint_sha256, otp.fingerprint_sha256) AS totp_fp,
                ot.fingerprint_sha256 AS rt_fp,
                (
                    SELECT COALESCE(MAX(ds.revision), 0)
                    FROM vault.device_snapshots ds
                    WHERE ds.device_id = a.primary_device_id
                ) AS latest_revision
            FROM vault.accounts a
            LEFT JOIN vault.account_credentials pw
                ON pw.account_id = a.id AND pw.cred_type = 'password' AND pw.is_current
            LEFT JOIN vault.account_credentials totp
                ON totp.account_id = a.id AND totp.cred_type = 'totp_secret' AND totp.is_current
            LEFT JOIN vault.account_credentials otp
                ON otp.account_id = a.id AND otp.cred_type = 'otpauth_uri' AND otp.is_current
            LEFT JOIN vault.account_oauth_tokens ot
                ON ot.account_id = a.id AND ot.provider = 'antigravity' AND ot.is_current
            ORDER BY lower(a.email) ASC
        `);

        const items = {};
        for (const row of rows) {
            items[row.email] = {
                accountId: row.account_id,
                passwordFp: row.password_fp || null,
                totpFp: row.totp_fp || null,
                rtFp: row.rt_fp || null,
                primaryDeviceId: row.primary_device_id || null,
                latestRevision: Number(row.latest_revision || 0),
                lastCheckedAt: toIso(row.last_checked_at)
            };
        }
        return { items };
    }

    async function rotateKek({ targetKekVersion = null, actor = 'system', ip = null } = {}) {
        const targetVer = Number(targetKekVersion ?? kekRing.activeVersion);
        if (!Number.isInteger(targetVer) || !kekRing.keys?.[targetVer]) {
            throw makeError(`Target KEK version ${targetVer} not found in key ring`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const result = await withTx(async (client) => {
            let rewrappedCount = 0;

            const { rows: acctRows } = await client.query(
                `SELECT id, recovery_phone_wrapped_dek, recovery_phone_kek_version
                 FROM vault.accounts
                 WHERE recovery_phone_wrapped_dek IS NOT NULL AND recovery_phone_kek_version <> $1
                 ORDER BY id ASC
                 FOR UPDATE`,
                [targetVer]
            );
            for (const row of acctRows) {
                const next = rewrapDek(kekRing, row.recovery_phone_wrapped_dek, row.recovery_phone_kek_version, targetVer, {
                    table: 'accounts',
                    entityId: row.id,
                    recordId: row.id
                });
                await client.query(
                    `UPDATE vault.accounts
                     SET recovery_phone_wrapped_dek = $2, recovery_phone_kek_version = $3
                     WHERE id = $1::uuid`,
                    [row.id, next.wrappedDek, next.kekVersion]
                );
                rewrappedCount += 1;
            }

            const { rows: credRows } = await client.query(
                `SELECT id, account_id, wrapped_dek, kek_version
                 FROM vault.account_credentials
                 WHERE kek_version <> $1
                 ORDER BY id ASC
                 FOR UPDATE`,
                [targetVer]
            );
            for (const row of credRows) {
                const next = rewrapDek(kekRing, row.wrapped_dek, row.kek_version, targetVer, {
                    table: 'account_credentials',
                    entityId: row.account_id,
                    recordId: row.id
                });
                await client.query(
                    `UPDATE vault.account_credentials
                     SET wrapped_dek = $2, kek_version = $3
                     WHERE id = $1::uuid`,
                    [row.id, next.wrappedDek, next.kekVersion]
                );
                rewrappedCount += 1;
            }

            const { rows: tokRows } = await client.query(
                `SELECT id, account_id, wrapped_dek, kek_version
                 FROM vault.account_oauth_tokens
                 WHERE kek_version <> $1
                 ORDER BY id ASC
                 FOR UPDATE`,
                [targetVer]
            );
            for (const row of tokRows) {
                const next = rewrapDek(kekRing, row.wrapped_dek, row.kek_version, targetVer, {
                    table: 'account_oauth_tokens',
                    entityId: row.account_id,
                    recordId: row.id
                });
                await client.query(
                    `UPDATE vault.account_oauth_tokens
                     SET wrapped_dek = $2, kek_version = $3
                     WHERE id = $1::uuid`,
                    [row.id, next.wrappedDek, next.kekVersion]
                );
                rewrappedCount += 1;
            }

            const { rows: devRows } = await client.query(
                `SELECT device_id, wrapped_dek, kek_version
                 FROM vault.devices
                 WHERE kek_version <> $1
                 ORDER BY device_id ASC
                 FOR UPDATE`,
                [targetVer]
            );
            for (const row of devRows) {
                const next = rewrapDek(kekRing, row.wrapped_dek, row.kek_version, targetVer, {
                    table: 'devices',
                    entityId: row.device_id,
                    recordId: row.device_id
                });
                await client.query(
                    `UPDATE vault.devices
                     SET wrapped_dek = $2, kek_version = $3
                     WHERE device_id = $1`,
                    [row.device_id, next.wrappedDek, next.kekVersion]
                );
                rewrappedCount += 1;
            }

            // Rewrap snapshot DEKs in DB ONLY; never re-encrypt blobs on disk
            const { rows: snapRows } = await client.query(
                `SELECT id, device_id, wrapped_dek, kek_version
                 FROM vault.device_snapshots
                 WHERE kek_version <> $1
                 ORDER BY id ASC
                 FOR UPDATE`,
                [targetVer]
            );
            for (const row of snapRows) {
                const next = rewrapDek(kekRing, row.wrapped_dek, row.kek_version, targetVer, {
                    table: 'device_snapshots',
                    entityId: row.device_id,
                    recordId: row.id
                });
                await client.query(
                    `UPDATE vault.device_snapshots
                     SET wrapped_dek = $2, kek_version = $3
                     WHERE id = $1::uuid`,
                    [row.id, next.wrappedDek, next.kekVersion]
                );
                rewrappedCount += 1;
            }

            await writeAudit(client, {
                action: 'vault.rotate_kek',
                actor,
                actorType: 'admin',
                ip,
                ok: true,
                detail: { targetKekVersion: targetVer, rewrappedCount }
            });

            return {
                rewrappedCount,
                targetKekVersion: targetVer
            };
        });

        // S10: Advance in-memory active KEK version after transaction commits so subsequent writes use the rotated key
        kekRing.activeVersion = targetVer;
        return result;
    }

    async function listPhoneUsage({ limit = 5000 } = {}) {
        const safeLimit = Math.max(1, Math.min(20000, Number(limit) || 5000));
        const { rows } = await db.query(
            `SELECT p.id, p.client_event_id, p.phone_e164, p.account_id, lower(a.email) AS email,
                    p.kind, p.device_id, p.carrier, p.ok, p.detail_json, p.occurred_at, p.ingested_at
             FROM vault.phone_usage_events p
             LEFT JOIN vault.accounts a ON a.id = p.account_id
             ORDER BY p.occurred_at ASC, p.id ASC
             LIMIT $1`,
            [safeLimit]
        );
        return rows.map((row) => ({
            id: Number(row.id),
            clientEventId: row.client_event_id || null,
            phone: row.phone_e164,
            accountId: row.account_id || null,
            email: row.email || null,
            kind: row.kind || 'recovery-phone',
            deviceId: row.device_id || null,
            carrier: row.carrier || null,
            ok: Boolean(row.ok),
            detail: row.detail_json || {},
            occurredAt: toIso(row.occurred_at),
            ingestedAt: toIso(row.ingested_at)
        }));
    }

    async function listAuditLogs({ limit = 100, action = null, accountId = null } = {}) {
        const safeLimit = Math.max(1, Math.min(1000, Number(limit) || 100));
        const conditions = [];
        const params = [];

        if (action) {
            assertNoNullByte(action, 'action');
            params.push(String(action).trim());
            conditions.push(`action = $${params.length}`);
        }
        if (accountId) {
            assertNoNullByte(accountId, 'accountId');
            const rawAcct = String(accountId).trim();
            if (UUID_RE.test(rawAcct)) {
                params.push(rawAcct);
                conditions.push(`account_id = $${params.length}::uuid`);
            } else {
                const resolved = await resolveAccountRow(db, rawAcct);
                if (!resolved) return [];
                params.push(resolved.id);
                conditions.push(`account_id = $${params.length}::uuid`);
            }
        }

        params.push(safeLimit);
        const whereSql = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
        const { rows } = await db.query(
            `SELECT id, action, actor, actor_type, token_id, machine_id,
                    account_id, device_id, ip, ok, detail_json, created_at
             FROM vault.audit_logs
             ${whereSql}
             ORDER BY id DESC
             LIMIT $${params.length}`,
            params
        );

        return rows.map((row) => ({
            id: Number(row.id),
            action: row.action,
            actor: row.actor,
            actorType: row.actor_type,
            tokenId: row.token_id || null,
            machineId: row.machine_id || null,
            accountId: row.account_id || null,
            deviceId: row.device_id || null,
            ip: row.ip || null,
            ok: Boolean(row.ok),
            detail: row.detail_json || {},
            createdAt: toIso(row.created_at)
        }));
    }

    function mapGrantRow(row) {
        const rawPolicy = typeof row.execution_policy === 'string'
            ? row.execution_policy.trim().toLowerCase()
            : '';
        return {
            id: row.id,
            userId: row.user_id,
            usernameSnapshot: row.username_snapshot || '',
            accountId: row.account_id,
            email: row.email ? normalizeEmail(row.email) : null,
            acctId: row.acct_id || null,
            stage: row.stage || null,
            primaryDeviceId: row.primary_device_id || null,
            exitSn: row.exit_sn || null,
            exitCity: row.exit_city || null,
            exitCountry: row.exit_country || null,
            perms: Array.isArray(row.perms) ? [...row.perms] : [...DEFAULT_GRANT_PERMS_LEAST_PRIV],
            executionMode: row.execution_mode || 'cloud_stream',
            executionPolicy: VALID_EXECUTION_POLICY_SET.has(rawPolicy) ? rawPolicy : 'hybrid',
            tenantId: row.tenant_id || DEFAULT_TENANT_ID,
            productId: row.product_id || DEFAULT_PRODUCT_ID,
            maxSessionMinutes: Number(row.max_session_minutes || DEFAULT_GRANT_MAX_SESSION_MINUTES),
            allowProxyGeoMismatch: Boolean(row.allow_proxy_geo_mismatch),
            proxyOverride: mapSafeProxyOverrideSummary(
                row.proxy_override_meta_json,
                row.proxy_override_updated_at,
                row.proxy_override_updated_by
            ),
            expiresAt: toIso(row.expires_at),
            revokedAt: toIso(row.revoked_at),
            revokedBy: row.revoked_by || null,
            grantedBy: row.granted_by || 'system',
            note: row.note ?? null,
            createdAt: toIso(row.created_at),
            updatedAt: toIso(row.updated_at)
        };
    }

    function mapAccountSummaryForGrant(acctRow) {
        if (!acctRow) return null;
        return {
            id: acctRow.id,
            email: normalizeEmail(acctRow.email),
            acctId: acctRow.acct_id || null,
            primaryDeviceId: acctRow.primary_device_id || null,
            exitSn: acctRow.exit_sn || null,
            exitIp: acctRow.exit_ip || null,
            exitCountry: acctRow.exit_country || null,
            exitCity: acctRow.exit_city || null,
            exitOrg: acctRow.exit_org || null,
            stage: acctRow.stage || null,
            cooldownUntil: toIso(acctRow.cooldown_until),
            tenantId: acctRow.tenant_id || DEFAULT_TENANT_ID,
            productId: acctRow.product_id || DEFAULT_PRODUCT_ID
        };
    }

    function mapCloudStreamSessionRow(row) {
        return {
            sessionId: row.session_id,
            accountId: row.account_id,
            deviceId: row.device_id,
            userId: row.user_id,
            username: row.username || '',
            displayNum: Number(row.display_num),
            leaseFencingToken: Number(row.lease_fencing_token),
            status: row.status,
            startedAt: toIso(row.started_at),
            stoppedAt: toIso(row.stopped_at),
            stopReason: row.stop_reason || null,
            snapshotRevisionIn: row.snapshot_revision_in === null || row.snapshot_revision_in === undefined
                ? null
                : Number(row.snapshot_revision_in),
            snapshotRevisionOut: row.snapshot_revision_out === null || row.snapshot_revision_out === undefined
                ? null
                : Number(row.snapshot_revision_out),
            tenantId: row.tenant_id || DEFAULT_TENANT_ID,
            productId: row.product_id || DEFAULT_PRODUCT_ID
        };
    }

    async function grantAccounts({
        userId,
        usernameSnapshot = '',
        accountIds = [],
        perms = undefined,
        executionMode = 'cloud_stream',
        executionPolicy = undefined,
        tenantId = undefined,
        productId = undefined,
        allowRevealCredentials = undefined,
        maxSessionMinutes = DEFAULT_GRANT_MAX_SESSION_MINUTES,
        expiresAt = null,
        note = undefined,
        allowProxyGeoMismatch = false,
        actor = 'system',
        ip = null
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(usernameSnapshot, 'usernameSnapshot');
        assertNoNullByte(executionMode, 'executionMode');
        assertNoNullByte(executionPolicy, 'executionPolicy');
        assertNoNullByte(tenantId, 'tenantId');
        assertNoNullByte(productId, 'productId');
        assertNoNullByte(note, 'note');
        assertNoNullByte(actor, 'actor');

        const cleanUserId = String(userId || '').trim();
        if (!cleanUserId) {
            throw makeError('userId is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const cleanUsernameSnapshot = String(usernameSnapshot || '').trim();
        const cleanActor = String(actor || 'system').trim() || 'system';
        const allowGeoMismatch = Boolean(allowProxyGeoMismatch);

        if (!Array.isArray(accountIds) || accountIds.length === 0) {
            throw makeError('accountIds must be a non-empty array', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const rawAccountIds = [];
        for (const rawId of accountIds) {
            assertNoNullByte(rawId, 'accountId');
            const trimmed = String(rawId || '').trim();
            if (!trimmed) {
                throw makeError('accountIds contains an empty value', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            rawAccountIds.push(trimmed);
        }

        const hasExplicitExecutionPolicy = executionPolicy !== undefined
            && executionPolicy !== null
            && String(executionPolicy).trim() !== '';
        const explicitExecutionPolicy = hasExplicitExecutionPolicy
            ? normalizeExecutionPolicyInput(executionPolicy)
            : null;
        const hasExplicitTenantId = tenantId !== undefined
            && tenantId !== null
            && String(tenantId).trim() !== '';
        const explicitTenantId = hasExplicitTenantId
            ? normalizeScopeIdentifier(tenantId, storeDefaultTenantId, 'tenantId')
            : null;
        const hasExplicitProductId = productId !== undefined
            && productId !== null
            && String(productId).trim() !== '';
        const explicitProductId = hasExplicitProductId
            ? normalizeScopeIdentifier(productId, storeDefaultProductId, 'productId')
            : null;

        const includeRevealByDefault = allowRevealCredentials !== undefined
            ? Boolean(allowRevealCredentials)
            : storeDefaultIncludeReveal;
        const defaultPerms = includeRevealByDefault
            ? ['view', 'launch_cloud', 'reveal_credentials']
            : [...DEFAULT_GRANT_PERMS_LEAST_PRIV];
        const rawPerms = perms === null || perms === undefined
            ? defaultPerms
            : perms;
        if (!Array.isArray(rawPerms)) {
            throw makeError('perms must be an array', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const normalizedPerms = ['view'];
        for (const rawPerm of rawPerms) {
            assertNoNullByte(rawPerm, 'perm');
            const p = String(rawPerm || '').trim();
            if (!VALID_GRANT_PERM_SET.has(p)) {
                throw makeError(`Invalid grant permission: ${p}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            if (!normalizedPerms.includes(p)) {
                normalizedPerms.push(p);
            }
        }

        const cleanExecutionMode = String(executionMode || 'cloud_stream').trim();
        if (!VALID_GRANT_EXECUTION_MODE_SET.has(cleanExecutionMode)) {
            throw makeError(`Invalid executionMode: ${cleanExecutionMode}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const rawMinutes = (maxSessionMinutes === null || maxSessionMinutes === undefined || maxSessionMinutes === '')
            ? DEFAULT_GRANT_MAX_SESSION_MINUTES
            : Number(maxSessionMinutes);
        if (
            !Number.isInteger(rawMinutes) ||
            rawMinutes < MIN_GRANT_MAX_SESSION_MINUTES ||
            rawMinutes > MAX_GRANT_MAX_SESSION_MINUTES
        ) {
            throw makeError(
                `maxSessionMinutes must be an integer between ${MIN_GRANT_MAX_SESSION_MINUTES} and ${MAX_GRANT_MAX_SESSION_MINUTES}`,
                400,
                VAULT_ERROR_CODES.INVALID_INPUT
            );
        }

        const parsedExpiresIso = parseOptionalTimestamp(expiresAt, 'expiresAt');
        const hasExplicitNote = note !== undefined;
        const cleanNote = (note === null || note === undefined)
            ? null
            : (String(note).trim().slice(0, 1000) || null);

        const grants = await withTx(async (client) => {
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();

            if (parsedExpiresIso && Date.parse(parsedExpiresIso) <= now.getTime()) {
                throw makeError('expiresAt must be in the future', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }

            const resolvedAccounts = [];
            const seenAccountIds = new Set();
            for (const rawId of rawAccountIds) {
                const acct = await resolveAccountRow(client, rawId);
                if (!acct) {
                    throw makeError(`Account not found: ${rawId}`, 404, VAULT_ERROR_CODES.NOT_FOUND);
                }
                if (!seenAccountIds.has(acct.id)) {
                    seenAccountIds.add(acct.id);
                    resolvedAccounts.push(acct);
                }
            }

            const out = [];
            for (const acct of resolvedAccounts) {
                const { rows: existingRows } = await client.query(
                    `SELECT *
                     FROM vault.account_grants
                     WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                     FOR UPDATE`,
                    [cleanUserId, acct.id]
                );

                const effectiveExecutionPolicy = explicitExecutionPolicy
                    || (VALID_EXECUTION_POLICY_SET.has(existingRows[0]?.execution_policy)
                        ? existingRows[0].execution_policy
                        : storeDefaultExecutionPolicy);
                const effectiveTenantId = explicitTenantId
                    || existingRows[0]?.tenant_id
                    || storeDefaultTenantId;
                const effectiveProductId = explicitProductId
                    || existingRows[0]?.product_id
                    || storeDefaultProductId;

                let grantRow;
                if (existingRows[0]) {
                    const effectiveNote = hasExplicitNote ? cleanNote : (existingRows[0].note ?? null);
                    const { rows: updatedRows } = await client.query(
                        `UPDATE vault.account_grants
                         SET username_snapshot = $2,
                             perms = $3::text[],
                             execution_mode = $4,
                             max_session_minutes = $5,
                             expires_at = $6::timestamptz,
                             note = $7,
                             granted_by = $8,
                             updated_at = $9::timestamptz,
                             allow_proxy_geo_mismatch = $10,
                             execution_policy = $11,
                             tenant_id = $12,
                             product_id = $13
                         WHERE id = $1::uuid
                         RETURNING *`,
                        [
                            existingRows[0].id,
                            cleanUsernameSnapshot,
                            normalizedPerms,
                            cleanExecutionMode,
                            rawMinutes,
                            parsedExpiresIso,
                            effectiveNote,
                            cleanActor,
                            nowIso,
                            allowGeoMismatch,
                            effectiveExecutionPolicy,
                            effectiveTenantId,
                            effectiveProductId
                        ]
                    );
                    grantRow = updatedRows[0];
                } else {
                    const grantId = crypto.randomUUID();
                    const { rows: insertedRows } = await client.query(
                        `INSERT INTO vault.account_grants (
                            id, user_id, username_snapshot, account_id, perms, execution_mode,
                            max_session_minutes, expires_at, granted_by, note, created_at, updated_at,
                            allow_proxy_geo_mismatch, execution_policy, tenant_id, product_id
                        ) VALUES (
                            $1::uuid, $2, $3, $4::uuid, $5::text[], $6,
                            $7, $8::timestamptz, $9, $10, $11::timestamptz, $11::timestamptz,
                            $12, $13, $14, $15
                        )
                        RETURNING *`,
                        [
                            grantId,
                            cleanUserId,
                            cleanUsernameSnapshot,
                            acct.id,
                            normalizedPerms,
                            cleanExecutionMode,
                            rawMinutes,
                            parsedExpiresIso,
                            cleanActor,
                            cleanNote,
                            nowIso,
                            allowGeoMismatch,
                            effectiveExecutionPolicy,
                            effectiveTenantId,
                            effectiveProductId
                        ]
                    );
                    grantRow = insertedRows[0];
                }

                await writeAudit(client, {
                    action: 'vault.grant.upsert',
                    actor: cleanActor,
                    actorType: 'admin',
                    accountId: acct.id,
                    deviceId: acct.primary_device_id || null,
                    ip,
                    ok: true,
                    detail: {
                        grantId: grantRow.id,
                        userId: cleanUserId,
                        usernameSnapshot: cleanUsernameSnapshot,
                        perms: normalizedPerms,
                        executionMode: cleanExecutionMode,
                        executionPolicy: effectiveExecutionPolicy,
                        tenantId: effectiveTenantId,
                        productId: effectiveProductId,
                        maxSessionMinutes: rawMinutes,
                        allowProxyGeoMismatch: allowGeoMismatch,
                        expiresAt: parsedExpiresIso
                    }
                });

                const ensuredDev = await ensureAccountDeviceInTx(client, acct, {
                    grantRow,
                    actor: cleanActor,
                    ip,
                    nowIso
                });
                const effectivePrimaryDeviceId = ensuredDev?.deviceId || acct.primary_device_id || null;

                out.push(mapGrantRow({
                    ...grantRow,
                    execution_policy: grantRow.execution_policy ?? effectiveExecutionPolicy,
                    tenant_id: grantRow.tenant_id ?? effectiveTenantId,
                    product_id: grantRow.product_id ?? effectiveProductId,
                    email: acct.email,
                    acct_id: acct.acct_id,
                    stage: acct.stage,
                    primary_device_id: effectivePrimaryDeviceId,
                    exit_sn: acct.exit_sn,
                    exit_city: acct.exit_city,
                    exit_country: acct.exit_country
                }));
            }

            return out;
        });

        return { ok: true, grants };
    }

    async function listAccountGrants({
        userId = null,
        accountId = null,
        tenantId = null,
        productId = null,
        executionPolicy = null,
        includeRevoked = false,
        limit = 500
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(tenantId, 'tenantId');
        assertNoNullByte(productId, 'productId');
        assertNoNullByte(executionPolicy, 'executionPolicy');
        const safeLimit = Math.max(1, Math.min(2000, Number(limit) || 500));

        const conditions = [];
        const params = [];

        if (!includeRevoked) {
            conditions.push('g.revoked_at IS NULL');
        }
        if (userId !== null && userId !== undefined && String(userId).trim() !== '') {
            params.push(String(userId).trim());
            conditions.push(`g.user_id = $${params.length}`);
        }
        if (accountId !== null && accountId !== undefined && String(accountId).trim() !== '') {
            const rawAcct = String(accountId).trim();
            if (UUID_RE.test(rawAcct)) {
                params.push(rawAcct);
                conditions.push(`g.account_id = $${params.length}::uuid`);
            } else {
                const resolved = await resolveAccountRow(db, rawAcct);
                if (!resolved) return { grants: [] };
                params.push(resolved.id);
                conditions.push(`g.account_id = $${params.length}::uuid`);
            }
        }
        if (tenantId !== null && tenantId !== undefined && String(tenantId).trim() !== '') {
            params.push(normalizeScopeIdentifier(tenantId, storeDefaultTenantId, 'tenantId'));
            conditions.push(`g.tenant_id = $${params.length}`);
        }
        if (productId !== null && productId !== undefined && String(productId).trim() !== '') {
            params.push(normalizeScopeIdentifier(productId, storeDefaultProductId, 'productId'));
            conditions.push(`g.product_id = $${params.length}`);
        }
        if (executionPolicy !== null && executionPolicy !== undefined && String(executionPolicy).trim() !== '') {
            params.push(normalizeExecutionPolicyInput(executionPolicy));
            conditions.push(`g.execution_policy = $${params.length}`);
        }

        params.push(safeLimit);
        const whereSql = conditions.length ? `WHERE ${conditions.join(' AND ')}` : '';
        const { rows } = await db.query(
            `SELECT
                g.id, g.user_id, g.username_snapshot, g.account_id, g.perms, g.execution_mode,
                g.execution_policy, g.tenant_id, g.product_id,
                g.max_session_minutes, g.expires_at, g.revoked_at, g.revoked_by, g.granted_by,
                g.note, g.created_at, g.updated_at,
                g.allow_proxy_geo_mismatch, g.proxy_override_meta_json,
                g.proxy_override_updated_at, g.proxy_override_updated_by,
                a.email, a.acct_id, a.stage, a.primary_device_id,
                a.exit_sn, a.exit_city, a.exit_country
             FROM vault.account_grants g
             JOIN vault.accounts a ON a.id = g.account_id
             ${whereSql}
             ORDER BY g.created_at DESC, g.id DESC
             LIMIT $${params.length}`,
            params
        );

        return {
            grants: rows.map(mapGrantRow)
        };
    }

    async function getAccountGrantById(grantId, { includeRevoked = false } = {}) {
        assertNoNullByte(grantId, 'grantId');
        const cleanGrantId = String(grantId || '').trim();
        if (!UUID_RE.test(cleanGrantId)) {
            throw makeError('Invalid grantId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const revokedClause = includeRevoked ? '' : 'AND g.revoked_at IS NULL';
        const { rows } = await db.query(
            `SELECT
                g.id, g.user_id, g.username_snapshot, g.account_id, g.perms, g.execution_mode,
                g.execution_policy, g.tenant_id, g.product_id,
                g.max_session_minutes, g.expires_at, g.revoked_at, g.revoked_by, g.granted_by,
                g.note, g.created_at, g.updated_at,
                g.allow_proxy_geo_mismatch, g.proxy_override_meta_json,
                g.proxy_override_updated_at, g.proxy_override_updated_by,
                a.email, a.acct_id, a.stage, a.primary_device_id,
                a.exit_sn, a.exit_city, a.exit_country
             FROM vault.account_grants g
             JOIN vault.accounts a ON a.id = g.account_id
             WHERE g.id = $1::uuid ${revokedClause}
             LIMIT 1`,
            [cleanGrantId]
        );
        return rows[0] ? mapGrantRow(rows[0]) : null;
    }

    async function revokeAccountGrant({
        grantId = null,
        userId = null,
        accountId = null,
        actor = 'system',
        ip = null
    } = {}) {
        assertNoNullByte(grantId, 'grantId');
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(actor, 'actor');

        const cleanGrantId = grantId !== null && grantId !== undefined ? String(grantId).trim() : '';
        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';
        const cleanAccountId = accountId !== null && accountId !== undefined ? String(accountId).trim() : '';
        const cleanActor = String(actor || 'system').trim() || 'system';

        if (!cleanGrantId && !cleanUserId && !cleanAccountId) {
            throw makeError('grantId, userId, or accountId is required to revoke grant', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        if (cleanGrantId && !UUID_RE.test(cleanGrantId)) {
            throw makeError('Invalid grantId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const revoked = await withTx(async (client) => {
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();

            const conditions = ['revoked_at IS NULL'];
            const params = [nowIso, cleanActor];

            if (cleanGrantId) {
                params.push(cleanGrantId);
                conditions.push(`id = $${params.length}::uuid`);
            }
            if (cleanUserId) {
                params.push(cleanUserId);
                conditions.push(`user_id = $${params.length}`);
            }
            if (cleanAccountId) {
                let targetAccountUuid = cleanAccountId;
                if (!UUID_RE.test(cleanAccountId)) {
                    const resolved = await resolveAccountRow(client, cleanAccountId);
                    if (!resolved) {
                        if (cleanGrantId) {
                            throw makeError('Account grant not found', 404, VAULT_ERROR_CODES.GRANT_NOT_FOUND);
                        }
                        return [];
                    }
                    targetAccountUuid = resolved.id;
                }
                params.push(targetAccountUuid);
                conditions.push(`account_id = $${params.length}::uuid`);
            }

            const { rows } = await client.query(
                `UPDATE vault.account_grants
                 SET revoked_at = $1::timestamptz,
                     revoked_by = $2,
                     updated_at = $1::timestamptz
                 WHERE ${conditions.join(' AND ')}
                 RETURNING *`,
                params
            );

            if (cleanGrantId && rows.length === 0) {
                throw makeError('Account grant not found', 404, VAULT_ERROR_CODES.GRANT_NOT_FOUND);
            }

            for (const row of rows) {
                await writeAudit(client, {
                    action: 'vault.grant.revoke',
                    actor: cleanActor,
                    actorType: 'admin',
                    accountId: row.account_id,
                    ip,
                    ok: true,
                    detail: {
                        grantId: row.id,
                        userId: row.user_id,
                        revokedBy: cleanActor
                    }
                });
            }

            return rows.map(mapGrantRow);
        });

        return { ok: true, revoked };
    }

    async function revokeAllGrantsForUser({ userId, actor = 'system', ip = null } = {}) {
        assertNoNullByte(userId, 'userId');
        const cleanUserId = String(userId || '').trim();
        if (!cleanUserId) {
            throw makeError('userId is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        return revokeAccountGrant({ userId: cleanUserId, actor, ip });
    }

    async function checkUserAccountGrant({ userId, accountId, requiredPerm = 'launch_cloud' } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');

        const cleanUserId = String(userId || '').trim();
        const cleanAccountId = String(accountId || '').trim();
        if (!cleanUserId || !cleanAccountId) {
            return {
                allowed: false,
                code: VAULT_ERROR_CODES.GRANT_FORBIDDEN,
                reason: 'not_granted',
                grant: null,
                account: null
            };
        }

        const acctRow = await resolveAccountRow(db, cleanAccountId);
        if (!acctRow) {
            return {
                allowed: false,
                code: VAULT_ERROR_CODES.GRANT_FORBIDDEN,
                reason: 'not_granted',
                grant: null,
                account: null
            };
        }

        const { rows } = await db.query(
            `SELECT *
             FROM vault.account_grants
             WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
             LIMIT 1`,
            [cleanUserId, acctRow.id]
        );
        const grantRow = rows[0];
        if (!grantRow) {
            return {
                allowed: false,
                code: VAULT_ERROR_CODES.GRANT_FORBIDDEN,
                reason: 'not_granted',
                grant: null,
                account: null
            };
        }

        let effectivePrimaryDeviceId = acctRow.primary_device_id || null;
        if (!effectivePrimaryDeviceId) {
            const { rows: ownedDevs } = await db.query(
                'SELECT device_id FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1',
                [acctRow.id]
            );
            if (ownedDevs[0]?.device_id) {
                effectivePrimaryDeviceId = ownedDevs[0].device_id;
            }
        }

        const grant = mapGrantRow({
            ...grantRow,
            email: acctRow.email,
            acct_id: acctRow.acct_id,
            stage: acctRow.stage,
            primary_device_id: effectivePrimaryDeviceId,
            exit_sn: acctRow.exit_sn,
            exit_city: acctRow.exit_city,
            exit_country: acctRow.exit_country
        });
        const account = mapAccountSummaryForGrant({
            ...acctRow,
            primary_device_id: effectivePrimaryDeviceId
        });

        const now = await resolveTxNow(db);
        if (grant.expiresAt && Date.parse(grant.expiresAt) <= now.getTime()) {
            return {
                allowed: false,
                code: VAULT_ERROR_CODES.GRANT_EXPIRED,
                reason: 'expired',
                grant,
                account,
                executionPolicy: grant.executionPolicy,
                tenantId: grant.tenantId,
                productId: grant.productId
            };
        }

        const cleanPerm = requiredPerm ? String(requiredPerm).trim() : '';
        if (cleanPerm && !grant.perms.includes(cleanPerm)) {
            return {
                allowed: false,
                code: VAULT_ERROR_CODES.GRANT_FORBIDDEN,
                reason: 'missing_perm',
                grant,
                account,
                executionPolicy: grant.executionPolicy,
                tenantId: grant.tenantId,
                productId: grant.productId
            };
        }

        return {
            allowed: true,
            code: null,
            reason: null,
            grant,
            account,
            executionPolicy: grant.executionPolicy,
            tenantId: grant.tenantId,
            productId: grant.productId
        };
    }

    async function listWorkspaceAccountsForUser({ userId, activeStreamsByAccountId = null } = {}) {
        assertNoNullByte(userId, 'userId');
        const cleanUserId = String(userId || '').trim();
        if (!cleanUserId) {
            return { items: [] };
        }

        const now = await resolveTxNow(db);
        const nowMs = now.getTime();
        const nowIso = now.toISOString();

        // Strictly NEVER selects plaintext credentials, recovery_phone_enc bytes,
        // proxy_override_enc, or profile_spec_enc — only safe boolean availability flags
        // and non-secret proxy_override_meta_json summary.
        const { rows } = await db.query(
            `SELECT
                g.id AS grant_id,
                g.account_id,
                g.perms,
                g.execution_mode,
                g.execution_policy,
                g.tenant_id,
                g.product_id,
                g.max_session_minutes,
                g.expires_at AS grant_expires_at,
                g.note AS grant_note,
                g.allow_proxy_geo_mismatch,
                g.proxy_override_meta_json,
                g.proxy_override_updated_at,
                g.proxy_override_updated_by,
                a.email,
                a.acct_id,
                a.stage,
                a.last_event,
                a.gmail_ok,
                a.primary_device_id,
                a.eligibility,
                a.validation_required,
                a.project_id,
                a.models_count,
                a.risk,
                a.risk_flags,
                a.cooldown_until,
                a.last_checked_at,
                a.created_at,
                a.updated_at,
                a.exit_sn,
                a.exit_ip,
                a.exit_country,
                a.exit_city,
                a.exit_org,
                (a.recovery_phone_enc IS NOT NULL) AS has_recovery_phone,
                EXISTS (
                    SELECT 1 FROM vault.account_credentials c
                    WHERE c.account_id = a.id AND c.cred_type = 'password' AND c.is_current
                ) AS has_password,
                EXISTS (
                    SELECT 1 FROM vault.account_credentials c
                    WHERE c.account_id = a.id AND c.cred_type IN ('totp_secret', 'otpauth_uri') AND c.is_current
                ) AS has_totp,
                EXISTS (
                    SELECT 1 FROM vault.account_oauth_tokens ot
                    WHERE ot.account_id = a.id AND ot.provider = 'antigravity' AND ot.is_current
                ) AS has_refresh_token,
                d.device_id,
                d.os,
                d.device_model,
                d.resolved_locale,
                d.resolved_timezone,
                l.status AS lease_status,
                l.expires_at AS lease_expires_at,
                cs.session_id AS stream_session_id,
                cs.user_id AS stream_user_id,
                cs.display_num AS stream_display_num,
                cs.status AS stream_status,
                cs.started_at AS stream_started_at
             FROM vault.account_grants g
             JOIN vault.accounts a ON a.id = g.account_id
             LEFT JOIN vault.devices d
                 ON d.device_id = COALESCE(
                     a.primary_device_id,
                     (SELECT d2.device_id FROM vault.devices d2 WHERE d2.account_id = a.id ORDER BY d2.updated_at DESC LIMIT 1)
                 )
                 AND (d.account_id IS NULL OR d.account_id = a.id)
             LEFT JOIN vault.account_leases l ON l.account_id = a.id
             LEFT JOIN LATERAL (
                 SELECT s.session_id, s.user_id, s.display_num, s.status, s.started_at
                 FROM vault.cloud_stream_sessions s
                 WHERE s.account_id = a.id
                   AND s.status IN ('starting', 'running', 'stopping')
                 ORDER BY s.started_at DESC
                 LIMIT 1
             ) cs ON TRUE
             WHERE g.user_id = $1
               AND g.revoked_at IS NULL
               AND (g.expires_at IS NULL OR g.expires_at > $2::timestamptz)
             ORDER BY g.created_at ASC, a.email ASC`,
            [cleanUserId, nowIso]
        );

        for (const row of rows) {
            if (!row.device_id) {
                try {
                    const ensured = await ensureAccountDevice({
                        accountIdOrEmail: row.account_id,
                        grantRowHint: row,
                        actor: 'workspace-auto-provision'
                    });
                    if (ensured?.deviceId) {
                        row.device_id = ensured.deviceId;
                        row.primary_device_id = ensured.deviceId;
                        row.os = ensured.os || row.os || 'windows';
                        row.device_model = ensured.deviceModel || row.device_model || null;
                        row.resolved_locale = ensured.resolvedLocale || row.resolved_locale || 'en-US';
                        row.resolved_timezone = ensured.resolvedTimezone || row.resolved_timezone || null;
                    }
                } catch {
                    // Leave row.device_id null if DB is read-only or account was concurrently deleted
                }
            }
        }

        const items = rows.map((row) => {
            const memStream = activeStreamsByAccountId instanceof Map
                ? (activeStreamsByAccountId.get(row.account_id) || null)
                : (activeStreamsByAccountId && typeof activeStreamsByAccountId === 'object'
                    ? (activeStreamsByAccountId[row.account_id] || null)
                    : null);

            let activeSession = null;
            if (memStream) {
                const mine = String(memStream.userId || '') === cleanUserId;
                const display = memStream.display ?? (
                    memStream.displayNum !== null && memStream.displayNum !== undefined
                        ? `:${memStream.displayNum}`
                        : null
                );
                activeSession = {
                    sessionId: memStream.sessionId || null,
                    startedAt: toIso(memStream.startedAt),
                    mine,
                    display,
                    width: memStream.width ?? null,
                    height: memStream.height ?? null
                };
            } else if (row.stream_session_id) {
                const mine = String(row.stream_user_id || '') === cleanUserId;
                activeSession = {
                    sessionId: row.stream_session_id,
                    startedAt: toIso(row.stream_started_at),
                    mine,
                    display: row.stream_display_num !== null && row.stream_display_num !== undefined
                        ? `:${row.stream_display_num}`
                        : null,
                    width: null,
                    height: null
                };
            }

            const leaseExpiresIso = toIso(row.lease_expires_at);
            const leaseExpiresMs = leaseExpiresIso ? Date.parse(leaseExpiresIso) : 0;
            const hasActiveLease = Boolean(
                row.lease_status === 'active' &&
                Number.isFinite(leaseExpiresMs) &&
                leaseExpiresMs > nowMs
            );

            const cooldownUntil = toIso(row.cooldown_until);
            const cooldownTs = cooldownUntil ? Date.parse(cooldownUntil) : NaN;
            const inCooldown = Boolean(Number.isFinite(cooldownTs) && cooldownTs > nowMs);
            const deviceId = row.device_id || null;

            let status = 'idle';
            if (activeSession) {
                status = activeSession.mine ? 'running_by_me' : 'occupied_by_other';
            } else if (hasActiveLease) {
                status = 'occupied_by_other';
            } else if (!deviceId) {
                status = 'device_missing';
            } else if (inCooldown) {
                status = 'cooldown';
            }

            const exitCountry = row.exit_country || null;
            const exitCity = row.exit_city || null;
            const exitRegion = [exitCountry, exitCity].filter(Boolean).join(' / ') || null;

            return {
                grantId: row.grant_id,
                accountId: row.account_id,
                email: normalizeEmail(row.email),
                acctId: row.acct_id || null,
                stage: row.stage || null,
                lastEvent: row.last_event || null,
                gmailOk: row.gmail_ok === null || row.gmail_ok === undefined ? null : Boolean(row.gmail_ok),
                eligibility: row.eligibility || null,
                validationRequired: Boolean(row.validation_required),
                projectId: row.project_id || null,
                modelsCount: row.models_count === null || row.models_count === undefined ? null : Number(row.models_count),
                risk: row.risk || null,
                riskFlags: Array.isArray(row.risk_flags) ? row.risk_flags : [],
                cooldownUntil,
                lastCheckedAt: toIso(row.last_checked_at),
                createdAt: toIso(row.created_at),
                updatedAt: toIso(row.updated_at),
                deviceId,
                os: row.os || null,
                deviceModel: row.device_model || null,
                resolvedLocale: row.resolved_locale || null,
                resolvedTimezone: row.resolved_timezone || null,
                exitSn: row.exit_sn || null,
                exitIp: row.exit_ip || null,
                exitCountry,
                exitCity,
                exitOrg: row.exit_org || null,
                exitRegion,
                hasPassword: Boolean(row.has_password),
                hasTotp: Boolean(row.has_totp),
                hasRefreshToken: Boolean(row.has_refresh_token),
                hasRecoveryPhone: Boolean(row.has_recovery_phone),
                allowProxyGeoMismatch: Boolean(row.allow_proxy_geo_mismatch),
                proxyOverride: mapSafeProxyOverrideSummary(
                    row.proxy_override_meta_json,
                    row.proxy_override_updated_at,
                    row.proxy_override_updated_by
                ),
                executionMode: row.execution_mode || 'cloud_stream',
                executionPolicy: VALID_EXECUTION_POLICY_SET.has(String(row.execution_policy || '').trim().toLowerCase())
                    ? String(row.execution_policy).trim().toLowerCase()
                    : 'hybrid',
                tenantId: row.tenant_id || DEFAULT_TENANT_ID,
                productId: row.product_id || DEFAULT_PRODUCT_ID,
                perms: Array.isArray(row.perms) ? [...row.perms] : [...DEFAULT_GRANT_PERMS_LEAST_PRIV],
                maxSessionMinutes: Number(row.max_session_minutes || DEFAULT_GRANT_MAX_SESSION_MINUTES),
                grantExpiresAt: toIso(row.grant_expires_at),
                grantNote: row.grant_note ?? null,
                status,
                activeSession
            };
        });

        return { items };
    }

    async function getGrantProxyOverrideDecrypted({
        userId = null,
        accountId = null,
        grantId = null
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(grantId, 'grantId');

        const cleanGrantId = grantId !== null && grantId !== undefined ? String(grantId).trim() : '';
        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';
        const cleanAccountId = accountId !== null && accountId !== undefined ? String(accountId).trim() : '';

        let grantRow = null;
        if (cleanGrantId) {
            if (!UUID_RE.test(cleanGrantId)) {
                throw makeError('Invalid grantId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
            const { rows } = await db.query(
                `SELECT *
                 FROM vault.account_grants
                 WHERE id = $1::uuid AND revoked_at IS NULL
                 LIMIT 1`,
                [cleanGrantId]
            );
            grantRow = rows[0] || null;
        } else {
            if (!cleanUserId || !cleanAccountId) {
                return null;
            }
            let targetAccountUuid = cleanAccountId;
            if (!UUID_RE.test(cleanAccountId)) {
                const resolved = await resolveAccountRow(db, cleanAccountId);
                if (!resolved) return null;
                targetAccountUuid = resolved.id;
            }
            const { rows } = await db.query(
                `SELECT *
                 FROM vault.account_grants
                 WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                 LIMIT 1`,
                [cleanUserId, targetAccountUuid]
            );
            grantRow = rows[0] || null;
        }

        if (!grantRow) return null;

        const now = await resolveTxNow(db);
        const expiresIso = toIso(grantRow.expires_at);
        if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
            return null;
        }

        if (!grantRow.proxy_override_enc) {
            return null;
        }

        const decrypted = decryptGrantProxyOverride(kekRing, grantRow.proxy_override_enc, {
            accountId: grantRow.account_id,
            grantId: grantRow.id,
            kekVersion: grantRow.proxy_override_kek_version
        });

        return {
            grantId: grantRow.id,
            accountId: grantRow.account_id,
            userId: grantRow.user_id,
            allowProxyGeoMismatch: Boolean(grantRow.allow_proxy_geo_mismatch),
            proxy: decrypted,
            meta: mapSafeProxyOverrideSummary(
                grantRow.proxy_override_meta_json,
                grantRow.proxy_override_updated_at,
                grantRow.proxy_override_updated_by
            )
        };
    }

    async function setGrantProxyOverride({
        userId = null,
        accountId = null,
        grantId = null,
        proxyConfig,
        probeResult = null,
        keepExistingPassword = false,
        keepExistingWireguardConfig = false,
        allowPrivateHosts = false,
        actor = null,
        ip = null,
        isAdmin = false
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(grantId, 'grantId');
        assertNoNullByte(actor, 'actor');

        const cleanGrantId = grantId !== null && grantId !== undefined ? String(grantId).trim() : '';
        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';
        const cleanAccountId = accountId !== null && accountId !== undefined ? String(accountId).trim() : '';

        return withTx(async (client) => {
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();

            let grantRow = null;
            if (!isAdmin) {
                if (!cleanUserId || !cleanAccountId) {
                    throw makeError('Account grant required', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const acct = await resolveAccountRow(client, cleanAccountId);
                if (!acct) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const { rows } = await client.query(
                    `SELECT *
                     FROM vault.account_grants
                     WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                     FOR UPDATE`,
                    [cleanUserId, acct.id]
                );
                grantRow = rows[0] || null;
                if (!grantRow) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                if (cleanGrantId && grantRow.id !== cleanGrantId) {
                    throw makeError('Account grant mismatch', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const expiresIso = toIso(grantRow.expires_at);
                if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
                const grantPerms = Array.isArray(grantRow.perms) ? grantRow.perms : [];
                if (!grantPerms.includes('launch_cloud')) {
                    throw makeError('Account grant lacks launch_cloud permission', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
            } else {
                if (cleanGrantId) {
                    if (!UUID_RE.test(cleanGrantId)) {
                        throw makeError('Invalid grantId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE id = $1::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanGrantId]
                    );
                    grantRow = rows[0] || null;
                } else if (cleanUserId && cleanAccountId) {
                    const acct = await resolveAccountRow(client, cleanAccountId);
                    if (!acct) {
                        throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanUserId, acct.id]
                    );
                    grantRow = rows[0] || null;
                } else {
                    throw makeError('grantId or (userId, accountId) is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                }
                if (!grantRow) {
                    throw makeError('Account grant not found', 404, VAULT_ERROR_CODES.GRANT_NOT_FOUND);
                }
                const expiresIso = toIso(grantRow.expires_at);
                if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
            }

            if (!proxyConfig || typeof proxyConfig !== 'object' || Array.isArray(proxyConfig)) {
                throw makeError('proxyConfig must be an object', 400, VAULT_ERROR_CODES.PROXY_INVALID);
            }

            const wantKeepPwd = Boolean(keepExistingPassword || proxyConfig.keepExistingPassword);
            const wantKeepWg = Boolean(keepExistingWireguardConfig || proxyConfig.keepExistingWireguardConfig);
            const mergedInput = { ...proxyConfig };

            if ((wantKeepPwd || wantKeepWg) && grantRow.proxy_override_enc) {
                const existingProxy = decryptGrantProxyOverride(kekRing, grantRow.proxy_override_enc, {
                    accountId: grantRow.account_id,
                    grantId: grantRow.id,
                    kekVersion: grantRow.proxy_override_kek_version
                });
                if (
                    wantKeepPwd
                    && (mergedInput.password === null || mergedInput.password === undefined || String(mergedInput.password) === '')
                    && existingProxy?.password
                ) {
                    mergedInput.password = existingProxy.password;
                }
                if (
                    wantKeepWg
                    && (mergedInput.wireguardConfig === null || mergedInput.wireguardConfig === undefined || !String(mergedInput.wireguardConfig).trim())
                    && existingProxy?.wireguardConfig
                ) {
                    mergedInput.wireguardConfig = existingProxy.wireguardConfig;
                }
            }

            mergedInput.keepExistingPassword = false;
            mergedInput.keepExistingWireguardConfig = false;

            const normalized = normalizeAndValidateProxyOverride(mergedInput, { allowPrivateHosts });
            const secretPayload = {
                type: normalized.type,
                host: normalized.host,
                port: normalized.port,
                username: normalized.username,
                password: normalized.password,
                wireguardConfig: normalized.wireguardConfig,
                ipRotationUrl: normalized.ipRotationUrl,
                ipCheckUrl: normalized.ipCheckUrl,
                label: normalized.label
            };

            const { encBuf, kekVersion } = encryptGrantProxyOverride(kekRing, secretPayload, {
                accountId: grantRow.account_id,
                grantId: grantRow.id
            });
            const meta = buildSafeProxyOverrideMeta(normalized, probeResult);
            const cleanActor = String(actor || (isAdmin ? 'admin' : grantRow.user_id) || 'system').trim() || 'system';

            const { rows: updatedRows } = await client.query(
                `UPDATE vault.account_grants
                 SET proxy_override_enc = $2,
                     proxy_override_meta_json = $3::jsonb,
                     proxy_override_kek_version = $4,
                     proxy_override_updated_at = $5::timestamptz,
                     proxy_override_updated_by = $6,
                     updated_at = $5::timestamptz
                 WHERE id = $1::uuid
                 RETURNING *`,
                [
                    grantRow.id,
                    encBuf,
                    JSON.stringify(meta),
                    kekVersion,
                    nowIso,
                    cleanActor
                ]
            );
            const updatedRow = updatedRows[0] || grantRow;

            await writeAudit(client, {
                action: 'grant.proxy_override.set',
                actor: cleanActor,
                actorType: isAdmin ? 'admin' : 'user',
                accountId: grantRow.account_id,
                ip,
                ok: true,
                detail: {
                    grantId: grantRow.id,
                    userId: grantRow.user_id,
                    proxyOverride: {
                        ...meta,
                        ipRotationUrl: redactUrlForAudit(meta.ipRotationUrl),
                        ipCheckUrl: redactUrlForAudit(meta.ipCheckUrl)
                    }
                }
            });

            return {
                grantId: grantRow.id,
                accountId: grantRow.account_id,
                userId: grantRow.user_id,
                proxyOverride: mapSafeProxyOverrideSummary(
                    updatedRow.proxy_override_meta_json ?? meta,
                    updatedRow.proxy_override_updated_at ?? nowIso,
                    updatedRow.proxy_override_updated_by ?? cleanActor
                )
            };
        });
    }

    async function clearGrantProxyOverride({
        userId = null,
        accountId = null,
        grantId = null,
        actor = null,
        ip = null,
        isAdmin = false
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(grantId, 'grantId');
        assertNoNullByte(actor, 'actor');

        const cleanGrantId = grantId !== null && grantId !== undefined ? String(grantId).trim() : '';
        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';
        const cleanAccountId = accountId !== null && accountId !== undefined ? String(accountId).trim() : '';

        return withTx(async (client) => {
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();

            let grantRow = null;
            if (!isAdmin) {
                if (!cleanUserId || !cleanAccountId) {
                    throw makeError('Account grant required', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const acct = await resolveAccountRow(client, cleanAccountId);
                if (!acct) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const { rows } = await client.query(
                    `SELECT *
                     FROM vault.account_grants
                     WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                     FOR UPDATE`,
                    [cleanUserId, acct.id]
                );
                grantRow = rows[0] || null;
                if (!grantRow) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                if (cleanGrantId && grantRow.id !== cleanGrantId) {
                    throw makeError('Account grant mismatch', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const expiresIso = toIso(grantRow.expires_at);
                if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
            } else {
                if (cleanGrantId) {
                    if (!UUID_RE.test(cleanGrantId)) {
                        throw makeError('Invalid grantId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE id = $1::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanGrantId]
                    );
                    grantRow = rows[0] || null;
                } else if (cleanUserId && cleanAccountId) {
                    const acct = await resolveAccountRow(client, cleanAccountId);
                    if (!acct) {
                        throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanUserId, acct.id]
                    );
                    grantRow = rows[0] || null;
                } else {
                    throw makeError('grantId or (userId, accountId) is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                }
                if (!grantRow) {
                    throw makeError('Account grant not found', 404, VAULT_ERROR_CODES.GRANT_NOT_FOUND);
                }
            }

            const hadOverride = Boolean(grantRow.proxy_override_enc || grantRow.proxy_override_meta_json);
            const cleanActor = String(actor || (isAdmin ? 'admin' : grantRow.user_id) || 'system').trim() || 'system';

            await client.query(
                `UPDATE vault.account_grants
                 SET proxy_override_enc = NULL,
                     proxy_override_meta_json = NULL,
                     proxy_override_kek_version = NULL,
                     proxy_override_updated_at = NULL,
                     proxy_override_updated_by = NULL,
                     updated_at = $2::timestamptz
                 WHERE id = $1::uuid`,
                [grantRow.id, nowIso]
            );

            await writeAudit(client, {
                action: 'grant.proxy_override.clear',
                actor: cleanActor,
                actorType: isAdmin ? 'admin' : 'user',
                accountId: grantRow.account_id,
                ip,
                ok: true,
                detail: {
                    grantId: grantRow.id,
                    userId: grantRow.user_id,
                    hadOverride
                }
            });

            return {
                cleared: true,
                grantId: grantRow.id,
                accountId: grantRow.account_id,
                userId: grantRow.user_id
            };
        });
    }

    async function recordGrantProxyRotation({
        userId = null,
        accountId = null,
        grantId = null,
        probeResult = null,
        rotationResult = null,
        geoCompatible = null,
        actor = null,
        ip = null,
        isAdmin = false
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(grantId, 'grantId');
        assertNoNullByte(actor, 'actor');

        const cleanGrantId = grantId !== null && grantId !== undefined ? String(grantId).trim() : '';
        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';
        const cleanAccountId = accountId !== null && accountId !== undefined ? String(accountId).trim() : '';

        return withTx(async (client) => {
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();

            let grantRow = null;
            if (!isAdmin) {
                if (!cleanUserId || !cleanAccountId) {
                    throw makeError('Account grant required', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const acct = await resolveAccountRow(client, cleanAccountId);
                if (!acct) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const { rows } = await client.query(
                    `SELECT *
                     FROM vault.account_grants
                     WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                     FOR UPDATE`,
                    [cleanUserId, acct.id]
                );
                grantRow = rows[0] || null;
                if (!grantRow) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                if (cleanGrantId && grantRow.id !== cleanGrantId) {
                    throw makeError('Account grant mismatch', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const expiresIso = toIso(grantRow.expires_at);
                if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
                const grantPerms = Array.isArray(grantRow.perms) ? grantRow.perms : [];
                if (!grantPerms.includes('launch_cloud')) {
                    throw makeError('Account grant lacks launch_cloud permission', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
            } else {
                if (cleanGrantId) {
                    if (!UUID_RE.test(cleanGrantId)) {
                        throw makeError('Invalid grantId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE id = $1::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanGrantId]
                    );
                    grantRow = rows[0] || null;
                } else if (cleanUserId && cleanAccountId) {
                    const acct = await resolveAccountRow(client, cleanAccountId);
                    if (!acct) {
                        throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanUserId, acct.id]
                    );
                    grantRow = rows[0] || null;
                } else {
                    throw makeError('grantId or (userId, accountId) is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                }
                if (!grantRow) {
                    throw makeError('Account grant not found', 404, VAULT_ERROR_CODES.GRANT_NOT_FOUND);
                }
                const expiresIso = toIso(grantRow.expires_at);
                if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
            }

            if (
                !grantRow.proxy_override_enc ||
                !grantRow.proxy_override_meta_json ||
                typeof grantRow.proxy_override_meta_json !== 'object' ||
                Array.isArray(grantRow.proxy_override_meta_json)
            ) {
                throw makeError(
                    '当前授权未配置有效的代理覆盖或 IP 轮换 URL',
                    400,
                    VAULT_ERROR_CODES.NO_ROTATE_URL
                );
            }

            const existingMeta = stripSecretKeys(grantRow.proxy_override_meta_json);
            const rotObj = (rotationResult && typeof rotationResult === 'object' && !Array.isArray(rotationResult))
                ? rotationResult
                : {};
            const rotOk = rotObj.ok !== undefined ? Boolean(rotObj.ok) : true;
            const rawHttpStatus = rotObj.httpStatus ?? rotObj.status;
            const httpStatusNum = rawHttpStatus !== null && rawHttpStatus !== undefined && rawHttpStatus !== ''
                ? Number(rawHttpStatus)
                : null;
            const httpStatus = Number.isFinite(httpStatusNum) ? Math.trunc(httpStatusNum) : null;
            const rotatedAtIso = parseOptionalTimestamp(rotObj.rotatedAt, 'rotatedAt') || nowIso;
            const safeRotError = sanitizeSafeRotationError(rotObj.error);

            const previousIp = (rotObj.previousIp ? String(rotObj.previousIp).trim() : null)
                || (existingMeta.lastProbe?.ip ? String(existingMeta.lastProbe.ip).trim() : null)
                || null;

            const hasProbeResult = Boolean(probeResult && typeof probeResult === 'object' && !Array.isArray(probeResult));
            const nextLastRotationStatus = {
                ok: rotOk,
                status: httpStatus,
                rotatedAt: rotatedAtIso,
                error: safeRotError
            };
            const nextLastRotatedAt = rotOk
                ? rotatedAtIso
                : (toIso(existingMeta.lastRotatedAt) ?? (existingMeta.lastRotatedAt ? String(existingMeta.lastRotatedAt).trim() || null : null));

            const builtMeta = buildSafeProxyOverrideMeta(
                {
                    type: existingMeta.type,
                    host: existingMeta.host,
                    port: existingMeta.port,
                    username: existingMeta.usernamePreview,
                    password: existingMeta.hasPassword ? '__PRESERVED__' : null,
                    wireguardConfig: existingMeta.hasWireguardConfig ? '__PRESERVED__' : null,
                    ipRotationUrl: existingMeta.ipRotationUrl,
                    ipCheckUrl: existingMeta.ipCheckUrl,
                    label: existingMeta.label
                },
                hasProbeResult ? probeResult : null,
                {
                    lastRotatedAt: nextLastRotatedAt,
                    lastRotationStatus: nextLastRotationStatus
                }
            );

            const updatedMeta = stripSecretKeys({
                ...existingMeta,
                enabled: existingMeta.enabled !== false,
                lastProbe: hasProbeResult ? builtMeta.lastProbe : (existingMeta.lastProbe ?? null),
                lastRotatedAt: builtMeta.lastRotatedAt,
                lastRotationStatus: builtMeta.lastRotationStatus
            });

            const cleanActor = String(actor || (isAdmin ? 'admin' : grantRow.user_id) || 'system').trim() || 'system';

            // Strictly updates ONLY metadata & timestamps; NEVER touches proxy_override_enc or proxy_override_kek_version
            const { rows: updatedRows } = await client.query(
                `UPDATE vault.account_grants
                 SET proxy_override_meta_json = $2::jsonb,
                     proxy_override_updated_at = $3::timestamptz,
                     proxy_override_updated_by = $4,
                     updated_at = $3::timestamptz
                 WHERE id = $1::uuid
                 RETURNING *`,
                [
                    grantRow.id,
                    JSON.stringify(updatedMeta),
                    nowIso,
                    cleanActor
                ]
            );
            const updatedRow = updatedRows[0] || grantRow;

            const resolvedGeoCompatible = geoCompatible !== null && geoCompatible !== undefined
                ? Boolean(geoCompatible)
                : (rotObj.geoCompatible !== null && rotObj.geoCompatible !== undefined
                    ? Boolean(rotObj.geoCompatible)
                    : (hasProbeResult && probeResult.geoCompatible !== null && probeResult.geoCompatible !== undefined
                        ? Boolean(probeResult.geoCompatible)
                        : null));
            const newIp = updatedMeta.lastProbe?.ip || null;
            const newCountry = updatedMeta.lastProbe?.country || null;
            const auditError = safeRotError || updatedMeta.lastProbe?.error || null;
            const redactedRotateUrl = redactUrlForAudit(existingMeta.ipRotationUrl);

            await writeAudit(client, {
                action: 'grant.proxy_override.rotate',
                actor: cleanActor,
                actorType: isAdmin ? 'admin' : 'user',
                accountId: grantRow.account_id,
                ip,
                ok: rotOk,
                detail: {
                    grantId: grantRow.id,
                    accountId: grantRow.account_id,
                    userId: grantRow.user_id,
                    ok: rotOk,
                    httpStatus,
                    previousIp,
                    newIp,
                    newCountry,
                    geoCompatible: resolvedGeoCompatible,
                    redactedRotateUrl,
                    error: auditError
                }
            });

            return {
                grantId: grantRow.id,
                accountId: grantRow.account_id,
                userId: grantRow.user_id,
                proxyOverride: mapSafeProxyOverrideSummary(
                    updatedRow.proxy_override_meta_json ?? updatedMeta,
                    updatedRow.proxy_override_updated_at ?? nowIso,
                    updatedRow.proxy_override_updated_by ?? cleanActor
                )
            };
        });
    }

    async function recordGrantProxyProbe({
        userId = null,
        accountId = null,
        grantId = null,
        probeResult = null,
        actor = 'system',
        isAdmin = false
    } = {}) {
        const cleanUserId = userId ? String(userId).trim() : '';
        const cleanAccountId = accountId ? String(accountId).trim() : '';
        const cleanGrantId = grantId ? String(grantId).trim() : '';
        if (!probeResult || typeof probeResult !== 'object' || Array.isArray(probeResult)) {
            return null;
        }
        return withTx(async (client) => {
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();
            let grantRow = null;
            if (cleanGrantId && UUID_RE.test(cleanGrantId)) {
                const { rows } = await client.query(
                    `SELECT * FROM vault.account_grants WHERE id = $1::uuid AND revoked_at IS NULL FOR UPDATE`,
                    [cleanGrantId]
                );
                grantRow = rows[0] || null;
            } else if (cleanUserId && cleanAccountId) {
                const acct = await resolveAccountRow(client, cleanAccountId);
                if (acct) {
                    const { rows } = await client.query(
                        `SELECT * FROM vault.account_grants WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL FOR UPDATE`,
                        [cleanUserId, acct.id]
                    );
                    grantRow = rows[0] || null;
                }
            }
            if (
                !grantRow ||
                !grantRow.proxy_override_enc ||
                !grantRow.proxy_override_meta_json ||
                typeof grantRow.proxy_override_meta_json !== 'object' ||
                Array.isArray(grantRow.proxy_override_meta_json)
            ) {
                return null;
            }
            const expiresIso = toIso(grantRow.expires_at);
            if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                return null;
            }
            if (!isAdmin && cleanUserId && String(grantRow.user_id) !== cleanUserId) {
                return null;
            }
            const existingMeta = stripSecretKeys(grantRow.proxy_override_meta_json);
            const builtMeta = buildSafeProxyOverrideMeta(
                {
                    type: existingMeta.type,
                    host: existingMeta.host,
                    port: existingMeta.port,
                    username: existingMeta.usernamePreview,
                    password: existingMeta.hasPassword ? '__PRESERVED__' : null,
                    wireguardConfig: existingMeta.hasWireguardConfig ? '__PRESERVED__' : null,
                    ipRotationUrl: existingMeta.ipRotationUrl,
                    ipCheckUrl: existingMeta.ipCheckUrl,
                    label: existingMeta.label
                },
                probeResult,
                {
                    lastRotatedAt: existingMeta.lastRotatedAt ?? null,
                    lastRotationStatus: existingMeta.lastRotationStatus ?? null
                }
            );
            const updatedMeta = stripSecretKeys({
                ...existingMeta,
                enabled: existingMeta.enabled !== false,
                lastProbe: builtMeta.lastProbe
            });
            const cleanActor = String(actor || (isAdmin ? 'admin' : grantRow.user_id) || 'system').trim() || 'system';
            const { rows: updatedRows } = await client.query(
                `UPDATE vault.account_grants
                 SET proxy_override_meta_json = $2::jsonb
                 WHERE id = $1::uuid
                 RETURNING *`,
                [grantRow.id, JSON.stringify(updatedMeta)]
            );
            const updatedRow = updatedRows[0] || grantRow;
            return {
                grantId: grantRow.id,
                accountId: grantRow.account_id,
                userId: grantRow.user_id,
                proxyOverride: mapSafeProxyOverrideSummary(
                    updatedRow.proxy_override_meta_json ?? updatedMeta,
                    updatedRow.proxy_override_updated_at ?? nowIso,
                    updatedRow.proxy_override_updated_by ?? cleanActor
                )
            };
        });
    }

    async function updateWorkspaceGrantNote({
        userId = null,
        accountId = null,
        grantId = null,
        note = null,
        actor = null,
        ip = null,
        isAdmin = false
    } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(grantId, 'grantId');
        assertNoNullByte(note, 'note');
        assertNoNullByte(actor, 'actor');

        const cleanGrantId = grantId !== null && grantId !== undefined ? String(grantId).trim() : '';
        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';
        const cleanAccountId = accountId !== null && accountId !== undefined ? String(accountId).trim() : '';
        const cleanActor = String(actor || cleanUserId || 'user').trim() || 'user';
        const cleanNote = (note === null || note === undefined)
            ? null
            : (String(note).trim().slice(0, 1000) || null);

        return withTx(async (client) => {
            const now = await resolveTxNow(client);
            const nowIso = now.toISOString();

            let grantRow = null;
            if (!isAdmin) {
                if (!cleanUserId || !cleanAccountId) {
                    throw makeError('Account grant required', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const acct = await resolveAccountRow(client, cleanAccountId);
                if (!acct) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const { rows } = await client.query(
                    `SELECT *
                     FROM vault.account_grants
                     WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                     FOR UPDATE`,
                    [cleanUserId, acct.id]
                );
                grantRow = rows[0] || null;
                if (!grantRow) {
                    throw makeError('Account grant not found', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                if (cleanGrantId && grantRow.id !== cleanGrantId) {
                    throw makeError('Account grant mismatch', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
                const expiresIso = toIso(grantRow.expires_at);
                if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
                const grantPerms = Array.isArray(grantRow.perms) ? grantRow.perms : [];
                if (!grantPerms.includes('view') && !grantPerms.includes('launch_cloud')) {
                    throw makeError('Account grant lacks view permission', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
                }
            } else {
                if (cleanGrantId) {
                    if (!UUID_RE.test(cleanGrantId)) {
                        throw makeError('Invalid grantId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE id = $1::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanGrantId]
                    );
                    grantRow = rows[0] || null;
                } else if (cleanUserId && cleanAccountId) {
                    const acct = await resolveAccountRow(client, cleanAccountId);
                    if (!acct) {
                        throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
                    }
                    const { rows } = await client.query(
                        `SELECT *
                         FROM vault.account_grants
                         WHERE user_id = $1 AND account_id = $2::uuid AND revoked_at IS NULL
                         FOR UPDATE`,
                        [cleanUserId, acct.id]
                    );
                    grantRow = rows[0] || null;
                } else {
                    throw makeError('grantId or (userId, accountId) is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
                }
                if (!grantRow) {
                    throw makeError('Account grant not found', 404, VAULT_ERROR_CODES.GRANT_NOT_FOUND);
                }
                const expiresIso = toIso(grantRow.expires_at);
                if (expiresIso && Date.parse(expiresIso) <= now.getTime()) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
            }

            const { rows: updatedRows } = await client.query(
                `UPDATE vault.account_grants
                 SET note = $2,
                     updated_at = $3::timestamptz
                 WHERE id = $1::uuid
                 RETURNING *`,
                [grantRow.id, cleanNote, nowIso]
            );
            const updatedRow = updatedRows[0] || grantRow;

            await writeAudit(client, {
                action: 'workspace.note.update',
                actor: cleanActor,
                actorType: isAdmin ? 'admin' : 'user',
                accountId: grantRow.account_id,
                ip,
                ok: true,
                detail: {
                    grantId: grantRow.id,
                    accountId: grantRow.account_id,
                    userId: grantRow.user_id,
                    hasNote: Boolean(cleanNote),
                    noteLength: cleanNote ? cleanNote.length : 0
                }
            });

            return {
                grantId: updatedRow.id,
                accountId: updatedRow.account_id,
                userId: updatedRow.user_id,
                note: updatedRow.note ?? null,
                updatedAt: toIso(updatedRow.updated_at) ?? nowIso
            };
        });
    }

    async function createCloudStreamSession({
        sessionId = null,
        accountId,
        deviceId,
        userId,
        username = '',
        displayNum,
        leaseFencingToken,
        snapshotRevisionIn = null,
        tenantId = undefined,
        productId = undefined
    } = {}) {
        assertNoNullByte(sessionId, 'sessionId');
        assertNoNullByte(accountId, 'accountId');
        assertNoNullByte(deviceId, 'deviceId');
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(username, 'username');
        assertNoNullByte(tenantId, 'tenantId');
        assertNoNullByte(productId, 'productId');

        const cleanSessionId = sessionId ? String(sessionId).trim() : crypto.randomUUID();
        if (!UUID_RE.test(cleanSessionId)) {
            throw makeError('Invalid sessionId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const rawAccountId = String(accountId || '').trim();
        if (!rawAccountId) {
            throw makeError('accountId is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        let targetAccountUuid = rawAccountId;
        if (!UUID_RE.test(rawAccountId)) {
            const resolved = await resolveAccountRow(db, rawAccountId);
            if (!resolved) {
                throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            targetAccountUuid = resolved.id;
        }

        const cleanDeviceId = String(deviceId || '').trim();
        if (!DEVICE_ID_RE.test(cleanDeviceId)) {
            throw makeError('Invalid deviceId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const cleanUserId = String(userId || '').trim();
        if (!cleanUserId) {
            throw makeError('userId is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const cleanUsername = String(username || '').trim();

        const numDisplay = Number(displayNum);
        if (!Number.isInteger(numDisplay) || numDisplay < 0) {
            throw makeError('displayNum must be a non-negative integer', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const numFencing = Number(leaseFencingToken);
        if (!Number.isInteger(numFencing) || numFencing < 0) {
            throw makeError('leaseFencingToken must be a non-negative integer', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        let revIn = null;
        if (snapshotRevisionIn !== null && snapshotRevisionIn !== undefined && snapshotRevisionIn !== '') {
            revIn = Number(snapshotRevisionIn);
            if (!Number.isInteger(revIn) || revIn < 0) {
                throw makeError('snapshotRevisionIn must be a non-negative integer', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
        }

        const cleanTenantId = normalizeScopeIdentifier(tenantId, storeDefaultTenantId, 'tenantId');
        const cleanProductId = normalizeScopeIdentifier(productId, storeDefaultProductId, 'productId');
        const nowIso = (await resolveTxNow(db)).toISOString();
        const { rows } = await db.query(
            `INSERT INTO vault.cloud_stream_sessions (
                session_id, account_id, device_id, user_id, username, display_num,
                lease_fencing_token, status, started_at, snapshot_revision_in,
                tenant_id, product_id
            ) VALUES (
                $1::uuid, $2::uuid, $3, $4, $5, $6,
                $7, 'starting', $8::timestamptz, $9,
                $10, $11
            )
            RETURNING *`,
            [
                cleanSessionId,
                targetAccountUuid,
                cleanDeviceId,
                cleanUserId,
                cleanUsername,
                numDisplay,
                numFencing,
                nowIso,
                revIn,
                cleanTenantId,
                cleanProductId
            ]
        );
        return mapCloudStreamSessionRow({
            ...rows[0],
            tenant_id: rows[0]?.tenant_id ?? cleanTenantId,
            product_id: rows[0]?.product_id ?? cleanProductId
        });
    }

    async function updateCloudStreamSession({
        sessionId,
        status,
        stopReason = null,
        snapshotRevisionOut = null,
        stoppedAt = null
    } = {}) {
        assertNoNullByte(sessionId, 'sessionId');
        assertNoNullByte(status, 'status');
        assertNoNullByte(stopReason, 'stopReason');

        const cleanSessionId = String(sessionId || '').trim();
        if (!UUID_RE.test(cleanSessionId)) {
            throw makeError('Invalid sessionId format', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const cleanStatus = String(status || '').trim();
        if (!VALID_CLOUD_STREAM_STATUS_SET.has(cleanStatus)) {
            throw makeError(`Invalid cloud stream status: ${cleanStatus}`, 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }

        const cleanStopReason = (stopReason === null || stopReason === undefined)
            ? null
            : (String(stopReason).trim() || null);

        let revOut = null;
        if (snapshotRevisionOut !== null && snapshotRevisionOut !== undefined && snapshotRevisionOut !== '') {
            revOut = Number(snapshotRevisionOut);
            if (!Number.isInteger(revOut) || revOut < 0) {
                throw makeError('snapshotRevisionOut must be a non-negative integer', 400, VAULT_ERROR_CODES.INVALID_INPUT);
            }
        }

        let parsedStoppedAt = parseOptionalTimestamp(stoppedAt, 'stoppedAt');
        if (!parsedStoppedAt && (cleanStatus === 'stopped' || cleanStatus === 'failed')) {
            parsedStoppedAt = (await resolveTxNow(db)).toISOString();
        }

        const { rows } = await db.query(
            `UPDATE vault.cloud_stream_sessions
             SET status = $2,
                 stop_reason = COALESCE($3, stop_reason),
                 snapshot_revision_out = COALESCE($4, snapshot_revision_out),
                 stopped_at = COALESCE($5::timestamptz, stopped_at)
             WHERE session_id = $1::uuid
             RETURNING *`,
            [
                cleanSessionId,
                cleanStatus,
                cleanStopReason,
                revOut,
                parsedStoppedAt
            ]
        );

        if (!rows[0]) {
            throw makeError('Cloud stream session not found', 404, VAULT_ERROR_CODES.STREAM_NOT_FOUND);
        }
        return mapCloudStreamSessionRow(rows[0]);
    }

    async function listActiveCloudStreamSessions({ userId = null, accountId = null } = {}) {
        assertNoNullByte(userId, 'userId');
        assertNoNullByte(accountId, 'accountId');

        const conditions = [`status IN ('starting', 'running', 'stopping')`];
        const params = [];

        if (userId !== null && userId !== undefined && String(userId).trim() !== '') {
            params.push(String(userId).trim());
            conditions.push(`user_id = $${params.length}`);
        }
        if (accountId !== null && accountId !== undefined && String(accountId).trim() !== '') {
            const rawAcct = String(accountId).trim();
            if (UUID_RE.test(rawAcct)) {
                params.push(rawAcct);
                conditions.push(`account_id = $${params.length}::uuid`);
            } else {
                const resolved = await resolveAccountRow(db, rawAcct);
                if (!resolved) return { sessions: [] };
                params.push(resolved.id);
                conditions.push(`account_id = $${params.length}::uuid`);
            }
        }

        const { rows } = await db.query(
            `SELECT *
             FROM vault.cloud_stream_sessions
             WHERE ${conditions.join(' AND ')}
             ORDER BY started_at DESC`,
            params
        );

        return {
            sessions: rows.map(mapCloudStreamSessionRow)
        };
    }

    async function ensureAccountDeviceInTx(client, acctRow, {
        grantRow = null,
        proxyGeoHint = null,
        actor = 'system',
        ip = null,
        nowIso = null
    } = {}) {
        if (!acctRow || !acctRow.id) return null;
        const ts = nowIso || (await resolveTxNow(client)).toISOString();

        // 1) Check if primary_device_id already points to a valid vault.devices row
        if (acctRow.primary_device_id && DEVICE_ID_RE.test(String(acctRow.primary_device_id).trim())) {
            const cleanPrimary = String(acctRow.primary_device_id).trim();
            const { rows: primaryRows } = await client.query(
                'SELECT * FROM vault.devices WHERE device_id = $1 FOR UPDATE',
                [cleanPrimary]
            );
            const pDev = primaryRows[0] || null;
            if (pDev && (!pDev.account_id || pDev.account_id === acctRow.id)) {
                if (!pDev.account_id) {
                    await client.query(
                        'UPDATE vault.devices SET account_id = $2::uuid, updated_at = $3::timestamptz WHERE device_id = $1',
                        [cleanPrimary, acctRow.id, ts]
                    );
                }
                return {
                    created: false,
                    deviceId: pDev.device_id,
                    os: pDev.os || null,
                    deviceModel: pDev.device_model || null,
                    resolvedLocale: pDev.resolved_locale || null,
                    resolvedTimezone: pDev.resolved_timezone || null,
                    identitySha256: pDev.identity_sha256 || null,
                    specSha256: pDev.spec_sha256 || null
                };
            }
        }

        // 2) Check if any vault.devices row is already owned by this account
        const { rows: ownedRows } = await client.query(
            'SELECT * FROM vault.devices WHERE account_id = $1::uuid ORDER BY updated_at DESC LIMIT 1',
            [acctRow.id]
        );
        if (ownedRows[0]) {
            const oDev = ownedRows[0];
            if (acctRow.primary_device_id !== oDev.device_id) {
                await client.query(
                    'UPDATE vault.accounts SET primary_device_id = $2, updated_at = $3::timestamptz WHERE id = $1::uuid',
                    [acctRow.id, oDev.device_id, ts]
                );
            }
            return {
                created: false,
                deviceId: oDev.device_id,
                os: oDev.os || null,
                deviceModel: oDev.device_model || null,
                resolvedLocale: oDev.resolved_locale || null,
                resolvedTimezone: oDev.resolved_timezone || null,
                identitySha256: oDev.identity_sha256 || null,
                specSha256: oDev.spec_sha256 || null
            };
        }

        // 3) Resolve deterministic candidate deviceId (prefer acct_id -> profileIdForAccount(email))
        let candidateDeviceId = null;
        for (const cand of [acctRow.primary_device_id, acctRow.acct_id, profileIdForAccount(acctRow.email)]) {
            const trimmed = cand ? String(cand).trim() : '';
            if (trimmed && DEVICE_ID_RE.test(trimmed)) {
                candidateDeviceId = trimmed;
                break;
            }
        }
        if (!candidateDeviceId) {
            candidateDeviceId = `acct-${sha256Hex(String(acctRow.id)).slice(0, 12)}`;
        }

        const { rows: candRows } = await client.query(
            'SELECT * FROM vault.devices WHERE device_id = $1 FOR UPDATE',
            [candidateDeviceId]
        );
        if (candRows[0]) {
            const cDev = candRows[0];
            if (!cDev.account_id || cDev.account_id === acctRow.id) {
                await client.query(
                    'UPDATE vault.devices SET account_id = $2::uuid, updated_at = $3::timestamptz WHERE device_id = $1',
                    [cDev.device_id, acctRow.id, ts]
                );
                await client.query(
                    'UPDATE vault.accounts SET primary_device_id = $2, updated_at = $3::timestamptz WHERE id = $1::uuid',
                    [acctRow.id, cDev.device_id, ts]
                );
                return {
                    created: false,
                    deviceId: cDev.device_id,
                    os: cDev.os || null,
                    deviceModel: cDev.device_model || null,
                    resolvedLocale: cDev.resolved_locale || null,
                    resolvedTimezone: cDev.resolved_timezone || null,
                    identitySha256: cDev.identity_sha256 || null,
                    specSha256: cDev.spec_sha256 || null
                };
            }
            candidateDeviceId = `acct-${sha256Hex(`${acctRow.id}:${acctRow.email || ''}`).slice(0, 12)}`;
        }

        // 4) Infer country/timezone hint from grant proxy override or account exit metadata
        let effectiveGrantRow = grantRow;
        if (!effectiveGrantRow || !effectiveGrantRow.proxy_override_meta_json) {
            const { rows: gRows } = await client.query(
                `SELECT proxy_override_meta_json
                 FROM vault.account_grants
                 WHERE account_id = $1::uuid AND revoked_at IS NULL AND proxy_override_meta_json IS NOT NULL
                 ORDER BY proxy_override_updated_at DESC NULLS LAST, updated_at DESC
                 LIMIT 1`,
                [acctRow.id]
            );
            effectiveGrantRow = gRows[0] || null;
        }
        const grantMeta = (effectiveGrantRow?.proxy_override_meta_json && typeof effectiveGrantRow.proxy_override_meta_json === 'object')
            ? effectiveGrantRow.proxy_override_meta_json
            : null;
        const candidateExitIp = extractIpv4FromExitHint(
            proxyGeoHint?.ip,
            grantMeta?.lastProbe?.ip,
            acctRow?.exit_ip,
            acctRow?.exit_sn,
            grantMeta?.host
        );
        const mmdbGeo = candidateExitIp ? await lookupIpGeoInVaultMmdb(candidateExitIp) : null;
        const geoHint = inferGeoHintForAutoDevice(acctRow, effectiveGrantRow, proxyGeoHint, mmdbGeo);

        const rawSpec = await buildAutoProvisionedVaultProfileSpec({
            deviceId: candidateDeviceId,
            email: acctRow.email || candidateDeviceId,
            country: geoHint.country,
            timezone: geoHint.timezone,
            city: geoHint.city,
            nowIso: ts
        });
        const cleanSpec = stripMachinePathsFromProfileSpec(rawSpec);
        const specJson = JSON.stringify(cleanSpec);
        const specSha256 = sha256Hex(specJson);
        const identitySha256 = computeProfileIdentitySha256(cleanSpec);
        const specSchemaVersion = resolveSpecSchemaVersion(cleanSpec);
        const sealedSpec = sealField(kekRing, specJson, {
            table: 'devices',
            entityId: candidateDeviceId,
            recordId: candidateDeviceId
        });

        await client.query(
            `INSERT INTO vault.devices (
                device_id, account_id, storage_mode, device_model, os,
                resolved_locale, resolved_timezone, exit_sn_origin, camoufox_version,
                profile_spec_enc, iv, auth_tag, wrapped_dek, kek_version,
                spec_sha256, spec_version, identity_sha256, spec_schema_version,
                created_at, updated_at
            ) VALUES (
                $1, $2::uuid, $3, $4, $5,
                $6, $7, $8, $9,
                $10, $11, $12, $13, $14,
                $15, 1, $17, $18,
                $16::timestamptz, $16::timestamptz
            )`,
            [
                candidateDeviceId,
                acctRow.id,
                'snapshot',
                cleanSpec.deviceModel || null,
                cleanSpec.os || 'windows',
                cleanSpec.resolvedLocale || 'en-US',
                cleanSpec.resolvedTimezoneId || null,
                acctRow.exit_sn || null,
                '159.0',
                sealedSpec.ciphertext,
                sealedSpec.iv,
                sealedSpec.authTag,
                sealedSpec.wrappedDek,
                sealedSpec.kekVersion,
                specSha256,
                ts,
                identitySha256,
                specSchemaVersion
            ]
        );

        await client.query(
            `UPDATE vault.accounts
             SET primary_device_id = $2,
                 updated_at = $3::timestamptz
             WHERE id = $1::uuid`,
            [acctRow.id, candidateDeviceId, ts]
        );

        await writeAudit(client, {
            action: 'device.auto_provision',
            actor: String(actor || 'system'),
            actorType: 'system',
            accountId: acctRow.id,
            deviceId: candidateDeviceId,
            ip,
            ok: true,
            detail: {
                presetId: cleanSpec.presetId || null,
                deviceModel: cleanSpec.deviceModel || null,
                os: cleanSpec.os || 'windows',
                country: geoHint.country,
                resolvedTimezone: cleanSpec.resolvedTimezoneId || null,
                identitySha256
            }
        });

        return {
            created: true,
            deviceId: candidateDeviceId,
            os: cleanSpec.os || 'windows',
            deviceModel: cleanSpec.deviceModel || null,
            resolvedLocale: cleanSpec.resolvedLocale || 'en-US',
            resolvedTimezone: cleanSpec.resolvedTimezoneId || null,
            identitySha256,
            specSha256
        };
    }

    async function ensureAccountDevice({
        accountIdOrEmail,
        grantRowHint = null,
        proxyGeoHint = null,
        actor = 'system',
        ip = null
    } = {}) {
        assertNoNullByte(accountIdOrEmail, 'accountIdOrEmail');
        const cleanRef = String(accountIdOrEmail || '').trim();
        if (!cleanRef) {
            throw makeError('accountIdOrEmail is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        return withTx(async (client) => {
            const acctRow = await resolveAccountRow(client, cleanRef, { forUpdate: true });
            if (!acctRow) {
                throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
            }
            return ensureAccountDeviceInTx(client, acctRow, {
                grantRow: grantRowHint,
                proxyGeoHint,
                actor,
                ip
            });
        });
    }

    async function getAntigravityRefreshContext({
        accountIdOrEmail,
        userId = null,
        isAdmin = false
    } = {}) {
        assertNoNullByte(accountIdOrEmail, 'accountIdOrEmail');
        assertNoNullByte(userId, 'userId');

        const cleanRef = String(accountIdOrEmail || '').trim();
        if (!cleanRef) {
            throw makeError('accountId is required', 400, VAULT_ERROR_CODES.INVALID_INPUT);
        }
        const cleanUserId = userId !== null && userId !== undefined ? String(userId).trim() : '';

        let account = null;
        if (!isAdmin) {
            if (!cleanUserId) {
                throw makeError('Account grant required', 403, VAULT_ERROR_CODES.GRANT_FORBIDDEN);
            }
            const check = await checkUserAccountGrant({
                userId: cleanUserId,
                accountId: cleanRef,
                requiredPerm: 'view'
            });
            if (!check.allowed) {
                if (check.code === VAULT_ERROR_CODES.GRANT_EXPIRED) {
                    throw makeError('Account grant has expired', 410, VAULT_ERROR_CODES.GRANT_EXPIRED);
                }
                throw makeError(
                    'Account grant not found or forbidden',
                    403,
                    check.code || VAULT_ERROR_CODES.GRANT_FORBIDDEN
                );
            }
            account = await resolveAccountRow(db, check.account.id);
        } else {
            account = await resolveAccountRow(db, cleanRef);
        }

        if (!account) {
            throw makeError('Account not found', 404, VAULT_ERROR_CODES.NOT_FOUND);
        }

        const { rows: tokRows } = await db.query(
            `SELECT id, payload_enc, iv, auth_tag, wrapped_dek, kek_version
             FROM vault.account_oauth_tokens
             WHERE account_id = $1::uuid AND provider = 'antigravity' AND is_current = TRUE`,
            [account.id]
        );
        const tokRow = tokRows[0];
        if (!tokRow) {
            throw makeError(
                '该账号未保存反重力 OAuth 刷新令牌（RT），无法在线核验资格',
                404,
                VAULT_ERROR_CODES.NOT_FOUND
            );
        }
        const jsonText = openField(kekRing, {
            ciphertext: tokRow.payload_enc,
            iv: tokRow.iv,
            auth_tag: tokRow.auth_tag,
            wrapped_dek: tokRow.wrapped_dek,
            kek_version: tokRow.kek_version
        }, {
            table: 'account_oauth_tokens',
            entityId: account.id,
            recordId: tokRow.id
        }).toString('utf8');
        const parsedTok = JSON.parse(jsonText);
        const refreshToken = String(parsedTok?.refresh_token || '').trim();
        const accessToken = String(parsedTok?.access_token || '').trim();
        const idToken = String(parsedTok?.id_token || '').trim();
        if (!refreshToken && !accessToken) {
            throw makeError(
                '该账号未保存有效的反重力 OAuth 刷新令牌（RT）',
                404,
                VAULT_ERROR_CODES.NOT_FOUND
            );
        }

        let grantProxy = null;
        if (cleanUserId) {
            grantProxy = await getGrantProxyOverrideDecrypted({
                userId: cleanUserId,
                accountId: account.id
            });
        }
        if (!grantProxy && isAdmin) {
            const { grants } = await listAccountGrants({
                accountId: account.id,
                includeRevoked: false,
                limit: 20
            });
            const nowMs = (await resolveTxNow(db)).getTime();
            for (const g of grants) {
                if (!g?.proxyOverride?.enabled) continue;
                if (g.expiresAt && Date.parse(g.expiresAt) <= nowMs) continue;
                const candidate = await getGrantProxyOverrideDecrypted({ grantId: g.id });
                if (candidate?.proxy) {
                    grantProxy = candidate;
                    break;
                }
            }
        }

        return {
            accountId: account.id,
            email: normalizeEmail(account.email),
            acctId: account.acct_id || null,
            stage: account.stage || null,
            eligibility: account.eligibility || null,
            validationRequired: Boolean(account.validation_required),
            projectId: account.project_id || null,
            modelsCount: account.models_count === null || account.models_count === undefined
                ? null
                : Number(account.models_count),
            exit: {
                sn: account.exit_sn || null,
                ip: account.exit_ip || null,
                country: account.exit_country || null,
                city: account.exit_city || null,
                org: account.exit_org || null,
                tunnelLost: Boolean(account.tunnel_lost_since)
            },
            oauth: {
                refreshToken,
                accessToken,
                idToken
            },
            grantProxy
        };
    }

    async function writeAntigravityRefreshAudit({
        accountId = null,
        actor = 'system',
        actorType = 'user',
        ip = null,
        ok = true,
        detail = {}
    } = {}) {
        try {
            await writeAudit(db, {
                action: 'antigravity.eligibility.refresh',
                actor: String(actor || 'system').trim() || 'system',
                actorType,
                accountId,
                ip,
                ok: Boolean(ok),
                detail
            });
        } catch (auditErr) {
            logger?.warn?.(
                'Audit write failed during writeAntigravityRefreshAudit',
                redactText(String(auditErr?.message || ''))
            );
        }
    }

    return {
        runMigrations,
        createMachineToken,
        verifyMachineToken,
        listMachineTokens,
        revokeMachineToken,
        listAccounts,
        getAccount,
        ingestAccount,
        ensureAccountDevice,
        getAntigravityRefreshContext,
        writeAntigravityRefreshAudit,
        revealSecret,
        revealWorkspaceCredentials,
        acquireLease,
        heartbeatLease,
        releaseLease,
        forceReleaseLease,
        acquireResourceLeases,
        heartbeatResourceLeases,
        releaseResourceLeases,
        pushDeviceBundle,
        pullDeviceBundle,
        reconcileDigest,
        rotateKek,
        listAuditLogs,
        listPhoneUsage,
        grantAccounts,
        grantAccountAccess: grantAccounts,
        listAccountGrants,
        getAccountGrantById,
        revokeAccountGrant,
        revokeAllGrantsForUser,
        checkUserAccountGrant,
        listWorkspaceAccountsForUser,
        getGrantProxyOverrideDecrypted,
        setGrantProxyOverride,
        clearGrantProxyOverride,
        recordGrantProxyRotation,
        recordGrantProxyProbe,
        updateWorkspaceGrantNote,
        createCloudStreamSession,
        updateCloudStreamSession,
        listActiveCloudStreamSessions
    };
}
