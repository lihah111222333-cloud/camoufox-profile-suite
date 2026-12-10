import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
    COUNTRY_GEO_PROFILE_CATALOG,
    OS_SPEECH_VOICES_CATALOG,
    expandCompatibleLanguages,
    resolveCountryGeoProfile,
    selectCoherentSpeechVoices
} from '../src/camoufox/device-presets.js';
import {
    COUNTRY_METRO_COORDINATES_CATALOG,
    resolveGeoCoordinatesWithDeterministicJitter
} from '../src/camoufox/ziniao-security.js';
import { installPersistentHostGpuCache } from '../src/camoufox/host-gpu-cache.js';
import * as baselineMod from '../scripts/ensure-camoufox-baseline.js';

test('P1 #8: expandCompatibleLanguages matches primary language chains before secondary members', () => {
    const en = expandCompatibleLanguages('en');
    assert.ok(en[0] === 'en-US' || en[0].toLowerCase().startsWith('en-'), `Expected primary en-* tag, got ${JSON.stringify(en)}`);
    assert.equal(en[0], 'en-US');

    const ru = expandCompatibleLanguages('ru');
    assert.equal(ru[0], 'ru-RU');

    const pl = expandCompatibleLanguages('pl');
    assert.equal(pl[0], 'pl-PL');

    const hi = expandCompatibleLanguages('hi');
    assert.equal(hi[0], 'hi-IN');

    // Bare tags with explicit exact chains or primary chains remain accurate
    assert.equal(expandCompatibleLanguages('en-US')[0], 'en-US');
    assert.equal(expandCompatibleLanguages('en-GB')[0], 'en-GB');
    assert.equal(expandCompatibleLanguages('de')[0], 'de-DE');
    assert.equal(expandCompatibleLanguages('fr')[0], 'fr-FR');
    assert.equal(expandCompatibleLanguages('es')[0], 'es-ES');
    assert.equal(expandCompatibleLanguages('pt')[0], 'pt-BR');
    assert.equal(expandCompatibleLanguages('zh')[0], 'zh-CN');
    assert.equal(expandCompatibleLanguages('km')[0], 'km-KH');
    assert.equal(expandCompatibleLanguages('ar')[0], 'ar');
    assert.equal(expandCompatibleLanguages('lt')[0], 'lt');
});

test('P1 #8: PH geo profile uses region-qualified en-PH as primaryLang (Intl + macOS voice coherent) while fil keeps fil-PH chain', () => {
    const ph = resolveCountryGeoProfile('PH');
    assert.equal(ph.country, 'PH');
    assert.equal(ph.primaryLang, 'en-PH');
    assert.equal(ph.languages[0], 'en-PH');
    assert.ok(ph.languages.includes('fil-PH'));
    assert.equal(ph.timeZone, 'Asia/Manila');
    assert.ok(ph.acceptLanguage.startsWith('en-PH,'));

    // Bare 'fil' / explicit 'fil-PH' should still resolve to fil-PH primary chain
    assert.equal(expandCompatibleLanguages('fil')[0], 'fil-PH');
    assert.equal(expandCompatibleLanguages('fil-PH')[0], 'fil-PH');
});

test('P1 #11: every country in COUNTRY_GEO_PROFILE_CATALOG has non-US metro coordinates in COUNTRY_METRO_COORDINATES_CATALOG', () => {
    const geoCountries = Object.keys(COUNTRY_GEO_PROFILE_CATALOG);
    const missing = geoCountries.filter((cc) => !COUNTRY_METRO_COORDINATES_CATALOG[cc]);
    assert.deepEqual(missing, [], `Missing countries in COUNTRY_METRO_COORDINATES_CATALOG: ${missing.join(', ')}`);

    const newCountries = [
        'KH', 'LA', 'MM', 'BD', 'PK', 'NG', 'NZ', 'IE',
        'BE', 'BG', 'SK', 'HR', 'RS', 'KZ', 'PE', 'CO',
        'CL', 'EG', 'ZA'
    ];
    for (const cc of newCountries) {
        const resolved = resolveGeoCoordinatesWithDeterministicJitter('test', cc);
        assert.equal(resolved.country, cc);
        assert.notEqual(resolved.city, 'New York', `${cc} must not fall back to New York`);
        assert.ok(
            Math.abs(resolved.latitude - 40.7128) > 1 || Math.abs(resolved.longitude - -74.006) > 1,
            `${cc} coordinates (${resolved.latitude}, ${resolved.longitude}) must not fall back to NYC`
        );
    }

    // Spot-check Phnom Penh (KH) & Vientiane (LA) & Auckland (NZ)
    const kh = resolveGeoCoordinatesWithDeterministicJitter('profile-kh', 'KH');
    assert.equal(kh.city, 'Phnom Penh');
    assert.ok(kh.latitude > 11 && kh.latitude < 12);
    assert.ok(kh.longitude > 104 && kh.longitude < 106);

    const nz = resolveGeoCoordinatesWithDeterministicJitter('profile-nz', 'NZ');
    assert.equal(nz.city, 'Auckland');
    assert.ok(nz.latitude < -36 && nz.latitude > -37.5);
    assert.ok(nz.longitude > 174 && nz.longitude < 175.5);
});

test('P1 #13: host-gpu-cache deduplicates Browser-<serial>.app clones via CAMOUFOX_EXECUTABLE_PATH and resolves version from adjacent version.json/application.ini', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'gpu-cache-test-'));
    const prevExecEnv = process.env.CAMOUFOX_EXECUTABLE_PATH;
    const prevBinEnv = process.env.CAMOUFOX_BINARY;
    try {
        const camouRoot = path.join(tmpDir, 'runtime', 'camoufox');
        const baseAppExec = path.join(camouRoot, 'Camoufox.app', 'Contents', 'MacOS', 'camoufox');
        fs.mkdirSync(path.dirname(baseAppExec), { recursive: true });
        fs.writeFileSync(baseAppExec, '');
        fs.writeFileSync(
            path.join(camouRoot, 'version.json'),
            JSON.stringify({ version: '159.0', build: 'beta.43' })
        );

        process.env.CAMOUFOX_EXECUTABLE_PATH = baseAppExec;
        delete process.env.CAMOUFOX_BINARY;

        let probeCalls = 0;
        const probedExecs = [];
        const mockUtilsMod = {
            utilsDeps: {
                launchPath() {
                    throw new Error('CamoufoxNotInstalled');
                },
                installedVerStr() {
                    throw new Error('CamoufoxNotInstalled');
                },
                async hostGpu(execPath) {
                    probeCalls += 1;
                    probedExecs.push(execPath);
                    return ['Apple', 'Apple M3'];
                }
            }
        };

        const installed = await installPersistentHostGpuCache(tmpDir, mockUtilsMod);
        assert.equal(installed, true);

        const clone1 = path.join(tmpDir, 'clones', 'Browser-1001.app', 'Contents', 'MacOS', 'camoufox');
        const clone2 = path.join(tmpDir, 'clones', 'Browser-1002.app', 'Contents', 'MacOS', 'camoufox');

        const gpu1 = await mockUtilsMod.utilsDeps.hostGpu(clone1, false, {}, {});
        const gpu2 = await mockUtilsMod.utilsDeps.hostGpu(clone2, false, {}, {});

        assert.deepEqual(gpu1, ['Apple', 'Apple M3']);
        assert.deepEqual(gpu2, ['Apple', 'Apple M3']);
        assert.equal(probeCalls, 1, 'Two Browser-<serial>.app clones must share one hostGpu probe');
        assert.equal(probedExecs[0], baseAppExec, 'Probe should target canonical base Camoufox.app');

        const cacheJson = JSON.parse(fs.readFileSync(path.join(tmpDir, 'host-gpu-cache.json'), 'utf8'));
        const keys = Object.keys(cacheJson.entries);
        assert.equal(keys.length, 1);
        const parsedKey = JSON.parse(keys[0]);
        assert.equal(parsedKey[0], '159.0-beta.43', 'verStr must come from adjacent version.json instead of unknown');
        assert.equal(parsedKey[3], baseAppExec, 'canonicalExecKey must be canonical base executable');

        // Also test application.ini fallback when version.json is absent
        const tmpDir2 = fs.mkdtempSync(path.join(os.tmpdir(), 'gpu-cache-ini-'));
        try {
            const baseApp2 = path.join(tmpDir2, 'Camoufox.app', 'Contents', 'MacOS', 'camoufox');
            const iniPath = path.join(tmpDir2, 'Camoufox.app', 'Contents', 'Resources', 'application.ini');
            fs.mkdirSync(path.dirname(baseApp2), { recursive: true });
            fs.mkdirSync(path.dirname(iniPath), { recursive: true });
            fs.writeFileSync(baseApp2, '');
            fs.writeFileSync(iniPath, '[App]\nName=Camoufox\nVersion=159.0-beta.43\n');

            delete process.env.CAMOUFOX_EXECUTABLE_PATH;
            process.env.CAMOUFOX_BINARY = baseApp2;

            let probeCalls2 = 0;
            const mockUtilsMod2 = {
                utilsDeps: {
                    launchPath() {
                        throw new Error('CamoufoxNotInstalled');
                    },
                    installedVerStr() {
                        throw new Error('CamoufoxNotInstalled');
                    },
                    async hostGpu() {
                        probeCalls2 += 1;
                        return ['Apple', 'Apple M3 Pro'];
                    }
                }
            };
            await installPersistentHostGpuCache(tmpDir2, mockUtilsMod2);
            const cloneA = path.join(tmpDir2, 'Browser-2001.app', 'Contents', 'MacOS', 'camoufox');
            const cloneB = path.join(tmpDir2, 'Browser-2002.app', 'Contents', 'MacOS', 'camoufox');
            await mockUtilsMod2.utilsDeps.hostGpu(cloneA, false, {}, {});
            await mockUtilsMod2.utilsDeps.hostGpu(cloneB, false, {}, {});
            assert.equal(probeCalls2, 1);
            const cacheJson2 = JSON.parse(fs.readFileSync(path.join(tmpDir2, 'host-gpu-cache.json'), 'utf8'));
            const matchingKey = Object.keys(cacheJson2.entries).find((k) => k.includes(baseApp2));
            assert.ok(matchingKey, 'Cache must contain entry keyed to baseApp2');
            assert.equal(JSON.parse(matchingKey)[0], '159.0-beta.43');
        } finally {
            fs.rmSync(tmpDir2, { recursive: true, force: true });
        }
    } finally {
        if (prevExecEnv === undefined) delete process.env.CAMOUFOX_EXECUTABLE_PATH;
        else process.env.CAMOUFOX_EXECUTABLE_PATH = prevExecEnv;
        if (prevBinEnv === undefined) delete process.env.CAMOUFOX_BINARY;
        else process.env.CAMOUFOX_BINARY = prevBinEnv;
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('P1 #19: ensureGeoipMmdbReady skips downloadMmdb when local mmdb is fresh and tolerates offline update failure when local mmdb exists', async () => {
    const ensureGeoipMmdbReady = baselineMod.ensureGeoipMmdbReady;
    assert.equal(typeof ensureGeoipMmdbReady, 'function', 'ensureGeoipMmdbReady helper should be exported');
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'mmdb-guard-test-'));
    const existingMmdb = path.join(tmpDir, 'geoip.mmdb');
    fs.writeFileSync(existingMmdb, 'fake-mmdb-bytes');
    const missingMmdb = path.join(tmpDir, 'missing.mmdb');

    try {
        // Case 1: Local mmdb exists and needsUpdate() === false -> downloadMmdb MUST NOT be called
        let downloadCalls = 0;
        const resFresh = await ensureGeoipMmdbReady({
            allowGeoip: () => true,
            getMmdbPath: () => existingMmdb,
            needsUpdate: async () => false,
            downloadMmdb: async () => {
                downloadCalls += 1;
            }
        }, { quiet: true });
        assert.equal(downloadCalls, 0);
        assert.equal(resFresh.downloaded, false);

        // Case 2: Local mmdb exists, needsUpdate() === true, offline downloadMmdb throws -> non-fatal!
        let offlineDownloadCalls = 0;
        const resOffline = await ensureGeoipMmdbReady({
            allowGeoip: () => true,
            getMmdbPath: () => existingMmdb,
            needsUpdate: async () => true,
            downloadMmdb: async () => {
                offlineDownloadCalls += 1;
                throw new Error('fetch failed (ENOTFOUND)');
            }
        }, { quiet: true });
        assert.equal(offlineDownloadCalls, 1);
        assert.equal(resOffline.downloaded, false);
        assert.equal(resOffline.keptLocalOnError, true);

        // Case 3: Local mmdb missing and downloadMmdb throws -> propagates error
        await assert.rejects(
            () =>
                ensureGeoipMmdbReady({
                    allowGeoip: () => true,
                    getMmdbPath: () => missingMmdb,
                    needsUpdate: async () => true,
                    downloadMmdb: async () => {
                        throw new Error('offline and no local mmdb');
                    }
                }, { quiet: true }),
            /offline and no local mmdb/
        );
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('P2 #24: selectCoherentSpeechVoices returns coherent OS-authentic voices for SEA and newly added locales', () => {
    // macOS authentic Apple voices from voice-uris.json / voice-manifests.json (urn:moz-tts:osx:com.apple.*)
    const isMacVoiceUri = (uri) => /^(?:urn:moz-tts:osx:)?com\.apple\./.test(String(uri || ''));
    const macVi = selectCoherentSpeechVoices('macos', 'vi-VN');
    assert.ok(macVi.every((v) => isMacVoiceUri(v.voiceURI)));
    assert.equal(macVi[0].default, true);
    assert.equal(macVi[0].lang, 'vi-VN');

    const macMs = selectCoherentSpeechVoices('macos', 'ms-MY');
    assert.equal(macMs[0].default, true);
    assert.equal(macMs[0].lang, 'ms-MY');

    const macBn = selectCoherentSpeechVoices('macos', 'bn-BD');
    assert.equal(macBn[0].default, true);
    assert.ok(macBn[0].lang.toLowerCase().startsWith('bn'));

    const macHi = selectCoherentSpeechVoices('macos', 'hi-IN');
    assert.equal(macHi[0].default, true);
    assert.equal(macHi[0].lang, 'hi-IN');

    // Locales without native macOS voices (km-KH, lo-LA, my-MM, fil-PH) still safely select a valid macOS voice
    for (const lang of ['km-KH', 'lo-LA', 'my-MM', 'fil-PH']) {
        const voices = selectCoherentSpeechVoices('macos', lang);
        assert.ok(voices.length > 0);
        assert.ok(voices.every((v) => isMacVoiceUri(v.voiceURI)));
        assert.equal(voices.filter((v) => v.default).length, 1);
        assert.equal(voices[0].default, true);
    }

    // Linux speechd authentic voices for SEA locales (vi, ms, th, id, bn, my): stock Linux Firefox has 0 default voices, ordered matched-first
    for (const [lang, expectedPrefix] of [
        ['vi-VN', 'vi'],
        ['ms-MY', 'ms'],
        ['th-TH', 'th'],
        ['id-ID', 'id'],
        ['bn-BD', 'bn'],
        ['my-MM', 'my']
    ]) {
        const voices = selectCoherentSpeechVoices('linux', lang);
        assert.ok(voices.every((v) => v.voiceURI.startsWith('urn:moz-tts:speechd:')));
        assert.equal(voices.every((v) => v.default === false && v.isDefault === false), true);
        assert.ok(
            voices[0].lang.toLowerCase().startsWith(expectedPrefix),
            `Expected linux primary voice for ${lang} to match ${expectedPrefix}, got ${voices[0].lang}`
        );
    }

    // Ensure strict OS URI partitioning remains intact across entire catalog
    assert.ok(OS_SPEECH_VOICES_CATALOG.windows.every((v) => v.name.includes('Microsoft') && v.voiceURI.startsWith('urn:moz-tts:sapi:')));
    assert.ok(OS_SPEECH_VOICES_CATALOG.macos.every((v) => isMacVoiceUri(v.voiceURI)));
    assert.ok(OS_SPEECH_VOICES_CATALOG.linux.every((v) => v.voiceURI.startsWith('urn:moz-tts:speechd:')));
});
