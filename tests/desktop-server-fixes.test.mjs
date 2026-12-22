import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { pathToFileURL } from 'node:url';

// Isolate state/profile directories to a temporary workspace before importing desktop/server.mjs
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-server-fixes-'));
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = path.join(tmpRoot, 'state');
process.env.CAMOUFOX_PROFILES_DIR = path.join(tmpRoot, 'profiles');
fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_PROFILES_DIR, { recursive: true, mode: 0o700 });

const { __serverTestHooks: H } = await import('../desktop/server.mjs');
const { startLocalProxyRelay } = await import('../desktop/proxy-relay.mjs');
const { COUNTRY_GEO_PROFILE_CATALOG, USABLE_DEVICE_PRESET_CATALOG } = await import('../src/camoufox/device-presets.js');

test.after(() => {
    try { H.flushPendingStateSync(); } catch {}
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

test('P0 #4: get_ui_prefs and set_ui_prefs persist allowlisted keys in state.uiPrefs', async () => {
    const initial = await H.handleRpc('get_ui_prefs', {});
    assert.deepEqual(initial, {});

    const updated = await H.handleRpc('set_ui_prefs', {
        patch: {
            language: 'zh',
            theme: 'dark',
            when: 'relative',
            sort: 'name',
            update_auto: '1',
            update_dismissed: '1.1.0',
            server_update_dismissed: '1.0.9',
            evil_unlisted_key: 'should-be-ignored',
            __proto__: 'ignored'
        }
    });
    assert.equal(updated.language, 'zh');
    assert.equal(updated.theme, 'dark');
    assert.equal(updated.when, 'relative');
    assert.equal(updated.sort, 'name');
    assert.equal(updated.update_auto, '1');
    assert.equal(updated.update_dismissed, '1.1.0');
    assert.equal(updated.server_update_dismissed, '1.0.9');
    assert.equal('evil_unlisted_key' in updated, false);

    // Clearing a key with null deletes it cleanly
    const afterClear = await H.handleRpc('set_ui_prefs', { patch: { theme: null } });
    assert.equal('theme' in afterClear, false);
    assert.equal(afterClear.language, 'zh');

    // Persists to desktop-state.json on disk
    H.flushPendingStateSync();
    const stateFile = path.join(process.env.GMAIL_CREATOR_STATE_DIR, 'desktop-state.json');
    const disk = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
    assert.equal(disk.uiPrefs.language, 'zh');
    assert.equal('evil_unlisted_key' in disk.uiPrefs, false);
});

test('P0 #5: diagnoseProxyTarget probes edited url first and only mutates saved when endpoint matches', async () => {
    const state = H.loadState();
    const savedProxy = {
        id: 'px-jp-1',
        name: 'JP proxy',
        kind: 'socks5',
        host: '198.51.100.10',
        port: 1080,
        username: 'user-country-jp',
        password: 'pw',
        last_ip: '203.0.113.55',
        last_country: 'JP',
        last_timezone: 'Asia/Tokyo',
        last_lat: 35.6762,
        last_lon: 139.6503
    };
    state.proxies.push(savedProxy);

    let probedTarget = null;
    const fakeProbe = async (target) => {
        probedTarget = { ...target };
        return { kind: 'http', ip: '198.51.100.99', country: 'KH', timezone: 'Asia/Phnom_Penh' };
    };
    const fakeTcp = async () => ({ ok: true, ms: 12 });
    const fakeMmdb = async () => null;

    // 1. Editing proxy to KH credentials while still passing proxyId -> MUST probe new URL and NOT mutate saved JP record
    const res1 = await H.diagnoseProxyTarget(
        state,
        { url: 'socks5://user-country-kh:pw@198.51.100.10:1080', proxyId: 'px-jp-1' },
        { probeFn: fakeProbe, tcpProbeFn: fakeTcp, mmdbFn: fakeMmdb }
    );
    assert.equal(res1.ok, true);
    assert.equal(probedTarget.username, 'user-country-kh');
    assert.equal(res1.exit.country, 'KH');
    assert.equal(savedProxy.last_country, 'JP', 'saved proxy must not be mutated when edited URL differs');
    assert.equal(savedProxy.last_ip, '203.0.113.55');

    // 2. Empty url with proxyId -> loads saved, writes back new geo, clears stale lat/lon when IP changes and mmdb has no coords, does NOT overwrite explicit kind
    const res2 = await H.diagnoseProxyTarget(
        state,
        { url: '', proxyId: 'px-jp-1' },
        { probeFn: fakeProbe, tcpProbeFn: fakeTcp, mmdbFn: fakeMmdb }
    );
    assert.equal(res2.ok, true);
    assert.equal(probedTarget.username, 'user-country-jp');
    assert.equal(savedProxy.last_ip, '198.51.100.99');
    assert.equal(savedProxy.last_country, 'KH');
    assert.equal(savedProxy.last_timezone, 'Asia/Phnom_Penh');
    assert.equal(savedProxy.last_lat, null, 'stale last_lat cleared on IP change without mmdb coords');
    assert.equal(savedProxy.last_lon, null, 'stale last_lon cleared on IP change without mmdb coords');
    assert.equal(savedProxy.kind, 'socks5', 'explicit socks5 kind must NOT be overwritten by probe kind');

    // 3. Proxy with kind='auto' CAN be updated by probe
    const autoProxy = {
        id: 'px-auto-1',
        name: 'Auto proxy',
        kind: 'auto',
        host: '198.51.100.11',
        port: 8080,
        username: null,
        password: null
    };
    state.proxies.push(autoProxy);
    await H.diagnoseProxyTarget(
        state,
        { url: '', proxyId: 'px-auto-1' },
        { probeFn: fakeProbe, tcpProbeFn: fakeTcp, mmdbFn: fakeMmdb }
    );
    assert.equal(autoProxy.kind, 'http');
});

test('P0 #5: save_proxy clears stale geo/coords when endpoint identity changes', async () => {
    const created = await H.handleRpc('save_proxy', {
        proxy: {
            name: 'Residential JP',
            kind: 'socks5',
            host: '198.51.100.20',
            port: 1080,
            username: 'user-jp',
            password: 'pw',
            last_ip: '203.0.113.10',
            last_country: 'JP',
            last_timezone: 'Asia/Tokyo',
            last_lat: 35.67,
            last_lon: 139.65
        }
    });

    // Update username (JP -> KH) without fresh new IP -> stale geo/coords cleared
    await H.handleRpc('save_proxy', {
        proxy: {
            id: created.id,
            name: 'Residential KH',
            kind: 'socks5',
            host: '198.51.100.20',
            port: 1080,
            username: 'user-kh',
            password: 'pw',
            last_ip: '203.0.113.10',
            last_country: 'JP',
            last_timezone: 'Asia/Tokyo'
        }
    });
    const list1 = await H.handleRpc('proxies', {});
    const p1 = list1.find((x) => x.id === created.id);
    assert.equal(p1.last_ip, null);
    assert.equal(p1.last_country, null);
    assert.equal(p1.last_timezone, null);
    assert.equal(p1.last_lat, null);
    assert.equal(p1.last_lon, null);

    // Update with fresh new IP -> preserves fresh geo
    await H.handleRpc('save_proxy', {
        proxy: {
            id: created.id,
            name: 'Residential KH Fresh',
            kind: 'socks5',
            host: '198.51.100.21',
            port: 1080,
            username: 'user-kh',
            password: 'pw',
            last_ip: '198.51.100.77',
            last_country: 'KH',
            last_timezone: 'Asia/Phnom_Penh'
        }
    });
    const list2 = await H.handleRpc('proxies', {});
    const p2 = list2.find((x) => x.id === created.id);
    assert.equal(p2.last_ip, '198.51.100.77');
    assert.equal(p2.last_country, 'KH');
    assert.equal(p2.last_timezone, 'Asia/Phnom_Penh');
});

test('P0 #7 & P1 #15: HTTPS upstream curl config, IPv6 bracketing, password-only auth', () => {
    assert.deepEqual(H.getProxyProbeProtocolOrder('https'), ['https', 'http', 'socks5']);
    assert.deepEqual(H.getProxyProbeProtocolOrder('http'), ['http', 'socks5']);
    assert.deepEqual(H.getProxyProbeProtocolOrder('socks5'), ['socks5', 'http']);

    const httpsCfg = H.buildCurlProxyConfigLines(
        { kind: 'https', host: 'proxy.example.com', port: 443, username: '', password: 'only-password' },
        'https',
        'https://ipwho.is/',
        8
    );
    assert.ok(httpsCfg.includes('proxy = "https://proxy.example.com:443"'));
    assert.ok(httpsCfg.includes('proxy-user = ":only-password"'));

    const ipv6SocksCfg = H.buildCurlProxyConfigLines(
        { kind: 'socks5', host: '2001:db8::1', port: 1080, username: 'u', password: 'p' },
        'socks5',
        'https://ipwho.is/',
        8
    );
    assert.ok(ipv6SocksCfg.includes('socks5-hostname = "[2001:db8::1]:1080"'));

    const ipv6HttpsCfg = H.buildCurlProxyConfigLines(
        { kind: 'https', host: '2001:db8::2', port: 8443 },
        'https',
        'https://ipwho.is/',
        8
    );
    assert.ok(ipv6HttpsCfg.includes('proxy = "https://[2001:db8::2]:8443"'));
});

test('P1 #9: launchLocalBrowserWindowImpl uses activeState.proxies (no ReferenceError)', () => {
    const src = fs.readFileSync(path.resolve('desktop/server.mjs'), 'utf8');
    const launchFn = src.slice(src.indexOf('async function launchLocalBrowserWindowImpl'), src.indexOf('async function stopLocalBrowserWindow'));
    assert.equal(launchFn.includes('state.proxies'), false);
    assert.ok(launchFn.includes('const px = activeState.proxies.find'));
});

test('P1 #10: import_accounts_batch with autoGeo=true leaves timezone/languages/ui_locale unpinned', async () => {
    const res = await H.handleRpc('import_accounts_batch', {
        autoGeo: true,
        items: [{ email: 'auto@example.com', password: 'pw', totp: 'JBSWY3DPEHPK3PXP' }]
    });
    assert.equal(res.created.length, 1);
    const profiles = await H.handleRpc('profiles', {});
    const created = profiles.find((p) => p.id === res.created[0].id);
    assert.equal(created.timezone, null);
    assert.equal(created.languages, null);
    assert.equal(created.overrides?.ui_locale, undefined);
});

test('P1 #11: rotate_proxy clears cached geo, new countries covered in metro/tz/ISO3, no ingress fallback persist', async () => {
    // 1. rotate_proxy clears stale last_* on 200 OK
    const srv = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('rotated');
    });
    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const port = srv.address().port;
    try {
        const px = await H.handleRpc('save_proxy', {
            proxy: {
                name: 'Rotate Test',
                kind: 'http',
                host: '198.51.100.30',
                port: 8080,
                rotate_url: `http://127.0.0.1:${port}/rotate`,
                last_ip: '203.0.113.88',
                last_country: 'JP',
                last_timezone: 'Asia/Tokyo',
                last_lat: 35.67,
                last_lon: 139.65
            }
        });
        const rot = await H.handleRpc('rotate_proxy', { id: px.id });
        assert.equal(rot.ok, true);
        const proxies = await H.handleRpc('proxies', {});
        const updated = proxies.find((x) => x.id === px.id);
        assert.equal(updated.last_ip, null);
        assert.equal(updated.last_country, null);
        assert.equal(updated.last_timezone, null);
        assert.equal(updated.last_lat, null);
        assert.equal(updated.last_lon, null);
    } finally {
        srv.close();
    }

    // 2. All newly added cb93f19 countries & all 61 catalog countries exist in ISO2_TO_ISO3_COUNTRY, TIMEZONE_METRO_COORDINATES, TZ_COUNTRY_MAP
    const requiredCountries = ['KH', 'LA', 'MM', 'BD', 'PK', 'NG', 'NZ', 'IE', 'BE', 'BG', 'SK', 'HR', 'RS', 'KZ', 'PE', 'CO', 'CL', 'EG', 'ZA'];
    for (const cc of requiredCountries) {
        assert.ok(H.ISO2_TO_ISO3_COUNTRY[cc], `ISO2_TO_ISO3_COUNTRY missing ${cc}`);
    }
    for (const [cc, entry] of Object.entries(COUNTRY_GEO_PROFILE_CATALOG)) {
        assert.ok(H.ISO2_TO_ISO3_COUNTRY[cc], `ISO2_TO_ISO3_COUNTRY missing catalog country ${cc}`);
        assert.ok(H.TIMEZONE_METRO_COORDINATES[entry.timeZone], `TIMEZONE_METRO_COORDINATES missing ${entry.timeZone} (${cc})`);
        assert.equal(H.TZ_COUNTRY_MAP[entry.timeZone], cc, `TZ_COUNTRY_MAP mismatch for ${entry.timeZone}`);
    }

    // 3. ensureProxyExitGeoBeforeLaunch clears stale lat/lon on IP change without mmdb coords
    const changingProxy = {
        id: 'px-lat-clear',
        kind: 'socks5',
        host: '198.51.100.40',
        port: 1080,
        rotate_url: 'http://example.invalid/rotate',
        last_ip: '203.0.113.1',
        last_country: 'JP',
        last_timezone: 'Asia/Tokyo',
        last_lat: 35.6762,
        last_lon: 139.6503
    };
    await H.ensureProxyExitGeoBeforeLaunch(changingProxy, null, {
        probeFn: async () => ({ kind: 'socks5', ip: '198.51.100.200', country: 'KH', timezone: 'Asia/Phnom_Penh' }),
        mmdbFn: async () => null
    });
    assert.equal(changingProxy.last_ip, '198.51.100.200');
    assert.equal(changingProxy.last_country, 'KH');
    assert.equal(changingProxy.last_lat, null);
    assert.equal(changingProxy.last_lon, null);

    // 4. ensureProxyExitGeoBeforeLaunch must fail closed (PROXY_GEO_UNAVAILABLE), NOT lookup ingress proxy.host, and NOT persist stale geo when live probe fails
    const failedProbeProxy = {
        id: 'px-ingress',
        kind: 'socks5',
        host: '198.51.100.50',
        port: 1080,
        last_ip: null,
        last_country: null,
        last_timezone: null
    };
    let mmdbCalledWith = null;
    await assert.rejects(
        H.ensureProxyExitGeoBeforeLaunch(failedProbeProxy, null, {
            probeFn: async () => null,
            mmdbFn: async (ip) => {
                mmdbCalledWith = ip;
                return { ip, country: 'US', timezone: 'America/New_York', latitude: 40.71, longitude: -74.0 };
            }
        }),
        (err) => err?.code === 'PROXY_GEO_UNAVAILABLE'
    );
    assert.equal(mmdbCalledWith, null, 'must not lookup ingress proxy.host when probe fails');
    assert.equal(failedProbeProxy.last_country, null);
    assert.equal(failedProbeProxy.last_timezone, null);
});

test('P1 #12: hydrateBundledCamoufoxAssets atomic fpgen upgrade, async mmdb copy, and corrupt mmdb fallback', async () => {
    const bundleRoot = path.join(tmpRoot, 'bundle-camoufox');
    const cacheRoot = path.join(tmpRoot, 'cache-camoufox');
    fs.mkdirSync(path.join(bundleRoot, 'fpgen'), { recursive: true });
    fs.mkdirSync(path.join(bundleRoot, 'geoip', 'mmdb'), { recursive: true });
    fs.mkdirSync(path.join(cacheRoot, 'fpgen'), { recursive: true });
    fs.mkdirSync(path.join(cacheRoot, 'geoip', 'mmdb'), { recursive: true });

    // Bundled has v2 model + two .zst files; cache has stale v1 .pinned-model and missing model-b.zst
    fs.writeFileSync(path.join(bundleRoot, 'fpgen', '.pinned-model'), 'sha256:v2\n');
    fs.writeFileSync(path.join(bundleRoot, 'fpgen', 'model-a.zst'), 'new-a-bytes');
    fs.writeFileSync(path.join(bundleRoot, 'fpgen', 'model-b.zst'), 'new-b-bytes');
    fs.writeFileSync(path.join(cacheRoot, 'fpgen', '.pinned-model'), 'sha256:v1\n');
    fs.writeFileSync(path.join(cacheRoot, 'fpgen', 'model-a.zst'), 'old-a');

    // Bundled mmdb valid payload; cache mmdb absent initially -> copied asynchronously on setImmediate
    fs.writeFileSync(path.join(bundleRoot, 'geoip', 'mmdb', 'test.mmdb'), 'VALID-MMDB-PAYLOAD');
    fs.writeFileSync(path.join(bundleRoot, 'geoip', 'config.yml'), 'geoip: true\n');

    const res = H.hydrateBundledCamoufoxAssets({ bundledRoot: bundleRoot, cacheRoot, syncMmdb: false });
    assert.equal(res.hydrated, true);
    assert.equal(fs.readFileSync(path.join(cacheRoot, 'fpgen', '.pinned-model'), 'utf8'), 'sha256:v2\n');
    assert.equal(fs.readFileSync(path.join(cacheRoot, 'fpgen', 'model-a.zst'), 'utf8'), 'new-a-bytes');
    assert.equal(fs.readFileSync(path.join(cacheRoot, 'fpgen', 'model-b.zst'), 'utf8'), 'new-b-bytes');
    // No lingering .tmp files
    assert.equal(fs.readdirSync(path.join(cacheRoot, 'fpgen')).some((f) => f.includes('.tmp.')), false);

    // Wait one tick for async setImmediate mmdb copy
    await new Promise((r) => setImmediate(r));
    assert.equal(fs.readFileSync(path.join(cacheRoot, 'geoip', 'mmdb', 'test.mmdb'), 'utf8'), 'VALID-MMDB-PAYLOAD');

    // Corrupt user cache mmdb -> getLocalGeoipReader falls back to bundled mmdb
    fs.writeFileSync(path.join(cacheRoot, 'geoip', 'mmdb', 'test.mmdb'), 'CORRUPT');
    class FakeReader {
        constructor(buf) {
            const text = buf.toString('utf8');
            if (text !== 'VALID-MMDB-PAYLOAD') throw new Error('corrupt mmdb');
            this.source = text;
        }
    }
    const reader = await H.getLocalGeoipReader({
        cacheRoot,
        bundledRoot: bundleRoot,
        readerCtor: FakeReader,
        bypassCache: true
    });
    assert.ok(reader);
    assert.equal(reader.source, 'VALID-MMDB-PAYLOAD');
});

test('P1 #14: discoverInstalledCamoufoxCandidates prefers bundled Camoufox.app over stale user cache', () => {
    const mkFakeCamoufox = (baseDir) => {
        const execPath = process.platform === 'darwin'
            ? path.join(baseDir, 'Camoufox.app', 'Contents', 'MacOS', 'camoufox')
            : path.join(baseDir, process.platform === 'win32' ? 'camoufox.exe' : 'camoufox-bin');
        const resDir = process.platform === 'darwin'
            ? path.join(baseDir, 'Camoufox.app', 'Contents', 'Resources')
            : path.dirname(execPath);
        fs.mkdirSync(path.dirname(execPath), { recursive: true });
        fs.mkdirSync(resDir, { recursive: true });
        fs.writeFileSync(execPath, 'bin');
        fs.writeFileSync(path.join(resDir, 'properties.json'), '{}');
        fs.writeFileSync(path.join(resDir, 'camoufox.cfg'), '');
        return execPath;
    };

    const fakeBundled = path.join(tmpRoot, 'disc-bundled');
    const fakeCache = path.join(tmpRoot, 'disc-cache');
    const bundledExec = mkFakeCamoufox(path.join(fakeBundled, 'browsers', 'camoufox', '159.0-beta.43'));
    const cacheExec = mkFakeCamoufox(path.join(fakeCache, 'browsers', 'camoufox', '135.0-beta.1'));

    const prevBin = process.env.CAMOUFOX_BINARY;
    const prevExec = process.env.CAMOUFOX_EXECUTABLE_PATH;
    delete process.env.CAMOUFOX_BINARY;
    delete process.env.CAMOUFOX_EXECUTABLE_PATH;
    try {
        const candidates = H.discoverInstalledCamoufoxCandidates({ bundledRoot: fakeBundled, cacheRoot: fakeCache });
        assert.equal(candidates.length >= 2, true);
        assert.equal(candidates[0].executable, path.resolve(bundledExec));
        assert.equal(candidates[1].executable, path.resolve(cacheExec));

        // ENV override still wins #1
        process.env.CAMOUFOX_EXECUTABLE_PATH = cacheExec;
        const withEnv = H.discoverInstalledCamoufoxCandidates({ bundledRoot: fakeBundled, cacheRoot: fakeCache });
        assert.equal(withEnv[0].executable, path.resolve(cacheExec));
    } finally {
        if (prevBin !== undefined) process.env.CAMOUFOX_BINARY = prevBin;
        else delete process.env.CAMOUFOX_BINARY;
        if (prevExec !== undefined) process.env.CAMOUFOX_EXECUTABLE_PATH = prevExec;
        else delete process.env.CAMOUFOX_EXECUTABLE_PATH;
    }
});

test('P1 #15: parseSingleProxyLine normalizes socks5h and handles raw @/#/?/% in credentials', () => {
    const s5h = H.parseSingleProxyLine('socks5h://u:p@1.2.3.4:1080');
    assert.deepEqual(s5h, { kind: 'socks5', host: '1.2.3.4', port: 1080, username: 'u', password: 'p', shape: 'Url' });

    const atPass = H.parseSingleProxyLine('socks5://user:p@ss@1.2.3.4:1080');
    assert.equal(atPass.kind, 'socks5');
    assert.equal(atPass.username, 'user');
    assert.equal(atPass.password, 'p@ss');
    assert.equal(atPass.host, '1.2.3.4');

    const hashPass = H.parseSingleProxyLine('http://user:p#ss@1.2.3.4:8080');
    assert.equal(hashPass.kind, 'http');
    assert.equal(hashPass.password, 'p#ss');

    const qPass = H.parseSingleProxyLine('https://user:p?ss@1.2.3.4:8443');
    assert.equal(qPass.kind, 'https');
    assert.equal(qPass.password, 'p?ss');

    const pctPass = H.parseSingleProxyLine('http://user:p%ss@1.2.3.4:8080');
    assert.equal(pctPass.kind, 'http');
    assert.equal(pctPass.password, 'p%ss');

    const ipv6 = H.parseSingleProxyLine('socks5h://u:p@[2001:db8::1]:1080');
    assert.equal(ipv6.kind, 'socks5');
    assert.equal(ipv6.host, '2001:db8::1');
    assert.equal(ipv6.port, 1080);

    // Comment lines return null
    assert.equal(H.parseSingleProxyLine('// comment line'), null);
    assert.equal(H.parseSingleProxyLine('# comment line'), null);

    // Extended formats: reversed @, scheme://host:port:u:p, proto prefix, CSV/TSV/pipe/space, user:pass:host:port
    assert.deepEqual(H.parseSingleProxyLine('socks5://1.2.3.4:1080:u:p'), { kind: 'socks5', host: '1.2.3.4', port: 1080, username: 'u', password: 'p', shape: 'Url' });
    assert.deepEqual(H.parseSingleProxyLine('http://1.2.3.4:8080@u:p'), { kind: 'http', host: '1.2.3.4', port: 8080, username: 'u', password: 'p', shape: 'Url' });
    assert.deepEqual(H.parseSingleProxyLine('socks5 1.2.3.4:1080:u:p'), { kind: 'socks5', host: '1.2.3.4', port: 1080, username: 'u', password: 'p', shape: 'Url' });
    assert.deepEqual(H.parseSingleProxyLine('1.2.3.4:8080@u:p'), { kind: 'http', host: '1.2.3.4', port: 8080, username: 'u', password: 'p', shape: 'HostPortAtUserPass' });
    assert.deepEqual(H.parseSingleProxyLine('u:p:1.2.3.4:8080'), { kind: 'http', host: '1.2.3.4', port: 8080, username: 'u', password: 'p', shape: 'UserPassHostPort' });
    assert.deepEqual(H.parseSingleProxyLine('1.2.3.4,8080,u,p'), { kind: 'http', host: '1.2.3.4', port: 8080, username: 'u', password: 'p', shape: 'HostPortUserPass' });
    assert.deepEqual(H.parseSingleProxyLine('1.2.3.4:8080 u:p'), { kind: 'http', host: '1.2.3.4', port: 8080, username: 'u', password: 'p', shape: 'HostPortUserPass' });
    assert.equal(H.parseSingleProxyLine('JP AdsPower'), null);
});

test('P1 #15: proxy-relay.mjs sends password-only auth for both HTTP and SOCKS5 upstreams', async () => {
    // 1. HTTP upstream password-only auth
    let httpHeaders = '';
    const httpUp = net.createServer((sock) => {
        sock.once('data', (chunk) => {
            httpHeaders = chunk.toString('latin1');
            sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK');
        });
    });
    await new Promise((r) => httpUp.listen(0, '127.0.0.1', r));
    const httpRelay = await startLocalProxyRelay({
        kind: 'http',
        host: '127.0.0.1',
        port: httpUp.address().port,
        username: '',
        password: 'pw-only-token'
    });
    try {
        await new Promise((r) => {
            const c = net.createConnection({ host: httpRelay.host, port: httpRelay.port }, () => {
                c.write('GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n');
            });
            c.on('data', () => {});
            c.on('close', () => r());
            c.on('error', () => r());
        });
        const expected = Buffer.from(':pw-only-token').toString('base64');
        assert.ok(httpHeaders.includes(`Proxy-Authorization: Basic ${expected}`), `missing Basic auth in: ${httpHeaders}`);
    } finally {
        httpRelay.close();
        httpUp.close();
    }

    // 2. SOCKS5 upstream password-only auth
    let offeredMethods = [];
    let authUser = null;
    let authPass = null;
    const s5Up = net.createServer((sock) => {
        let stage = 0;
        sock.on('data', (chunk) => {
            if (stage === 0) {
                stage = 1;
                const n = chunk[1];
                offeredMethods = Array.from(chunk.subarray(2, 2 + n));
                sock.write(Buffer.from([0x05, 0x02])); // select username/password auth
            } else if (stage === 1) {
                stage = 2;
                const uLen = chunk[1];
                authUser = chunk.subarray(2, 2 + uLen).toString('utf8');
                const pLen = chunk[2 + uLen];
                authPass = chunk.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
                sock.write(Buffer.from([0x01, 0x00])); // auth ok
            } else {
                sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]));
                sock.end();
            }
        });
    });
    await new Promise((r) => s5Up.listen(0, '127.0.0.1', r));
    const s5Relay = await startLocalProxyRelay({
        kind: 'socks5',
        host: '127.0.0.1',
        port: s5Up.address().port,
        username: '',
        password: 's5-pw-only'
    });
    try {
        await new Promise((r) => {
            const c = net.createConnection({ host: s5Relay.host, port: s5Relay.port }, () => {
                c.write(Buffer.from([0x05, 0x01, 0x00]));
            });
            let sentReq = false;
            c.on('data', () => {
                if (!sentReq) {
                    sentReq = true;
                    c.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 80]));
                }
            });
            c.on('close', () => r());
            c.on('error', () => r());
        });
        assert.ok(offeredMethods.includes(0x02), 'SOCKS5 relay must offer method 0x02 for password-only auth');
        assert.equal(authUser, '');
        assert.equal(authPass, 's5-pw-only');
    } finally {
        s5Relay.close();
        s5Up.close();
    }
});

test('P1 #23: Direct launch without proxy defaults to host timezone and inferred country', () => {
    const preset = USABLE_DEVICE_PRESET_CATALOG[0];
    const hostTz = Intl.DateTimeFormat().resolvedOptions().timeZone || 'America/New_York';
    const geo = H.resolveProfileGeoAndLocale({ id: 'direct-1', overrides: {} }, preset, null);
    assert.equal(geo.timezone, hostTz);
    if (H.TZ_COUNTRY_MAP[hostTz]) {
        assert.equal(geo.country, H.TZ_COUNTRY_MAP[hostTz]);
    }
});

test('P2 #26, #27, #28, #29, #31, #32, #33 regressions', async () => {
    // P2 #26: buildProxyPrefsObject(null) resets proxy prefs cleanly
    const directPrefs = H.buildProxyPrefsObject(null);
    assert.equal(directPrefs['network.proxy.type'], 0);
    assert.equal(directPrefs['network.proxy.socks'], '');
    assert.equal(directPrefs['network.proxy.socks_port'], 0);
    assert.equal(directPrefs['network.trr.mode'], 0);
    assert.equal(directPrefs['network.proxy.failover_direct'], true);
    assert.equal(directPrefs['media.peerconnection.ice.proxy_only_if_behind_proxy'], false);

    // P2 #26 bundleCoreCacheKey includes Boolean(proxy)
    const src = fs.readFileSync(path.resolve('desktop/server.mjs'), 'utf8');
    const cacheBlock = src.slice(src.indexOf('const bundleCoreCacheKey ='), src.indexOf('let cachedCore ='));
    assert.ok(cacheBlock.includes('Boolean(proxy)'));

    // P2 #27: stalePrefRegex includes all 11 missing Camoufox cross-OS prefs
    const regexLine = src.split('\n').find((l) => l.includes('const stalePrefRegex ='));
    const expectedPrefs = [
        'gfx.font_rendering.fallback.async',
        'ui.useOverlayScrollbars',
        'mousewheel.system_scroll_override.enabled',
        'layout.word_select.eat_space_to_next_word',
        'general.autoScroll',
        'middlemouse.paste',
        'middlemouse.scrollbarPosition',
        'full-screen-api.transition-duration.enter',
        'full-screen-api.transition-duration.leave',
        'slider.snapMultiplier',
        'layout.scrollbars.click_and_hold_track.continue_to_end'
    ];
    const regexMatch = regexLine.match(/\/(.+)\/;/);
    const compiled = new RegExp(regexMatch[1]);
    for (const pref of expectedPrefs) {
        assert.ok(compiled.test(`user_pref("${pref}", true);`), `stalePrefRegex missed ${pref}`);
    }

    // P2 #28: shouldDisableAutoRestartWatcher disables inside .app/Contents/Resources or CAMOUFOX_DISABLE_AUTO_RESTART=1
    assert.equal(H.shouldDisableAutoRestartWatcher('/Applications/Camoufox Studio.app/Contents/Resources/suite/desktop', {}), true);
    assert.equal(H.shouldDisableAutoRestartWatcher('/tmp/dev', { CAMOUFOX_DISABLE_AUTO_RESTART: '1' }), true);
    assert.equal(H.shouldDisableAutoRestartWatcher('/tmp/dev', {}), false);

    // P2 #31: save_profile coerces proxy_id: '' to null
    const profRes = await H.handleRpc('save_profile', {
        profile: { name: 'EmptyProxyCoerce', proxy_id: '' }
    });
    const savedProf = (await H.handleRpc('profiles', {})).find((p) => p.id === profRes.id);
    assert.equal(savedProf.proxy_id, null);
    assert.equal(savedProf.allow_no_proxy, true);

    // P2 #32: profile.setProxyRegion calls syncDiskProfileMetadata with geoLocale object (not timezone string)
    assert.equal(src.includes('syncDiskProfileMetadata(profilesDir, profile, findPreset(profile.persona_id), profile.timezone || null, picked)'), false);
    assert.ok(src.includes('const geoLocale = resolveProfileGeoAndLocale(profile, preset, picked);'));

    // P2 #33: import_proxies skips // comment lines
    const imp = await H.handleRpc('import_proxies', {
        text: '// header comment\n# hash comment\nsocks5h://u:p@198.51.100.80:1080\n',
        namePrefix: 'Imp'
    });
    assert.equal(imp.saved.length, 1);
    assert.equal(imp.rejected.length, 0);

    // P2 #33: buildPreview base.cores === preset.hardwareConcurrency, infers country from timezone, includes SEA locales
    const macPreset = USABLE_DEVICE_PRESET_CATALOG.find((p) => p.os === 'macos') || USABLE_DEVICE_PRESET_CATALOG[0];
    const preview = H.buildPreview({
        persona_id: macPreset.presetId,
        timezone: 'Asia/Phnom_Penh',
        overrides: { cores: 16 }
    });
    assert.equal(preview.base.cores, macPreset.hardwareConcurrency);
    assert.equal(preview.languages[0], 'km-KH');
    for (const loc of ['km-KH', 'th-TH', 'vi-VN', 'id-ID', 'ms-MY']) {
        assert.ok(preview.options.ui_locales.includes(loc), `ui_locales missing ${loc}`);
    }
});

test('Translate relay: supports SOCKS5 local relay, fails fast on closed socket, and HUD bypasses system proxy', async () => {
    // 1. When a local relay closes immediately (e.g. protocol mismatch), openHttpsSocketViaLocalRelay must fail fast (< 2s), not hang for the full 10s timeout.
    const dropSrv = net.createServer((sock) => sock.destroy());
    await new Promise((r) => dropSrv.listen(0, '127.0.0.1', r));
    const dropPort = dropSrv.address().port;
    try {
        const t0 = Date.now();
        await assert.rejects(
            () => H.openHttpsSocketViaLocalRelay(dropPort, 'translate.googleapis.com', 443, 8000, { relayKind: 'http' }),
            /closed connection|ECONNRESET|EPIPE/i
        );
        const elapsed = Date.now() - t0;
        assert.ok(elapsed < 2500, `expected fast-fail on dropped relay socket, took ${elapsed}ms`);
    } finally {
        dropSrv.close();
    }

    // 2. When relayKind === 'socks5', openHttpsSocketViaLocalRelay speaks RFC 1928 SOCKS5 CONNECT (0x05 0x01 0x00 -> ATYP=0x03 domain), not HTTP CONNECT.
    let seenGreeting = null;
    let seenConnectReq = null;
    const mockSocks5 = net.createServer((sock) => {
        let step = 0;
        sock.on('data', (chunk) => {
            if (step === 0) {
                seenGreeting = Buffer.from(chunk);
                step = 1;
                sock.write(Buffer.from([0x05, 0x00]));
            } else if (step === 1) {
                seenConnectReq = Buffer.from(chunk);
                step = 2;
                // Reply SOCKS5 general failure (rep=0x01) so handshake terminates cleanly without dialing external TLS
                sock.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                sock.end();
            }
        });
    });
    await new Promise((r) => mockSocks5.listen(0, '127.0.0.1', r));
    const socksPort = mockSocks5.address().port;
    try {
        await assert.rejects(
            () => H.openHttpsSocketViaLocalRelay(socksPort, 'translate.googleapis.com', 443, 5000, { relayKind: 'socks5', relayEngine: 'node-relay' }),
            /SOCKS5 CONNECT failed \(rep=1\)/
        );
        assert.deepEqual(seenGreeting, Buffer.from([0x05, 0x01, 0x00]));
        assert.ok(seenConnectReq && seenConnectReq[0] === 0x05 && seenConnectReq[1] === 0x01 && seenConnectReq[3] === 0x03);
        const hostLen = seenConnectReq[4];
        assert.equal(seenConnectReq.subarray(5, 5 + hostLen).toString('utf8'), 'translate.googleapis.com');
        assert.equal(seenConnectReq.readUInt16BE(5 + hostLen), 443);
    } finally {
        mockSocks5.close();
    }

    // 3. browser-hud.py must bypass system HTTP proxy for 127.0.0.1 RPCs, use longer timeout, and reset busy state in finally.
    const hudSrc = fs.readFileSync(path.resolve('desktop/browser-hud.py'), 'utf8');
    assert.match(hudSrc, /urllib\.request\.ProxyHandler\(\{\}\)/);
    assert.match(hudSrc, /DEFAULT_TRANSLATE_RPC_TIMEOUT = 35\.0/);
    assert.match(hudSrc, /def translate_result_label\(/);
    assert.match(hudSrc, /def extract_finish_payload\(/);
    assert.match(hudSrc, /X-Camoufox-Internal-Token/);

    // 4. PyObjC 12+ (Python 3.13/3.14) unwraps dict payloads back to native Python dict where hasattr(payload, "objectForKey_") is False.
    const pyProbe = `
import json, sys
src = open(sys.argv[1], encoding="utf-8").read()
start = src.index("DEFAULT_QR_RPC_TIMEOUT")
end = src.index("class DraggableHudView")
ns = {"json": json, "os": __import__("os"), "sys": sys, "hashlib": __import__("hashlib")}
exec(src[start:end], ns)
fn = ns["extract_finish_payload"]
translate_label = ns["translate_result_label"]
title_hashes = ns["browser_title_hashes"]
window = {"kCGWindowOwnerPID": 7, "kCGWindowLayer": 0, "kCGWindowBounds": {"Width": 1400, "Height": 800}}
named = dict(window, kCGWindowName="Google Gemini — Camoufox")
assert title_hashes(7, [window, named]) == []  # never take a background window's title
assert title_hashes(7, [dict(named, kCGWindowOwnerPID=8)]) == []
assert title_hashes(7, [dict(named, kCGWindowLayer=3), named])[-1] == ns["hashlib"].sha256(b"Google Gemini").hexdigest()
assert translate_label({"ok": True, "result": {"mode": "choose_tab"}}) == "请选择网页"
assert translate_label({"ok": False, "code": "translate_tab_changed"}) == "⚠ 请重选"
assert translate_label({"ok": True, "result": {"mode": "already_zh", "translatedCount": 0}}) == "✓ 已是中文"
assert translate_label({"ok": True, "result": {"mode": "translated", "translatedCount": 0}}).startswith("⚠")
assert translate_label({"ok": False, "code": "translate_no_text"}) == "⚠ 无可译文字"
assert translate_label({"ok": False, "code": "translate_scan_failed"}) == "⚠ 读取失败"
assert translate_label({"ok": False, "code": "translate_apply_failed"}) == "⚠ 写入失败"
class FakeNSDict:
    def __init__(self, d): self._d = d
    def objectForKey_(self, k): return self._d.get(k)
out = {
    "native_dict": list(fn({"label": "⚠ 翻译超时", "detail": "RPC 超时（35s）"}, "✓ 已译中文")),
    "ns_dict": list(fn(FakeNSDict({"label": "✓ 已译中文", "detail": "ok"}), "⚠ 翻译失败")),
    "empty_dict": list(fn({}, "✓ 已转短信")),
    "none_val": list(fn(None, "✓ 已上报")),
    "plain_str": list(fn("↩ 已还原", "✓ 已译中文")),
}
print(json.dumps(out, ensure_ascii=False))
`;
    const pyOut = JSON.parse(execFileSync('python3', ['-c', pyProbe, path.resolve('desktop/browser-hud.py')], { encoding: 'utf8' }).trim());
    assert.deepEqual(pyOut.native_dict, ['⚠ 翻译超时', 'RPC 超时（35s）']);
    assert.deepEqual(pyOut.ns_dict, ['✓ 已译中文', 'ok']);
    assert.deepEqual(pyOut.empty_dict, ['✓ 已转短信', '']);
    assert.deepEqual(pyOut.none_val, ['✓ 已上报', '']);
    assert.deepEqual(pyOut.plain_str, ['↩ 已还原', '']);
    execFileSync('python3', ['-m', 'py_compile', path.resolve('desktop/browser-hud.py')], { stdio: 'ignore' });
});

test('P0 #18: Neutral system proxy parsing (scutil --proxy + env) and empty/sandboxed iframe fast skip in translateProfileActivePage', async () => {
    const scutilHttpsSample = [
        '<dictionary> {',
        '  HTTPEnable : 1',
        '  HTTPPort : 1082',
        '  HTTPProxy : 127.0.0.1',
        '  HTTPSEnable : 1',
        '  HTTPSPort : 1082',
        '  HTTPSProxy : 127.0.0.1',
        '  SOCKSEnable : 0',
        '}'
    ].join('\n');
    assert.deepEqual(H.parseMacOsScutilProxyOutput(scutilHttpsSample), {
        host: '127.0.0.1',
        port: 1082,
        kind: 'http',
        auth: null
    });

    const scutilSocksOnly = [
        '<dictionary> {',
        '  HTTPEnable : 0',
        '  HTTPSEnable : 0',
        '  SOCKSEnable : 1',
        '  SOCKSPort : 1080',
        '  SOCKSProxy : 127.0.0.1',
        '}'
    ].join('\n');
    assert.deepEqual(H.parseMacOsScutilProxyOutput(scutilSocksOnly), {
        host: '127.0.0.1',
        port: 1080,
        kind: 'socks5',
        auth: null
    });

    const scutilDisabled = '<dictionary> {\n  HTTPEnable : 0\n  HTTPSEnable : 0\n  SOCKSEnable : 0\n}';
    assert.equal(H.parseMacOsScutilProxyOutput(scutilDisabled), null);

    assert.deepEqual(
        await H.resolveNeutralSystemProxy({
            env: { HTTPS_PROXY: 'http://user:pass@127.0.0.1:7890' },
            platform: 'linux'
        }),
        { host: '127.0.0.1', port: 7890, kind: 'http', auth: 'user:pass' }
    );
    assert.equal(
        await H.resolveNeutralSystemProxy({
            env: { CAMOUFOX_TRANSLATE_PROXY: 'direct', HTTPS_PROXY: 'http://127.0.0.1:7890' },
            platform: 'darwin'
        }),
        null
    );

    // Empty-URL / javascript: / blob: child iframes must be skipped immediately without invoking evaluate() or stalling 3.5s per frame!
    let hungFrameEvaluated = 0;
    const makeHungSpecialFrame = (u) => ({
        url: () => u,
        isDetached: () => false,
        evaluate: () => {
            hungFrameEvaluated += 1;
            return new Promise(() => {});
        }
    });
    const mainCjkFrame = {
        url: () => 'https://chatgpt.com/settings/account',
        isDetached: () => false,
        async evaluate(fn) {
            const src = Function.prototype.toString.call(fn);
            if (src.includes('visibilityState')) return { visible: true, focused: true };
            return { uniqueForeign: [], alreadyTranslatedHits: 0, hasChinese: true };
        }
    };
    const fakePage = {
        url: () => 'https://chatgpt.com/settings/account',
        evaluate: (fn, arg) => mainCjkFrame.evaluate(fn, arg),
        mainFrame: () => mainCjkFrame,
        frames: () => [
            mainCjkFrame,
            makeHungSpecialFrame(''),
            makeHungSpecialFrame('about:blank'),
            makeHungSpecialFrame('javascript:void(0)'),
            makeHungSpecialFrame('blob:https://chatgpt.com/1234')
        ]
    };
    const profId = 'prof-translate-fast-frames';
    H.activeLocalProcesses.set(profId, {
        pid: process.pid,
        closing: false,
        pwContext: { pages: () => [fakePage] }
    });
    try {
        const t0 = Date.now();
        const res = await H.translateProfileActivePage(H.loadState(), { profileId: profId });
        const elapsed = Date.now() - t0;
        assert.equal(res.ok, true);
        assert.equal(res.mode, 'already_zh');
        assert.equal(hungFrameEvaluated, 0, 'empty/javascript/blob child iframes must not be evaluated');
        assert.ok(elapsed < 500, `expected <500ms without iframe timeouts, took ${elapsed}ms`);
    } finally {
        H.activeLocalProcesses.delete(profId);
    }
});

test('Translate uses the preconnected socket for the actual POST', async (t) => {
    const endpoint = http.createServer((req, res) => {
        let body = '';
        req.on('data', c => { body += c; });
        req.on('end', () => res.end(JSON.stringify([req.method, req.url, body])));
    });
    await new Promise(resolve => endpoint.listen(0, '127.0.0.1', resolve));
    // Stand in for the stream after CONNECT + TLS. A new HTTPS agent must never dial out.
    const socket = net.connect(endpoint.address().port, '127.0.0.1');
    t.after(() => { socket.destroy(); endpoint.close(); });
    t.mock.method(https.Agent.prototype, 'createConnection', () => {
        throw new Error('Translation opened a second socket instead of using the tunnel');
    });
    const raw = await H.sendGoogleTranslateHttpsPost('example.invalid', '/translate', Buffer.from('q=Hello'), {
        preopenedTls: socket, timeoutMs: 1500
    });
    assert.deepEqual(JSON.parse(raw), ['POST', '/translate', 'q=Hello']);
});

function translationFixture(t, pages) {
    const profileId = 'translation-fixture';
    const session = { pwContext: { pages: () => pages } };
    H.activeLocalProcesses.set(profileId, session);
    t.after(() => H.activeLocalProcesses.delete(profileId));
    return { session, translate: (options = {}) => H.translateProfileActivePage({}, { profileId, ...options }) };
}

function mockTranslationEndpoint(t, translate) {
    const oldProxy = process.env.CAMOUFOX_TRANSLATE_PROXY;
    process.env.CAMOUFOX_TRANSLATE_PROXY = 'direct';
    t.after(() => {
        if (oldProxy === undefined) delete process.env.CAMOUFOX_TRANSLATE_PROXY;
        else process.env.CAMOUFOX_TRANSLATE_PROXY = oldProxy;
    });
    t.mock.method(https, 'request', (opts, onResponse) => {
        assert.equal(opts.hostname, 'translate.googleapis.com');
        return {
            on() {},
            end(body) {
                const texts = new URLSearchParams(body.toString()).getAll('q');
                const result = translate(texts);
                const response = Readable.from([Buffer.from(JSON.stringify(result))]);
                response.statusCode = 200;
                onResponse(response);
            }
        };
    });
}

test('Translate resolves the front window title instead of the last opened tab and never guesses a tie', async (t) => {
    const scanned = [];
    const tab = (url, title, focused = true, visible = true) => ({
        url: () => url,
        async evaluate(fn) {
            if (fn.toString().includes('visibilityState')) return { visible, focused, title };
            scanned.push(url);
            return { uniqueForeign: [], alreadyTranslatedHits: 0, hasChinese: true };
        }
    });
    const dashboard = tab('file:///fixture/start.html');
    const gemini = tab('https://gemini.google.com/app?private=123', 'Google Gemini');
    const account = tab('https://account.example/', 'Account');
    const pages = [dashboard, tab('about:neterror'), gemini, account, tab('https://second.example/', 'Account'),
        tab('https://hidden.example/', 'Google Gemini', false, false)];
    const { translate, session } = translationFixture(t, pages);
    const hint = title => ({ windowTitleHashes: [createHash('sha256').update(title).digest('hex')] });
    assert.equal((await translate(hint('Google Gemini'))).url, gemini.url());
    for (const opts of [{}, hint('Account'), hint('Title unavailable')]) {
        const menu = await translate(opts);
        assert.equal(menu.mode, 'choose_tab');
        assert.equal(menu.tabs.length, 3);
        assert.doesNotMatch(JSON.stringify(menu), /private|start\.html|hidden\.example/);
    }
    assert.deepEqual(scanned, [gemini.url()], 'no background DOM scans while waiting for a choice');
    const choice = { tabChoice: (await translate()).tabs[0].id };
    pages.reverse();
    assert.equal((await translate(choice)).url, gemini.url());
    await assert.rejects(translate(choice), { code: 'translate_tab_changed' });
    const expired = (await translate()).tabs[0].id;
    session.translationChoices.get(expired).expiresAt = Date.now() - 1;
    await assert.rejects(translate({ tabChoice: expired }), { code: 'translate_tab_changed' });
    const stale = (await translate()).tabs.find(t => t.label.startsWith('account.example'));
    account.url = () => 'https://account.example/other';
    await assert.rejects(translate({ tabChoice: stale.id }), { code: 'translate_tab_changed' });
    pages.reverse();
    pages.splice(1);
    assert.equal((await translate()).mode, 'empty');
    assert.deepEqual(scanned, [gemini.url(), gemini.url()]);
});

test('Translate distinguishes failed scans, no text, no translation and zero DOM replacements', async (t) => {
    let scan;
    const page = {
        url: () => 'https://example.test/',
        async evaluate(fn, pairs) {
            if (fn.toString().includes('visibilityState')) return { visible: true, focused: true };
            if (pairs.length) return 0;
            if (!scan) throw new Error('Execution context destroyed');
            return scan;
        }
    };
    const { session, translate } = translationFixture(t, [page]);
    let response = 'Hello';
    mockTranslationEndpoint(t, () => [[response, 'en']]);
    await assert.rejects(translate, { code: 'translate_scan_failed' });
    scan = { uniqueForeign: [], hasChinese: false };
    await assert.rejects(translate, { code: 'translate_no_text' });
    scan.uniqueForeign = ['Hello'];
    await assert.rejects(translate, { code: 'translate_unchanged' });
    response = '你好';
    await assert.rejects(translate, { code: 'translate_apply_failed' });
    assert.equal(session.translatedPages.get(page), undefined);
});

test('Camoufox translates and restores the English page alongside a Chinese start tab', {
    skip: !process.env.CAMOUFOX_UI_TEST_EXECUTABLE && 'Set CAMOUFOX_UI_TEST_EXECUTABLE on tp5'
}, async (t) => {
    const { firefox } = await import('playwright-core');
    const browser = await firefox.launch({ executablePath: process.env.CAMOUFOX_UI_TEST_EXECUTABLE, headless: true });
    t.after(() => browser.close());
    const context = await browser.newContext();
    const start = await context.newPage();
    const startFile = path.join(tmpRoot, 'start.html');
    fs.writeFileSync(startFile, '<meta charset="utf-8"><h1>环境信息</h1>');
    await start.goto(pathToFileURL(startFile).href);
    await context.newPage();
    const page = await context.newPage();
    await page.route('**/*', route => route.fulfill({
        contentType: 'text/html; charset=utf-8',
        body: '<title>Google Gemini</title><meta name="google" content="notranslate"><h1>Let’s get started</h1><button>Use Gemini</button>' +
            '<div contenteditable="true">Private draft</div><span class="notranslate">Keep this</span>'
    }));
    await page.goto('https://gemini.google.com/app');
    const other = await context.newPage();
    await other.route('**/*', route => route.fulfill({ contentType: 'text/html', body: '<title>Account</title><h1>Account settings</h1>' }));
    await other.goto('https://account.example/');
    await page.bringToFront();
    const requested = [];
    mockTranslationEndpoint(t, texts => {
        requested.push(...texts);
        return texts.map(text => [text === 'Use Gemini' ? '使用 Gemini' : '开始使用', 'en']);
    });
    const { translate } = translationFixture(t, context.pages());
    const hint = { windowTitleHashes: [createHash('sha256').update('Google Gemini').digest('hex')] };
    const result = await translate(hint);
    assert.equal(result.mode, 'translated');
    assert.equal(result.translatedCount, 2);
    assert.equal(await page.locator('h1').innerText(), '开始使用');
    assert.equal(await page.locator('button').innerText(), '使用 Gemini');
    assert.equal(await start.locator('h1').innerText(), '环境信息');
    assert.equal(await other.locator('h1').innerText(), 'Account settings');
    const menu = await translate();
    assert.equal(menu.mode, 'choose_tab');
    const tabChoice = menu.tabs.find(tab => tab.label.startsWith('gemini.google.com')).id;
    assert.equal((await translate({ tabChoice })).mode, 'restored');
    assert.equal(await page.locator('h1').innerText(), 'Let’s get started');
    await page.setContent('<title>Google Gemini</title><h1>这里已经是中文</h1>');
    assert.equal((await translate(hint)).mode, 'already_zh');
    await page.setContent('<title>Google Gemini</title><div contenteditable="true">Private draft</div>');
    await assert.rejects(translate(hint), { code: 'translate_no_text' });
    assert.deepEqual(requested, ['Let’s get started', 'Use Gemini']);
    await page.setContent('<title>Google Gemini</title><h1>Use Gemini</h1><span hidden>Use Gemini</span>');
    await page.evaluate(() => {
        const el = document.querySelector('h1');
        const observer = new MutationObserver(() => {
            if (el.innerText !== 'Use Gemini') el.textContent = 'Use Gemini';
        });
        observer.observe(el, { subtree: true, characterData: true });
    });
    await assert.rejects(translate(hint), { code: 'translate_apply_failed' });
    assert.equal(await page.locator('span').textContent(), 'Use Gemini');
});
