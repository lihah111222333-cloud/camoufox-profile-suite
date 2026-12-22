// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression test suite for Dec 22 telemetry audit data-leak, anti-correlation, and netd stability fixes:
//   1. Rotating / sticky-TTL residential proxy gateway WebRTC split-IP leak prevention
//   2. Same-country UTC-offset alias timezone (e.g. VN + Asia/Bangkok) canonicalization & frozen locale preservation
//   3. Auto-provisioned / new proxied profile offline GeoIP & exit_sn ("socks-<IP>") inference (no blind US fallback)
//   4. cloud_vault_* / vault_* / generic RPC error telemetry PII (email / token / secret) redaction
//   5. netd mid-session unexpected exit (code=0) bounded in-place self-heal + circuit-breaker fail-closed fallback + per-instance iniPath isolation

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { resolveCountryGeoProfile } from '../fingerprint/src/camoufox/device-presets.js';
import {
    computeMachOCodeDirectorySha256Hex,
    computeNetdLocalPluginPinHex,
    detectNetdAvailability,
    startProfileNetworkEngine
} from '../fingerprint/desktop/netd-bridge.mjs';
import {
    extractIpv4FromExitHint,
    inferGeoHintForAutoDevice,
    lookupIpGeoInVaultMmdb
} from '../ops/cloud-server/account-vault-store.mjs';

const { __serverTestHooks } = await import('../fingerprint/desktop/server.mjs');
const {
    buildVaultEphemeralProfileLaunchConfig,
    isDynamicRotatingProxyConfig,
    resolveVaultEffectiveExitGeo,
    sanitizeRpcParamsForTelemetry,
    stopAllEphemeralVaultSessions
} = __serverTestHooks;

const tempDirs = new Set();
function makeTempDir(prefix = 'cfx-dec22-leak-fix-') {
    const dir = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
    tempDirs.add(dir);
    return dir;
}

function readExactBytes(sock, count, timeoutMs = 3000) {
    return new Promise((resolve, reject) => {
        let buf = Buffer.alloc(0);
        const timer = setTimeout(() => {
            cleanup();
            reject(new Error(`Timed out reading ${count} bytes (got ${buf.length})`));
        }, timeoutMs);
        const onData = (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (buf.length >= count) {
                cleanup();
                resolve(buf.subarray(0, count));
            }
        };
        const onErr = (err) => {
            cleanup();
            reject(err);
        };
        const onClose = () => {
            cleanup();
            reject(new Error(`Socket closed after ${buf.length}/${count} bytes`));
        };
        const cleanup = () => {
            clearTimeout(timer);
            sock.off('data', onData);
            sock.off('error', onErr);
            sock.off('close', onClose);
        };
        sock.on('data', onData);
        sock.once('error', onErr);
        sock.once('close', onClose);
    });
}

test.after(async () => {
    await stopAllEphemeralVaultSessions().catch(() => {});
    for (const d of tempDirs) {
        try { fs.rmSync(d, { recursive: true, force: true }); } catch {}
    }
    tempDirs.clear();
});

test('Fix 1: Rotating / session-TTL gateway proxies NEVER inject static webrtc:ipv4 while static proxies still follow exit IP', () => {
    const tmpDir = makeTempDir('webrtc-rot-');

    const rotatingProxies = [
        // Exact telemetry reproduction (DataImpulse sticky-rotating gateway)
        {
            server: 'socks5://gw.dataimpulse.com:12474',
            username: 'f6c3498707b2a373b6ba__cr.VN;sessttl.30',
            password: 'secret'
        },
        {
            server: 'socks5://gw.dataimpulse.com:12474',
            username: 'f6c3498707b2a373b6ba__cr.VN;sessttl.600',
            password: 'secret'
        },
        // BrightData / Oxylabs / Smartproxy / IPRoyal / custom session-TTL credential tokens
        {
            server: 'http://brd.superproxy.io:22225',
            username: 'brd-customer-123-zone-res-country-vn-session-rand99',
            password: 'pw'
        },
        {
            server: 'socks5://pr.oxylabs.io:7777',
            username: 'customer-abc-cc-vn-sessid-091823-sesstime-10',
            password: 'pw'
        },
        {
            server: 'socks5://gate.custom-relay.example:1080',
            username: 'acct99;sessttl.120',
            password: 'pw'
        },
        'socks5://user_session-abc123_lifetime-10m:pw@geo.iproyal.com:12321'
    ];

    for (const rotProxy of rotatingProxies) {
        assert.equal(
            isDynamicRotatingProxyConfig(rotProxy),
            true,
            `Expected rotating proxy detection for ${JSON.stringify(rotProxy)}`
        );

        const specWithStaleWebrtc = {
            id: 'acct-119fa35610e0',
            os: 'windows',
            country: 'VN',
            timezoneId: 'Asia/Ho_Chi_Minh',
            resolvedTimezoneId: 'Asia/Ho_Chi_Minh',
            locale: ['en-US', 'en'],
            resolvedLocale: 'en-US',
            webrtc_ip: '27.73.12.130',
            config: {
                timezone: 'Asia/Ho_Chi_Minh',
                'webrtc:ipv4': '27.73.12.130'
            }
        };

        const { profileData, launchOptions } = buildVaultEphemeralProfileLaunchConfig({
            deviceId: 'acct-119fa35610e0',
            accountId: 'acc-maoying',
            email: 'maoying011@gmail.com',
            profileSpec: specWithStaleWebrtc,
            proxy: typeof rotProxy === 'string' ? { server: rotProxy } : rotProxy,
            proxyGeo: {
                ip: '123.24.100.36',
                country: 'VN',
                timezone: 'Asia/Ho_Chi_Minh'
            },
            profilesDir: path.join(tmpDir, 'profiles'),
            profileDir: path.join(tmpDir, 'profiles', 'acct-119fa35610e0'),
            storageStatePath: path.join(tmpDir, 'profiles', 'acct-119fa35610e0', 'storage-state.json')
        });

        assert.equal(profileData.webrtc_ip, null, 'Rotating proxy must never pin static webrtc_ip');
        assert.equal(launchOptions.webrtc_ip, undefined, 'launchOptions must omit webrtc_ip on rotating proxy');
        assert.equal(profileData.config?.['webrtc:ipv4'], undefined, 'CAMOU_CONFIG must purge stale webrtc:ipv4');
        assert.equal(profileData.config?.['network:ipv4Only'], true, 'IPv4-only proxy guard must stay enabled');
        assert.equal(
            profileData.firefox_user_prefs['media.peerconnection.ice.proxy_only_if_behind_proxy'],
            true
        );
    }

    // Static IPv4 proxies and mobile reverse tunnels MUST NOT be misclassified as rotating gateways
    assert.equal(
        isDynamicRotatingProxyConfig({ server: 'socks5://128.241.28.197:35701', username: 'FRjTbtkD', password: 'pw' }),
        false
    );
    assert.equal(
        isDynamicRotatingProxyConfig({ server: 'socks5://relay.cnetios.cc:11001', username: 'scanner+F2LSD9YZHFXY', password: 'pw' }),
        false
    );
});

test('Fix 2: Same-country UTC+7 alias timezone (VN + Asia/Bangkok) canonicalizes to Asia/Ho_Chi_Minh and preserves frozen en-US locale', async () => {
    const tmpDir = makeTempDir('tz-alias-');

    // 2a) Device preset country resolver canonicalizes cross-country UTC aliases while keeping intra-country sub-zones
    assert.equal(resolveCountryGeoProfile('VN', 'Asia/Bangkok').timeZone, 'Asia/Ho_Chi_Minh');
    assert.equal(resolveCountryGeoProfile('KH', 'Asia/Bangkok').timeZone, 'Asia/Phnom_Penh');
    assert.equal(resolveCountryGeoProfile('TH', 'Asia/Bangkok').timeZone, 'Asia/Bangkok');
    assert.equal(resolveCountryGeoProfile('US', 'America/Indiana/Indianapolis').timeZone, 'America/Indiana/Indianapolis');

    // 2b) resolveVaultEffectiveExitGeo canonicalizes foreign alias timezone when country=VN
    const exitGeo = await resolveVaultEffectiveExitGeo({
        effectiveProxy: {
            server: 'socks5://gw.dataimpulse.com:12474',
            username: 'f6c3498707b2a373b6ba__cr.VN;sessttl.600',
            password: 'pw'
        },
        proxyGeoHint: {
            ip: '123.24.100.36',
            country: 'VN',
            timezone: 'Asia/Bangkok',
            city: 'Hanoi'
        },
        skipNetworkProbe: true
    });
    assert.equal(exitGeo.country, 'VN');
    assert.equal(exitGeo.timezone, 'Asia/Ho_Chi_Minh');

    // 2c) Even if raw proxyGeo still carries { country: 'VN', timezone: 'Asia/Bangkok' },
    // buildVaultEphemeralProfileLaunchConfig MUST NOT trigger false countryChanged or mutate frozen en-US locale!
    const frozenVnEnUsSpec = {
        id: 'acct-119fa35610e0',
        os: 'windows',
        country: 'VN',
        timezoneId: 'Asia/Ho_Chi_Minh',
        resolvedTimezoneId: 'Asia/Ho_Chi_Minh',
        locale: ['en-US', 'en'],
        resolvedLocale: 'en-US',
        resolvedLanguages: ['en-US', 'en'],
        immutable: {
            targetOs: 'windows',
            country: 'VN',
            timezoneId: 'Asia/Ho_Chi_Minh',
            locale: ['en-US', 'en']
        },
        config: {
            timezone: 'Asia/Ho_Chi_Minh',
            'locale:language': 'en',
            'locale:region': 'US'
        }
    };

    const { profileData, launchOptions } = buildVaultEphemeralProfileLaunchConfig({
        deviceId: 'acct-119fa35610e0',
        accountId: 'acc-maoying',
        email: 'maoying011@gmail.com',
        profileSpec: frozenVnEnUsSpec,
        proxy: {
            server: 'socks5://gw.dataimpulse.com:12474',
            username: 'f6c3498707b2a373b6ba__cr.VN;sessttl.600',
            password: 'pw'
        },
        proxyGeo: {
            ip: '123.24.100.36',
            country: 'VN',
            timezone: 'Asia/Bangkok'
        },
        profilesDir: path.join(tmpDir, 'profiles'),
        profileDir: path.join(tmpDir, 'profiles', 'acct-119fa35610e0'),
        storageStatePath: path.join(tmpDir, 'profiles', 'acct-119fa35610e0', 'storage-state.json')
    });

    assert.equal(profileData.country, 'VN');
    assert.equal(profileData.timezoneId, 'Asia/Ho_Chi_Minh', 'VN exit must not use Thailand Asia/Bangkok alias');
    assert.equal(launchOptions.env.TZ, 'Asia/Ho_Chi_Minh');
    assert.deepEqual(profileData.locale, ['en-US', 'en'], 'Frozen en-US signup locale MUST NOT mutate to vi-VN/fr-FR');
    assert.equal(profileData.resolvedLocale, 'en-US');
    assert.equal(profileData.config?.['locale:language'], 'en', 'Frozen CAMOU_CONFIG locale keys must stay intact');
});

test('Fix 3: Auto-provisioned device geo inference extracts socks-<IP> exit_sn and resolves offline MaxMind country/timezone instead of hard US fallback', async () => {
    assert.equal(extractIpv4FromExitHint('socks-103.156.4.101'), '103.156.4.101');
    assert.equal(extractIpv4FromExitHint(null, 'socks5://14.191.162.254:1080'), '14.191.162.254');
    assert.equal(extractIpv4FromExitHint('socks-127.0.0.1', '192.168.1.5', '198.51.100.42'), null);

    // Offline MMDB result with UTC+7 alias Asia/Bangkok for VN must canonicalize to Asia/Ho_Chi_Minh
    const vnInferred = inferGeoHintForAutoDevice(
        { exit_sn: 'socks-14.191.162.254', exit_country: null },
        null,
        null,
        { ip: '14.191.162.254', country: 'VN', timezone: 'Asia/Bangkok', city: 'Ho Chi Minh City' }
    );
    assert.deepEqual(vnInferred, {
        country: 'VN',
        timezone: 'Asia/Ho_Chi_Minh',
        city: 'Ho Chi Minh City'
    });

    // Live offline MMDB verification when GeoIP mmdb exists on host (e.g. tp5 /root/.cache/camoufox/geoip/mmdb)
    const liveVnMmdb = await lookupIpGeoInVaultMmdb('14.191.162.254');
    if (liveVnMmdb) {
        assert.equal(liveVnMmdb.country, 'VN', '14.191.162.254 (VNPT Vietnam) must resolve to VN via offline MMDB');
        const liveDorethaMmdb = await lookupIpGeoInVaultMmdb('103.156.4.101');
        assert.ok(liveDorethaMmdb?.country && liveDorethaMmdb.country !== 'US', `103.156.4.101 should resolve to non-US Asian geo, got ${JSON.stringify(liveDorethaMmdb)}`);
    }
});

test('Fix 4: Telemetry RPC error sanitizer scrubs plaintext email, tokens, and credentials from cloud_vault_* and generic RPCs', () => {
    const rawEmail = 'dorethamillet927@gmail.com';
    const rawParams = {
        accountId: '36b6bce4-1111-2222-3333-444455556666',
        email: rawEmail,
        leaseToken: 'cfx_lease_SUPER_SECRET_TOKEN',
        password: 'SUPER_SECRET_PASSWORD',
        forceStopCloud: true
    };

    for (const method of [
        'cloud_vault_local_launch',
        'cloud_vault_local_pull',
        'cloud_vault_local_stop',
        'cloud_vault_local_sync_now',
        'vault_session_launch',
        'accounts_action_run',
        'custom_future_rpc'
    ]) {
        const sanitized = sanitizeRpcParamsForTelemetry(method, rawParams);
        const serialized = JSON.stringify(sanitized);
        assert.equal(serialized.includes(rawEmail), false, `${method} leaked plaintext email: ${serialized}`);
        assert.equal(serialized.includes('SUPER_SECRET_TOKEN'), false, `${method} leaked leaseToken`);
        assert.equal(serialized.includes('SUPER_SECRET_PASSWORD'), false, `${method} leaked password`);
        assert.match(String(sanitized.emailHash || ''), /^[0-9a-f]{12}$/, `${method} must emit 12-hex emailHash`);
    }
});

test('Fix 5: netd-bridge self-heals mid-session code=0 exit on identical proxyPort, isolates concurrent iniPaths, and trips fail-closed circuit breaker after restart budget', async () => {
    const tmpDir = makeTempDir('netd-selfheal-');
    const dummyUp = net.createServer((s) => s.destroy());
    await new Promise((r) => dummyUp.listen(0, '127.0.0.1', r));
    const dummyUpPort = dummyUp.address().port;

    const stateFile = path.join(tmpDir, 'mock-netd-state.json');
    fs.writeFileSync(stateFile, JSON.stringify({ gen: 0, pids: [], inis: [] }));

    const mockNetdBin = path.join(tmpDir, 'mock-netd-heal.mjs');
    fs.writeFileSync(
        mockNetdBin,
        `#!${process.execPath}
import fs from 'node:fs';
import net from 'node:net';
const stateFile = ${JSON.stringify(stateFile)};
const iniPath = process.argv[process.argv.indexOf('-c') + 1];
const raw = fs.readFileSync(iniPath, 'utf8');
const m = /listen=127\\.0\\.0\\.1:(\\d+);mode=mixed/.exec(raw);
const port = Number(m[1]);
const st = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
st.gen += 1;
const myGen = st.gen;
st.pids.push(process.pid);
st.inis.push(iniPath);
fs.writeFileSync(stateFile, JSON.stringify(st));
const srv = net.createServer((sock) => {
    sock.once('data', (d) => {
        if (d.toString('utf8').includes('EXIT_ZERO')) {
            sock.end('BYE', () => {
                srv.close(() => process.exit(0));
            });
            return;
        }
        sock.end('GEN_' + myGen);
    });
});
srv.listen(port, '127.0.0.1');
process.on('SIGTERM', () => srv.close(() => process.exit(0)));
`,
        { mode: 0o755 }
    );

    const origExistsSync = fs.existsSync;
    const unexpectedExits = [];
    let eng1 = null;
    let eng2 = null;
    try {
        fs.existsSync = (p) => {
            const s = String(p || '');
            if (s.includes(`${path.sep}vendor${path.sep}netd${path.sep}`)) return true;
            return origExistsSync.call(fs, p);
        };
        assert.equal(detectNetdAvailability({ platform: 'darwin' }).available, true);

        eng1 = await startProfileNetworkEngine(
            'acct-119fa35610e0',
            { kind: 'socks5', host: '127.0.0.1', port: dummyUpPort },
            { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy', udp_mode: 'block-udp', tcp2udp_enable: false },
            {
                platform: 'darwin',
                netdBin: mockNetdBin,
                autoRestartNetd: true,
                maxNetdRestarts: 1,
                onNetdUnexpectedExit: (ev) => unexpectedExits.push(ev)
            }
        );

        // Concurrent engine for SAME profileId must get an isolated iniPath
        eng2 = await startProfileNetworkEngine(
            'acct-119fa35610e0',
            { kind: 'socks5', host: '127.0.0.1', port: dummyUpPort },
            { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy', udp_mode: 'block-udp', tcp2udp_enable: false },
            {
                platform: 'darwin',
                netdBin: mockNetdBin
            }
        );
        const stBeforeClose2 = JSON.parse(fs.readFileSync(stateFile, 'utf8'));
        assert.equal(stBeforeClose2.inis.length, 2);
        assert.notEqual(stBeforeClose2.inis[0], stBeforeClose2.inis[1], 'Concurrent engines must use distinct iniPaths');
        const ini1Content = fs.readFileSync(stBeforeClose2.inis[0], 'utf8');
        assert.match(ini1Content, /plugin = tls\|[^|]+\|[0-9a-f]{64}\|[^\n]*baseline_path=/, 'netd.ini must include 64-hex plugin pin and TLS baseline_path for xfrpc-ios >= 7a661fa7');
        assert.match(ini1Content, /plugin = router\|[^|]+\|[0-9a-f]{64}\|/, 'netd.ini router must include 64-hex plugin pin');
        assert.match(ini1Content, /plugin = fwd_local\|[^|]+\|[0-9a-f]{64}\|/, 'netd.ini fwd_local must include 64-hex plugin pin');
        await eng2.close();
        eng2 = null;
        assert.equal(origExistsSync.call(fs, stBeforeClose2.inis[0]), true, 'Closing eng2 must not delete eng1 iniPath');

        const sendCmd = (port, payload) => new Promise((resolve, reject) => {
            const s = net.connect(port, '127.0.0.1', () => s.write(payload));
            let out = '';
            s.on('data', (d) => { out += d.toString('utf8'); });
            s.once('end', () => resolve(out));
            s.once('error', reject);
        });

        assert.equal(await sendCmd(eng1.port, 'PING'), 'GEN_1');

        // 1st mid-session code=0 exit -> must auto-respawn on the exact same eng1.port!
        await sendCmd(eng1.port, 'EXIT_ZERO');
        for (let i = 0; i < 60 && unexpectedExits.length < 1; i += 1) {
            await new Promise((r) => setTimeout(r, 30));
        }
        assert.equal(unexpectedExits.length, 1);
        assert.equal(unexpectedExits[0].exitCode, 0);
        assert.equal(unexpectedExits[0].signal, null);
        assert.equal(unexpectedExits[0].recovered, true);
        assert.equal(unexpectedExits[0].restartAttempt, 1);
        assert.equal(await sendCmd(eng1.port, 'PING'), 'GEN_3');

        // 2nd mid-session code=0 exit exceeds maxNetdRestarts=1 -> must trip fail-closed circuit breaker!
        await sendCmd(eng1.port, 'EXIT_ZERO');
        for (let i = 0; i < 60 && unexpectedExits.length < 2; i += 1) {
            await new Promise((r) => setTimeout(r, 30));
        }
        assert.equal(unexpectedExits.length, 2);
        assert.equal(unexpectedExits[1].recovered, false);
        await new Promise((r) => setTimeout(r, 40));

        const sock = net.connect(eng1.port, '127.0.0.1');
        await new Promise((res, rej) => {
            sock.once('connect', res);
            sock.once('error', rej);
        });
        sock.write(Buffer.from([0x05, 0x01, 0x00]));
        const greet = await readExactBytes(sock, 2);
        assert.deepEqual([...greet], [0x05, 0x00]);
        sock.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x01, 0xbb]));
        const rep = await readExactBytes(sock, 10);
        assert.equal(rep[1], 0x01, 'Exhausted restart budget must arm fail-closed SOCKS5 0x01 circuit breaker');
        sock.destroy();

        // Synthetic Mach-O 64-bit thin image with embedded CS_CODEDIRECTORY (SHA-256) must yield exact CodeDirectory SHA-256
        const fakeCd = Buffer.alloc(64, 0);
        fakeCd.writeUInt32BE(0xfade0c02, 0); // CSMAGIC_CODEDIRECTORY
        fakeCd.writeUInt32BE(64, 4);         // cd_len = 64
        fakeCd[37] = 2;                      // CS_HASHTYPE_SHA256
        const superBlob = Buffer.alloc(20 + 64, 0);
        superBlob.writeUInt32BE(0xfade0cc0, 0); // CSMAGIC_EMBEDDED_SIGNATURE
        superBlob.writeUInt32BE(superBlob.length, 4);
        superBlob.writeUInt32BE(1, 8);          // count = 1
        superBlob.writeUInt32BE(0, 12);         // CSSLOT_CODEDIRECTORY
        superBlob.writeUInt32BE(20, 16);        // cdOff = 20
        fakeCd.copy(superBlob, 20);
        const macho = Buffer.alloc(32 + 16 + superBlob.length, 0);
        macho.writeUInt32LE(0xfeedfacf, 0);     // MH_MAGIC_64
        macho.writeUInt32LE(1, 16);             // ncmds = 1
        macho.writeUInt32LE(16, 20);            // sizeofcmds = 16
        macho.writeUInt32LE(0x1d, 32);          // LC_CODE_SIGNATURE
        macho.writeUInt32LE(16, 36);            // cmdsize = 16
        macho.writeUInt32LE(48, 40);            // dataoff = 48
        macho.writeUInt32LE(superBlob.length, 44);
        superBlob.copy(macho, 48);
        const machPin = computeMachOCodeDirectorySha256Hex(macho);
        assert.match(String(machPin || ''), /^[0-9a-f]{64}$/);
        const tmpPlug = path.join(tmpDir, 'fake_plug.dylib');
        fs.writeFileSync(tmpPlug, macho);
        assert.equal(computeNetdLocalPluginPinHex(tmpPlug), machPin);
    } finally {
        fs.existsSync = origExistsSync;
        try { await eng1?.close?.(); } catch {}
        try { await eng2?.close?.(); } catch {}
        await new Promise((r) => dummyUp.close(() => r()));
    }
});
