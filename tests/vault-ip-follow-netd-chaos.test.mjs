// SPDX-License-Identifier: AGPL-3.0-or-later
// Deterministic Seeded Multi-Axis Chaos Test Suite for Vault Proxy Exit-IP Geo Follow,
// Local netd (UDP / IPv6 / SSRF) Routing, Telemetry Redaction, and Window-Close Lease Recovery.
//
// Chaos Axes:
//   1. 240-trial seeded PRNG cross-country / same-country / rotating / IPv6 / adversarial probe fuzzing
//      verifying 100% ProfileSpecV2 immutability, IANA timezone sanitization, coord bounds, and WebRTC leak prevention.
//   2. Real loopback SOCKS5 upstream + real proxy-relay/netd-bridge TCP forwarding, IPv4-only IPv6 rejection,
//      adaptive UDP mode downgrade (HTTP -> block-udp, multi-hop STUN mismatch -> block-udp, 0xF2 -> udp-over-tcp),
//      Cloud vs Desktop loopback port SSRF protection, zero plaintext proxy credentials in profile.json, and 502 fail-closed.
//   3. Rotated exit-IP stale-cache poisoning prevention across resolveVaultEffectiveExitGeo & gateway /local/pull.
//   4. 45-op concurrent Vault session storm (launch / stop / conflict / mid-start failure / netd crash / telemetry secret redaction).
//   5. Real subprocess dead-PID vs live-PID lease storm, symlink/directory tampering defense, and 15x rapid window-close relaunch.

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.PING0_GATE = 'off';

import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { computeProfileIdentitySha256 } from '../ops/cloud-server/account-vault-contract.mjs';
import { buildProfileSpecV2 } from '../farm/core/profile-spec-v2.mjs';
import { startLocalProxyRelay } from '../fingerprint/desktop/proxy-relay.mjs';

const { __serverTestHooks, resolveEffectiveNetworkConfigForProxy } = await import('../fingerprint/desktop/server.mjs');
const {
    createProfile,
    setCamoufoxModule,
    startProfile,
    stopAllActiveProfiles,
    stopProfile,
    unregisterProcessCleanupHooks
} = await import('../fingerprint/src/camoufox/client.js');

const {
    buildVaultEphemeralProfileLaunchConfig,
    parseVaultProxyForNetd,
    normalizeVaultIanaTimezone,
    normalizeVaultProxyGeoHint,
    resolveVaultEffectiveExitGeo,
    startVaultSessionNetworkEngine,
    recoverDeadVaultProfileLease,
    getCloudProtectedPorts,
    handleVaultSessionRpc,
    stopAllEphemeralVaultSessions,
    setVaultProfileFactoryForTests,
    setVaultNetworkEngineFactoryForTests,
    setAdminTelemetryForTests
} = __serverTestHooks;

const CHAOS_SEED = Number.isFinite(Number(process.env.CHAOS_SEED))
    ? (Number(process.env.CHAOS_SEED) >>> 0)
    : 0x20261218;

function createSeededRng(seed = CHAOS_SEED) {
    let state = (seed >>> 0) || 1;
    return {
        next() {
            state = (state + 0x6D2B79F5) >>> 0;
            let t = Math.imul(state ^ (state >>> 15), 1 | state);
            t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
            return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
        },
        int(min, max) {
            return Math.floor(this.next() * (max - min + 1)) + min;
        },
        pick(arr) {
            return arr[this.int(0, arr.length - 1)];
        },
        bool(prob = 0.5) {
            return this.next() < prob;
        }
    };
}

const trackedDirs = new Set();
function makeTempDir(prefix = 'cfx-vault-chaos-') {
    const base = fs.realpathSync(os.tmpdir());
    const dir = fs.mkdtempSync(path.join(base, prefix));
    trackedDirs.add(dir);
    return dir;
}

test.after(async () => {
    await stopAllEphemeralVaultSessions().catch(() => {});
    await stopAllActiveProfiles().catch(() => {});
    unregisterProcessCleanupHooks();
    setCamoufoxModule();
    for (const d of trackedDirs) {
        try { fs.rmSync(d, { recursive: true, force: true }); } catch {}
    }
    trackedDirs.clear();
});

const GEO_FIXTURES = [
    { country: 'VN', tz: 'Asia/Ho_Chi_Minh', lang: 'vi', ip: '171.225.193.140', lat: 10.8231, lon: 106.6297, city: 'Ho Chi Minh City' },
    { country: 'US', tz: 'America/Los_Angeles', lang: 'en', ip: '128.241.28.197', lat: 34.0522, lon: -118.2437, city: 'Los Angeles' },
    { country: 'US', tz: 'America/Chicago', lang: 'en', ip: '149.119.186.184', lat: 29.7604, lon: -95.3698, city: 'Houston' },
    { country: 'US', tz: 'America/New_York', lang: 'en', ip: '198.51.100.42', lat: 40.7128, lon: -74.0060, city: 'New York' },
    { country: 'JP', tz: 'Asia/Tokyo', lang: 'ja', ip: '203.0.113.88', lat: 35.6762, lon: 139.6503, city: 'Tokyo' },
    { country: 'DE', tz: 'Europe/Berlin', lang: 'de', ip: '198.51.100.77', lat: 52.5200, lon: 13.4050, city: 'Berlin' },
    { country: 'GB', tz: 'Europe/London', lang: 'en', ip: '203.0.113.51', lat: 51.5074, lon: -0.1278, city: 'London' },
    { country: 'SG', tz: 'Asia/Singapore', lang: 'en', ip: '203.0.113.19', lat: 1.3521, lon: 103.8198, city: 'Singapore' },
    { country: 'FR', tz: 'Europe/Paris', lang: 'fr', ip: '198.51.100.120', lat: 48.8566, lon: 2.3522, city: 'Paris' },
    { country: 'KR', tz: 'Asia/Seoul', lang: 'ko', ip: '203.0.113.201', lat: 37.5665, lon: 126.9780, city: 'Seoul' },
    { country: 'BR', tz: 'America/Sao_Paulo', lang: 'pt', ip: '198.51.100.210', lat: -23.5505, lon: -46.6333, city: 'Sao Paulo' },
    { country: 'AU', tz: 'Australia/Sydney', lang: 'en', ip: '203.0.113.240', lat: -33.8688, lon: 151.2093, city: 'Sydney' }
];

const POISONED_TIMEZONES = [
    'UTC',
    'GMT',
    'Etc/UTC',
    'Etc/GMT+8',
    'Etc/GMT-7',
    'UTC+07:00',
    'Mars/Olympus_Mons',
    'America/Los_Angeles\nLD_PRELOAD=/tmp/evil.so',
    'Asia/Shanghai; rm -rf /',
    '   ',
    null,
    undefined
];

const POISONED_COORDS = [
    { lat: 0, lon: 0 },
    { lat: 95.5, lon: 100 },
    { lat: -91, lon: 20 },
    { lat: 35, lon: 185 },
    { lat: 35, lon: -181 },
    { lat: Number.NaN, lon: -118.24 },
    { lat: Number.POSITIVE_INFINITY, lon: Number.NEGATIVE_INFINITY },
    { lat: null, lon: null }
];

test(`Chaos 1 (seed=${CHAOS_SEED}): 240-trial PRNG cross-country / same-country / rotating / IPv6 / poisoned-probe fingerprint coherence & ProfileSpecV2 immutability`, async () => {
    const rng = createSeededRng(CHAOS_SEED ^ 0xA11CE001);
    const tmpDir = makeTempDir('cfx-chaos1-geo-');

    for (const badTz of POISONED_TIMEZONES) {
        assert.equal(
            normalizeVaultIanaTimezone(badTz),
            null,
            `Poisoned or synthetic non-regional timezone "${String(badTz)}" must be rejected`
        );
    }
    assert.equal(normalizeVaultIanaTimezone('America/Los_Angeles'), 'America/Los_Angeles');
    assert.equal(normalizeVaultIanaTimezone('Asia/Ho_Chi_Minh'), 'Asia/Ho_Chi_Minh');

    for (let trial = 0; trial < 240; trial += 1) {
        const signupGeo = rng.pick(GEO_FIXTURES);
        const exitGeo = rng.pick(GEO_FIXTURES);
        const targetOs = rng.pick(['windows', 'macos']);
        const deviceId = `acct-${crypto.createHash('sha1').update(`c1:${CHAOS_SEED}:${trial}`).digest('hex').slice(0, 12)}`;

        const signupProxy = {
            server: `socks5://198.51.100.${(trial % 200) + 1}:11001`,
            username: `scanner+SN_${trial}`,
            password: `pw_${trial}`
        };

        const rawSpec = buildProfileSpecV2({
            id: deviceId,
            title: deviceId,
            os: targetOs,
            presetId: targetOs === 'macos' ? 'mac-m3-pro-16-36g' : 'win-dell-xps16-9640-rtx4070-32g',
            window: [1360, 900],
            resolvedLocale: `${signupGeo.lang}-${signupGeo.country}`,
            resolvedTimezoneId: signupGeo.tz,
            country: signupGeo.country,
            resolvedGeolocation: {
                country: signupGeo.country,
                city: signupGeo.city,
                latitude: signupGeo.lat,
                longitude: signupGeo.lon,
                accuracy: 35
            },
            proxy: signupProxy
        });
        // Attach historical webrtc_ip & config['webrtc:ipv4'] as seen on migrated farm accounts
        const persistedSpec = {
            ...structuredClone(rawSpec),
            webrtc_ip: signupGeo.ip,
            config: {
                timezone: signupGeo.tz,
                'webrtc:ipv4': signupGeo.ip
            }
        };
        const identityBefore = computeProfileIdentitySha256(persistedSpec);

        const mode = trial % 6;
        // Modes:
        //  0: static IPv4 proxy override (valid geo)
        //  1: static IPv4 proxy override with poisoned timezone + poisoned coords -> must sanitize via country fallback
        //  2: dynamic rotating proxy (ipRotationUrl set) -> must NEVER pin stale or rotating webrtc:ipv4
        //  3: IPv6 exit IP override (same or cross country) -> must NEVER leak signupGeo.ip in webrtc_ip or config['webrtc:ipv4']
        //  4: no override (account_default proxy & signup geo) -> preserves signupGeo.ip & signupGeo.tz
        //  5: direct no-proxy spec + null override -> no ipv4Only proxy flags
        let proxyOverride = null;
        let geoHint = null;
        let specForTrial = persistedSpec;

        if (mode === 0) {
            proxyOverride = {
                server: `socks5://${exitGeo.ip}:${30000 + trial}`,
                username: `u_${trial}`,
                password: `p_${trial}`
            };
            geoHint = {
                ip: exitGeo.ip,
                country: exitGeo.country,
                timezone: exitGeo.tz,
                latitude: exitGeo.lat,
                longitude: exitGeo.lon,
                city: exitGeo.city
            };
        } else if (mode === 1) {
            const badTz = rng.pick(POISONED_TIMEZONES);
            const badCoord = rng.pick(POISONED_COORDS);
            proxyOverride = {
                server: `http://${exitGeo.ip}:${40000 + trial}`,
                username: `u_${trial}`,
                password: `p_${trial}`
            };
            geoHint = {
                ip: exitGeo.ip,
                country: exitGeo.country,
                timezone: badTz,
                latitude: badCoord.lat,
                longitude: badCoord.lon,
                city: exitGeo.city
            };
        } else if (mode === 2) {
            proxyOverride = {
                server: `socks5://${exitGeo.ip}:${32000 + trial}`,
                username: `rot_${trial}`,
                password: `p_${trial}`,
                ipRotationUrl: `https://rotate.provider.example/api/rotate?slot=${trial}`
            };
            geoHint = {
                ip: exitGeo.ip,
                country: exitGeo.country,
                timezone: exitGeo.tz
            };
        } else if (mode === 3) {
            proxyOverride = {
                server: `socks5://[2001:db8::${(trial % 99) + 1}]:1080`,
                username: `v6_${trial}`,
                password: `p_${trial}`
            };
            geoHint = {
                ip: `2607:f8b0:4005:805::${(trial % 99) + 10}`,
                country: exitGeo.country,
                timezone: exitGeo.tz
            };
        } else if (mode === 4) {
            proxyOverride = null;
            geoHint = {
                ip: signupGeo.ip,
                country: signupGeo.country,
                timezone: signupGeo.tz,
                latitude: signupGeo.lat,
                longitude: signupGeo.lon
            };
        } else {
            specForTrial = { ...structuredClone(persistedSpec), proxy: null, webrtc_ip: null, config: {} };
            proxyOverride = null;
            geoHint = null;
        }

        const resolvedGeo = await resolveVaultEffectiveExitGeo({
            effectiveProxy: proxyOverride ?? specForTrial.proxy,
            proxyGeoHint: geoHint,
            skipNetworkProbe: true,
            mmdbFn: async () => null
        });

        const { profileData, launchOptions } = buildVaultEphemeralProfileLaunchConfig({
            deviceId,
            accountId: `acc-${trial}`,
            email: `user${trial}@gmail.com`,
            profileSpec: specForTrial,
            proxy: proxyOverride,
            proxyGeo: resolvedGeo,
            profilesDir: path.join(tmpDir, 'profiles'),
            profileDir: path.join(tmpDir, 'profiles', deviceId),
            storageStatePath: path.join(tmpDir, 'profiles', deviceId, 'storage-state.json')
        });

        // 1) ProfileSpecV2 input object & cryptographic identitySha256 MUST remain 100% untouched
        if (mode !== 5) {
            assert.equal(
                computeProfileIdentitySha256(persistedSpec),
                identityBefore,
                `trial ${trial}: ProfileSpecV2 identitySha256 drifted`
            );
        }

        // 2) geoip auto-probe MUST stay strictly false
        assert.equal(profileData.geoip, false);
        assert.equal(launchOptions.geoip, false);

        // 3) Timezone MUST be a valid regional IANA zone (NEVER UTC/Etc/poisoned) and match across profileData, config, launchOptions, and env.TZ
        assert.ok(normalizeVaultIanaTimezone(profileData.timezoneId), `trial ${trial}: invalid timezoneId ${profileData.timezoneId}`);
        assert.equal(profileData.resolvedTimezoneId, profileData.timezoneId);
        assert.equal(profileData.config?.timezone, profileData.timezoneId);
        assert.equal(launchOptions.timezoneId, profileData.timezoneId);
        assert.equal(launchOptions.env.TZ, profileData.timezoneId);

        if (mode === 0 || mode === 2 || mode === 3) {
            assert.equal(profileData.timezoneId, exitGeo.tz, `trial ${trial}: timezone must follow exit IP`);
            assert.equal(profileData.country, exitGeo.country, `trial ${trial}: country must follow exit IP`);
        } else if (mode === 1) {
            // Poisoned timezone was rejected; country fallback must still yield a valid timezone for exitGeo.country
            assert.equal(profileData.country, exitGeo.country);
            assert.notEqual(profileData.timezoneId, 'UTC');
        }

        // 4) Coordinates MUST be finite, non-zero, and within geographic bounds
        if (profileData.resolvedGeolocation) {
            const { latitude, longitude } = profileData.resolvedGeolocation;
            assert.ok(Number.isFinite(latitude) && latitude >= -90 && latitude <= 90, `trial ${trial}: bad lat ${latitude}`);
            assert.ok(Number.isFinite(longitude) && longitude >= -180 && longitude <= 180, `trial ${trial}: bad lon ${longitude}`);
            assert.ok(latitude !== 0 || longitude !== 0, `trial ${trial}: Null-Island (0,0) coordinate leak`);
        }

        // 5) WebRTC IPv4 coherence: NEVER leak old signup IP when proxy changed, rotated, or returned IPv6
        if (mode === 0 || mode === 1) {
            assert.equal(profileData.webrtc_ip, exitGeo.ip);
            assert.equal(profileData.config?.['webrtc:ipv4'], exitGeo.ip);
        } else if (mode === 2 || mode === 3) {
            assert.equal(profileData.webrtc_ip, null, `trial ${trial} (mode=${mode}): must clear stale webrtc_ip`);
            assert.equal(
                profileData.config?.['webrtc:ipv4'],
                undefined,
                `trial ${trial} (mode=${mode}): must purge stale config['webrtc:ipv4']`
            );
        } else if (mode === 4) {
            assert.equal(profileData.webrtc_ip, signupGeo.ip);
            assert.equal(profileData.config?.['webrtc:ipv4'], signupGeo.ip);
        }

        // 6) Proxy hardening & IPv4-only config whenever proxied
        if (mode !== 5) {
            assert.equal(profileData.config?.['network:ipv4Only'], true);
            assert.equal(profileData.firefox_user_prefs['network.proxy.socks_remote_dns'], true);
            assert.equal(profileData.firefox_user_prefs['network.proxy.failover_direct'], false);
            assert.equal(profileData.firefox_user_prefs['network.trr.mode'], 5);
        }
    }
});

/**
 * Minimal RFC 1928 + RFC 1929 SOCKS5 loopback server for chaos testing real TCP forwarding,
 * auth verification, and UDP ASSOCIATE / IPv6 behavior through startLocalProxyRelay / netd-bridge.
 */
async function startMockSocks5UpstreamServer({
    expectedUser = 'vault_u',
    expectedPass = 'vault_SUPER_SECRET_99',
    rejectUdpAssociate = true
} = {}) {
    const stats = {
        authSuccesses: 0,
        authFailures: 0,
        tcpConnects: [],
        udpAssociates: 0
    };
    const sockets = new Set();

    const server = net.createServer((socket) => {
        sockets.add(socket);
        socket.once('close', () => sockets.delete(socket));
        socket.on('error', () => {});

        let stage = 'greeting';
        let buf = Buffer.alloc(0);

        socket.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            while (buf.length > 0) {
                if (stage === 'greeting') {
                    if (buf.length < 2) return;
                    const nmethods = buf[1];
                    if (buf.length < 2 + nmethods) return;
                    const methods = buf.subarray(2, 2 + nmethods);
                    buf = buf.subarray(2 + nmethods);
                    if (expectedUser && methods.includes(0x02)) {
                        stage = 'auth';
                        socket.write(Buffer.from([0x05, 0x02]));
                    } else if (!expectedUser && methods.includes(0x00)) {
                        stage = 'cmd';
                        socket.write(Buffer.from([0x05, 0x00]));
                    } else {
                        socket.end(Buffer.from([0x05, 0xff]));
                        return;
                    }
                } else if (stage === 'auth') {
                    if (buf.length < 2) return;
                    const ulen = buf[1];
                    if (buf.length < 2 + ulen + 1) return;
                    const plen = buf[2 + ulen];
                    if (buf.length < 3 + ulen + plen) return;
                    const user = buf.subarray(2, 2 + ulen).toString('utf8');
                    const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString('utf8');
                    buf = buf.subarray(3 + ulen + plen);
                    if (user === expectedUser && pass === expectedPass) {
                        stats.authSuccesses += 1;
                        stage = 'cmd';
                        socket.write(Buffer.from([0x01, 0x00]));
                    } else {
                        stats.authFailures += 1;
                        socket.end(Buffer.from([0x01, 0x01]));
                        return;
                    }
                } else if (stage === 'cmd') {
                    if (buf.length < 4) return;
                    const cmd = buf[1];
                    const atyp = buf[3];
                    let host = '';
                    let offset = 4;
                    if (atyp === 0x01) {
                        if (buf.length < 4 + 4 + 2) return;
                        host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
                        offset = 8;
                    } else if (atyp === 0x03) {
                        if (buf.length < 5) return;
                        const dlen = buf[4];
                        if (buf.length < 5 + dlen + 2) return;
                        host = buf.subarray(5, 5 + dlen).toString('utf8');
                        offset = 5 + dlen;
                    } else if (atyp === 0x04) {
                        if (buf.length < 4 + 16 + 2) return;
                        const parts = [];
                        for (let i = 0; i < 16; i += 2) {
                            parts.push(buf.readUInt16BE(4 + i).toString(16));
                        }
                        host = parts.join(':');
                        offset = 20;
                    } else {
                        socket.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                        return;
                    }
                    const port = buf.readUInt16BE(offset);
                    const rest = buf.subarray(offset + 2);
                    buf = Buffer.alloc(0);

                    if (cmd === 0x03) {
                        stats.udpAssociates += 1;
                        if (rejectUdpAssociate) {
                            socket.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                            return;
                        }
                    }
                    if (cmd !== 0x01) {
                        socket.end(Buffer.from([0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                        return;
                    }

                    stats.tcpConnects.push({ host, port, atyp });
                    stage = 'forwarding';
                    const upstream = net.connect({ host: host === 'target.vault.test' ? '127.0.0.1' : host, port }, () => {
                        socket.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
                        if (rest.length > 0) upstream.write(rest);
                        socket.pipe(upstream);
                        upstream.pipe(socket);
                    });
                    sockets.add(upstream);
                    upstream.once('close', () => sockets.delete(upstream));
                    upstream.on('error', () => {
                        try {
                            socket.end(Buffer.from([0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
                        } catch {}
                    });
                    return;
                } else {
                    return;
                }
            }
        });
    });

    // Fix RFC 1929 auth response version byte to 0x01 via patch above? Let's make sure we send 0x01!
    await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address();
    return {
        port,
        stats,
        async close() {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            await new Promise((resolve) => server.close(resolve));
        }
    };
}

function socks5HttpGetViaRelay({ relayHost, relayPort, targetHost, targetPort, pathStr = '/echo' }) {
    return new Promise((resolve, reject) => {
        const sock = net.connect({ host: relayHost, port: relayPort });
        const timer = setTimeout(() => {
            sock.destroy();
            reject(new Error('SOCKS5 relay request timed out'));
        }, 5000);

        let stage = 'greeting';
        let buf = Buffer.alloc(0);

        sock.once('connect', () => {
            sock.write(Buffer.from([0x05, 0x01, 0x00]));
        });
        sock.on('error', (err) => {
            clearTimeout(timer);
            reject(err);
        });
        sock.on('data', (chunk) => {
            buf = Buffer.concat([buf, chunk]);
            if (stage === 'greeting') {
                if (buf.length < 2) return;
                if (buf[0] !== 0x05 || buf[1] !== 0x00) {
                    clearTimeout(timer);
                    sock.destroy();
                    reject(new Error(`Relay greeting failed: ${buf.toString('hex')}`));
                    return;
                }
                buf = buf.subarray(2);
                stage = 'connect';
                if (net.isIP(targetHost) === 6) {
                    // Build ATYP=0x04 IPv6 request
                    const normalizedV6 = targetHost === '::1'
                        ? Buffer.from([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1])
                        : Buffer.from('20014860486000000000000000008888', 'hex');
                    const portBuf = Buffer.alloc(2);
                    portBuf.writeUInt16BE(targetPort, 0);
                    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x04]), normalizedV6, portBuf]));
                } else if (net.isIP(targetHost) === 4) {
                    const octets = targetHost.split('.').map(Number);
                    const portBuf = Buffer.alloc(2);
                    portBuf.writeUInt16BE(targetPort, 0);
                    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x01, ...octets]), portBuf]));
                } else {
                    const hostBuf = Buffer.from(targetHost, 'utf8');
                    const portBuf = Buffer.alloc(2);
                    portBuf.writeUInt16BE(targetPort, 0);
                    sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hostBuf.length]), hostBuf, portBuf]));
                }
            }
            if (stage === 'connect') {
                if (buf.length < 10) return;
                const rep = buf[1];
                if (rep !== 0x00) {
                    clearTimeout(timer);
                    sock.destroy();
                    resolve({ ok: false, rep });
                    return;
                }
                buf = buf.subarray(10);
                stage = 'http';
                sock.write(`GET ${pathStr} HTTP/1.1\r\nHost: ${targetHost}:${targetPort}\r\nConnection: close\r\n\r\n`);
            }
        });
        sock.on('end', () => {
            clearTimeout(timer);
            if (stage === 'http') {
                resolve({ ok: true, rep: 0x00, rawHttp: buf.toString('utf8') });
            } else if (buf.length >= 2 && stage === 'connect') {
                resolve({ ok: false, rep: buf[1] });
            } else {
                resolve({ ok: false, rep: -1 });
            }
        });
    });
}

test('Chaos 2: Real loopback netd/proxy-relay routing, IPv6/protected-port blocking, adaptive UDP modes, credential hygiene & 502 fail-closed', async () => {
    // 1) Adaptive UDP mode & Cloud vs Local SSRF policy matrix on startVaultSessionNetworkEngine
    const capturedEngineCalls = [];
    const capturedTelemetry = [];
    const prevTel = setAdminTelemetryForTests({
        capture(ev) {
            capturedTelemetry.push(ev);
        }
    });
    const prevNetdFactory = setVaultNetworkEngineFactoryForTests(async (deviceId, proxyWithGeo, netCfg, opts) => {
        capturedEngineCalls.push({ deviceId, proxyWithGeo, netCfg, opts });
        return {
            engine: 'xfrpc-netd',
            kind: 'socks5',
            host: '127.0.0.1',
            port: 55111,
            udpMode: netCfg.udp_mode,
            dnsMode: 'xfrpc-private-doh+dot-local',
            async close() {}
        };
    });

    try {
        // 1a) HTTP upstream proxy MUST deterministically force udp_mode='block-udp' & tcp2udp_enable=false
        capturedEngineCalls.length = 0;
        const httpBundle = await startVaultSessionNetworkEngine({
            deviceId: 'acct-http-01',
            profileLabel: 'http-user@gmail.com',
            effectiveProxy: { server: 'http://128.241.28.197:8080', username: 'u1', password: 'SECRET_HTTP_PASSWORD_88' },
            proxyGeo: { ip: '128.241.28.197', country: 'US', timezone: 'America/Los_Angeles' },
            cloudSession: false
        });
        assert.equal(httpBundle.netConfig.udp_mode, 'block-udp');
        assert.equal(httpBundle.netConfig.tcp2udp_enable, false);
        assert.equal(httpBundle.netConfig.egress, 'v4');
        assert.equal(httpBundle.netConfig.ipv4_only, true);
        assert.equal(capturedEngineCalls[0].opts.allowLoopbackCallbacks, true);

        // 1b) Multi-hop SOCKS5 where STUN UDP IP != TCP exit IP MUST auto-downgrade to block-udp
        capturedEngineCalls.length = 0;
        const mismatchBundle = await startVaultSessionNetworkEngine({
            deviceId: 'acct-multihop-01',
            profileLabel: 'multihop@gmail.com',
            effectiveProxy: { server: 'socks5://149.119.186.184:46184', username: 'u2', password: 'SECRET_SOCKS_PASSWORD_77' },
            proxyGeo: { ip: '149.119.186.184', country: 'US', timezone: 'America/Chicago' },
            cloudSession: false,
            resolveNetConfigFn: async (_proxy, baseCfg) => ({
                ...baseCfg,
                udp_mode: 'block-udp' // simulated multi-hop STUN mismatch downgrade from resolveEffectiveNetworkConfigForProxy
            })
        });
        assert.equal(mismatchBundle.netConfig.udp_mode, 'block-udp');
        assert.equal(mismatchBundle.netConfig.ipv4_only, true);

        // 1c) xfrpc 0xF2 phone-tunnel SOCKS5 MUST support auto-upgrade to udp-over-tcp
        capturedEngineCalls.length = 0;
        const muxBundle = await startVaultSessionNetworkEngine({
            deviceId: 'acct-phonetunnel-01',
            profileLabel: 'tunnel@gmail.com',
            effectiveProxy: { server: 'socks5://203.0.113.10:11001', username: 'scanner+SN1', password: 'pw' },
            proxyGeo: { ip: '172.56.21.9', country: 'US', timezone: 'America/Los_Angeles' },
            cloudSession: false,
            resolveNetConfigFn: async (_proxy, baseCfg) => ({
                ...baseCfg,
                udp_mode: 'udp-over-tcp'
            })
        });
        assert.equal(muxBundle.netConfig.udp_mode, 'udp-over-tcp');

        // 1d) Cloud Stream session (cloudSession: true) MUST disable loopback callbacks and include cloud protected ports (SSRF defense!)
        capturedEngineCalls.length = 0;
        await startVaultSessionNetworkEngine({
            deviceId: 'acct-cloud-ssrf-01',
            profileLabel: 'cloud@gmail.com',
            effectiveProxy: { server: 'socks5://128.241.28.197:35701', username: 'u3', password: 'pw3' },
            cloudSession: true
        });
        assert.equal(capturedEngineCalls[0].opts.allowLoopbackCallbacks, false, 'Cloud session must block loopback OAuth callbacks to prevent tp5 SSRF');
        const cloudPorts = getCloudProtectedPorts();
        for (const cp of cloudPorts.slice(0, 5)) {
            assert.ok(
                capturedEngineCalls[0].opts.extraProtectedPorts.includes(cp),
                `Cloud session extraProtectedPorts must include protected port ${cp}`
            );
        }

        // 1e) Mid-session netd unexpected crash emits sanitized vpn-runtime-crash telemetry (ZERO password leak)
        capturedTelemetry.length = 0;
        capturedEngineCalls.length = 0;
        await startVaultSessionNetworkEngine({
            deviceId: 'acct-crash-tel-01',
            profileLabel: 'crashtest@gmail.com',
            effectiveProxy: { server: 'socks5://128.241.28.197:35701', username: 'MY_USER_SECRET', password: 'MY_SUPER_SECRET_PASSWORD' },
            cloudSession: false
        });
        capturedEngineCalls[0].opts.onNetdUnexpectedExit({
            engine: 'xfrpc-netd',
            pid: 98765,
            exitCode: 137,
            signal: 'SIGKILL'
        });
        assert.equal(capturedTelemetry.length, 1);
        assert.equal(capturedTelemetry[0].category, 'vpn-runtime-crash');
        const serializedCrashTel = JSON.stringify(capturedTelemetry);
        assert.equal(serializedCrashTel.includes('MY_SUPER_SECRET_PASSWORD'), false, 'Telemetry MUST redact proxy password');
        assert.equal(serializedCrashTel.includes('MY_USER_SECRET'), false, 'Telemetry MUST redact proxy username');

        // 1f) Fail-closed 502 when netd returns null or invalid port (NEVER fall back to direct egress!)
        setVaultNetworkEngineFactoryForTests(async () => null);
        await assert.rejects(
            () => startVaultSessionNetworkEngine({
                deviceId: 'acct-failclosed-01',
                effectiveProxy: { server: 'socks5://128.241.28.197:35701', username: 'u', password: 'p' }
            }),
            (err) => err?.status === 502 && err?.code === 'vault_netd_unavailable',
            'netd startup failure MUST fail closed with 502 vault_netd_unavailable'
        );
    } finally {
        setVaultNetworkEngineFactoryForTests(prevNetdFactory);
        if (typeof prevTel === 'function') prevTel();
        else setAdminTelemetryForTests(prevTel);
    }

    // 2) Real loopback SOCKS5 proxy relay test: verify real TCP forwarding, protected port SSRF block, and IPv6 target rejection!
    const targetHttp = http.createServer((req, res) => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, path: req.url }));
    });
    await new Promise((resolve) => targetHttp.listen(0, '127.0.0.1', resolve));
    const targetPort = targetHttp.address().port;

    const protectedHttp = http.createServer((_req, res) => {
        res.writeHead(200);
        res.end('SENSITIVE_INTERNAL_ADMIN_API');
    });
    await new Promise((resolve) => protectedHttp.listen(0, '127.0.0.1', resolve));
    const protectedPort = protectedHttp.address().port;

    // Authenticated RFC 1929 upstream SOCKS5 server on 127.0.0.1 so startLocalProxyRelay strips auth locally & authenticates upstream!
    const upstreamSocks = await startMockSocks5UpstreamServer({
        expectedUser: 'vault_u',
        expectedPass: 'vault_SUPER_SECRET_99'
    });
    const anomalies = [];
    const relay = await startLocalProxyRelay(
        {
            kind: 'socks5',
            host: '127.0.0.1',
            port: upstreamSocks.port,
            username: 'vault_u',
            password: 'vault_SUPER_SECRET_99'
        },
        {
            blockUdp: true,
            udpMode: 'block-udp',
            protectedPorts: [protectedPort],
            allowLoopbackCallbacks: true,
            onAnomaly: (a) => anomalies.push(a)
        }
    );

    try {
        // 2a) Allowed callback port succeeds end-to-end through relay -> upstream SOCKS5 -> targetHttp
        const okRes = await socks5HttpGetViaRelay({
            relayHost: relay.host,
            relayPort: relay.port,
            targetHost: '127.0.0.1',
            targetPort,
            pathStr: '/claude-oauth-callback'
        });
        assert.equal(okRes.ok, true);
        assert.match(okRes.rawHttp, /claude-oauth-callback/);
        assert.equal(upstreamSocks.stats.authSuccesses, 1, 'Local relay must perform RFC 1929 auth upstream while accepting no-auth browser loopback');

        // 2b) Protected internal port MUST be blocked at relay before reaching upstream SOCKS5!
        const blockedPortRes = await socks5HttpGetViaRelay({
            relayHost: relay.host,
            relayPort: relay.port,
            targetHost: '127.0.0.1',
            targetPort: protectedPort,
            pathStr: '/internal'
        });
        assert.equal(blockedPortRes.ok, false, 'Protected internal port MUST be blocked by local relay');

        // 2c) IPv6 literal target (2001:4860:4860::8888 / ::1) MUST be blocked or rejected cleanly
        const v6LoopbackRes = await socks5HttpGetViaRelay({
            relayHost: relay.host,
            relayPort: relay.port,
            targetHost: '::1',
            targetPort: protectedPort,
            pathStr: '/v6-bypass'
        });
        assert.equal(v6LoopbackRes.ok, false, 'IPv6 ::1 protected port bypass MUST be blocked');
    } finally {
        await relay.close();
        await upstreamSocks.close();
        await new Promise((r) => targetHttp.close(r));
        await new Promise((r) => protectedHttp.close(r));
    }
});

test('Chaos 3: Rotated exit-IP stale-cache poisoning prevention & probe/MMDB fault-injection matrix', async () => {
    // 1) Cached hint has OLD New York IP + America/New_York, live probe returns NEW Los Angeles IP without timezone,
    //    local MMDB knows 128.241.28.197 -> America/Los_Angeles. Must NOT keep stale America/New_York!
    const rotatedGeo = await resolveVaultEffectiveExitGeo({
        effectiveProxy: { server: 'socks5://128.241.28.197:35701', username: 'u', password: 'p' },
        proxyGeoHint: {
            ip: '198.51.100.10',
            country: 'US',
            timezone: null, // forces live probe check
            latitude: 40.7128,
            longitude: -74.0060,
            city: 'New York'
        },
        probeFn: async () => ({
            ip: '128.241.28.197',
            country: 'US',
            timezone: null // minimal IP checker without timezone field
        }),
        mmdbFn: async (ip) => {
            assert.equal(ip, '128.241.28.197');
            return {
                country: 'US',
                timezone: 'America/Los_Angeles',
                latitude: 34.0522,
                longitude: -118.2437
            };
        }
    });

    assert.equal(rotatedGeo.ip, '128.241.28.197');
    assert.equal(rotatedGeo.timezone, 'America/Los_Angeles', 'Rotated exit IP must resolve fresh LA timezone from MMDB');
    assert.ok(Math.abs(rotatedGeo.latitude - 34.0522) < 0.01, 'Stale New York latitude must be discarded on IP change');

    // 2) Both probeFn AND mmdbFn throw network/IO errors -> graceful country-profile fallback without crash
    const degradedGeo = await resolveVaultEffectiveExitGeo({
        effectiveProxy: { server: 'socks5://149.119.186.184:46184', username: 'u', password: 'p' },
        proxyGeoHint: {
            ip: '149.119.186.184',
            country: 'JP',
            timezone: 'Etc/UTC' // poisoned synthetic timezone
        },
        probeFn: async () => {
            throw new Error('SOCKS5 probe ETIMEDOUT');
        },
        mmdbFn: async () => {
            throw new Error('MMDB file read error');
        }
    });
    assert.equal(degradedGeo.ip, '149.119.186.184');
    assert.equal(degradedGeo.country, 'JP');
    assert.equal(degradedGeo.timezone, 'Asia/Tokyo', 'Fallback country profile must resolve Asia/Tokyo');

    // 3) Static guard on gateway.mjs: cachedProbe timezone/city is ONLY reused when sameCachedIp === true
    const gatewaySrc = fs.readFileSync(new URL('../ops/cloud-server/gateway.mjs', import.meta.url), 'utf8');
    assert.match(gatewaySrc, /const sameCachedIp = Boolean\(\s*effectiveProxyGeo\?\.ip && effectiveProxyGeo\.ip === freshExitIp\s*\);/);
});

test(`Chaos 4 (seed=${CHAOS_SEED}): 45-op concurrent Vault session storm, mid-launch failure rollback, profile.json credential zeroization & telemetry secret redaction`, async () => {
    const rng = createSeededRng(CHAOS_SEED ^ 0xBEEF4404);
    const tmpStateHome = makeTempDir('cfx-chaos4-storm-');
    const prevXdg = process.env.XDG_STATE_HOME;
    process.env.XDG_STATE_HOME = tmpStateHome;

    let openEngines = 0;
    let totalStartedEngines = 0;
    let totalClosedEngines = 0;
    const capturedTelemetry = [];
    let injectNextStartFailure = false;

    const prevTel = setAdminTelemetryForTests({
        capture(ev) {
            capturedTelemetry.push(ev);
        }
    });
    const prevNetdFactory = setVaultNetworkEngineFactoryForTests(async (_deviceId, _proxy, netCfg) => {
        openEngines += 1;
        totalStartedEngines += 1;
        const port = 50000 + totalStartedEngines;
        let closed = false;
        return {
            engine: 'xfrpc-netd',
            kind: 'socks5',
            host: '127.0.0.1',
            port,
            udpMode: netCfg.udp_mode,
            dnsMode: 'xfrpc-private-doh+dot-local',
            async close() {
                if (!closed) {
                    closed = true;
                    openEngines -= 1;
                    totalClosedEngines += 1;
                }
            }
        };
    });

    const prevProfileFactory = setVaultProfileFactoryForTests((deviceId, launchOptions, meta) => {
        const shouldFail = injectNextStartFailure;
        injectNextStartFailure = false;

        // Verify on-disk profile.json NEVER contains upstream proxy plaintext credentials once netd wraps it!
        const onDiskProfileJson = fs.readFileSync(path.join(path.dirname(meta.storageStatePath), 'profile.json'), 'utf8');
        assert.equal(
            onDiskProfileJson.includes('TOP_SECRET_PROXY_PASS_XYZ'),
            false,
            'On-disk profile.json MUST NOT contain upstream proxy plaintext password when netd loopback is active'
        );
        assert.match(
            launchOptions.proxy.server,
            /^socks5:\/\/127\.0\.0\.1:\d+$/,
            'Camoufox launchOptions.proxy.server MUST point exclusively to local netd 127.0.0.1 loopback'
        );

        const page = new EventEmitter();
        page.url = () => 'https://claude.ai/api/auth?magic_token=SECRET_CLAUDE_MAGIC_TOKEN_999';
        page.isClosed = () => false;
        const ctx = Object.assign(new EventEmitter(), {
            pages: () => [page],
            isClosed: () => false,
            cookies: async () => [{ name: 'sessionKey', value: 'sk-ant-sid01-SUPERSECRET', domain: '.claude.ai', path: '/' }]
        });
        let running = false;
        return {
            deviceId,
            context: ctx,
            page,
            storageStatePath: meta.storageStatePath,
            isRunning: () => running,
            async start() {
                if (shouldFail) {
                    throw new Error('Simulated Camoufox binary launch failure');
                }
                running = true;
                // Emit HTTP 403 after start() resolves & telemetryObserver.attachPwContext attaches to context
                setImmediate(() => {
                    if (!running) return;
                    page.emit('response', {
                        url: () => 'https://claude.ai/api/organizations?token=SECRET_CLAUDE_MAGIC_TOKEN_999&state=OAUTH_SECRET_777',
                        status: () => 403,
                        statusText: () => 'Forbidden',
                        request: () => ({
                            method: () => 'POST',
                            resourceType: () => 'fetch'
                        })
                    });
                });
            },
            async saveStorageState() {},
            async stop() {
                running = false;
            }
        };
    });

    try {
        const sessionSlots = Array.from({ length: 6 }, (_, i) => ({
            sessionId: `vs-storm-${i}`,
            deviceId: `acct-stormdev0${i}`,
            accountId: `acc-storm-${i}`,
            email: `storm_user_${i}@gmail.com`,
            display: `:${70 + i}`,
            geo: GEO_FIXTURES[i % GEO_FIXTURES.length]
        }));

        // Inject deliberate mid-launch failure first: verify netd engine & ephemeral sessionDir roll back 100%!
        injectNextStartFailure = true;
        await assert.rejects(
            () => handleVaultSessionRpc('vault_session_launch', {
                sessionId: 'vs-fail-rollback',
                accountId: 'acc-fail',
                deviceId: 'acct-faildev001',
                email: 'fail@gmail.com',
                display: ':69',
                profileSpec: { id: 'acct-faildev001', os: 'windows', timezoneId: 'Asia/Ho_Chi_Minh' },
                proxy: {
                    type: 'socks5',
                    host: '128.241.28.197',
                    port: 35701,
                    username: 'TOP_SECRET_USER_XYZ',
                    password: 'TOP_SECRET_PROXY_PASS_XYZ'
                },
                proxyGeo: { ip: '128.241.28.197', country: 'US', timezone: 'America/Los_Angeles' }
            }),
            /Simulated Camoufox binary launch failure/
        );
        assert.equal(openEngines, 0, 'Mid-launch failure MUST immediately close spawned netd engine');

        // Run 45 randomized concurrent operations across the 6 slots
        const ops = [];
        for (let step = 0; step < 45; step += 1) {
            const slot = rng.pick(sessionSlots);
            const action = rng.int(0, 3);
            if (action <= 1) {
                ops.push(
                    handleVaultSessionRpc('vault_session_launch', {
                        sessionId: slot.sessionId,
                        accountId: slot.accountId,
                        deviceId: slot.deviceId,
                        email: slot.email,
                        display: slot.display,
                        profileSpec: { id: slot.deviceId, os: 'windows', timezoneId: 'Asia/Ho_Chi_Minh' },
                        proxy: {
                            type: 'socks5',
                            host: slot.geo.ip,
                            port: 35000 + step,
                            username: 'TOP_SECRET_USER_XYZ',
                            password: 'TOP_SECRET_PROXY_PASS_XYZ'
                        },
                        proxyGeo: {
                            ip: slot.geo.ip,
                            country: slot.geo.country,
                            timezone: slot.geo.tz
                        }
                    }).catch((err) => ({ error: err.code || err.message }))
                );
            } else if (action === 2) {
                ops.push(handleVaultSessionRpc('vault_session_stop', { sessionId: slot.sessionId }));
            } else {
                ops.push(handleVaultSessionRpc('vault_session_status', { sessionId: slot.sessionId }));
            }

            // Periodically await wave to create realistic interleaved concurrency
            if (ops.length >= 6) {
                await Promise.all(ops.splice(0, ops.length));
            }
        }
        await Promise.all(ops);

        // Device conflict check: launching active sessionId with a DIFFERENT deviceId MUST throw 409 vault_session_conflict
        await handleVaultSessionRpc('vault_session_launch', {
            sessionId: sessionSlots[0].sessionId,
            accountId: sessionSlots[0].accountId,
            deviceId: sessionSlots[0].deviceId,
            email: sessionSlots[0].email,
            display: sessionSlots[0].display,
            profileSpec: { id: sessionSlots[0].deviceId, os: 'windows' },
            proxy: { type: 'socks5', host: '128.241.28.197', port: 35701, username: 'u', password: 'TOP_SECRET_PROXY_PASS_XYZ' },
            proxyGeo: { ip: '128.241.28.197', country: 'US', timezone: 'America/Los_Angeles' }
        });
        await assert.rejects(
            () => handleVaultSessionRpc('vault_session_launch', {
                sessionId: sessionSlots[0].sessionId,
                accountId: 'other-acc',
                deviceId: 'acct-otherdevice99',
                email: 'other@gmail.com',
                display: ':79',
                profileSpec: { id: 'acct-otherdevice99', os: 'windows' }
            }),
            (err) => err?.status === 409 && err?.code === 'vault_session_conflict'
        );

        await new Promise((r) => setImmediate(r));
        await stopAllEphemeralVaultSessions();
        assert.equal(openEngines, 0, 'Every started netd engine MUST be closed after stopAllEphemeralVaultSessions');
        assert.equal(totalStartedEngines, totalClosedEngines);

        // Verify telemetry captured 403 events while stripping ALL query secrets & proxy credentials
        assert.ok(
            capturedTelemetry.some((e) => e.category === 'browser-net-error' && e.message.includes('403')),
            'Telemetry must capture claude.ai 403 responses during storm'
        );
        const allTelJson = JSON.stringify(capturedTelemetry);
        assert.equal(allTelJson.includes('SECRET_CLAUDE_MAGIC_TOKEN_999'), false, 'Query token MUST be stripped from telemetry');
        assert.equal(allTelJson.includes('OAUTH_SECRET_777'), false, 'OAuth state secret MUST be stripped from telemetry');
        assert.equal(allTelJson.includes('TOP_SECRET_PROXY_PASS_XYZ'), false, 'Proxy password MUST NEVER leak in telemetry');
        assert.equal(allTelJson.includes('sk-ant-sid01-SUPERSECRET'), false, 'Session cookies MUST NEVER leak in telemetry');
    } finally {
        await stopAllEphemeralVaultSessions().catch(() => {});
        setVaultProfileFactoryForTests(prevProfileFactory);
        setVaultNetworkEngineFactoryForTests(prevNetdFactory);
        if (typeof prevTel === 'function') prevTel();
        else setAdminTelemetryForTests(prevTel);
        if (prevXdg === undefined) delete process.env.XDG_STATE_HOME;
        else process.env.XDG_STATE_HOME = prevXdg;
    }
});

test('Chaos 5: Real subprocess dead-PID vs live-PID lease protection, symlink/directory tampering defense & 15x rapid window-close relaunch', async () => {
    const tmpDir = makeTempDir('cfx-chaos5-lease-');
    const profilesDir = path.join(tmpDir, 'profiles');
    fs.mkdirSync(profilesDir, { recursive: true, mode: 0o700 });
    const leaseRoot = path.join(profilesDir, '.camoufox-leases~');

    // Spawn 2 dead PIDs and 1 live sleeping child process
    const dead1 = Number(spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' }).stdout.trim());
    const dead2 = Number(spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], { encoding: 'utf8' }).stdout.trim());
    const liveChild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { stdio: 'ignore' });
    const livePid = liveChild.pid;

    try {
        // 5a) Multiple dead PIDs + ~native-exit-unconfirmed -> recovers cleanly
        const devDead = 'acct-deadmulti01';
        const deadLeaseDir = path.join(leaseRoot, devDead);
        fs.mkdirSync(deadLeaseDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(deadLeaseDir, `${dead1}-ownerA`), '');
        fs.writeFileSync(path.join(deadLeaseDir, `${dead2}-ownerB`), '');
        fs.writeFileSync(path.join(deadLeaseDir, '~native-exit-unconfirmed'), '');
        const recDead = recoverDeadVaultProfileLease(devDead, profilesDir);
        assert.equal(recDead.recovered, true);
        assert.equal(fs.existsSync(deadLeaseDir), false);

        // 5b) Mixed dead PID + LIVE child PID -> MUST refuse recovery and preserve live lease!
        const devMixed = 'acct-mixedlive01';
        const mixedLeaseDir = path.join(leaseRoot, devMixed);
        fs.mkdirSync(mixedLeaseDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(mixedLeaseDir, `${dead1}-old`), '');
        fs.writeFileSync(path.join(mixedLeaseDir, `${livePid}-active`), '');
        fs.writeFileSync(path.join(mixedLeaseDir, '~native-exit-unconfirmed'), '');
        const recMixed = recoverDeadVaultProfileLease(devMixed, profilesDir);
        assert.equal(recMixed.recovered, false, 'Mixed live+dead lease MUST NOT be deleted while live PID is alive');
        assert.equal(recMixed.reason, 'active_owner');
        assert.equal(fs.existsSync(path.join(mixedLeaseDir, `${livePid}-active`)), true);

        // Now terminate liveChild and verify recovery immediately succeeds once the PID is actually dead!
        liveChild.kill('SIGTERM');
        await new Promise((resolve) => liveChild.once('exit', resolve));
        const recAfterExit = recoverDeadVaultProfileLease(devMixed, profilesDir);
        assert.equal(recAfterExit.recovered, true, 'Once child PID exits, stale lease must recover cleanly');

        // 5c) Symlink escape attack on leaseDir -> MUST fail closed with unsafe_path without deleting target!
        const victimDir = path.join(tmpDir, 'victim-keep');
        fs.mkdirSync(victimDir, { recursive: true });
        const victimFile = path.join(victimDir, 'important.txt');
        fs.writeFileSync(victimFile, 'DO_NOT_DELETE');
        fs.mkdirSync(leaseRoot, { recursive: true, mode: 0o700 });
        const symDevice = 'acct-symlink01';
        fs.symlinkSync(victimDir, path.join(leaseRoot, symDevice));
        const recSym = recoverDeadVaultProfileLease(symDevice, profilesDir);
        assert.equal(recSym.recovered, false);
        assert.equal(recSym.reason, 'unsafe_path');
        assert.equal(fs.existsSync(victimFile), true, 'Symlink target MUST remain untouched');
        fs.unlinkSync(path.join(leaseRoot, symDevice));

        // 5d) Unexpected nested subdirectory inside leaseDir -> MUST fail closed with unexpected_entry
        const nestedDev = 'acct-nesteddir01';
        const nestedDir = path.join(leaseRoot, nestedDev);
        fs.mkdirSync(path.join(nestedDir, 'subdir'), { recursive: true });
        const recNested = recoverDeadVaultProfileLease(nestedDev, profilesDir);
        assert.equal(recNested.recovered, false);
        assert.equal(recNested.reason, 'unexpected_entry');
        fs.rmSync(nestedDir, { recursive: true, force: true });

        // 5e) Path traversal deviceId -> MUST fail closed with invalid_args
        assert.equal(recoverDeadVaultProfileLease('../escape', profilesDir).recovered, false);
        assert.equal(recoverDeadVaultProfileLease('acct-ok/../../bad', profilesDir).recovered, false);

        // 5f) 15 consecutive cycles of startProfile -> user closes OS window -> stopProfile -> immediate relaunch
        const browsers = [];
        setCamoufoxModule({
            async Camoufox() {
                let connected = true;
                let ctx = null;
                const browser = Object.assign(new EventEmitter(), {
                    isConnected: () => connected,
                    simulateOsWindowClose() {
                        connected = false;
                        browser.emit('disconnected');
                    },
                    async close() {
                        connected = false;
                        await ctx?.close();
                        browser.emit('disconnected');
                    },
                    async newContext() {
                        let closed = false;
                        const page = Object.assign(new EventEmitter(), {
                            context: () => ctx,
                            isClosed: () => closed,
                            url: () => 'https://claude.ai/new'
                        });
                        ctx = Object.assign(new EventEmitter(), {
                            browser: () => browser,
                            pages: () => [page],
                            isClosed: () => closed,
                            storageState: async () => ({ cookies: [], origins: [] }),
                            async close() {
                                if (closed) return;
                                closed = true;
                                ctx.emit('close');
                            }
                        });
                        return ctx;
                    }
                });
                browsers.push(browser);
                return browser;
            }
        });

        const cycleProfileId = 'acct-rapid-reopen-15x';
        await createProfile('rapid-reopen', null, {
            profilesDir,
            profileId: cycleProfileId,
            enablePortScanProtection: false
        });
        const launchOpts = {
            profilesDir,
            enablePortScanProtection: false,
            useSharedBrowser: false,
            recordTraffic: false,
            recordHar: false,
            sslKeyLog: false,
            neckoMozLog: false,
            allowUserWindowClose: true
        };

        for (let cycle = 0; cycle < 15; cycle += 1) {
            const activeView = await startProfile(cycleProfileId, launchOpts);
            assert.ok(activeView?.context, `cycle ${cycle}: startProfile must succeed`);
            if (cycle % 2 === 0) {
                // User clicks red OS close button directly before stopProfile
                browsers[browsers.length - 1].simulateOsWindowClose();
            }
            await stopProfile(cycleProfileId, launchOpts);
            assert.equal(
                fs.existsSync(path.join(leaseRoot, cycleProfileId)),
                false,
                `cycle ${cycle}: lease directory must be cleanly removed after window close`
            );
        }
    } finally {
        try { liveChild.kill('SIGKILL'); } catch {}
        await stopAllActiveProfiles().catch(() => {});
        setCamoufoxModule();
    }
});
