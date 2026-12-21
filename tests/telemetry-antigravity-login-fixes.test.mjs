// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression tests for Antigravity OAuth login & profile-reuse telemetry fixes:
//  1. Ziniao security guard allows genuine RFC 8252 top-level OAuth loopback callbacks
//     from trusted HTTPS IdPs and supports dynamic allowLocalPort/revokeLocalPort on live sessions,
//     while strictly blocking untrusted initiators, subresources, iframes, sensitive ports, and managed-proxy mode.
//  2. Profile reuse in openAccountProfile / client.createProfile / CamoufoxProfile.start eliminates
//     false [ERROR] EEXIST and dead-PID stale-lease recovery telemetry spam.
//  3. http2socks percent-encoded proxy credentials (e.g. DataImpulse `;sessttl.30` -> `%3B`) and
//     ipv4Only destination A-record resolution prevent IPv4/IPv6 OAuth split-routing.

import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import {
    attachZiniaoSecurityGuardsToContext,
    isTrustedOAuthLoopbackCallback
} from '../fingerprint/src/camoufox/ziniao-security.js';
import client from '../fingerprint/src/camoufox/client.js';
import logger from '../fingerprint/src/utils/logger.js';
import { openAccountProfile } from '../farm/core/account-profile.mjs';
import {
    isPrivateHost,
    parseSocksUpstreamUrl,
    resolveDestinationForSocks
} from '../ops/scripts/http2socks.mjs';

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function getGuaranteedDeadPid() {
    const child = spawn(process.execPath, ['-e', 'process.exit(0)'], { stdio: 'ignore' });
    const pid = child.pid;
    await new Promise((resolve, reject) => {
        child.once('error', reject);
        child.once('exit', () => resolve());
    });
    return pid;
}

test('isTrustedOAuthLoopbackCallback allows genuine Google OAuth loopback redirects and rejects abuse vectors', () => {
    // Valid Antigravity OAuth redirects from accounts.google.com
    assert.equal(
        isTrustedOAuthLoopbackCallback(
            'http://localhost:57079/oauth-callback?state=9f8e7d6c5b4a&code=4%2F0AVGzR1B_example&scope=openid',
            {
                initiatorUrl: 'https://accounts.google.com/signin/oauth/consent?authuser=0',
                method: 'GET',
                resourceType: 'document',
                isMainFrame: true
            }
        ),
        true
    );
    assert.equal(
        isTrustedOAuthLoopbackCallback(
            'http://127.0.0.1:50330/oauth-callback?error=access_denied&state=abc123',
            {
                initiatorUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
                method: 'GET',
                resourceType: 'document',
                isMainFrame: true
            }
        ),
        true
    );

    // Reject untrusted initiator origins
    for (const badInitiator of [
        null,
        '',
        'about:blank',
        'http://accounts.google.com/o/oauth2/v2/auth',
        'https://evil.example/o/oauth2/v2/auth',
        'https://accounts.google.com.evil.example/consent'
    ]) {
        assert.equal(
            isTrustedOAuthLoopbackCallback(
                'http://localhost:57079/oauth-callback?state=s1&code=c1',
                {
                    initiatorUrl: badInitiator,
                    method: 'GET',
                    resourceType: 'document',
                    isMainFrame: true
                }
            ),
            false,
            `Must reject untrusted initiator: ${badInitiator}`
        );
    }

    // Reject subresource / XHR / fetch / WebSocket / iframe / POST probes even from trusted origin
    assert.equal(
        isTrustedOAuthLoopbackCallback('http://localhost:57079/oauth-callback?state=s1&code=c1', {
            initiatorUrl: 'https://accounts.google.com/consent',
            method: 'GET',
            resourceType: 'fetch',
            isMainFrame: true
        }),
        false
    );
    assert.equal(
        isTrustedOAuthLoopbackCallback('http://localhost:57079/oauth-callback?state=s1&code=c1', {
            initiatorUrl: 'https://accounts.google.com/consent',
            method: 'GET',
            resourceType: 'document',
            isMainFrame: false
        }),
        false
    );
    assert.equal(
        isTrustedOAuthLoopbackCallback('http://localhost:57079/oauth-callback?state=s1&code=c1', {
            initiatorUrl: 'https://accounts.google.com/consent',
            method: 'POST',
            resourceType: 'document',
            isMainFrame: true
        }),
        false
    );

    // Reject sensitive ports (CDP 9222, Clash 7890, SOCKS 1080, VNC 5900), privileged ports, non-callback paths, missing state/code, userinfo
    for (const badTarget of [
        'http://localhost:9222/oauth-callback?state=s1&code=c1',
        'http://localhost:7890/oauth-callback?state=s1&code=c1',
        'http://localhost:5900/oauth-callback?state=s1&code=c1',
        'http://localhost:80/oauth-callback?state=s1&code=c1',
        'http://localhost:57079/json/version?state=s1&code=c1',
        'http://localhost:57079/oauth-callback?code=c1',
        'http://localhost:57079/oauth-callback?state=s1',
        'http://user:pass@localhost:57079/oauth-callback?state=s1&code=c1',
        'http://192.168.1.1:57079/oauth-callback?state=s1&code=c1'
    ]) {
        assert.equal(
            isTrustedOAuthLoopbackCallback(badTarget, {
                initiatorUrl: 'https://accounts.google.com/consent',
                method: 'GET',
                resourceType: 'document',
                isMainFrame: true
            }),
            false,
            `Must reject unsafe target: ${badTarget}`
        );
    }
});

test('attachZiniaoSecurityGuardsToContext supports dynamic allowLocalPort/revokeLocalPort and zero-warn OAuth callback routing', async () => {
    let installedHandler = null;
    const blockedEvents = [];
    const mockContext = {
        async route(_pattern, handler) {
            installedHandler = handler;
        },
        async unroute() {
            installedHandler = null;
        }
    };

    const guard = await attachZiniaoSecurityGuardsToContext(mockContext, {
        profileId: 'acct-119fa35610e0',
        onBlockedAttempt: (ev) => blockedEvents.push(ev)
    });
    assert.ok(installedHandler, 'route handler should be attached');

    const dispatch = async ({ url, initiatorUrl = 'https://accounts.google.com/o/oauth2/v2/auth', method = 'GET', resourceType = 'document', parentFrame = null }) => {
        let action = null;
        await installedHandler(
            {
                continue: async () => { action = 'continue'; },
                abort: async (code) => { action = `abort:${code}`; }
            },
            {
                url: () => url,
                method: () => method,
                resourceType: () => resourceType,
                frame: () => ({
                    url: () => initiatorUrl,
                    parentFrame: () => parentFrame
                })
            }
        );
        return action;
    };

    // 1) Genuine Antigravity OAuth redirect passes automatically with zero blocked warnings
    assert.equal(
        await dispatch({
            url: 'http://localhost:57079/oauth-callback?state=st_123&code=code_456'
        }),
        'continue'
    );
    assert.equal(blockedEvents.length, 0);

    // 2) Non-OAuth localhost probe from Google or untrusted site is still blocked
    assert.equal(
        await dispatch({
            url: 'http://localhost:57079/api/probe',
            initiatorUrl: 'https://evil.example/'
        }),
        'abort:connectionrefused'
    );
    assert.equal(blockedEvents.length, 1);

    // 3) Dynamic allowLocalPort permits custom callback port during OAuth window, and revokeLocalPort restores blocking
    guard.allowLocalPort(58123);
    assert.deepEqual(guard.getAllowedLocalPorts(), [58123]);
    assert.equal(
        await dispatch({
            url: 'http://localhost:58123/custom-cb',
            initiatorUrl: 'https://evil.example/'
        }),
        'continue'
    );
    assert.equal(guard.revokeLocalPort(58123), true);
    assert.deepEqual(guard.getAllowedLocalPorts(), []);
    assert.equal(
        await dispatch({
            url: 'http://localhost:58123/custom-cb',
            initiatorUrl: 'https://evil.example/'
        }),
        'abort:connectionrefused'
    );
    assert.equal(blockedEvents.length, 2);

    await guard.detach();
});

test('createProfile EEXIST and openAccountProfile reuse + dead-PID stale-lease recovery emit zero logger.error noise', async () => {
    const tmp = makeTempDir('telemetry-reuse-noerr-');
    const origError = logger.error;
    const errorLogs = [];
    logger.error = (msg, meta) => {
        errorLogs.push({ msg: String(msg), meta });
    };
    try {
        const profilesDir = path.join(tmp, 'profiles');
        const profileId = 'acct-119fa35610e0';

        // Create initial profile
        const created = await client.createProfile('acct_test', null, {
            profileId,
            profilesDir,
            os: 'windows',
            geoip: false,
            humanize: false,
            window: [1360, 900]
        });
        assert.equal(created.id, profileId);
        assert.equal(errorLogs.length, 0);

        // Calling createProfile again with same profileId throws EEXIST but does NOT emit logger.error
        await assert.rejects(
            () => client.createProfile('acct_test', null, { profileId, profilesDir }),
            (err) => err?.code === 'EEXIST'
        );
        assert.equal(
            errorLogs.filter((e) => e.msg.includes('Error creating Camoufox profile')).length,
            0,
            'EEXIST must not emit logger.error telemetry spam'
        );

        // Simulate dead-PID stale lease + openAccountProfile reuse recovery
        const leaseDir = path.join(profilesDir, '.camoufox-leases~', profileId);
        const deadPid = await getGuaranteedDeadPid();
        fs.mkdirSync(leaseDir, { recursive: true });
        fs.writeFileSync(path.join(leaseDir, `${deadPid}-stale.lock`), 'dead', 'utf8');

        let startAttempt = 0;
        class MockCamoufoxProfile {
            constructor(id, opts) {
                this.profileId = id;
                this.options = opts;
            }
            async start() {
                startAttempt += 1;
                if (startAttempt === 1) {
                    const err = new Error(`Profile ${this.profileId} is in use by an active owner (pid=${deadPid})`);
                    if (!this.options?.suppressRecoverableStartErrorLog) {
                        logger.error('Failed to start Camoufox profile', { profileId: this.profileId, error: err.message });
                    }
                    throw err;
                }
                return this;
            }
            async stop() {
                return true;
            }
        }

        const reused = await openAccountProfile({
            key: 'haynammelo839@gmail.com',
            skipProbe: true,
            options: {
                profileId,
                profilesDir,
                useNetdEncryptedDns: false,
                enforceCamoufoxVersion: false,
                _profileModule: {
                    createAndStartProfile: async () => {
                        throw Object.assign(new Error('Camoufox profile ID already exists'), { code: 'EEXIST' });
                    },
                    CamoufoxProfile: MockCamoufoxProfile
                }
            }
        });
        assert.equal(reused.reused, true);
        assert.equal(reused.recovered, true);
        assert.equal(startAttempt, 2);
        assert.equal(errorLogs.length, 0, `Expected zero error logs during recoverable reuse, got: ${JSON.stringify(errorLogs)}`);
    } finally {
        logger.error = origError;
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('http2socks decodes URL-encoded DataImpulse credentials and resolves IPv4 A records when ipv4Only=true', async () => {
    const parsed = parseSocksUpstreamUrl(
        'socks5h://f6c3498707b2a373b6ba__cr.VN%3Bsessttl.30:s3cr%40t%3Apass@gw.dataimpulse.com:12474'
    );
    assert.deepEqual(parsed, {
        host: 'gw.dataimpulse.com',
        port: 12474,
        type: 5,
        userId: 'f6c3498707b2a373b6ba__cr.VN;sessttl.30',
        password: 's3cr@t:pass'
    });

    const localNetd = parseSocksUpstreamUrl('socks5h://127.0.0.1:50908');
    assert.deepEqual(localNetd, {
        host: '127.0.0.1',
        port: 50908,
        type: 5
    });

    assert.equal(isPrivateHost('localhost'), true);
    assert.equal(isPrivateHost('127.0.0.1'), true);
    assert.equal(isPrivateHost('oauth2.googleapis.com'), false);

    const resolved = await resolveDestinationForSocks(
        { host: 'oauth2.googleapis.com', port: 443 },
        {
            ipv4Only: true,
            resolver4: async (h) => {
                assert.equal(h, 'oauth2.googleapis.com');
                return ['142.250.204.10'];
            }
        }
    );
    assert.deepEqual(resolved, { host: '142.250.204.10', port: 443 });

    const passthrough = await resolveDestinationForSocks(
        { host: 'daily-cloudcode-pa.googleapis.com', port: 443 },
        { ipv4Only: false }
    );
    assert.deepEqual(passthrough, { host: 'daily-cloudcode-pa.googleapis.com', port: 443 });
});
