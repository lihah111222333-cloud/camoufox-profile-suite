import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-cloud-hardening-'));
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = path.join(tmpRoot, 'state');
process.env.CAMOUFOX_PROFILES_DIR = path.join(tmpRoot, 'profiles');
fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_PROFILES_DIR, { recursive: true, mode: 0o700 });

const {
    detectNetdAvailability,
    normalizeNetworkConfig,
    startProfileNetworkEngine
} = await import('../desktop/netd-bridge.mjs');

const {
    attachStandardStudioContextHooks,
    __serverTestHooks: H
} = await import('../desktop/server.mjs');

const serverSource = fs.readFileSync(path.join(REPO_ROOT, 'desktop', 'server.mjs'), 'utf8');

test.after(() => {
    try { H.flushPendingStateSync(); } catch {}
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

async function startDummyTcpListener() {
    const srv = net.createServer((sock) => sock.destroy());
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    return {
        port: srv.address().port,
        close: () => new Promise((resolve) => srv.close(() => resolve()))
    };
}

function httpRequest(port, method, urlPath, headers = {}, body = null) {
    return new Promise((resolve, reject) => {
        const req = http.request({
            hostname: '127.0.0.1',
            port,
            path: urlPath,
            method,
            headers
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const text = Buffer.concat(chunks).toString('utf8');
                let json = null;
                try { json = JSON.parse(text); } catch {}
                resolve({ status: res.statusCode, headers: res.headers, text, json });
            });
        });
        req.on('error', reject);
        if (body !== null) {
            req.write(typeof body === 'string' ? body : JSON.stringify(body));
        }
        req.end();
    });
}

test('Group D #1: Linux netd-bridge defaults to node-relay, runs SOCKS5 without fail-closed crash, and merges extraProtectedPorts', async (t) => {
    const dummy = await startDummyTcpListener();
    t.after(async () => {
        await dummy.close();
    });

    const linuxAvail = detectNetdAvailability({ platform: 'linux' });
    assert.equal(linuxAvail.available, false, 'netd must report unavailable on linux');

    const normalizedDefault = normalizeNetworkConfig({}, { platform: 'linux', netdAvailable: false });
    assert.equal(normalizedDefault.engine, 'node-relay');

    const normalizedForcedLegacy = normalizeNetworkConfig(
        { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns' },
        { platform: 'linux', netdAvailable: false }
    );
    assert.equal(normalizedForcedLegacy.engine, 'node-relay');

    // On Linux, SOCKS5 with default xfrpc-private-dns MUST NOT crash fail-closed — it runs via node-relay
    const eng = await startProfileNetworkEngine(
        'linux-socks5-profile',
        { kind: 'socks5', host: '127.0.0.1', port: dummy.port, username: 'u', password: 'p' },
        { engine: 'xfrpc-netd', dns_disguise: 'xfrpc-private-dns', udp_mode: 'socks5-udp' },
        { platform: 'linux', extraProtectedPorts: [5274, 8443, 5940, 6099] }
    );
    t.after(async () => {
        await eng?.close?.();
    });

    assert.ok(eng, 'Linux SOCKS5 engine must start');
    assert.equal(eng.engine, 'node-relay');
    assert.equal(eng.dnsMode, 'remote-proxy');
    for (const p of [5274, 8443, 5940, 6099, eng.port]) {
        assert.ok(eng.protectedPorts.includes(p), `protectedPorts must include ${p}`);
    }

    // Explicit dot-private custom DoT on Linux still fails closed
    await assert.rejects(
        startProfileNetworkEngine(
            'linux-dot-private-profile',
            { kind: 'socks5', host: '127.0.0.1', port: dummy.port },
            { engine: 'xfrpc-netd', dns_disguise: 'dot-private', dns_custom_servers: '1.1.1.1:853#cloudflare-dns.com' },
            { platform: 'linux' }
        ),
        /Fail-closed:.*dot-private/
    );
});

test('Group D #2a: STUDIO_INTERNAL_TOKEN protects /rpc and /api/v1/* while /api/health reports strictNoDirectEgress & cloudMode', async (t) => {
    const token = 'test-internal-secret-token-9f3a1c';
    const childStateDir = fs.mkdtempSync(path.join(tmpRoot, 'cloud-child-state-'));
    const childProfilesDir = fs.mkdtempSync(path.join(tmpRoot, 'cloud-child-profiles-'));

    // Pick a free ephemeral port for the child server instance
    const portProbe = await startDummyTcpListener();
    const port = portProbe.port;
    await portProbe.close();

    const child = spawn(process.execPath, [path.join(REPO_ROOT, 'desktop', 'server.mjs')], {
        env: {
            ...process.env,
            NODE_ENV: 'test',
            CAMOUFOX_UI_HOST: '127.0.0.1',
            CAMOUFOX_UI_PORT: String(port),
            CAMOUFOX_CLOUD_MODE: '1',
            CAMOUFOX_DISABLE_DIRECT_EGRESS: '1',
            CAMOUFOX_DISABLE_AUTO_RESTART: '1',
            STUDIO_INTERNAL_TOKEN: token,
            GMAIL_CREATOR_STATE_DIR: childStateDir,
            CAMOUFOX_PROFILES_DIR: childProfilesDir
        },
        stdio: ['ignore', 'pipe', 'pipe']
    });
    t.after(async () => {
        if (child.exitCode === null) {
            child.kill('SIGTERM');
            await new Promise((resolve) => {
                const timer = setTimeout(() => {
                    try { child.kill('SIGKILL'); } catch {}
                    resolve();
                }, 2000);
                child.once('exit', () => {
                    clearTimeout(timer);
                    resolve();
                });
            });
        }
    });

    // Wait for /api/health to come up
    let healthRes = null;
    for (let i = 0; i < 60; i += 1) {
        try {
            const res = await httpRequest(port, 'GET', '/api/health', { Host: `127.0.0.1:${port}` });
            if (res.status === 200 && res.json?.ok) {
                healthRes = res;
                break;
            }
        } catch {
            // not ready yet
        }
        await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(healthRes, 'Studio child server should come online');
    assert.equal(healthRes.json.strictNoDirectEgress, true);
    assert.equal(healthRes.json.cloudMode, true);

    // /rpc without internal token -> 401
    const unauthRpc = await httpRequest(
        port,
        'POST',
        '/rpc',
        { Host: `127.0.0.1:${port}`, 'Content-Type': 'application/json' },
        { method: 'proxies', params: {} }
    );
    assert.equal(unauthRpc.status, 401);

    // /rpc with wrong token -> 401
    const badTokenRpc = await httpRequest(
        port,
        'POST',
        '/rpc',
        {
            Host: `127.0.0.1:${port}`,
            'Content-Type': 'application/json',
            'X-Camoufox-Internal-Token': 'wrong-token'
        },
        { method: 'proxies', params: {} }
    );
    assert.equal(badTokenRpc.status, 401);

    // /api/v1/health without internal token -> 401
    const unauthApiV1 = await httpRequest(
        port,
        'GET',
        '/api/v1/health',
        { Host: `127.0.0.1:${port}` }
    );
    assert.equal(unauthApiV1.status, 401);

    // /rpc with valid internal token -> 200
    const authRpc = await httpRequest(
        port,
        'POST',
        '/rpc',
        {
            Host: `127.0.0.1:${port}`,
            'Content-Type': 'application/json',
            'X-Camoufox-Internal-Token': token
        },
        { method: 'proxies', params: {} }
    );
    assert.equal(authRpc.status, 200);
    assert.equal(authRpc.json.ok, true);
    assert.ok(Array.isArray(authRpc.json.result));

    // In cloud/strict mode, save_proxy with loopback/RFC1918/metadata host -> 403 ssrf_blocked
    const ssrfProxySave = await httpRequest(
        port,
        'POST',
        '/rpc',
        {
            Host: `127.0.0.1:${port}`,
            'Content-Type': 'application/json',
            'X-Camoufox-Internal-Token': token
        },
        {
            method: 'save_proxy',
            params: { proxy: { name: 'Bad', kind: 'socks5', host: '127.0.0.1', port: 1080 } }
        }
    );
    assert.equal(ssrfProxySave.status, 403);
    assert.equal(ssrfProxySave.json.code, 'ssrf_blocked');

    const ssrfMetaSave = await httpRequest(
        port,
        'POST',
        '/rpc',
        {
            Host: `127.0.0.1:${port}`,
            'Content-Type': 'application/json',
            'X-Camoufox-Internal-Token': token
        },
        {
            method: 'save_proxy',
            params: {
                proxy: {
                    name: 'BadRotate',
                    kind: 'socks5',
                    host: '198.51.100.10',
                    port: 1080,
                    rotate_url: 'http://169.254.169.254/latest/meta-data/'
                }
            }
        }
    );
    assert.equal(ssrfMetaSave.status, 403);
    assert.equal(ssrfMetaSave.json.code, 'ssrf_blocked');

    const ssrfFileRotate = await httpRequest(
        port,
        'POST',
        '/rpc',
        {
            Host: `127.0.0.1:${port}`,
            'Content-Type': 'application/json',
            'X-Camoufox-Internal-Token': token
        },
        {
            method: 'save_proxy',
            params: {
                proxy: {
                    name: 'FileRotate',
                    kind: 'socks5',
                    host: '198.51.100.10',
                    port: 1080,
                    rotate_url: 'file:///etc/passwd'
                }
            }
        }
    );
    assert.equal(ssrfFileRotate.status, 403);
    assert.equal(ssrfFileRotate.json.code, 'ssrf_blocked');
});

test('Group D #2b: STRICT_NO_DIRECT_EGRESS fails closed directly inside launchLocalBrowserWindowImpl', async () => {
    const preset = H.findPreset();
    const profile = { id: 'strict-test-prof', name: 'StrictNoProxy', serial_number: 99, persona_id: preset.presetId };

    await assert.rejects(
        H.launchLocalBrowserWindowImpl(profile, preset, null, process.env.CAMOUFOX_PROFILES_DIR, {}, '', {
            strictNoDirectEgress: true
        }),
        (err) => err?.status === 409 && err?.code === 'err.noProxy'
    );

    await assert.rejects(
        H.launchLocalBrowserWindowImpl(
            profile,
            preset,
            { kind: 'wireguard', host: '198.51.100.5', port: 51820 },
            process.env.CAMOUFOX_PROFILES_DIR,
            {},
            '',
            { strictNoDirectEgress: true }
        ),
        (err) => err?.status === 409 && err?.code === 'err.noProxy'
    );
});

test('Group D #2c: Cloud mode lockdown forces route interception, blocks about:config/file://, sets devPixelsPerPx=1.0, and disables watcher', async () => {
    // 1. Route interception is forced on in cloud mode even with proxy relay and no blocklists
    assert.equal(
        H.resolveRouteInterceptionEnabled({
            blocklists: [],
            qrHelperEnabled: false,
            hasProxyRelay: true,
            cloudMode: true
        }),
        true
    );

    // 2. Cloud protected ports include 5274, CLOUD_PORT, and 5940..6099
    const cloudPorts = H.getCloudProtectedPorts({ boundPort: 5274, env: { CLOUD_PORT: '9443' } });
    assert.ok(cloudPorts.includes(5274));
    assert.ok(cloudPorts.includes(9443));
    assert.ok(cloudPorts.includes(5940));
    assert.ok(cloudPorts.includes(6099));

    // 3. Auto-restart watcher disabled in CAMOUFOX_CLOUD_MODE=1
    assert.equal(H.shouldDisableAutoRestartWatcher('/opt/camoufox/desktop', { CAMOUFOX_CLOUD_MODE: '1' }), true);

    // 4. Blocked sensitive internal browser URLs & arbitrary file:// URLs (except allowed start.html)
    const allowedStart = 'file:///tmp/profile-1/start.html';
    const allowedSet = new Set([allowedStart]);
    assert.equal(H.isCloudBlockedNavigationUrl(allowedStart, allowedSet), false);
    assert.equal(H.isCloudBlockedNavigationUrl(`${allowedStart}#status`, allowedSet), false);
    assert.equal(H.isCloudBlockedNavigationUrl('file:///etc/passwd', allowedSet), true);
    assert.equal(H.isCloudBlockedNavigationUrl('about:config', allowedSet), true);
    assert.equal(H.isCloudBlockedNavigationUrl('about:addons', allowedSet), true);
    assert.equal(H.isCloudBlockedNavigationUrl('about:debugging#/runtime/this-firefox', allowedSet), true);
    assert.equal(H.isCloudBlockedNavigationUrl('about:profiles', allowedSet), true);
    assert.equal(H.isCloudBlockedNavigationUrl('about:support', allowedSet), true);
    assert.equal(H.isCloudBlockedNavigationUrl('about:blank', allowedSet), false);
    assert.equal(H.isCloudBlockedNavigationUrl('https://accounts.google.com/', allowedSet), false);

    // 5. attachStandardStudioContextHooks in cloudMode redirects/closes blocked tabs & aborts file:// routes
    let capturedRouteHandler = null;
    const redirected = [];
    const frameHandlers = [];
    const mockPage = {
        url: () => allowedStart,
        mainFrame: () => mockMainFrame,
        on: (ev, fn) => {
            if (ev === 'framenavigated') frameHandlers.push(fn);
        },
        goto: async (target) => { redirected.push(target); }
    };
    const mockMainFrame = { url: () => 'about:config' };
    const mockCtx = {
        pages: () => [mockPage],
        on: () => {},
        route: async (_pat, handler) => { capturedRouteHandler = handler; }
    };

    const res = await attachStandardStudioContextHooks(mockCtx, {
        profileId: 'cloud-lockdown-test',
        allowedFileUrls: [allowedStart],
        enableRouteInterception: false,
        cloudMode: true
    });
    assert.equal(res.routeInterceptionEnabled, true);
    assert.ok(typeof capturedRouteHandler === 'function');

    // Trigger framenavigated to about:config -> redirects back to start.html
    for (const fn of frameHandlers) fn(mockMainFrame);
    assert.deepEqual(redirected, [allowedStart]);

    // Route handler aborts file:///etc/passwd
    let aborted = null;
    await capturedRouteHandler({
        request: () => ({
            url: () => 'file:///etc/passwd',
            method: () => 'GET',
            resourceType: () => 'document',
            isNavigationRequest: () => true,
            headers: () => ({}),
            frame: () => ({ url: () => allowedStart, page: () => mockPage, parentFrame: () => null })
        }),
        abort: async (reason) => { aborted = reason; },
        continue: async () => {}
    });
    assert.equal(aborted, 'connectionrefused');

    // 6. writeCloudFirefoxPolicies writes global lockdown policies.json
    const fakeInstall = fs.mkdtempSync(path.join(tmpRoot, 'fake-camoufox-bin-'));
    const fakeExe = path.join(fakeInstall, 'camoufox-bin');
    fs.writeFileSync(fakeExe, '');
    assert.equal(H.writeCloudFirefoxPolicies(fakeExe), true);
    const policiesJson = JSON.parse(fs.readFileSync(path.join(fakeInstall, 'distribution', 'policies.json'), 'utf8'));
    assert.equal(policiesJson.policies.BlockAboutConfig, true);
    assert.equal(policiesJson.policies.BlockAboutAddons, true);
    assert.equal(policiesJson.policies.DisableDeveloperTools, true);

    // 7. Cloud mode forces layout.css.devPixelsPerPx='1.0' even for Retina macOS preset, and sets GDK_BACKEND/MOZ_ENABLE_WAYLAND/DISPLAY
    const macPreset = H.findPreset('mac-mbp14-m3pro-12c-18g');
    const prof = { id: 'cloud-retina-test', name: 'RetinaTest', persona_id: macPreset.presetId, fp_seed: 42 };
    const geoLocale = H.resolveProfileGeoAndLocale(prof, macPreset, null);
    const bundle = await H.buildCamoufoxLaunchBundle({
        profile: prof,
        preset: macPreset,
        proxy: null,
        relay: null,
        executablePath: '/nonexistent/firefox',
        browserMajor: '159',
        browserKind: 'firefox',
        geoLocale,
        headless: false,
        display: ':42',
        cloudMode: true
    });
    assert.equal(bundle.firefoxUserPrefs['layout.css.devPixelsPerPx'], '1.0');
    assert.equal(bundle.firefoxUserPrefs['devtools.policy.disabled'], true);
    assert.equal(bundle.firefoxUserPrefs['network.proxy.no_proxies_on'], '');
    assert.equal(bundle.firefoxUserPrefs['network.proxy.allow_hijacking_localhost'], true);
    assert.equal(bundle.env.DISPLAY, ':42');
    assert.equal(bundle.env.GDK_BACKEND, 'x11');
    assert.equal(bundle.env.MOZ_ENABLE_WAYLAND, '0');
    assert.equal('WAYLAND_DISPLAY' in bundle.env, false);
});

test('Group D #3: SSRF protection blocks literal and DNS-resolved private/loopback/metadata/CGNAT/ULA hosts', async () => {
    const blockedHosts = [
        '127.0.0.1',
        '127.1.2.3',
        'localhost',
        'foo.localhost',
        '::1',
        '[::1]',
        '10.0.0.5',
        '172.16.0.1',
        '192.168.1.10',
        '169.254.169.254',
        '100.64.0.1',
        '0.0.0.0',
        '::ffff:127.0.0.1',
        '::ffff:169.254.169.254',
        'fe80::1',
        'fd00::1'
    ];
    for (const host of blockedHosts) {
        await assert.rejects(
            H.assertPublicProxyHostForCloud(host, { strictMode: true }),
            (err) => err?.status === 403 && err?.code === 'ssrf_blocked',
            `Expected ${host} to be blocked`
        );
    }

    // DNS rebinding / private A-record lookup blocked
    await assert.rejects(
        H.assertPublicProxyHostForCloud('evil-rebind.example', {
            strictMode: true,
            dnsLookupFn: async () => [{ address: '198.51.100.20', family: 4 }, { address: '127.0.0.1', family: 4 }]
        }),
        (err) => err?.status === 403 && err?.code === 'ssrf_blocked'
    );

    // Public IP and public DNS pass cleanly
    const okIp = await H.assertPublicProxyHostForCloud('198.51.100.20', { strictMode: true });
    assert.deepEqual(okIp.addresses, ['198.51.100.20']);
    const okHost = await H.assertPublicProxyHostForCloud('proxy.example', {
        strictMode: true,
        dnsLookupFn: async () => [{ address: '203.0.113.5', family: 4 }]
    });
    assert.deepEqual(okHost.addresses, ['203.0.113.5']);

    // diagnoseProxyTarget in strictMode blocks private DNS resolution BEFORE dialing TCP
    let tcpDialed = false;
    const state = H.loadState();
    await assert.rejects(
        H.diagnoseProxyTarget(
            state,
            { url: 'socks5://internal-proxy.example:1080' },
            {
                strictMode: true,
                dnsLookupFn: async () => [{ address: '10.0.0.1', family: 4 }],
                tcpProbeFn: async () => { tcpDialed = true; return { ok: true, ms: 1 }; }
            }
        ),
        (err) => err?.status === 403 && err?.code === 'ssrf_blocked'
    );
    assert.equal(tcpDialed, false, 'TCP dial must never happen when DNS resolves to private IP');

    // rotate_url protocol & private IP validation
    await assert.rejects(
        H.assertPublicHttpUrlForCloud('ftp://198.51.100.1/rotate', { strictMode: true }),
        (err) => err?.status === 403 && err?.code === 'ssrf_blocked'
    );
    await assert.rejects(
        H.assertPublicHttpUrlForCloud('http://127.0.0.1:5274/rpc', { strictMode: true }),
        (err) => err?.status === 403 && err?.code === 'ssrf_blocked'
    );
});

test('Group D #4: Linux runtime fixes — toPosixUtf8Locale fallback and ps -ww on Linux', () => {
    // Verified tp5 locale -a set: C, C.utf8, POSIX, en_US.utf8
    const tp5Locales = ['C', 'C.utf8', 'POSIX', 'en_US.utf8'];
    assert.equal(
        H.toPosixUtf8Locale('ja-JP', 'JP', { platform: 'linux', linuxLocales: tp5Locales }),
        'en_US.UTF-8',
        'Uninstalled ja_JP.UTF-8 on Linux must fall back to installed en_US.UTF-8'
    );
    assert.equal(
        H.toPosixUtf8Locale('en-US', 'US', { platform: 'linux', linuxLocales: tp5Locales }),
        'en_US.UTF-8'
    );
    // Container with only C.utf8
    assert.equal(
        H.toPosixUtf8Locale('de-DE', 'DE', { platform: 'linux', linuxLocales: ['C', 'C.utf8', 'POSIX'] }),
        'C.UTF-8'
    );
    // Installed locale is preserved
    assert.equal(
        H.toPosixUtf8Locale('ja-JP', 'JP', { platform: 'linux', linuxLocales: ['C.utf8', 'en_US.utf8', 'ja_JP.utf8'] }),
        'ja_JP.UTF-8'
    );

    // Linux ps passes -ww to avoid truncating long -profile paths
    assert.ok(
        serverSource.includes("process.platform === 'linux' ? ['-ww', '-axo', 'pid=,args='] : ['-axo', 'pid=,args=']"),
        'Linux ps invocation must include -ww'
    );

    // verifyInternalTokenHeader timingSafeEqual behavior
    assert.equal(H.verifyInternalTokenHeader({ headers: {} }, ''), true);
    assert.equal(H.verifyInternalTokenHeader({ headers: {} }, 'secret123'), false);
    assert.equal(H.verifyInternalTokenHeader({ headers: { 'x-camoufox-internal-token': 'secret12' } }, 'secret123'), false);
    assert.equal(H.verifyInternalTokenHeader({ headers: { 'x-camoufox-internal-token': 'secret123' } }, 'secret123'), true);
});
