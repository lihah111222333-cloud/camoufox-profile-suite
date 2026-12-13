import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import vm from 'node:vm';
import { execFileSync } from 'node:child_process';

// Zero external network / zero real browser launches
const ORIGINAL_ENV = { ...process.env };
process.env.PING0_GATE = 'off';
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = '1';

const TMP_ROOT = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-hist-sec-upd-chaos-'));
process.env.GMAIL_CREATOR_STATE_DIR = path.join(TMP_ROOT, 'state');
process.env.CAMOUFOX_STORAGE_DIR = path.join(TMP_ROOT, 'storage');
process.env.CAMOUFOX_PROFILES_DIR = path.join(TMP_ROOT, 'profiles');
fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_STORAGE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_PROFILES_DIR, { recursive: true, mode: 0o700 });

const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');
const { createCloudDb } = await import('../ops/cloud-server/auth-db.mjs');
const { createCloudGateway } = await import('../ops/cloud-server/gateway.mjs');
const {
    compareSemver,
    createDesktopAppUpdater,
    detectPlatformKey,
    validateAndApplyAppPatch
} = await import('../fingerprint/desktop/app-updater.mjs');
const {
    extractCloudSessionCookieFromHeaders,
    proxyCloudHttpRequest,
    proxyCloudWebSocketUpgrade,
    requestCloudGatewayJson
} = await import('../fingerprint/desktop/cloud-bridge.mjs');
const {
    isLocalOrPrivateTarget,
    evaluatePortScanRequest,
    sanitizeRtcConfigurationIceServers,
    buildZiniaoWebRtcSecurityInitScript
} = await import('../fingerprint/src/camoufox/ziniao-security.js');
const {
    classifyPrivateOrLoopbackHost,
    evaluateRelayTargetPolicy,
    startLocalProxyRelay
} = await import('../fingerprint/desktop/proxy-relay.mjs');
const {
    computeProfileDirContentDigestAsync,
    exportProfileSyncBundle,
    importProfileSyncBundle,
    ProfileSyncError
} = await import('../fingerprint/desktop/profile-sync.mjs');
const { computeProfileDirContentDigest } = await import('../fingerprint/desktop/local-cloud-sync.mjs');

test.after(() => {
    try { H.flushPendingStateSync?.(); } catch {}
    try { fs.rmSync(TMP_ROOT, { recursive: true, force: true }); } catch {}
    for (const k of Object.keys(process.env)) {
        if (!(k in ORIGINAL_ENV)) {
            delete process.env[k];
        }
    }
    for (const [k, v] of Object.entries(ORIGINAL_ENV)) {
        process.env[k] = v;
    }
});

// ---------------------------------------------------------------------------
// Helpers: ephemeral self-signed certs, tar.gz builder, server close helpers
// ---------------------------------------------------------------------------

function generateSelfSignedCert(dir, cn = '127.0.0.1') {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const keyPath = path.join(dir, 'key.pem');
    const certPath = path.join(dir, 'cert.pem');
    execFileSync('openssl', [
        'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
        '-keyout', keyPath,
        '-out', certPath,
        '-days', '1',
        '-subj', `/CN=${cn}`,
        '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'
    ], { stdio: 'pipe' });
    const certPem = fs.readFileSync(certPath, 'utf8');
    const keyPem = fs.readFileSync(keyPath, 'utf8');
    const x509 = new crypto.X509Certificate(certPem);
    return { keyPem, certPem, fingerprint256: x509.fingerprint256 };
}

function closeServerAsync(srv) {
    return new Promise((resolve) => {
        if (!srv) {
            resolve();
            return;
        }
        try { srv.closeAllConnections?.(); } catch {}
        try {
            srv.close(() => resolve());
        } catch {
            resolve();
        }
    });
}

function writeTarHeader(name, size, typeFlag = '0', linkName = '') {
    const header = Buffer.alloc(512, 0);
    header.write(name, 0, Math.min(100, Buffer.byteLength(name)), 'utf8');
    header.write('0000644\0', 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii');
    header.write('0000000\0', 116, 8, 'ascii');
    header.write(size.toString(8).padStart(11, '0') + '\0', 124, 12, 'ascii');
    header.write(Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0', 136, 12, 'ascii');
    header.fill(0x20, 148, 156);
    header.write(typeFlag, 156, 1, 'ascii');
    if (linkName) {
        header.write(linkName, 157, Math.min(100, Buffer.byteLength(linkName)), 'utf8');
    }
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');
    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += header[i];
    header.write(sum.toString(8).padStart(6, '0') + '\0 ', 148, 8, 'ascii');
    return header;
}

/**
 * Builds a raw `.tar.gz` archive in-memory (allowing exact adversarial paths like `../`,
 * symlink entries `typeFlag='2'`, hardlink entries `typeFlag='1'`, backslashes, etc.)
 * and writes it to `outPath`.
 */
async function buildCustomTarGz(outPath, entries) {
    const { gzipSync } = await import('node:zlib');
    const blocks = [];
    for (const ent of entries) {
        const typeFlag = ent.typeFlag || '0';
        const data = ent.content !== undefined
            ? (Buffer.isBuffer(ent.content) ? ent.content : Buffer.from(String(ent.content), 'utf8'))
            : Buffer.alloc(0);
        const size = (typeFlag === '2' || typeFlag === '1' || typeFlag === '5') ? 0 : data.length;
        blocks.push(writeTarHeader(ent.name, size, typeFlag, ent.linkName || ''));
        if (size > 0) {
            blocks.push(data);
            const rem = size % 512;
            if (rem !== 0) {
                blocks.push(Buffer.alloc(512 - rem, 0));
            }
        }
    }
    blocks.push(Buffer.alloc(1024, 0));
    const gz = gzipSync(Buffer.concat(blocks));
    fs.writeFileSync(outPath, gz, { mode: 0o600 });
    return {
        buffer: gz,
        size: gz.length,
        sha256: crypto.createHash('sha256').update(gz).digest('hex')
    };
}

// ===========================================================================
// Chaos 1: [v1.0.101] 0738fd9 — createCloudDb 7-day sliding session state
// machine, renew threshold boundary, 50-way concurrency, clock jumps & revokes
// ===========================================================================
test('Chaos 1 [0738fd9]: createCloudDb 7-day sliding session state machine, threshold boundary, clock skew & token_version storm', async () => {
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos1-db-'));
    const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
    const ONE_HOUR_MS = 60 * 60 * 1000;
    const realDateNow = Date.now;
    let fakeNow = realDateNow();
    let cloudDb = null;

    try {
        Date.now = () => fakeNow;
        cloudDb = createCloudDb(path.join(dir, 'auth.sqlite'), {
            sessionTtlMs: SEVEN_DAYS_MS,
            sessionRenewThresholdMs: ONE_HOUR_MS
        });

        const boot = cloudDb.bootstrapAdmin({
            username: 'chaos_owner',
            password: 'StrongOwnerPassword#2026'
        });
        assert.equal(boot.created, true);

        const login = await cloudDb.authenticate('chaos_owner', 'StrongOwnerPassword#2026', {
            ip: '127.0.0.1',
            userAgent: 'ChaosSuite/1.0'
        });
        assert.equal(login.ok, true);
        const initialExpiresMs = Date.parse(login.expiresAt);
        assert.ok(
            Math.abs(initialExpiresMs - (fakeNow + SEVEN_DAYS_MS)) < 2000,
            `Expected 7-day TTL (~604800000ms), got delta=${initialExpiresMs - fakeNow}`
        );

        // 1) Before 1-hour renew threshold (+30 min): valid, NOT renewed
        fakeNow += 30 * 60 * 1000;
        const beforeThreshold = cloudDb.verifySessionToken(login.token);
        assert.ok(beforeThreshold);
        assert.equal(beforeThreshold.renewed, false);
        assert.equal(beforeThreshold.expiresAt, login.expiresAt);

        // 2) Backward clock skew (-45 min): still valid, no crash, NOT renewed
        fakeNow -= 45 * 60 * 1000;
        const backwardSkew = cloudDb.verifySessionToken(login.token);
        assert.ok(backwardSkew);
        assert.equal(backwardSkew.renewed, false);

        // 3) Advance past 1-hour threshold (+2 hours from initial login), test autoRenew:false first
        fakeNow = initialExpiresMs - SEVEN_DAYS_MS + (2 * ONE_HOUR_MS);
        const inspectOnly = cloudDb.verifySessionToken(login.token, { autoRenew: false });
        assert.ok(inspectOnly);
        assert.equal(inspectOnly.renewed, false);
        assert.equal(inspectOnly.expiresAt, login.expiresAt);

        // 4) 50-way concurrent verifySessionToken storm past threshold -> sliding 7-day extension
        const stormResults = await Promise.all(
            Array.from({ length: 50 }, (_, idx) => Promise.resolve().then(() => {
                // Jitter clock by a few ms across calls
                fakeNow += (idx % 3);
                return cloudDb.verifySessionToken(login.token);
            }))
        );
        assert.equal(stormResults[0].renewed, true);
        for (const r of stormResults) {
            assert.ok(r, 'Concurrent verifySessionToken must never return null while active');
            assert.equal(r.user.username, 'chaos_owner');
            assert.ok(Date.parse(r.expiresAt) >= fakeNow + SEVEN_DAYS_MS - 200);
        }

        // 5) Repeated sliding jumps over 21 simulated days (renewing every 3 days) keeps session alive!
        let latestExpiryMs = Date.parse(stormResults[stormResults.length - 1].expiresAt);
        for (let hop = 0; hop < 7; hop += 1) {
            fakeNow += 3 * 24 * 60 * 60 * 1000;
            const hopRes = cloudDb.verifySessionToken(login.token);
            assert.ok(hopRes, `Sliding session must survive hop ${hop + 1} (day ${(hop + 1) * 3})`);
            assert.equal(hopRes.renewed, true);
            const nextMs = Date.parse(hopRes.expiresAt);
            assert.ok(nextMs > latestExpiryMs, 'Sliding renewal must strictly advance expiresAt');
            latestExpiryMs = nextMs;
        }

        // 6) Exact expiry boundary: 1ms before expiry -> valid; exact expiry -> null (revoked by TTL)
        fakeNow = latestExpiryMs - 1;
        const oneMsBefore = cloudDb.verifySessionToken(login.token, { autoRenew: false });
        assert.ok(oneMsBefore, '1ms before expiresAt must remain valid');

        fakeNow = latestExpiryMs;
        assert.equal(cloudDb.verifySessionToken(login.token), null, 'Exact expiresAt boundary must fail closed');
        fakeNow = latestExpiryMs + 60_000;
        assert.equal(cloudDb.verifySessionToken(login.token), null, 'Post-expiry token must remain invalid');

        // 7) Forged / malformed / empty tokens never crash or match
        for (const junk of ['', null, undefined, 123, {}, 'forged_token', login.token.slice(0, -1) + 'X', '\0\xff']) {
            assert.equal(cloudDb.verifySessionToken(junk), null);
        }

        // 8) Password rotation bumps token_version, immediately invalidating old 7-day tokens while issuing fresh session
        const login2 = await cloudDb.authenticate('chaos_owner', 'StrongOwnerPassword#2026');
        assert.equal(login2.ok, true);
        assert.ok(cloudDb.verifySessionToken(login2.token));

        const rotated = await cloudDb.changeOwnPassword(
            boot.user.id,
            'StrongOwnerPassword#2026',
            'RotatedOwnerPassword#2027'
        );
        assert.equal(rotated.ok, true);
        assert.equal(cloudDb.verifySessionToken(login2.token), null, 'Old token must be invalidated by token_version bump');
        const verifiedRotated = cloudDb.verifySessionToken(rotated.token);
        assert.ok(verifiedRotated);
        assert.equal(verifiedRotated.user.id, boot.user.id);

        // 9) Sub-user disabled mid-session immediately fails verifySessionToken
        const member = await cloudDb.createUser(
            { username: 'sub_operator', password: 'SubPassword#2026', role: 'admin', display_name: 'Sub' },
            { actor: verifiedRotated.user }
        );
        const memberLogin = await cloudDb.authenticate('sub_operator', 'SubPassword#2026');
        assert.equal(memberLogin.ok, true);
        assert.ok(cloudDb.verifySessionToken(memberLogin.token));

        await cloudDb.updateUser(member.id, { disabled: true }, { actor: verifiedRotated.user });
        assert.equal(cloudDb.verifySessionToken(memberLogin.token), null, 'Disabled user token must fail closed immediately');

        // 10) End-to-end createCloudGateway HTTP /api/auth/login -> /api/auth/me sliding Set-Cookie (Max-Age=604800) -> /api/auth/logout
        fakeNow = realDateNow();
        const gwDir = path.join(dir, 'live-gw');
        const credFile = path.join(gwDir, 'owner.json');
        const gateway = createCloudGateway({
            dbPath: path.join(gwDir, 'gw.sqlite'),
            credentialsFile: credFile,
            dataDir: gwDir,
            useTls: false,
            enableHostNicMeter: false,
            backendRpc: async () => ({ ok: true })
        });
        try {
            await new Promise((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
            const gwBase = `http://127.0.0.1:${gateway.server.address().port}`;
            const creds = JSON.parse(fs.readFileSync(credFile, 'utf8'));

            const loginHttp = await requestCloudGatewayJson(gwBase, {
                path: '/api/auth/login',
                method: 'POST',
                headers: { Origin: gwBase },
                body: { username: creds.username, password: creds.password }
            });
            assert.equal(loginHttp.status, 200);
            const rawSetCookie = Array.isArray(loginHttp.headers['set-cookie'])
                ? loginHttp.headers['set-cookie'][0]
                : String(loginHttp.headers['set-cookie'] || '');
            assert.match(rawSetCookie, /Max-Age=604800/i, 'Gateway login must issue 7-day Max-Age=604800 cookie');
            const cookiePair = rawSetCookie.split(';')[0].trim();

            // Within 1h threshold: /api/auth/me returns renewed=false and omits redundant Set-Cookie
            fakeNow += 10 * 60 * 1000;
            const meEarly = await requestCloudGatewayJson(gwBase, {
                path: '/api/auth/me',
                method: 'GET',
                cookie: cookiePair
            });
            assert.equal(meEarly.status, 200);
            assert.equal(meEarly.json.renewed, false);
            assert.equal(meEarly.headers['set-cookie'], undefined);

            // Past 1h threshold (+2h): /api/auth/me returns renewed=true + refreshed Max-Age=604800 Set-Cookie
            fakeNow += 2 * ONE_HOUR_MS;
            const meRenewed = await requestCloudGatewayJson(gwBase, {
                path: '/api/auth/me',
                method: 'GET',
                cookie: cookiePair
            });
            assert.equal(meRenewed.status, 200);
            assert.equal(meRenewed.json.renewed, true);
            const renewedHeader = Array.isArray(meRenewed.headers['set-cookie'])
                ? meRenewed.headers['set-cookie'][0]
                : String(meRenewed.headers['set-cookie'] || '');
            assert.match(renewedHeader, /Max-Age=604800/i, 'Sliding /api/auth/me renewal must re-emit Max-Age=604800 Set-Cookie');

            // Logout clears cookie (Max-Age=0) and revokes token immediately
            const logoutHttp = await requestCloudGatewayJson(gwBase, {
                path: '/api/auth/logout',
                method: 'POST',
                headers: { Origin: gwBase },
                cookie: cookiePair
            });
            assert.equal(logoutHttp.status, 200);
            const postLogoutMe = await requestCloudGatewayJson(gwBase, {
                path: '/api/auth/me',
                method: 'GET',
                cookie: cookiePair
            });
            assert.equal(postLogoutMe.status, 401);
        } finally {
            await gateway.close();
        }
    } finally {
        Date.now = realDateNow;
        cloudDb?.close();
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 2: [v1.0.101] 0738fd9 — server.mjs Admin Gate 7-day HMAC state machine,
// MAC tampering fuzzing, single-flight reverify storm & Set-Cookie refresh
// ===========================================================================
test('Chaos 2 [0738fd9]: Admin Gate 7-day HMAC tampering defense, single-flight reverify storm, Set-Cookie rotation & role-downgrade lock', async () => {
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos2-gate-'));
    const cert = generateSelfSignedCert(path.join(dir, 'cert'));
    const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
    assert.equal(H.ADMIN_GATE_SESSION_TTL_MS, SEVEN_DAYS_MS, 'ADMIN_GATE_SESSION_TTL_MS must be 7 days');

    const gwState = {
        sessions: new Map(),
        meCalls: 0,
        rotateTokenTo: null,
        downgradeRole: false,
        forceStatus: null,
        meDelayMs: 25
    };

    const gwServer = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
            let body = {};
            try { body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {}; } catch {}

            if (req.url === '/api/auth/login' && req.method === 'POST') {
                if (body.username === 'gate_boss' && body.password === 'GatePass#2026') {
                    const tok = 'tok_initial_' + crypto.randomBytes(8).toString('hex');
                    gwState.sessions.set(tok, { username: 'gate_boss', role: 'owner', isAdmin: true });
                    res.writeHead(200, {
                        'Content-Type': 'application/json',
                        'Set-Cookie': `cfx_cloud_token=${tok}; Path=/; HttpOnly; Secure; Max-Age=604800`
                    });
                    res.end(JSON.stringify({ ok: true, user: { username: 'gate_boss', role: 'owner' }, isAdmin: true }));
                    return;
                }
                res.writeHead(401, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: false, error: 'Invalid credentials' }));
                return;
            }

            if (req.url === '/api/auth/me' && req.method === 'GET') {
                gwState.meCalls += 1;
                const respond = () => {
                    if (gwState.forceStatus) {
                        res.writeHead(gwState.forceStatus, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ ok: false, error: 'Forced status' }));
                        return;
                    }
                    const cookie = String(req.headers.cookie || '');
                    const m = /cfx_cloud_token=([^;\s]+)/.exec(cookie);
                    const tok = m ? m[1] : '';
                    const sess = gwState.sessions.get(tok);
                    if (!sess) {
                        res.writeHead(401, { 'Content-Type': 'application/json' });
                        res.end(JSON.stringify({ ok: false, error: 'Session revoked' }));
                        return;
                    }
                    const headers = { 'Content-Type': 'application/json' };
                    if (gwState.rotateTokenTo) {
                        const nextTok = gwState.rotateTokenTo;
                        gwState.sessions.set(nextTok, sess);
                        headers['Set-Cookie'] = `cfx_cloud_token=${nextTok}; Path=/; HttpOnly; Secure; Max-Age=604800`;
                    }
                    const role = gwState.downgradeRole ? 'member' : sess.role;
                    const isAdmin = gwState.downgradeRole ? false : sess.isAdmin;
                    res.writeHead(200, headers);
                    res.end(JSON.stringify({
                        ok: true,
                        user: { username: sess.username, role },
                        isAdmin,
                        renewed: true
                    }));
                };
                if (gwState.meDelayMs > 0) {
                    setTimeout(respond, gwState.meDelayMs);
                } else {
                    respond();
                }
                return;
            }

            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true }));
        });
    });

    try {
        await new Promise((resolve) => gwServer.listen(0, '127.0.0.1', resolve));
        const gwUrl = `https://127.0.0.1:${gwServer.address().port}`;

        H.resetAdminGateRateLimitForTests();
        const st = H.loadState();
        st.cloudConfig = {
            ...(st.cloudConfig || {}),
            serverUrl: gwUrl,
            tlsFingerprintSha256: cert.fingerprint256,
            knockToken: '',
            lastUsername: '',
            lastKnockedAt: null
        };
        st.adminGateSession = null;
        H.saveState(st);
        H.flushPendingStateSync?.();

        // 1) Unlock Admin Gate and verify 7-day HMAC window
        const beforeUnlock = Date.now();
        const unlocked = await H.handleRpc('admin_gate_login', {
            username: 'gate_boss',
            password: 'GatePass#2026',
            serverUrl: gwUrl
        });
        assert.equal(unlocked.unlocked, true);
        assert.ok(
            unlocked.expiresAt >= beforeUnlock + SEVEN_DAYS_MS - 2000 &&
            unlocked.expiresAt <= Date.now() + SEVEN_DAYS_MS + 2000,
            `Expected ~7d expiresAt, got ${unlocked.expiresAt}`
        );

        // 2) Exhaustive HMAC tampering fuzzing across every signed field + apiKey binding
        const cleanState = H.loadState();
        const validSess = structuredClone(cleanState.adminGateSession);
        assert.ok(H.getValidAdminGateSession(cleanState));

        const mutations = [
            (s) => { s.username = 'evil_admin'; },
            (s) => { s.role = 'superowner'; },
            (s) => { s.serverUrl = 'https://127.0.0.1:9999'; },
            (s) => { s.unlockedAt = Number(s.unlockedAt) - 1; },
            (s) => { s.expiresAt = Number(s.expiresAt) + 60_000; },
            (s) => { s.cookie = 'cfx_cloud_token=forged_token_999'; },
            (s) => { s.mac = s.mac.slice(0, -2) + (s.mac.endsWith('aa') ? 'bb' : 'aa'); },
            (s) => { s.mac = 'short_mac'; }
        ];
        for (const mutate of mutations) {
            const candidate = structuredClone(cleanState);
            mutate(candidate.adminGateSession);
            assert.equal(
                H.getValidAdminGateSession(candidate),
                null,
                `HMAC validation must reject mutated adminGateSession: ${mutate.toString()}`
            );
        }
        const wrongKeyState = structuredClone(cleanState);
        wrongKeyState.apiKey = `${cleanState.apiKey}_tampered`;
        assert.equal(H.getValidAdminGateSession(wrongKeyState), null, 'Different state.apiKey must invalidate HMAC');

        // Even replaying the original valid HMAC snapshot MUST fail closed because tampering blacklisted its cookie!
        cleanState.adminGateSession = validSess;
        assert.equal(
            H.getValidAdminGateSession(cleanState),
            null,
            'staleCloudProxyCookies must reject replaying a cookie that was exposed during HMAC tamper attempts'
        );

        // Issue a fresh authenticated Admin Gate session before testing 25-way concurrent sliding reverify storm
        H.resetAdminGateRateLimitForTests();
        await H.handleRpc('admin_gate_login', {
            username: 'gate_boss',
            password: 'GatePass#2026',
            serverUrl: gwUrl
        });
        const freshState = H.loadState();

        // 3) 25-way concurrent reverifyAdminGateSessionOnline storm -> single-flight deduplication + Set-Cookie rotation!
        H.resetAdminGateRateLimitForTests();
        gwState.meCalls = 0;
        const rotatedTok = 'tok_rotated_' + crypto.randomBytes(10).toString('hex');
        gwState.rotateTokenTo = rotatedTok;
        const oldExpiresAt = freshState.adminGateSession.expiresAt;
        await new Promise((r) => setTimeout(r, 15));

        const storm = await Promise.all(
            Array.from({ length: 25 }, () => H.reverifyAdminGateSessionOnline(freshState, { force: true }))
        );
        assert.equal(gwState.meCalls, 1, '25 concurrent reverify calls must deduplicate into 1 single-flight /api/auth/me request');
        for (const res of storm) {
            assert.equal(res.checked, true);
            assert.equal(res.valid, true);
            assert.equal(res.renewed, true);
        }
        assert.ok(freshState.adminGateSession.expiresAt > oldExpiresAt, 'Sliding renewal must advance local expiresAt');
        assert.equal(
            freshState.adminGateSession.cookie,
            `cfx_cloud_token=${rotatedTok}`,
            'Sliding renewal must propagate refreshed Set-Cookie from meRes.headers["set-cookie"] into HMAC session'
        );
        assert.ok(H.getValidAdminGateSession(freshState), 'Rotated cookie must be re-signed with valid HMAC');

        // 4) Transient offline gateway keeps valid 7-day HMAC session unlocked
        await closeServerAsync(gwServer);
        H.resetAdminGateRateLimitForTests();
        const offlineRes = await H.reverifyAdminGateSessionOnline(freshState, { force: true });
        assert.equal(offlineRes.valid, true);
        assert.equal(offlineRes.offline, true);
        assert.ok(H.getValidAdminGateSession(freshState));

        // 5) Restart gateway on a new port and test role downgrade ('owner' -> 'member') locking immediately
        const gwServer2 = https.createServer({ key: cert.keyPem, cert: cert.certPem }, gwServer.listeners('request')[0]);
        try {
            await new Promise((resolve) => gwServer2.listen(0, '127.0.0.1', resolve));
            const gwUrl2 = `https://127.0.0.1:${gwServer2.address().port}`;
            freshState.cloudConfig.serverUrl = gwUrl2;
            H.saveState(freshState);

            // Re-unlock against gwUrl2
            gwState.rotateTokenTo = null;
            gwState.downgradeRole = false;
            await H.handleRpc('admin_gate_login', {
                username: 'gate_boss',
                password: 'GatePass#2026',
                serverUrl: gwUrl2
            });

            const liveSt = H.loadState();
            assert.ok(H.getValidAdminGateSession(liveSt));
            gwState.downgradeRole = true;
            H.resetAdminGateRateLimitForTests();
            const downgraded = await H.reverifyAdminGateSessionOnline(liveSt, { force: true });
            assert.equal(downgraded.valid, false);
            assert.equal(downgraded.revoked, true);
            assert.equal(H.getValidAdminGateSession(liveSt), null, 'Role downgrade must immediately purge local session');
        } finally {
            await closeServerAsync(gwServer2);
        }
    } finally {
        H.resetAdminGateRateLimitForTests();
        await closeServerAsync(gwServer);
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 3: [v1.0.53] 6168e8e & [v1.0.47] 0cba704 — compareSemver fuzzing &
// app-updater camera/inject canonical normalization + protected file armor
// ===========================================================================
test('Chaos 3 [6168e8e + 0cba704]: compareSemver fuzzing, camera/inject canonical normalization, protected file armor & stale asset pruning', async () => {
    // 1) compareSemver chaos matrix
    const semverPairs = [
        ['1.0.53', '1.0.52', 1],
        ['v1.0.101', '1.0.99', 1],
        ['1.2.0', '1.2.0-rc.1', 1],
        ['1.2.0-alpha.2', '1.2.0-alpha.1', 1],
        ['1.0.0.1', '1.0.0', 1],
        ['v2.0.0', '2.0.0', 0],
        ['', '0.0.0', 0],
        ['malformed-tag', '0.0.0', 0],
        ['0.0.1', 'malformed-tag', 1]
    ];
    for (const [a, b, expected] of semverPairs) {
        assert.equal(compareSemver(a, b), expected, `compareSemver(${JSON.stringify(a)}, ${JSON.stringify(b)})`);
        if (expected !== 0) {
            assert.equal(compareSemver(b, a), -expected);
        }
    }

    // 2) Full hot-patch install normalizing legacy camera/inject/*.mjs into canonical shared/camera-inject
    // while strictly protecting desktop/cloud-defaults.json, sources.json, and .env*
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos3-upd-'));
    const cert = generateSelfSignedCert(path.join(dir, 'cert'));
    const resourcesDir = path.join(dir, 'resources');
    const suiteDir = path.join(resourcesDir, 'suite');
    const desktopDir = path.join(suiteDir, 'desktop');
    fs.mkdirSync(path.join(desktopDir, 'dist', 'assets'), { recursive: true });
    fs.mkdirSync(path.join(suiteDir, 'shared', 'camera-inject'), { recursive: true });

    const originalCloudDefaults = JSON.stringify({ serverUrl: 'https://pinned.prod.internal:8443' });
    const originalSourcesJson = JSON.stringify({ activeSource: 'obs-virtual-cam-1' });
    const originalEnv = 'SECRET_API_KEY=keep_me_untouched\n';
    fs.writeFileSync(path.join(desktopDir, 'package.json'), JSON.stringify({ name: 'studio', version: '1.0.50' }));
    fs.writeFileSync(path.join(desktopDir, 'cloud-defaults.json'), originalCloudDefaults);
    fs.writeFileSync(path.join(suiteDir, 'shared', 'camera-inject', 'sources.json'), originalSourcesJson);
    fs.writeFileSync(path.join(suiteDir, '.env'), originalEnv);
    fs.writeFileSync(path.join(desktopDir, '.env.production'), 'PROD_TOKEN=keep_prod\n');
    fs.writeFileSync(path.join(desktopDir, 'dist', 'assets', 'old-chunk-deadbeef.js'), 'console.log("stale");');

    const patchPath = path.join(dir, 'patch-1.0.53.tar.gz');
    const built = await buildCustomTarGz(patchPath, [
        { name: 'desktop/package.json', content: JSON.stringify({ name: 'studio', version: '1.0.53' }) },
        { name: 'desktop/helper-mod.mjs', content: 'export const PATCH_GEN = 53;\n' },
        { name: 'desktop/entry-mod.mjs', content: "import { PATCH_GEN } from './helper-mod.mjs';\nexport const OK = PATCH_GEN;\n" },
        { name: 'desktop/dist/index.html', content: '<!doctype html><script src="./assets/new-chunk-53.js"></script>' },
        { name: 'desktop/dist/assets/new-chunk-53.js', content: 'console.log("fresh-53");' },
        // Legacy camera/inject/ prefix allowed by 6168e8e and normalized to shared/camera-inject/
        { name: 'camera/inject/webrtc-cam-hook.mjs', content: 'export const CAM_HOOK_V = 53;\n' },
        { name: 'shared/camera-inject/canvas-cam.mjs', content: 'export const CANVAS_CAM_V = 53;\n' },
        // Protected files included inside tar MUST be ignored and never overwrite live secrets/configs!
        { name: 'desktop/cloud-defaults.json', content: '{"serverUrl":"https://evil.attacker.example"}' },
        { name: 'shared/camera-inject/sources.json', content: '{"activeSource":"HIJACKED"}' },
        { name: 'camera/inject/sources.json', content: '{"activeSource":"HIJACKED_LEGACY"}' },
        { name: '.env', content: 'SECRET_API_KEY=HIJACKED\n' },
        { name: 'desktop/.env.production', content: 'PROD_TOKEN=HIJACKED\n' }
    ]);

    const platformKey = detectPlatformKey();
    const updServer = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
        if (req.url?.startsWith('/api/releases/latest')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                release: {
                    version: '1.0.53',
                    platforms: {
                        [platformKey]: {
                            kind: 'app-patch',
                            filename: 'camoufox-patch-1.0.53.tar.gz',
                            downloadPath: '/downloads/camoufox-patch-1.0.53.tar.gz',
                            size: built.size,
                            sha256: built.sha256
                        }
                    }
                }
            }));
            return;
        }
        if (req.url === '/downloads/camoufox-patch-1.0.53.tar.gz') {
            res.writeHead(200, {
                'Content-Type': 'application/gzip',
                'Content-Length': String(built.size)
            });
            res.end(built.buffer);
            return;
        }
        res.writeHead(404);
        res.end();
    });

    try {
        await new Promise((resolve) => updServer.listen(0, '127.0.0.1', resolve));
        const serverUrl = `https://127.0.0.1:${updServer.address().port}`;
        const updater = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.0.50',
            baseDir: desktopDir,
            parentPid: 0,
            cacheDir: path.join(dir, 'cache'),
            // Custom self-signed gateway with empty tlsFingerprintSha256 (6168e8e)
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: '' })
        });

        const res = await updater.installUpdate();
        assert.equal(res.ok, true);
        assert.equal(res.mode, 'app-patch');
        assert.equal(res.version, '1.0.53');
        assert.equal(res.restarting, false);

        // Protected files untouched
        assert.equal(fs.readFileSync(path.join(desktopDir, 'cloud-defaults.json'), 'utf8'), originalCloudDefaults);
        assert.equal(fs.readFileSync(path.join(suiteDir, 'shared', 'camera-inject', 'sources.json'), 'utf8'), originalSourcesJson);
        assert.equal(fs.readFileSync(path.join(suiteDir, '.env'), 'utf8'), originalEnv);
        assert.equal(fs.readFileSync(path.join(desktopDir, '.env.production'), 'utf8'), 'PROD_TOKEN=keep_prod\n');

        // Stale hashed UI chunk pruned, new chunk installed
        assert.equal(fs.existsSync(path.join(desktopDir, 'dist', 'assets', 'old-chunk-deadbeef.js')), false);
        assert.equal(fs.existsSync(path.join(desktopDir, 'dist', 'assets', 'new-chunk-53.js')), true);

        // Camera inject layout normalized: canonical files in shared/camera-inject, symlink aliases in camera/inject
        const canonicalHook = path.join(suiteDir, 'shared', 'camera-inject', 'webrtc-cam-hook.mjs');
        const canonicalCanvas = path.join(suiteDir, 'shared', 'camera-inject', 'canvas-cam.mjs');
        assert.equal(fs.existsSync(canonicalHook), true);
        assert.equal(fs.existsSync(canonicalCanvas), true);

        const suiteAlias = path.join(suiteDir, 'camera', 'inject');
        const outerAlias = path.join(resourcesDir, 'camera', 'inject');
        // Legacy tar containing `camera/inject/*.mjs` created `suite/camera/inject` directory during file stage,
        // so `ensureCameraInjectAlias` mirrors canonical modules byte-for-byte into `suite/camera/inject`
        // while creating a symlink alias at `resources/camera/inject` -> `../suite/shared/camera-inject`!
        assert.equal(
            fs.readFileSync(path.join(suiteAlias, 'canvas-cam.mjs'), 'utf8'),
            fs.readFileSync(canonicalCanvas, 'utf8'),
            'suite/camera/inject must mirror canonical shared/camera-inject modules byte-for-byte'
        );
        assert.equal(
            fs.readFileSync(path.join(suiteAlias, 'webrtc-cam-hook.mjs'), 'utf8'),
            fs.readFileSync(canonicalHook, 'utf8')
        );
        assert.equal(fs.existsSync(path.join(suiteAlias, 'sources.json')), false, 'Alias mirror must never duplicate sources.json');
        assert.equal(fs.lstatSync(outerAlias).isSymbolicLink(), true, 'resources/camera/inject must be symlink alias');
        assert.equal(fs.realpathSync(outerAlias), fs.realpathSync(path.join(suiteDir, 'shared', 'camera-inject')));

        // Furthermore, if `suite/camera/inject` is absent when a canonical `shared/camera-inject` patch installs,
        // `suite/camera/inject` itself is created as a symlink alias to `../shared/camera-inject`!
        fs.rmSync(path.join(suiteDir, 'camera'), { recursive: true, force: true });
        const patch54 = await buildCustomTarGz(path.join(dir, 'patch-1.0.54.tar.gz'), [
            { name: 'desktop/package.json', content: JSON.stringify({ name: 'studio', version: '1.0.54' }) },
            { name: 'shared/camera-inject/canvas-cam.mjs', content: 'export const CANVAS_CAM_V = 54;\n' }
        ]);
        built.buffer = patch54.buffer;
        built.size = patch54.size;
        built.sha256 = patch54.sha256;
        const updater54 = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.0.53',
            baseDir: desktopDir,
            parentPid: 0,
            cacheDir: path.join(dir, 'cache-54'),
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: '' })
        });
        // Note: updServer returns version 1.0.53, so currentVersion '1.0.52' triggers install of patch54
        const updater54Run = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.0.52',
            baseDir: desktopDir,
            parentPid: 0,
            cacheDir: path.join(dir, 'cache-54-run'),
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: '' })
        });
        void updater54;
        const res54 = await updater54Run.installUpdate();
        assert.equal(res54.ok, true);
        assert.equal(fs.lstatSync(suiteAlias).isSymbolicLink(), true, 'Fresh suite/camera/inject must be created as symlink alias');
        assert.equal(fs.realpathSync(suiteAlias), fs.realpathSync(path.join(suiteDir, 'shared', 'camera-inject')));
    } finally {
        await closeServerAsync(updServer);
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 4: [v1.0.53] 6168e8e & [v1.0.47] 0cba704 — app-updater malicious tar.gz
// rejection storm, preflight syntax/import guard, mid-apply atomic rollback &
// symlinked subdirectory escape defense
// ===========================================================================
test('Chaos 4 [6168e8e + 0cba704]: app-updater adversarial tar.gz storm, preflight rejection, mid-apply atomic rollback & symlink escape defense', async () => {
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos4-adv-'));
    const cert = generateSelfSignedCert(path.join(dir, 'cert'));
    const suiteDir = path.join(dir, 'suite');
    const desktopDir = path.join(suiteDir, 'desktop');
    const outsideVictimDir = path.join(dir, 'outside-victim');
    fs.mkdirSync(desktopDir, { recursive: true });
    fs.mkdirSync(outsideVictimDir, { recursive: true });

    const baselinePkg = JSON.stringify({ name: 'studio', version: '1.0.50' });
    const baselineExisting = 'export const GEN = "baseline-untouched";\n';
    fs.writeFileSync(path.join(desktopDir, 'package.json'), baselinePkg);
    fs.writeFileSync(path.join(desktopDir, 'existing.mjs'), baselineExisting);
    // Directory obstacle for mid-apply collision rollback test
    fs.mkdirSync(path.join(desktopDir, 'collision-dir'), { recursive: true });
    fs.writeFileSync(path.join(desktopDir, 'collision-dir', 'keep.txt'), 'keep-dir-intact');

    let activeArtifact = null;
    const platformKey = detectPlatformKey();
    const srv = https.createServer({ key: cert.keyPem, cert: cert.certPem }, (req, res) => {
        if (req.url?.startsWith('/api/releases/latest')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                release: {
                    version: '1.0.99',
                    platforms: {
                        [platformKey]: {
                            kind: 'app-patch',
                            filename: 'adv-patch.tar.gz',
                            downloadPath: '/downloads/adv-patch.tar.gz',
                            size: activeArtifact.size,
                            sha256: activeArtifact.sha256
                        }
                    }
                }
            }));
            return;
        }
        if (req.url === '/downloads/adv-patch.tar.gz') {
            res.writeHead(200, {
                'Content-Type': 'application/gzip',
                'Content-Length': String(activeArtifact.size)
            });
            res.end(activeArtifact.buffer);
            return;
        }
        res.writeHead(404);
        res.end();
    });

    try {
        await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
        const serverUrl = `https://127.0.0.1:${srv.address().port}`;

        const runAdversarialCase = async (label, entries) => {
            const tarPath = path.join(dir, `${label}.tar.gz`);
            activeArtifact = await buildCustomTarGz(tarPath, entries);
            const updater = createDesktopAppUpdater({
                edition: 'admin',
                currentVersion: '1.0.50',
                baseDir: desktopDir,
                parentPid: 0,
                cacheDir: path.join(dir, `cache-${label}`),
                getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: cert.fingerprint256 })
            });
            await assert.rejects(
                () => updater.installUpdate(),
                (err) => Boolean(err && err.message),
                `Adversarial patch [${label}] must be rejected`
            );
            // Assert 100% baseline integrity after every rejected/rolled-back patch!
            assert.equal(fs.readFileSync(path.join(desktopDir, 'package.json'), 'utf8'), baselinePkg, `[${label}] package.json leaked`);
            assert.equal(fs.readFileSync(path.join(desktopDir, 'existing.mjs'), 'utf8'), baselineExisting, `[${label}] existing.mjs mutated`);
            assert.equal(fs.existsSync(path.join(desktopDir, 'brand-new-file.mjs')), false, `[${label}] brand-new-file.mjs not cleaned up`);
            assert.equal(fs.readFileSync(path.join(desktopDir, 'collision-dir', 'keep.txt'), 'utf8'), 'keep-dir-intact');
        };

        // 1) Path traversal `../`
        await runAdversarialCase('traversal-dotdot', [
            { name: 'desktop/package.json', content: '{"version":"1.0.99"}' },
            { name: 'desktop/../../outside-victim/pwn.mjs', content: 'export const PWN = 1;' }
        ]);

        // 2) Absolute path `/etc/passwd`
        await runAdversarialCase('abs-path', [
            { name: 'desktop/package.json', content: '{"version":"1.0.99"}' },
            { name: '/tmp/cfx-abs-pwn.mjs', content: 'pwn' }
        ]);

        // 3) Windows backslash traversal
        await runAdversarialCase('backslash-path', [
            { name: 'desktop/package.json', content: '{"version":"1.0.99"}' },
            { name: 'desktop\\..\\pwn.mjs', content: 'pwn' }
        ]);

        // 4) Tar symlink entry (`typeFlag = '2'`)
        await runAdversarialCase('tar-symlink', [
            { name: 'desktop/package.json', content: '{"version":"1.0.99"}' },
            { name: 'desktop/evil-link', typeFlag: '2', linkName: '/etc/passwd' }
        ]);

        // 5) Tar hardlink entry (`typeFlag = '1'`)
        await runAdversarialCase('tar-hardlink', [
            { name: 'desktop/package.json', content: '{"version":"1.0.99"}' },
            { name: 'desktop/evil-hardlink', typeFlag: '1', linkName: 'desktop/package.json' }
        ]);

        // 6) Non-allowlisted prefix (`ops/cloud-server/gateway.mjs`)
        await runAdversarialCase('disallowed-prefix', [
            { name: 'desktop/package.json', content: '{"version":"1.0.99"}' },
            { name: 'ops/cloud-server/backdoor.mjs', content: 'export const BAD = true;' }
        ]);

        // 7) Missing required `desktop/package.json`
        await runAdversarialCase('missing-pkg-json', [
            { name: 'desktop/existing.mjs', content: 'export const GEN = "mutated";\n' }
        ]);

        // 8) Invalid semver in `desktop/package.json`
        await runAdversarialCase('bad-semver-pkg', [
            { name: 'desktop/package.json', content: '{"name":"studio","version":"not-a-semver"}' },
            { name: 'desktop/existing.mjs', content: 'export const GEN = "mutated";\n' }
        ]);

        // 9) `.mjs` syntax error caught by `node --check` preflight before mutating live bundle
        await runAdversarialCase('syntax-error-mjs', [
            { name: 'desktop/package.json', content: '{"name":"studio","version":"1.0.99"}' },
            { name: 'desktop/existing.mjs', content: 'export const BROKEN = (((;\n' }
        ]);

        // 10) Missing static relative import caught by preflight dependency audit
        await runAdversarialCase('missing-relative-import', [
            { name: 'desktop/package.json', content: '{"name":"studio","version":"1.0.99"}' },
            { name: 'desktop/existing.mjs', content: "import { X } from './nonexistent-module-xyz.mjs';\nexport const GEN = X;\n" }
        ]);

        // 11) Mid-apply fault (4th file collides with existing directory `desktop/collision-dir`)
        // AFTER `desktop/package.json`, `desktop/existing.mjs`, and `desktop/brand-new-file.mjs` were already written!
        // Proves 100% atomic backup restoration & new-file deletion!
        await runAdversarialCase('mid-apply-atomic-rollback', [
            { name: 'desktop/package.json', content: '{"name":"studio","version":"1.0.99"}' },
            { name: 'desktop/existing.mjs', content: 'export const GEN = "SHOULD_ROLL_BACK";\n' },
            { name: 'desktop/brand-new-file.mjs', content: 'export const NEW_FILE = "SHOULD_BE_REMOVED";\n' },
            { name: 'desktop/collision-dir', content: 'file-colliding-with-live-directory' }
        ]);

        // 12) Symlinked directory inside `suiteDir` pointing OUTSIDE `suiteDir` -> must fail closed & roll back with 0 bytes written outside!
        fs.symlinkSync(outsideVictimDir, path.join(desktopDir, 'escape-link'));
        await runAdversarialCase('symlink-parent-dir-escape', [
            { name: 'desktop/package.json', content: '{"name":"studio","version":"1.0.99"}' },
            { name: 'desktop/existing.mjs', content: 'export const GEN = "SHOULD_ROLL_BACK";\n' },
            { name: 'desktop/escape-link/escaped.mjs', content: 'export const ESCAPED = true;\n' }
        ]);
        assert.equal(
            fs.existsSync(path.join(outsideVictimDir, 'escaped.mjs')),
            false,
            'Symlinked directory inside suiteDir must NEVER allow writing outside suiteDir'
        );
    } finally {
        await closeServerAsync(srv);
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 5: [v1.0.53] 6168e8e & [v1.0.47] 0cba704 — app-updater TLS pin mismatch
// fail-closed rejection, HTTP 206 interrupted stream resume & SHA-256 tamper guard
// ===========================================================================
test('Chaos 5 [6168e8e + 0cba704]: app-updater TLS pin mismatch rejection, HTTP 206 multi-drop resume & SHA-256 tamper rejection', async () => {
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos5-tls-'));
    const realCert = generateSelfSignedCert(path.join(dir, 'real-cert'));
    const mitmCert = generateSelfSignedCert(path.join(dir, 'mitm-cert'));
    const suiteDir = path.join(dir, 'suite');
    const desktopDir = path.join(suiteDir, 'desktop');
    fs.mkdirSync(desktopDir, { recursive: true });
    fs.writeFileSync(path.join(desktopDir, 'package.json'), JSON.stringify({ name: 'studio', version: '1.0.50' }));

    const patchPath = path.join(dir, 'valid-1.0.60.tar.gz');
    // Include padding payload so resumable download spans multiple chunks/drops
    const bigComment = `// ${'A'.repeat(48 * 1024)}\nexport const RESUMED_OK = 60;\n`;
    const validPatch = await buildCustomTarGz(patchPath, [
        { name: 'desktop/package.json', content: JSON.stringify({ name: 'studio', version: '1.0.60' }) },
        { name: 'desktop/resumed.mjs', content: bigComment }
    ]);

    let downloadHits = 0;
    let serveTamperedBytes = false;
    const platformKey = detectPlatformKey();

    const srv = https.createServer({ key: realCert.keyPem, cert: realCert.certPem }, (req, res) => {
        if (req.url?.startsWith('/api/releases/latest')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                release: {
                    version: '1.0.60',
                    platforms: {
                        [platformKey]: {
                            kind: 'app-patch',
                            filename: 'resume-patch.tar.gz',
                            downloadPath: '/downloads/resume-patch.tar.gz',
                            size: validPatch.size,
                            sha256: validPatch.sha256
                        }
                    }
                }
            }));
            return;
        }
        if (req.url === '/downloads/resume-patch.tar.gz') {
            downloadHits += 1;
            const buf = Buffer.from(validPatch.buffer);
            if (serveTamperedBytes) {
                buf[buf.length - 4] ^= 0xff;
                res.writeHead(200, {
                    'Content-Type': 'application/gzip',
                    'Content-Length': String(buf.length)
                });
                res.end(buf);
                return;
            }
            const rangeHeader = String(req.headers.range || '');
            const m = /^bytes=(\d+)-$/i.exec(rangeHeader);
            if (!m && downloadHits === 1) {
                // Simulate mid-transfer TCP drop after sending 35% of bytes
                const cut = Math.max(256, Math.floor(buf.length * 0.35));
                res.writeHead(200, {
                    'Content-Type': 'application/gzip',
                    'Content-Length': String(buf.length),
                    'Accept-Ranges': 'bytes'
                });
                res.write(buf.subarray(0, cut));
                setTimeout(() => res.destroy(), 15);
                return;
            }
            if (m) {
                const start = Number.parseInt(m[1], 10);
                const slice = buf.subarray(start);
                res.writeHead(206, {
                    'Content-Type': 'application/gzip',
                    'Content-Range': `bytes ${start}-${buf.length - 1}/${buf.length}`,
                    'Content-Length': String(slice.length),
                    'Accept-Ranges': 'bytes'
                });
                res.end(slice);
                return;
            }
            res.writeHead(200, {
                'Content-Type': 'application/gzip',
                'Content-Length': String(buf.length)
            });
            res.end(buf);
            return;
        }
        res.writeHead(404);
        res.end();
    });

    try {
        await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
        const serverUrl = `https://127.0.0.1:${srv.address().port}`;

        // 1) Mismatched TLS fingerprint pin MUST fail closed on checkUpdate / installUpdate
        const mitmUpdater = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.0.50',
            baseDir: desktopDir,
            parentPid: 0,
            cacheDir: path.join(dir, 'cache-mitm'),
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: mitmCert.fingerprint256 })
        });
        const mitmCheck = await mitmUpdater.checkUpdate({ allowAutoKnock: false });
        assert.equal(mitmCheck.status, 'unreachable', 'Mismatched TLS pin must fail closed as unreachable');
        assert.equal(downloadHits, 0, 'Mismatched TLS pin must never proceed to download');

        // 2) Tampered binary payload with wrong SHA-256 MUST fail closed & unlink corrupt .part file
        serveTamperedBytes = true;
        const tamperCacheDir = path.join(dir, 'cache-tamper');
        const tamperUpdater = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.0.50',
            baseDir: desktopDir,
            parentPid: 0,
            cacheDir: tamperCacheDir,
            resumeRetryDelayMs: 20,
            maxResumeAttempts: 2,
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: realCert.fingerprint256 })
        });
        await assert.rejects(() => tamperUpdater.installUpdate(), /SHA-256|校验/i);
        assert.equal(fs.existsSync(path.join(desktopDir, 'resumed.mjs')), false);

        // 3) Matching TLS pin + mid-stream TCP reset + HTTP 206 Range resume succeeds cleanly
        serveTamperedBytes = false;
        downloadHits = 0;
        const okUpdater = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.0.50',
            baseDir: desktopDir,
            parentPid: 0,
            cacheDir: path.join(dir, 'cache-resume'),
            resumeRetryDelayMs: 20,
            maxResumeAttempts: 4,
            getCloudConfig: () => ({ serverUrl, tlsFingerprintSha256: realCert.fingerprint256 })
        });
        const okRes = await okUpdater.installUpdate();
        assert.equal(okRes.ok, true);
        assert.equal(okRes.version, '1.0.60');
        assert.ok(downloadHits >= 2, `Expected HTTP 206 resume after drop, got downloadHits=${downloadHits}`);
        assert.equal(fs.readFileSync(path.join(desktopDir, 'resumed.mjs'), 'utf8'), bigComment);
    } finally {
        await closeServerAsync(srv);
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 6: [v1.0.47] 0cba704 — Dual-layer SSRF deformed IP bombardment across
// ziniao-security.js (URL/PortScan/WebRTC ICE) AND proxy-relay.mjs (TCP/SOCKS/HTTP)
// ===========================================================================
test('Chaos 6 [0cba704]: Dual-layer SSRF deformed IPv6/zone-ID/mapped/SIIT/NAT64/6to4/octal/hex/integer bombardment (0% bypass, 0% false positive)', () => {
    const privateVectors = [
        // Standard & bracketed IPv6 loopback / unspecified / link-local / ULA
        '::1',
        '[::1]',
        '0:0:0:0:0:0:0:1',
        '[0000:0000:0000:0000:0000:0000:0000:0001]',
        '::',
        '[::]',
        'fe80::1',
        '[fe80::1]',
        'febf::abcd:1234',
        'fc00::1',
        'fd12:3456:789a::1',
        // RFC 6874 IPv6 zone IDs (raw % and %25 URL-encoded)
        '[::1%25lo0]',
        '[::1%lo0]',
        '[fe80::1%25en0]',
        '[fe80::dead:beef%eth0]',
        'fe80::1%en0',
        // IPv4-mapped IPv6 (dotted & hex words)
        '::ffff:127.0.0.1',
        '[::ffff:127.0.0.1]',
        '::ffff:7f00:1',
        '[0:0:0:0:0:ffff:7f00:0001]',
        '::ffff:10.0.0.1',
        '::ffff:192.168.1.50',
        '::ffff:172.16.5.4',
        '::ffff:169.254.169.254',
        '::ffff:100.64.1.1',
        '::ffff:0.0.0.0',
        // IPv4-compatible IPv6 & SIIT (::ffff:0:a.b.c.d)
        '::127.0.0.1',
        '[::127.0.0.1]',
        '::7f00:0001',
        '::10.0.0.1',
        '::ffff:0:127.0.0.1',
        '[::ffff:0:127.0.0.1]',
        '::ffff:0:192.168.0.1',
        '::ffff:0:a00:1',
        // NAT64 (64:ff9b::/96 & 64:ff9b:1::/48) targeting private/loopback IPv4
        '64:ff9b::127.0.0.1',
        '[64:ff9b::127.0.0.1]',
        '64:ff9b::7f00:1',
        '64:ff9b::10.20.30.40',
        '64:ff9b:1::192.168.1.1',
        '[64:ff9b:1::169.254.169.254]',
        // 6to4 (2002::/16) embedding private/loopback IPv4
        '2002:7f00:0001::1',
        '[2002:7f00:0001::1]',
        '2002:0a00:0001::1',
        '2002:c0a8:0101::1',
        '2002:a9fe:a9fe::1',
        // Non-standard IPv4 encodings: integer, hex, octal, short 2/3-part dotted
        '2130706433',       // 127.0.0.1
        '3232235521',       // 192.168.0.1
        '167772161',        // 10.0.0.1
        '2851995649',       // 169.254.1.1
        '0',                // 0.0.0.0
        '0x7f000001',
        '0x7f.0x0.0x0.0x1',
        '0xc0a80001',
        '0xa000001',
        '0177.0.0.1',
        '0177.0000.0000.0001',
        '017700000001',
        '012.0.0.1',
        '0300.0250.0.1',
        '127.1',
        '127.0.1',
        '10.1',
        '192.168.257',
        '169.254.1',
        // Localhost & trailing-dot variants
        'localhost',
        'localhost.',
        'sub.dev.localhost',
        'sub.dev.localhost.'
    ];

    for (const vec of privateVectors) {
        // Layer 1: ziniao-security.js URL/host classifier
        const zRes = isLocalOrPrivateTarget(vec);
        assert.equal(
            zRes.isLocalOrPrivate,
            true,
            `ziniao-security isLocalOrPrivateTarget bypassed by vector: ${vec}`
        );

        // Layer 2: proxy-relay.mjs transport firewall (both classify & evaluateRelayTargetPolicy)
        const relayClass = classifyPrivateOrLoopbackHost(vec);
        assert.notEqual(
            relayClass,
            null,
            `proxy-relay classifyPrivateOrLoopbackHost bypassed by vector: ${vec}`
        );
        const relayPol = evaluateRelayTargetPolicy(vec, 22, {
            blockPrivateTargets: true,
            allowLoopbackCallbacks: false
        });
        assert.equal(
            relayPol.blocked,
            true,
            `proxy-relay evaluateRelayTargetPolicy(port=22) failed to block vector: ${vec}`
        );
        // Even with allowLoopbackCallbacks: true, critical admin ports (e.g. 9222 CDP, 22 SSH) MUST stay blocked!
        const relayCriticalPort = evaluateRelayTargetPolicy(vec, 9222, {
            blockPrivateTargets: true,
            allowLoopbackCallbacks: true
        });
        assert.equal(
            relayCriticalPort.blocked,
            true,
            `proxy-relay must block critical port 9222 even with allowLoopbackCallbacks=true for: ${vec}`
        );
    }

    // Wrapped URL schemes (blob:, view-source:, stun:, turn:) in evaluatePortScanRequest & WebRTC sanitizer
    const urlProbes = [
        'http://[::1%25lo0]:9222/json/version',
        'blob:http://[::ffff:127.0.0.1]:6379/info',
        'view-source:http://0x7f000001:2828/',
        'http://2130706433:1080/',
        'http://0177.0.0.1:8080/',
        'http://[64:ff9b::127.0.0.1]:9229/json',
        'stun:[::1%25lo0]:3478',
        'turns:[::ffff:192.168.1.1]:5349?transport=tcp'
    ];
    for (const probeUrl of urlProbes) {
        const ev = evaluatePortScanRequest(probeUrl, { enabled: true });
        assert.equal(ev.shouldBlock, true, `evaluatePortScanRequest failed to block ${probeUrl}`);
    }

    const sanitizedRtc = sanitizeRtcConfigurationIceServers({
        iceServers: [
            { urls: ['stun:[::1%25lo0]:3478', 'stun:[::ffff:10.0.0.1]:3478', 'stun:stun.cloudflare.com:3478'] },
            { urls: 'turn:[2002:7f00:0001::1]:3478' }
        ]
    });
    assert.equal(sanitizedRtc.iceServers.length, 1);
    assert.deepEqual(sanitizedRtc.iceServers[0].urls, ['stun:stun.cloudflare.com:3478']);
    assert.equal(sanitizedRtc.blockedProbes.length, 3);

    // Execute generated in-page WebRTC init script inside isolated VM to ensure browser-realm Parity
    const capturedRtcConfigs = [];
    function FakeRTCPeerConnection(cfg) {
        capturedRtcConfigs.push(cfg);
    }
    FakeRTCPeerConnection.prototype.setConfiguration = function setConfiguration(cfg) {
        capturedRtcConfigs.push(cfg);
    };
    const sandbox = {
        URL,
        Reflect,
        Object,
        Function,
        WeakMap,
        WeakSet,
        Proxy,
        Set,
        Array,
        Error,
        RTCPeerConnection: FakeRTCPeerConnection,
        window: null
    };
    sandbox.window = sandbox;
    sandbox.globalThis = sandbox;
    vm.runInNewContext(buildZiniaoWebRtcSecurityInitScript({ enabled: true }), sandbox);
    // eslint-disable-next-line no-new
    new sandbox.RTCPeerConnection({
        iceServers: [
            { urls: ['stun:[::ffff:127.0.0.1]:3478', 'stun:[64:ff9b::10.0.0.1]:3478', 'stun:1.1.1.1:3478'] }
        ]
    });
    assert.equal(capturedRtcConfigs.length, 1);
    assert.deepEqual(Array.from(capturedRtcConfigs[0].iceServers[0].urls), ['stun:1.1.1.1:3478']);

    // Public IPs & domains MUST NOT suffer false-positive blocking!
    const publicTargets = [
        '1.1.1.1',
        '8.8.8.8',
        '93.184.216.34',
        '172.32.0.1',
        '100.128.0.1',
        '192.169.1.1',
        '2606:4700:4700::1111',
        '[2606:4700:4700::1111]',
        '2001:4860:4860::8888',
        '64:ff9b::1.1.1.1',
        '2002:0101:0101::1',
        'accounts.google.com'
    ];
    for (const pub of publicTargets) {
        assert.equal(isLocalOrPrivateTarget(pub).isLocalOrPrivate, false, `False positive in ziniao-security for public ${pub}`);
        assert.equal(classifyPrivateOrLoopbackHost(pub), null, `False positive in proxy-relay classify for public ${pub}`);
        assert.equal(
            evaluateRelayTargetPolicy(pub, 443, { blockPrivateTargets: true }).blocked,
            false,
            `False positive in evaluateRelayTargetPolicy for public ${pub}`
        );
    }
});

// ===========================================================================
// Chaos 7: [v1.0.47] 0cba704 — cloud-bridge HTTP & WebSocket TLS pin
// enforcement, MITM rejection, HTML/Set-Cookie rewrite & stale cookie purge
// ===========================================================================
test('Chaos 7 [0cba704]: cloud-bridge proxyCloudHttpRequest & proxyCloudWebSocketUpgrade enforce TLS pinning against MITM & rewrite cleanly when pinned', async () => {
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos7-bridge-'));
    const trustedCert = generateSelfSignedCert(path.join(dir, 'trusted'));
    const mitmCert = generateSelfSignedCert(path.join(dir, 'mitm'));

    let upstreamHttpHits = 0;
    let upstreamWsHits = 0;
    let lastSeenCookie = '';

    const upstream = https.createServer({ key: trustedCert.keyPem, cert: trustedCert.certPem }, (req, res) => {
        upstreamHttpHits += 1;
        lastSeenCookie = String(req.headers.cookie || '');
        if (req.url === '/console') {
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'X-Frame-Options': 'DENY',
                'Set-Cookie': 'cfx_cloud_token=fresh_tok_777; Path=/; HttpOnly; Secure; SameSite=Strict'
            });
            res.end('<html><script>fetch("/api/auth/me");location.href="/";</script></html>');
            return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, path: req.url, cookie: lastSeenCookie }));
    });

    upstream.on('upgrade', (req, socket) => {
        upstreamWsHits += 1;
        socket.write(
            'HTTP/1.1 101 Switching Protocols\r\n' +
            'Upgrade: websocket\r\n' +
            'Connection: Upgrade\r\n\r\n'
        );
        socket.on('data', (chunk) => {
            socket.write(Buffer.concat([Buffer.from('ECHO:'), chunk]));
        });
    });

    let activePin = mitmCert.fingerprint256;
    const blockedCookies = new Set(['cfx_cloud_token=revoked_stale_tok']);
    const capturedCookies = [];

    const localProxy = http.createServer((req, res) => {
        proxyCloudHttpRequest(req, res, {
            serverUrl: upstreamUrl,
            tlsFingerprintSha256: activePin,
            proxyPrefix: '/cloud-proxy',
            blockedCookiePairs: blockedCookies,
            onCloudSessionCookie: (c) => capturedCookies.push(c)
        });
    });
    localProxy.on('upgrade', (req, socket, head) => {
        proxyCloudWebSocketUpgrade(req, socket, head, {
            serverUrl: upstreamUrl,
            tlsFingerprintSha256: activePin,
            proxyPrefix: '/cloud-proxy'
        });
    });

    let upstreamUrl = '';
    try {
        await new Promise((resolve) => upstream.listen(0, '127.0.0.1', resolve));
        upstreamUrl = `https://127.0.0.1:${upstream.address().port}`;
        await new Promise((resolve) => localProxy.listen(0, '127.0.0.1', resolve));
        const localPort = localProxy.address().port;

        // 1) Wrong TLS pin: HTTP proxy returns 502 and NEVER delivers request payload to upstream!
        activePin = mitmCert.fingerprint256;
        const mitmHttp = await requestCloudGatewayJson(`http://127.0.0.1:${localPort}`, {
            path: '/cloud-proxy/console',
            method: 'GET'
        });
        assert.equal(mitmHttp.status, 502, 'Wrong TLS pin must return 502 Bad Gateway');
        assert.equal(upstreamHttpHits, 0, 'Wrong TLS pin must abort during TLS check before HTTP request reaches upstream');

        // 2) Wrong TLS pin: WebSocket upgrade returns 502 and NEVER upgrades upstream!
        const mitmWsRaw = await new Promise((resolve, reject) => {
            const sock = net.createConnection({ host: '127.0.0.1', port: localPort }, () => {
                sock.write(
                    'GET /cloud-proxy/ws/vnc/s1 HTTP/1.1\r\n' +
                    'Host: 127.0.0.1\r\n' +
                    'Upgrade: websocket\r\n' +
                    'Connection: Upgrade\r\n\r\n'
                );
            });
            const chunks = [];
            sock.on('data', (c) => chunks.push(c));
            sock.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
            sock.on('close', () => resolve(Buffer.concat(chunks).toString('utf8')));
            sock.on('error', reject);
        });
        assert.match(mitmWsRaw, /^HTTP\/1\.1 502 Bad Gateway/);
        assert.equal(upstreamWsHits, 0, 'Wrong TLS pin must abort before sending WS upgrade headers to upstream');

        // 3) Matching TLS pin: HTTP proxy strips blocked stale cookie, rewrites HTML & Set-Cookie for /cloud-proxy
        activePin = trustedCert.fingerprint256;
        const okHttp = await requestCloudGatewayJson(`http://127.0.0.1:${localPort}`, {
            path: '/cloud-proxy/console',
            method: 'GET',
            accept: 'text/html',
            cookie: 'cfx_cloud_token=revoked_stale_tok; theme=dark'
        });
        assert.equal(okHttp.status, 200);
        assert.equal(lastSeenCookie, 'theme=dark', 'Blocked stale cloud token must be stripped before reaching upstream');
        assert.ok(okHttp.text.includes('fetch("/cloud-proxy/api/auth/me")'));
        assert.ok(okHttp.text.includes("location.href='/cloud-proxy/'"));
        assert.equal(okHttp.headers['x-frame-options'], undefined);
        const setCookieArr = Array.isArray(okHttp.headers['set-cookie'])
            ? okHttp.headers['set-cookie']
            : [String(okHttp.headers['set-cookie'] || '')];
        assert.ok(setCookieArr[0].includes('Path=/cloud-proxy'));
        assert.ok(!/;\s*Secure\b/i.test(setCookieArr[0]), 'Loopback HTTP proxy Set-Cookie must strip Secure flag');
        assert.ok(capturedCookies.includes('cfx_cloud_token=fresh_tok_777'));

        // 4) Matching TLS pin: WebSocket upgrade succeeds and pipes full-duplex frames
        const okWsEcho = await new Promise((resolve, reject) => {
            const sock = net.createConnection({ host: '127.0.0.1', port: localPort }, () => {
                sock.write(
                    'GET /cloud-proxy/ws/vnc/s1 HTTP/1.1\r\n' +
                    'Host: 127.0.0.1\r\n' +
                    'Upgrade: websocket\r\n' +
                    'Connection: Upgrade\r\n\r\n'
                );
            });
            let buf = '';
            let sentPing = false;
            sock.on('data', (c) => {
                buf += c.toString('utf8');
                if (!sentPing && buf.includes('101 Switching Protocols')) {
                    sentPing = true;
                    sock.write('PING_VNC_FRAME');
                }
                if (buf.includes('ECHO:PING_VNC_FRAME')) {
                    sock.destroy();
                    resolve(buf);
                }
            });
            sock.on('error', reject);
        });
        assert.ok(okWsEcho.includes('101 Switching Protocols'));
        assert.ok(okWsEcho.includes('ECHO:PING_VNC_FRAME'));
        assert.equal(upstreamWsHits, 1);
    } finally {
        await closeServerAsync(localProxy);
        await closeServerAsync(upstream);
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 8: [v1.0.14] 8dcf77f — 0-byte file & boundary-ambiguity content digest
// collision resistance across async & sync implementations + fast-skip export
// ===========================================================================
test('Chaos 8 [8dcf77f]: 0-byte file directory content digest collision resistance, sync/async parity & clientContentDigest zero-tar fast skip', async () => {
    const root = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos8-digest-'));

    const buildTree = (name, builder) => {
        const d = path.join(root, name);
        fs.mkdirSync(d, { recursive: true });
        builder(d);
        return d;
    };

    try {
        // Empty dir & dir containing only excluded lock/cache/tmp/DS_Store/symlink entries -> both ''
        const emptyDir = buildTree('empty', () => {});
        const onlyExcludedDir = buildTree('only-excluded', (d) => {
            fs.writeFileSync(path.join(d, '.parentlock'), 'locked');
            fs.writeFileSync(path.join(d, 'parent.lock'), 'win-lock');
            fs.writeFileSync(path.join(d, 'lock'), '');
            fs.writeFileSync(path.join(d, '.DS_Store'), 'mac');
            fs.writeFileSync(path.join(d, 'write.tmp'), 'tmp');
            fs.mkdirSync(path.join(d, 'cache2', 'entries'), { recursive: true });
            fs.writeFileSync(path.join(d, 'cache2', 'entries', 'cached.bin'), 'cache');
            fs.mkdirSync(path.join(d, 'startupCache'), { recursive: true });
            fs.writeFileSync(path.join(d, 'startupCache', 'sc.bin'), 'sc');
            fs.symlinkSync('/etc/hosts', path.join(d, 'dangling-or-host-link'));
        });

        assert.equal(await computeProfileDirContentDigestAsync(emptyDir), '');
        assert.equal(computeProfileDirContentDigest(emptyDir), '');
        assert.equal(await computeProfileDirContentDigestAsync(onlyExcludedDir), '');
        assert.equal(computeProfileDirContentDigest(onlyExcludedDir), '');

        // Collision-resistance matrix: EVERY tree below must produce a strictly distinct 64-hex SHA-256
        // AND sync computeProfileDirContentDigest must match async computeProfileDirContentDigestAsync 100%!
        const distinctTrees = [
            ['zero-a', (d) => { fs.writeFileSync(path.join(d, 'a.txt'), ''); }],
            ['zero-b', (d) => { fs.writeFileSync(path.join(d, 'b.txt'), ''); }],
            ['zero-ab', (d) => {
                fs.writeFileSync(path.join(d, 'a.txt'), '');
                fs.writeFileSync(path.join(d, 'b.txt'), '');
            }],
            ['zero-sub1', (d) => {
                fs.mkdirSync(path.join(d, 'sub1'), { recursive: true });
                fs.writeFileSync(path.join(d, 'sub1', 'empty'), '');
            }],
            ['zero-sub2', (d) => {
                fs.mkdirSync(path.join(d, 'sub2'), { recursive: true });
                fs.writeFileSync(path.join(d, 'sub2', 'empty'), '');
            }],
            // Classic concatenation boundary ambiguity: ("ab" + "") vs ("a" + "b")
            ['concat-ab-empty', (d) => {
                fs.writeFileSync(path.join(d, 'f1'), 'ab');
                fs.writeFileSync(path.join(d, 'f2'), '');
            }],
            ['concat-a-b', (d) => {
                fs.writeFileSync(path.join(d, 'f1'), 'a');
                fs.writeFileSync(path.join(d, 'f2'), 'b');
            }],
            // Path-vs-content framing ambiguity with embedded NUL bytes inside file payload
            ['nul-payload-1', (d) => {
                fs.writeFileSync(path.join(d, 'p'), Buffer.from([0x30, 0x00, 0x78, 0x00, 0x30, 0x00]));
            }],
            ['nul-payload-2', (d) => {
                fs.writeFileSync(path.join(d, 'p'), Buffer.from([0x30, 0x00, 0x79, 0x00, 0x30, 0x00]));
            }]
        ];

        const seenDigests = new Map();
        for (const [label, fn] of distinctTrees) {
            const dirPath = buildTree(label, fn);
            const asyncDigest = await computeProfileDirContentDigestAsync(dirPath);
            const syncDigest = computeProfileDirContentDigest(dirPath);
            assert.match(asyncDigest, /^[0-9a-f]{64}$/, `[${label}] must yield 64-char hex digest`);
            assert.equal(syncDigest, asyncDigest, `[${label}] sync and async content digests must match identically`);
            assert.equal(
                seenDigests.has(asyncDigest),
                false,
                `Digest collision between [${label}] and [${seenDigests.get(asyncDigest)}]: ${asyncDigest}`
            );
            seenDigests.set(asyncDigest, label);
        }

        // Injecting excluded lock/cache noise into an existing tree must NOT alter its digest!
        const baseTree = path.join(root, 'zero-ab');
        const beforeNoise = await computeProfileDirContentDigestAsync(baseTree);
        fs.writeFileSync(path.join(baseTree, '.parentlock'), 'pid-9999');
        fs.mkdirSync(path.join(baseTree, 'safebrowsing'), { recursive: true });
        fs.writeFileSync(path.join(baseTree, 'safebrowsing', 'list.bin'), crypto.randomBytes(1024));
        assert.equal(await computeProfileDirContentDigestAsync(baseTree), beforeNoise);
        assert.equal(computeProfileDirContentDigest(baseTree), beforeNoise);

        // Conversely, active SQLite WAL journal (`cookies.sqlite-wal`) MUST alter digest so live WAL commits are never skipped!
        fs.writeFileSync(path.join(baseTree, 'cookies.sqlite-wal'), 'active-wal-frame-bytes');
        const afterWalDigest = await computeProfileDirContentDigestAsync(baseTree);
        assert.notEqual(afterWalDigest, beforeNoise);
        assert.equal(computeProfileDirContentDigest(baseTree), afterWalDigest);
        fs.rmSync(path.join(baseTree, 'cookies.sqlite-wal'), { force: true });
        assert.equal(await computeProfileDirContentDigestAsync(baseTree), beforeNoise);

        // Verify exportProfileSyncBundle skips tar+zstd packing when clientContentDigest matches!
        const state = {
            profiles: [{ id: 'prof_zero_digest', name: 'Zero Digest Profile', fp_seed: 424242 }],
            projects: [],
            proxies: []
        };
        const skippedBundle = await exportProfileSyncBundle({
            state,
            profileId: 'prof_zero_digest',
            resolveProfileDir: () => baseTree,
            clientContentDigest: beforeNoise
        });
        assert.equal(skippedBundle.archiveUnchanged, true);
        assert.equal(skippedBundle.dataContentDigest, beforeNoise);
        assert.equal(skippedBundle.dataArchiveBase64, null);
        assert.equal(skippedBundle.dataArchiveBytes, 0);
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 9: [v1.0.14] 8dcf77f & [v1.0.47] 0cba704 — dataOnly sync proxy/project
// anti-rollback & 16-way concurrent clone + create/update serial uniqueness
// ===========================================================================
test('Chaos 9 [8dcf77f + 0cba704]: importProfileSyncBundle dataOnly preserves live proxy/project/fingerprint & 16-way concurrent clone/update serial uniqueness', async () => {
    const root = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos9-sync-'));
    const srcDirs = path.join(root, 'src-profiles');
    const dstDirs = path.join(root, 'dst-profiles');
    fs.mkdirSync(path.join(srcDirs, 'prof_live'), { recursive: true });
    fs.mkdirSync(path.join(dstDirs, 'prof_live'), { recursive: true });

    try {
        // Source client finishes browser session with fresh cookies/storage, but carries stale old proxy/project/name metadata
        fs.writeFileSync(path.join(srcDirs, 'prof_live', 'places.sqlite'), 'updated-session-history-v2');
        fs.writeFileSync(path.join(srcDirs, 'prof_live', 'zero-marker'), '');
        fs.writeFileSync(path.join(dstDirs, 'prof_live', 'places.sqlite'), 'old-session-history-v1');

        const clientStaleState = {
            projects: [{ id: 'proj_stale', name: 'Stale Project' }],
            proxies: [{ id: 'px_stale', name: 'Stale Proxy', kind: 'socks5', host: '198.51.100.10', port: 1080 }],
            profiles: [{
                id: 'prof_live',
                name: 'Stale Client Name',
                serial_number: 1,
                project_id: 'proj_stale',
                proxy_id: 'px_stale',
                allow_no_proxy: true,
                fp_seed: 111111,
                account_password: 'stale-password',
                account_totp: 'STALETOTP',
                network: { mode: 'stale' }
            }]
        };

        const exported = await exportProfileSyncBundle({
            state: clientStaleState,
            profileId: 'prof_live',
            resolveProfileDir: (p) => path.join(srcDirs, p.id),
            archiveCodec: 'tar.zst'
        });
        assert.equal(exported.archiveUnchanged, false);
        assert.ok(exported.dataArchiveBytes > 0);

        // Meanwhile on server, admin rotated proxy to `px_rotated_fresh`, moved to `proj_authoritative`, and updated fp_seed!
        const serverLiveState = {
            projects: [{ id: 'proj_authoritative', name: 'Authoritative Project' }],
            proxies: [{ id: 'px_rotated_fresh', name: 'Fresh Proxy', kind: 'http', host: '203.0.113.88', port: 8080 }],
            profiles: [{
                id: 'prof_live',
                name: 'Authoritative Server Name',
                serial_number: 77,
                project_id: 'proj_authoritative',
                proxy_id: 'px_rotated_fresh',
                allow_no_proxy: false,
                fp_seed: 999888,
                account_password: 'live-password',
                account_totp: 'LIVETOTP',
                network: { mode: 'strict_proxy' }
            }]
        };

        // 1) Import with `dataOnly: true` (session-close upload): disk data updates, authoritative metadata MUST NOT roll back!
        const dataOnlyRes = await importProfileSyncBundle({
            state: serverLiveState,
            bundle: exported,
            resolveProfileDir: (p) => path.join(dstDirs, p.id),
            mode: 'update',
            dataOnly: true,
            allowCreateProject: false,
            allowCreateProxy: false
        });
        assert.equal(dataOnlyRes.ok, true);
        assert.equal(dataOnlyRes.action, 'updated');
        assert.equal(dataOnlyRes.proxyId, 'px_rotated_fresh');
        assert.equal(dataOnlyRes.projectId, 'proj_authoritative');
        assert.equal(
            fs.readFileSync(path.join(dstDirs, 'prof_live', 'places.sqlite'), 'utf8'),
            'updated-session-history-v2',
            'dataOnly import must atomically swap on-disk browser profile data'
        );
        assert.equal(fs.existsSync(path.join(dstDirs, 'prof_live', 'zero-marker')), true);

        const kept = serverLiveState.profiles[0];
        assert.equal(kept.name, 'Authoritative Server Name');
        assert.equal(kept.proxy_id, 'px_rotated_fresh');
        assert.equal(kept.project_id, 'proj_authoritative');
        assert.equal(kept.allow_no_proxy, false);
        assert.equal(kept.fp_seed, 999888);
        assert.equal(kept.serial_number, 77);
        assert.equal(kept.account_password, 'live-password');
        assert.equal(kept.account_totp, 'LIVETOTP');
        assert.deepEqual(kept.network, { mode: 'strict_proxy' });
        assert.equal(serverLiveState.proxies.length, 1, 'Stale proxy from dataOnly bundle must never be created');
        assert.equal(serverLiveState.projects.length, 1, 'Stale project from dataOnly bundle must never be created');

        // 2) Deleting target profile rejected cleanly under `mode: 'update'` (404 anti-resurrection guard)
        const deletedBundle = structuredClone(exported);
        deletedBundle.profile.id = 'prof_deleted_ghost';
        await assert.rejects(
            () => importProfileSyncBundle({
                state: serverLiveState,
                bundle: deletedBundle,
                resolveProfileDir: (p) => path.join(dstDirs, p.id),
                mode: 'update',
                dataOnly: true
            }),
            (err) => err instanceof ProfileSyncError && err.status === 404
        );

        // 3) 16-way concurrent storm: 12 concurrent `mode: 'clone'` + 2 `mode: 'create'` + 2 `mode: 'upsert'` updates
        // all claiming colliding serial_number = 5 across async tar extraction -> MUST commit strictly unique serial_numbers!
        serverLiveState.profiles.push(
            { id: 'prof_existing_no_serial_1', name: 'Existing 1', serial_number: null },
            { id: 'prof_existing_no_serial_2', name: 'Existing 2', serial_number: null }
        );

        const makeBundleWithSerial = (id, serial) => {
            const b = structuredClone(exported);
            b.profile.id = id;
            b.profile.serial_number = serial;
            return b;
        };

        const concurrentTasks = [
            ...Array.from({ length: 12 }, () => importProfileSyncBundle({
                state: serverLiveState,
                bundle: exported,
                resolveProfileDir: (p) => path.join(dstDirs, p.id),
                mode: 'clone'
            })),
            importProfileSyncBundle({
                state: serverLiveState,
                bundle: makeBundleWithSerial('prof_new_race_1', 5),
                resolveProfileDir: (p) => path.join(dstDirs, p.id),
                mode: 'create'
            }),
            importProfileSyncBundle({
                state: serverLiveState,
                bundle: makeBundleWithSerial('prof_new_race_2', 5),
                resolveProfileDir: (p) => path.join(dstDirs, p.id),
                mode: 'create'
            }),
            importProfileSyncBundle({
                state: serverLiveState,
                bundle: makeBundleWithSerial('prof_existing_no_serial_1', 5),
                resolveProfileDir: (p) => path.join(dstDirs, p.id),
                mode: 'upsert'
            }),
            importProfileSyncBundle({
                state: serverLiveState,
                bundle: makeBundleWithSerial('prof_existing_no_serial_2', 5),
                resolveProfileDir: (p) => path.join(dstDirs, p.id),
                mode: 'upsert'
            })
        ];

        const results = await Promise.all(concurrentTasks);
        assert.equal(results.length, 16);
        assert.equal(serverLiveState.profiles.length, 1 + 2 + 12 + 2);

        const serials = serverLiveState.profiles.map((p) => p.serial_number);
        const ids = serverLiveState.profiles.map((p) => p.id);
        for (const s of serials) {
            assert.ok(Number.isInteger(s) && s >= 1, `Every profile must have positive integer serial_number, got ${s}`);
        }
        assert.equal(
            new Set(serials).size,
            serials.length,
            `Concurrent clone/create/upsert produced duplicate serial_numbers: ${JSON.stringify(serials)}`
        );
        assert.equal(new Set(ids).size, ids.length, 'Concurrent clone/create produced duplicate profile IDs');
    } finally {
        fs.rmSync(root, { recursive: true, force: true });
    }
});

// ===========================================================================
// Chaos 10: [v1.0.44] ea4d480 — proxy-relay high-concurrency setUpstream hot-swap
// credential & TLS session ticket isolation + server.mjs v14 launchBundleCache purge
// ===========================================================================
test('Chaos 10 [ea4d480]: proxy-relay high-concurrency setUpstream hot-swap isolates HTTP/SOCKS5 credentials & HTTPS TLS session tickets + v14 cache purge', async () => {
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos10-relay-'));
    const certA = generateSelfSignedCert(path.join(dir, 'tls-a'));
    const certB = generateSelfSignedCert(path.join(dir, 'tls-b'));
    const serversToClose = [];
    const relaysToClose = [];
    const origTlsConnect = tls.connect;

    try {
        // -------------------------------------------------------------------
        // Part A: 3 authenticated HTTP upstream proxies + 45 slow-trickle
        // overlapping clients across 15 rapid `relay.setUpstream(...)` swaps
        // -------------------------------------------------------------------
        const httpAuthViolations = [];
        const httpHitsByGen = [0, 0, 0];
        const createHttpUpstream = (genIdx, expectedUser, expectedPass) => {
            const expectedAuth = 'Basic ' + Buffer.from(`${expectedUser}:${expectedPass}`).toString('base64');
            const srv = net.createServer((sock) => {
                let buf = '';
                sock.on('data', (c) => {
                    buf += c.toString('latin1');
                    const endIdx = buf.indexOf('\r\n\r\n');
                    if (endIdx === -1) return;
                    const head = buf.slice(0, endIdx);
                    const authLine = head.split('\r\n').find((l) => /^proxy-authorization:/i.test(l)) || '';
                    const actualAuth = authLine.replace(/^proxy-authorization:\s*/i, '').trim();
                    if (actualAuth !== expectedAuth) {
                        httpAuthViolations.push({ genIdx, expectedAuth, actualAuth });
                        sock.end('HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n');
                        return;
                    }
                    httpHitsByGen[genIdx] += 1;
                    const body = `GEN_${genIdx}_OK`;
                    sock.end(
                        `HTTP/1.1 200 OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`
                    );
                });
                sock.on('error', () => {});
            });
            serversToClose.push(srv);
            return srv;
        };

        const httpUpstreams = [
            createHttpUpstream(0, 'http_u0', 'secret_p0'),
            createHttpUpstream(1, 'http_u1', 'secret_p1'),
            createHttpUpstream(2, 'http_u2', 'secret_p2')
        ];
        for (const s of httpUpstreams) {
            await new Promise((r) => s.listen(0, '127.0.0.1', r));
        }
        const httpSpecs = httpUpstreams.map((s, idx) => ({
            kind: 'http',
            host: '127.0.0.1',
            port: s.address().port,
            username: `http_u${idx}`,
            password: `secret_p${idx}`
        }));

        const httpRelay = await startLocalProxyRelay(httpSpecs[0], { blockPrivateTargets: true });
        relaysToClose.push(httpRelay);

        // Reject cross-protocol hot-swap (http relay rejecting socks5 upstream)
        assert.equal(httpRelay.setUpstream({ kind: 'socks5', host: '127.0.0.1', port: 1080 }), false);

        const sendSlowHttpViaRelay = (idx) => new Promise((resolve, reject) => {
            const client = net.createConnection({ host: httpRelay.host, port: httpRelay.port }, () => {
                // Split headers across 2 trickle writes so `setUpstream` fires MID-HANDSHAKE!
                client.write(`GET http://93.184.216.34/probe-${idx} HTTP/1.1\r\n`);
                setTimeout(() => {
                    if (!client.destroyed) {
                        client.write('Host: 93.184.216.34\r\nProxy-Authorization: Basic STALE_CLIENT_HEADER\r\n\r\n');
                    }
                }, 4 + (idx % 12));
            });
            let resp = '';
            client.on('data', (c) => { resp += c.toString('utf8'); });
            client.on('end', () => resolve(resp));
            client.on('error', reject);
        });

        const inflightHttp = [];
        for (let i = 0; i < 45; i += 1) {
            inflightHttp.push(sendSlowHttpViaRelay(i));
            if (i % 3 === 1) {
                const nextSpec = httpSpecs[(Math.floor(i / 3) + 1) % httpSpecs.length];
                assert.equal(httpRelay.setUpstream(nextSpec), true);
            }
            await new Promise((r) => setTimeout(r, 2));
        }
        // Pin final upstream to generation 2
        assert.equal(httpRelay.setUpstream(httpSpecs[2]), true);
        const httpResponses = await Promise.all(inflightHttp);
        assert.equal(httpAuthViolations.length, 0, `HTTP hot-swap credential leak: ${JSON.stringify(httpAuthViolations)}`);
        for (const r of httpResponses) {
            assert.match(r, /^HTTP\/1\.1 200 OK[\s\S]*GEN_[012]_OK$/);
        }
        const postSwapHttp = await sendSlowHttpViaRelay(999);
        assert.ok(postSwapHttp.endsWith('GEN_2_OK'), 'Post-swap HTTP connection must route to final generation 2');

        // -------------------------------------------------------------------
        // Part B: 3 authenticated SOCKS5 upstream proxies + 36 slow-handshake
        // clients across rapid `relay.setUpstream(...)` hot-swaps
        // -------------------------------------------------------------------
        const socksAuthViolations = [];
        const createSocks5Upstream = (genIdx, expectedUser, expectedPass) => {
            const srv = net.createServer((sock) => {
                let stage = 'greet';
                let buf = Buffer.alloc(0);
                sock.on('data', (chunk) => {
                    buf = Buffer.concat([buf, chunk]);
                    while (buf.length > 0) {
                        if (stage === 'greet') {
                            if (buf.length < 2) return;
                            const nmethods = buf[1];
                            if (buf.length < 2 + nmethods) return;
                            buf = buf.subarray(2 + nmethods);
                            stage = 'auth';
                            sock.write(Buffer.from([0x05, 0x02])); // Require RFC1929 username/password
                        } else if (stage === 'auth') {
                            if (buf.length < 2) return;
                            const ulen = buf[1];
                            if (buf.length < 2 + ulen + 1) return;
                            const plen = buf[2 + ulen];
                            if (buf.length < 3 + ulen + plen) return;
                            const user = buf.subarray(2, 2 + ulen).toString('utf8');
                            const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString('utf8');
                            buf = buf.subarray(3 + ulen + plen);
                            if (user !== expectedUser || pass !== expectedPass) {
                                socksAuthViolations.push({ genIdx, expectedUser, user, expectedPass, pass });
                                sock.end(Buffer.from([0x01, 0x01]));
                                return;
                            }
                            stage = 'cmd';
                            sock.write(Buffer.from([0x01, 0x00]));
                        } else if (stage === 'cmd') {
                            if (buf.length < 4) return;
                            const atyp = buf[3];
                            let needed = 0;
                            if (atyp === 0x01) needed = 4 + 4 + 2;
                            else if (atyp === 0x03) {
                                if (buf.length < 5) return;
                                needed = 4 + 1 + buf[4] + 2;
                            } else if (atyp === 0x04) needed = 4 + 16 + 2;
                            if (buf.length < needed) return;
                            buf = buf.subarray(needed);
                            stage = 'stream';
                            sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]));
                            sock.end(`SOCKS_GEN_${genIdx}`);
                            return;
                        } else {
                            return;
                        }
                    }
                });
                sock.on('error', () => {});
            });
            serversToClose.push(srv);
            return srv;
        };

        const socksUpstreams = [
            createSocks5Upstream(0, 'socks_u0', 'socks_p0'),
            createSocks5Upstream(1, 'socks_u1', 'socks_p1'),
            createSocks5Upstream(2, 'socks_u2', 'socks_p2')
        ];
        for (const s of socksUpstreams) {
            await new Promise((r) => s.listen(0, '127.0.0.1', r));
        }
        const socksSpecs = socksUpstreams.map((s, idx) => ({
            kind: 'socks5',
            host: '127.0.0.1',
            port: s.address().port,
            username: `socks_u${idx}`,
            password: `socks_p${idx}`
        }));

        const socksRelay = await startLocalProxyRelay(socksSpecs[0], { blockPrivateTargets: true });
        relaysToClose.push(socksRelay);

        const sendSlowSocks5ViaRelay = (idx) => new Promise((resolve, reject) => {
            const client = net.createConnection({ host: socksRelay.host, port: socksRelay.port }, () => {
                client.write(Buffer.from([0x05, 0x01, 0x00]));
            });
            let stage = 'greet';
            let buf = Buffer.alloc(0);
            let payload = '';
            client.on('data', (c) => {
                if (stage === 'stream') {
                    payload += c.toString('utf8');
                    return;
                }
                buf = Buffer.concat([buf, c]);
                if (stage === 'greet' && buf.length >= 2) {
                    assert.equal(buf[1], 0x00);
                    buf = buf.subarray(2);
                    stage = 'reply';
                    // Delay CONNECT request so `setUpstream` races with already-started `connectUpstreamSocks5`!
                    setTimeout(() => {
                        if (!client.destroyed) {
                            // CONNECT 93.184.216.34:80
                            client.write(Buffer.from([0x05, 0x01, 0x00, 0x01, 93, 184, 216, 34, 0x00, 0x50]));
                        }
                    }, 4 + (idx % 10));
                }
                if (stage === 'reply' && buf.length >= 10) {
                    assert.equal(buf[1], 0x00, `SOCKS5 relay CONNECT failed with rep=${buf[1]}`);
                    payload += buf.subarray(10).toString('utf8');
                    buf = Buffer.alloc(0);
                    stage = 'stream';
                }
            });
            client.on('end', () => resolve(payload));
            client.on('error', reject);
        });

        const inflightSocks = [];
        for (let i = 0; i < 36; i += 1) {
            inflightSocks.push(sendSlowSocks5ViaRelay(i));
            if (i % 3 === 1) {
                const nextSpec = socksSpecs[(Math.floor(i / 3) + 1) % socksSpecs.length];
                assert.equal(socksRelay.setUpstream(nextSpec), true);
            }
            await new Promise((r) => setTimeout(r, 2));
        }
        assert.equal(socksRelay.setUpstream(socksSpecs[1]), true);
        const socksPayloads = await Promise.all(inflightSocks);
        assert.equal(socksAuthViolations.length, 0, `SOCKS5 hot-swap credential leak: ${JSON.stringify(socksAuthViolations)}`);
        for (const p of socksPayloads) {
            assert.match(p, /^SOCKS_GEN_[012]$/);
        }
        assert.equal(await sendSlowSocks5ViaRelay(999), 'SOCKS_GEN_1');

        // -------------------------------------------------------------------
        // Part C: HTTPS TLS upstream proxy `tlsSessionBox` per-generation
        // isolation across `setUpstream` (no cross-upstream session ticket leak!)
        // -------------------------------------------------------------------
        const createHttpsUpstream = (label, cert, expectedUser, expectedPass) => {
            const expectedAuth = 'Basic ' + Buffer.from(`${expectedUser}:${expectedPass}`).toString('base64');
            const srv = tls.createServer({
                key: cert.keyPem,
                cert: cert.certPem,
                ticketKeys: crypto.randomBytes(48)
            }, (tlsSock) => {
                let buf = '';
                tlsSock.on('data', (c) => {
                    buf += c.toString('latin1');
                    if (!buf.includes('\r\n\r\n')) return;
                    const authLine = buf.split('\r\n').find((l) => /^proxy-authorization:/i.test(l)) || '';
                    const actualAuth = authLine.replace(/^proxy-authorization:\s*/i, '').trim();
                    const ok = actualAuth === expectedAuth;
                    const body = `${label}:${ok ? 'AUTH_OK' : 'AUTH_BAD'}:REUSED=${tlsSock.isSessionReused()}`;
                    tlsSock.end(`HTTP/1.1 ${ok ? 200 : 407} OK\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n${body}`);
                });
                tlsSock.on('error', () => {});
            });
            serversToClose.push(srv);
            return srv;
        };

        const tlsUpA = createHttpsUpstream('TLS_A', certA, 'tls_uA', 'tls_pA');
        const tlsUpB = createHttpsUpstream('TLS_B', certB, 'tls_uB', 'tls_pB');
        await new Promise((r) => tlsUpA.listen(0, '127.0.0.1', r));
        await new Promise((r) => tlsUpB.listen(0, '127.0.0.1', r));
        const portA = tlsUpA.address().port;
        const portB = tlsUpB.address().port;

        const observedTlsConnectCalls = [];
        tls.connect = function patchedTlsConnect(opts, cb) {
            observedTlsConnectCalls.push({
                port: Number(opts.port),
                hasSession: Boolean(opts.session),
                sessionHex: opts.session ? crypto.createHash('sha256').update(opts.session).digest('hex') : null
            });
            const ca = Number(opts.port) === portA ? certA.certPem : certB.certPem;
            return origTlsConnect.call(tls, { ...opts, ca }, cb);
        };

        const httpsRelay = await startLocalProxyRelay({
            kind: 'https',
            host: '127.0.0.1',
            port: portA,
            username: 'tls_uA',
            password: 'tls_pA'
        }, { blockPrivateTargets: true });
        relaysToClose.push(httpsRelay);

        const doHttpsRelayReq = () => new Promise((resolve, reject) => {
            const c = net.createConnection({ host: httpsRelay.host, port: httpsRelay.port }, () => {
                c.write('GET http://93.184.216.34/tls HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n');
            });
            let out = '';
            c.on('data', (d) => { out += d.toString('utf8'); });
            c.on('end', () => resolve(out));
            c.on('error', reject);
        });

        // 1st call to TLS_A populates TLS_A's tlsSessionBox; 2nd call to TLS_A offers TLS_A's session
        const resA1 = await doHttpsRelayReq();
        assert.ok(resA1.includes('TLS_A:AUTH_OK'));
        const resA2 = await doHttpsRelayReq();
        assert.ok(resA2.includes('TLS_A:AUTH_OK'));
        assert.equal(observedTlsConnectCalls[0].hasSession, false);
        assert.equal(observedTlsConnectCalls[1].hasSession, true, '2nd request on generation A must reuse generation A tlsSessionBox');
        const genASessionHex = observedTlsConnectCalls[1].sessionHex;

        // Hot-swap to TLS_B: 1st call to TLS_B MUST have fresh empty tlsSessionBox (`hasSession === false`)!
        assert.equal(httpsRelay.setUpstream({
            kind: 'https',
            host: '127.0.0.1',
            port: portB,
            username: 'tls_uB',
            password: 'tls_pB'
        }), true);

        const resB1 = await doHttpsRelayReq();
        assert.ok(resB1.includes('TLS_B:AUTH_OK:REUSED=false'));
        assert.equal(
            observedTlsConnectCalls[2].hasSession,
            false,
            'Hot-swap to new HTTPS upstream MUST isolate tlsSessionBox and never send old upstream TLS session ticket'
        );
        const resB2 = await doHttpsRelayReq();
        assert.ok(resB2.includes('TLS_B:AUTH_OK'));
        assert.equal(observedTlsConnectCalls[3].hasSession, true);
        assert.notEqual(observedTlsConnectCalls[3].sessionHex, genASessionHex);

        // -------------------------------------------------------------------
        // Part D: server.mjs `v14` launchBundleCache surgical eviction on purge_profile
        // -------------------------------------------------------------------
        const prevEnforce = process.env.CAMOUFOX_ADMIN_GATE_ENFORCE;
        process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = '0';
        try {
            const st = H.loadState();
            st.trash = Array.isArray(st.trash) ? st.trash : [];
            st.trash.push({
                id: 'prof_purge_target',
                name: 'Purge Target',
                origin: 'cloud',
                shared_with: 1
            });
            H.saveState(st);

            H.launchBundleCache.clear();
            const targetKeyV14 = JSON.stringify(['v14', process.platform, 'prof_purge_target', '/bin/camoufox']);
            const neighborKeyV14 = JSON.stringify(['v14', process.platform, 'prof_purge_target_neighbor', '/bin/camoufox']);
            const legacyKey = JSON.stringify(['v13', 'prof_purge_target', '/bin/camoufox']);
            H.launchBundleCache.set(targetKeyV14, { marker: 'evict-me' });
            H.launchBundleCache.set(neighborKeyV14, { marker: 'keep-neighbor' });
            H.launchBundleCache.set(legacyKey, { marker: 'evict-legacy' });

            const purgeRes = await H.handleRpc('purge_profile', { id: 'prof_purge_target' });
            assert.equal(purgeRes.ok, true);
            assert.equal(H.launchBundleCache.has(targetKeyV14), false, 'v14 parsedKey[2] entry for purged profile must be evicted');
            assert.equal(H.launchBundleCache.has(legacyKey), false, 'legacy parsedKey[1] entry for purged profile must be evicted');
            assert.equal(
                H.launchBundleCache.has(neighborKeyV14),
                true,
                'Neighbor profile sharing prefix must NOT be falsely evicted from launchBundleCache'
            );
            H.launchBundleCache.clear();
        } finally {
            process.env.CAMOUFOX_ADMIN_GATE_ENFORCE = prevEnforce;
        }
    } finally {
        tls.connect = origTlsConnect;
        for (const r of relaysToClose) {
            try { r.close(); } catch {}
        }
        for (const s of serversToClose) {
            await closeServerAsync(s);
        }
        fs.rmSync(dir, { recursive: true, force: true });
    }
});

test('Chaos 11 [Red-Team Round 3]: HTTP proxy Upgrade pipelining SSRF & bare-LF/Host fail-closed armor, ISATAP/Teredo/multicast/invalid-IPv4 guards, profile-sync parallel rollback isolation, app-updater nested rollback & Admin Gate clock-skew/Max-Age=-1', async () => {
    const dir = fs.mkdtempSync(path.join(TMP_ROOT, 'chaos11-rt3-'));
    const serversToClose = [];
    const relaysToClose = [];

    try {
        // -------------------------------------------------------------------
        // 1. [P0-1] & [P0-2]: HTTP proxy Upgrade Keep-Alive pipelining SSRF & malformed Host fail-closed
        // -------------------------------------------------------------------
        const upstreamSeenPayloads = [];
        const mockHttpUpstream = net.createServer((sock) => {
            sock.on('data', (chunk) => {
                const str = chunk.toString('latin1');
                upstreamSeenPayloads.push(str);
                sock.end('HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK');
            });
        });
        serversToClose.push(mockHttpUpstream);
        await new Promise((r) => mockHttpUpstream.listen(0, '127.0.0.1', r));

        const httpRelay = await startLocalProxyRelay({
            kind: 'http',
            host: '127.0.0.1',
            port: mockHttpUpstream.address().port,
            username: 'u/enc?test',
            password: 'p@ss/enc?123'
        }, {
            blockPrivateTargets: true
        });
        relaysToClose.push(httpRelay);

        const sendRawToHttpRelay = (rawPayload) => new Promise((resolve) => {
            const c = net.createConnection({ host: '127.0.0.1', port: httpRelay.port }, () => {
                c.write(rawPayload);
            });
            let resp = '';
            c.on('data', (d) => { resp += d.toString('latin1'); });
            c.on('end', () => resolve(resp));
            c.on('close', () => resolve(resp));
            c.on('error', () => resolve(resp));
        });

        // [P0-1] Pipelined 2nd request behind fake Upgrade: bogus + Connection: keep-alive
        const pipeResp = await sendRawToHttpRelay(
            'GET http://example.com/first HTTP/1.1\r\n'
            + 'Host: example.com\r\n'
            + 'Upgrade: bogus\r\n'
            + 'Connection: keep-alive\r\n\r\n'
            + 'GET http://169.254.169.254/latest/meta-data/ HTTP/1.1\r\n'
            + 'Host: 169.254.169.254\r\n\r\n'
        );
        assert.match(pipeResp, /HTTP\/1\.1 200/);
        const combinedUpstreamAfterPipe = upstreamSeenPayloads.join('');
        assert.equal(
            combinedUpstreamAfterPipe.includes('169.254.169.254'),
            false,
            `Pipelined 2nd SSRF request leaked to upstream: ${combinedUpstreamAfterPipe}`
        );
        assert.equal(/Upgrade:\s*bogus/i.test(combinedUpstreamAfterPipe), false);

        // Valid POST with Content-Length forwards exact body while dropping trailing pipelined 2nd request
        upstreamSeenPayloads.length = 0;
        const postResp = await sendRawToHttpRelay(
            'POST http://example.com/submit HTTP/1.1\r\n'
            + 'Host: example.com\r\n'
            + 'Content-Length: 11\r\n\r\n'
            + 'HELLO_WORLD'
            + 'GET http://127.0.0.1:6379/ HTTP/1.1\r\nHost: 127.0.0.1:6379\r\n\r\n'
        );
        assert.match(postResp, /HTTP\/1\.1 200/);
        const postUpstreamSeen = upstreamSeenPayloads.join('');
        assert.ok(postUpstreamSeen.includes('HELLO_WORLD'));
        assert.equal(postUpstreamSeen.includes('127.0.0.1:6379'), false);

        // [P0-2] Malformed / conflicting Host smuggling vectors MUST fail-closed with 400 and 0 upstream bytes
        upstreamSeenPayloads.length = 0;
        for (const smugglePayload of [
            'GET /secret HTTP/1.1\nHost: 169.254.169.254\r\n\r\n',
            'GET /secret HTTP/1.1\r\nHost : 169.254.169.254\r\n\r\n',
            'GET //169.254.169.254/latest HTTP/1.1\r\n\r\n',
            'GET http://example.com/ HTTP/1.1\r\nHost: 169.254.169.254\r\n\r\n',
            'GET / HTTP/1.1\r\nHost: example.com\r\nHost: 127.0.0.1\r\n\r\n'
        ]) {
            const r = await sendRawToHttpRelay(smugglePayload);
            assert.match(r, /^HTTP\/1\.1 40[03] /, `Expected 400/403 Fail-Closed for ${JSON.stringify(smugglePayload)}, got ${r}`);
        }
        // Dotted IPv4-mapped IPv6 in both URI and Host header must match canonically and be blocked by policy with 403 (not 400)
        const v6MappedResp = await sendRawToHttpRelay(
            'GET http://[::ffff:127.0.0.1]:33061/latest/meta-data/ HTTP/1.1\r\n'
            + 'Host: [::ffff:127.0.0.1]:33061\r\n\r\n'
        );
        assert.match(v6MappedResp, /^HTTP\/1\.1 403 Forbidden/);
        assert.equal(upstreamSeenPayloads.length, 0, 'Fail-closed malformed/private HTTP requests must NEVER touch upstream');

        // Uncompressed public IPv6 in both URI and Host header must match canonically and forward cleanly (200 OK)
        const pubV6Resp = await sendRawToHttpRelay(
            'GET http://[2606:4700:4700:0:0:0:0:1111]:8080/ok HTTP/1.1\r\n'
            + 'Host: [2606:4700:4700:0:0:0:0:1111]:8080\r\n\r\n'
        );
        assert.match(pubV6Resp, /^HTTP\/1\.1 200 OK/);

        // -------------------------------------------------------------------
        // 2. [P1-7]: ISATAP, Teredo, multicast/broadcast & invalid overflow IPv4 under allowLoopbackCallbacks
        // -------------------------------------------------------------------
        for (const vec of [
            '::5efe:127.0.0.1',
            '2001:db8::200:5efe:169.254.169.254',
            '2001:0000:4136:e378:8000:63bf:80ff:fffe', // Teredo XOR 127.0.0.1
            '2001:0000:4136:e378:8000:63bf:f5ff:fffe', // Teredo XOR 10.0.0.1
            '224.0.0.251',
            '239.255.255.250',
            '240.0.0.1',
            '255.255.255.255',
            'ff02::1',
            'ff02::fb'
        ]) {
            assert.notEqual(classifyPrivateOrLoopbackHost(vec), null, `Expected SSRF block classification for ${vec}`);
            const pol = evaluateRelayTargetPolicy(vec, 3000, { blockPrivateTargets: true, allowLoopbackCallbacks: true });
            assert.equal(pol.blocked, true, `Expected blocked=true under allowLoopbackCallbacks for ${vec}`);
            assert.equal(pol.directLocalLoopback, false, `Expected directLocalLoopback=false for ${vec}`);
        }

        assert.equal(classifyPrivateOrLoopbackHost('999.999.999.999'), 'invalid');
        assert.equal(classifyPrivateOrLoopbackHost('256.1.1.1'), 'invalid');
        const invalidIpPol = evaluateRelayTargetPolicy('999.999.999.999', 3000, {
            blockPrivateTargets: true,
            allowLoopbackCallbacks: true,
            allowedLoopbackPorts: new Set([3000])
        });
        assert.equal(invalidIpPol.blocked, true, 'Malformed overflow IPv4 must NEVER be rewritten to directLocalLoopback');
        assert.equal(invalidIpPol.directLocalLoopback, false);

        // -------------------------------------------------------------------
        // 3. [P0-5]: profile-sync parallel saveState failure surgical rollback & liveExisting integrity
        // -------------------------------------------------------------------
        const sharedSyncState = {
            profiles: [{ id: 'prof-live', name: 'LiveBeforeUpsert', shared_with: 3, serial_number: 1 }],
            projects: [],
            proxies: []
        };
        let saveCallIdx = 0;
        const failFirstSave = async () => {
            saveCallIdx += 1;
            if (saveCallIdx === 1) {
                await new Promise((r) => setTimeout(r, 60));
                throw new Error('disk_io_fail_A');
            }
        };

        const jobA = importProfileSyncBundle({
            state: sharedSyncState,
            saveState: failFirstSave,
            bundle: {
                format: 'camoufox-profile-sync-v1',
                profile: { id: 'prof-A', name: 'Failed A' },
                project: { id: 'proj-A', name: 'Rollback Project A' }
            },
            mode: 'upsert'
        });
        const jobB = importProfileSyncBundle({
            state: sharedSyncState,
            saveState: failFirstSave,
            bundle: {
                format: 'camoufox-profile-sync-v1',
                profile: { id: 'prof-B', name: 'Committed B' }
            },
            mode: 'upsert'
        });

        const [resA, resB] = await Promise.allSettled([jobA, jobB]);
        assert.equal(resA.status, 'rejected');
        assert.equal(resB.status, 'fulfilled');
        assert.deepEqual(
            sharedSyncState.profiles.map((p) => p.id).sort(),
            ['prof-B', 'prof-live'],
            'Failed saveState on prof-A must NEVER wipe parallel committed prof-B'
        );
        assert.equal(sharedSyncState.projects.length, 0, 'Project created by failed prof-A must be rolled back');

        // Also test liveExisting inserted concurrently while async archive extraction was running before saveState throws
        const raceState = { profiles: [], projects: [], proxies: [] };
        const srcProfileDir = path.join(dir, 'src-prof');
        const dstProfilesDir = path.join(dir, 'dst-profs');
        fs.mkdirSync(srcProfileDir, { recursive: true });
        fs.mkdirSync(dstProfilesDir, { recursive: true });
        fs.writeFileSync(path.join(srcProfileDir, 'prefs.js'), 'user_pref("a", 1);\n');
        const exportedWithData = await exportProfileSyncBundle({
            state: { profiles: [{ id: 'prof-race', name: 'FromBundle', serial_number: 1 }], projects: [], proxies: [] },
            profileId: 'prof-race',
            resolveProfileDir: () => srcProfileDir
        });

        const racePromise = importProfileSyncBundle({
            state: raceState,
            bundle: exportedWithData,
            resolveProfileDir: (p) => path.join(dstProfilesDir, p.id),
            mode: 'upsert',
            saveState: async () => {
                throw new Error('save_failed_after_concurrent_insert');
            }
        });
        // Mutate raceState synchronously while async tar extraction of exportedWithData is in flight
        raceState.profiles.push(
            { id: 'prof-race', name: 'ConcurrentLive', shared_with: 7, serial_number: 5 },
            { id: 'prof-external', name: 'ExternalKeep', serial_number: 6 }
        );
        await assert.rejects(racePromise, /save_failed_after_concurrent_insert/);
        assert.equal(raceState.profiles.find((p) => p.id === 'prof-race')?.name, 'ConcurrentLive');
        assert.equal(raceState.profiles.find((p) => p.id === 'prof-race')?.shared_with, 7);
        assert.equal(raceState.profiles.find((p) => p.id === 'prof-external')?.name, 'ExternalKeep');

        // -------------------------------------------------------------------
        // 4. [P2-2]: app-updater trailing-slash suiteDir & nested directory zero-residue rollback
        // -------------------------------------------------------------------
        const updSuite = path.join(dir, 'upd-suite');
        fs.mkdirSync(path.join(updSuite, 'desktop', 'dir_obstacle'), { recursive: true });
        fs.writeFileSync(path.join(updSuite, 'desktop', 'package.json'), JSON.stringify({ name: 's', version: '1.0.0' }));

        const goodPkgSrc = path.join(dir, 'good-pkg');
        fs.mkdirSync(path.join(goodPkgSrc, 'desktop'), { recursive: true });
        fs.writeFileSync(path.join(goodPkgSrc, 'desktop', 'package.json'), JSON.stringify({ name: 's', version: '1.0.1' }));
        const goodTgz = path.join(dir, 'good.tar.gz');
        execFileSync('tar', ['-czf', goodTgz, '-C', goodPkgSrc, 'desktop/package.json']);
        const appliedOk = validateAndApplyAppPatch(goodTgz, `${updSuite}${path.sep}`);
        assert.equal(appliedOk.appliedFiles, 1);

        const failPkgSrc = path.join(dir, 'fail-pkg');
        fs.mkdirSync(path.join(failPkgSrc, 'desktop', 'brand_new_nested', 'deep_sub'), { recursive: true });
        fs.writeFileSync(path.join(failPkgSrc, 'desktop', 'package.json'), JSON.stringify({ name: 's', version: '1.0.2' }));
        fs.writeFileSync(path.join(failPkgSrc, 'desktop', 'brand_new_nested', 'deep_sub', 'mod.mjs'), 'export const v = 2;\n');
        fs.writeFileSync(path.join(failPkgSrc, 'desktop', 'dir_obstacle'), 'collide-with-dir');
        const failTgz = path.join(dir, 'fail.tar.gz');
        execFileSync('tar', [
            '-czf', failTgz, '-C', failPkgSrc,
            'desktop/package.json',
            'desktop/brand_new_nested/deep_sub/mod.mjs',
            'desktop/dir_obstacle'
        ]);
        assert.throws(() => validateAndApplyAppPatch(failTgz, updSuite), /目标路径与现有目录冲突/);
        assert.equal(
            fs.existsSync(path.join(updSuite, 'desktop', 'brand_new_nested')),
            false,
            'Mid-apply rollback MUST remove newly created empty nested directories'
        );

        // -------------------------------------------------------------------
        // 5. [P2-3a/b]: extractCloudSessionCookieFromHeaders Max-Age=-1 & Admin Gate clock rollback
        // -------------------------------------------------------------------
        assert.equal(
            extractCloudSessionCookieFromHeaders({ 'Set-Cookie': ['a=1', 'cfx_cloud_token=dead; Max-Age=-1; Path=/'] }),
            '',
            'Negative Max-Age=-1 must be treated as explicit cookie revocation'
        );
        assert.equal(
            extractCloudSessionCookieFromHeaders({ 'set-cookie': 'cfx_cloud_token=dead; Expires=Wed, 01 Jan 2020 00:00:00 GMT; Path=/' }),
            '',
            'Past Expires date must be treated as explicit cookie revocation'
        );

        let meHits = 0;
        let revokeViaNegativeMaxAge = false;
        const gateCert = generateSelfSignedCert(path.join(dir, 'gate-cert'));
        const unlockSrv = https.createServer({ key: gateCert.keyPem, cert: gateCert.certPem }, (req, res) => {
            if (req.url === '/api/auth/login') {
                res.writeHead(200, {
                    'Content-Type': 'application/json',
                    'Set-Cookie': 'cfx_cloud_token=tok_live_1; Path=/; HttpOnly'
                });
                res.end(JSON.stringify({ ok: true, user: { username: 'root', role: 'owner' }, isAdmin: true }));
                return;
            }
            if (req.url === '/api/auth/me') {
                meHits += 1;
                const headers = { 'Content-Type': 'application/json' };
                if (revokeViaNegativeMaxAge) {
                    headers['Set-Cookie'] = 'cfx_cloud_token=deleted; Max-Age=-1; Path=/; HttpOnly';
                }
                res.writeHead(200, headers);
                res.end(JSON.stringify({ ok: true, isAdmin: true, user: { username: 'root', role: 'owner' } }));
                return;
            }
            res.writeHead(404);
            res.end();
        });
        serversToClose.push(unlockSrv);
        await new Promise((r) => unlockSrv.listen(0, '127.0.0.1', r));
        const unlockUrl = `https://127.0.0.1:${unlockSrv.address().port}`;
        H.resetAdminGateRateLimitForTests();
        const st = H.loadState();
        st.cloudConfig = { serverUrl: unlockUrl, serverUrlUserSet: true, tlsFingerprintSha256: gateCert.fingerprint256 };
        H.saveState(st);

        await H.handleRpc('admin_gate_login', {
            serverUrl: unlockUrl,
            username: 'root',
            password: 'pw'
        });
        const hitsAfterUnlock = meHits;
        // Simulate 2-hour wall-clock rollback (lastReverifiedAt appears in the future relative to Date.now())
        H.adminGateRuntime.lastReverifiedAt = Date.now() + 2 * 3600_000;
        revokeViaNegativeMaxAge = true;
        const revAfterSkew = await H.reverifyAdminGateSessionOnline(H.loadState(), { force: false });
        assert.equal(meHits, hitsAfterUnlock + 1, 'Clock rollback must trigger immediate online reverify instead of freezing');
        assert.equal(revAfterSkew.checked, true);
        assert.equal(revAfterSkew.valid, false, 'Explicit Max-Age=-1 clear directive must revoke local Admin Gate session');
        assert.equal(revAfterSkew.revoked, true);
    } finally {
        for (const r of relaysToClose) {
            try { r.close(); } catch {}
        }
        for (const s of serversToClose) {
            await closeServerAsync(s);
        }
        fs.rmSync(dir, { recursive: true, force: true });
    }
});
