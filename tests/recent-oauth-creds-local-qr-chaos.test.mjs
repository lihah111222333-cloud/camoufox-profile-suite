// SPDX-License-Identifier: AGPL-3.0-or-later
// Adversarial chaos suite for 2026-12-13 commits:
// - 066ae98: offline SOCKS5 proxy QR modal + ISO 18004 encoder
// - 86678e1: ProxyQrModal default standard SOCKS5 format invariant
// - aa07793: unified credentials reader, hard persistence gate & verify-credentials audit
// - 5f637ee: Antigravity OAuth RT flow, recovery-phone, local browsing labels & PG settings store

process.env.PING0_GATE = 'off';

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import net from 'node:net';
import http from 'node:http';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { fileURLToPath, pathToFileURL } from 'node:url';

import {
    readAll,
    loadCredentials,
    hasFullCredentials,
    hasPasswordOnly,
    assertPersisted,
    stats,
    persistCredentials,
} from '../farm/core/credentials.mjs';

import {
    CLIENT_ID,
    SCOPES,
    HUB,
    OAuthError,
    clientSecret,
    curlRequest,
    antigravityUserAgent,
    fetchHubVersion,
    newState,
    buildAuthUrl,
    startCallbackServer,
    exchangeCode,
    refreshAccessToken,
    scopeLacksAicode,
    getUserInfo,
    sanitizeValidationUrl,
    ensureProject,
    fetchAvailableModels,
    gatewayAuthJson,
    writeGatewayAuthFile,
} from '../farm/core/antigravity-oauth.mjs';

import { createBrowsingLabels } from '../fingerprint/desktop/browsing-labels.mjs';
import { createBrowsingSettingsStore } from '../fingerprint/desktop/browsing-settings-store.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');
const DESKTOP_ROOT = path.join(REPO_ROOT, 'fingerprint', 'desktop');
const require = createRequire(import.meta.url);

const { PNG } = require('pngjs');
const jsQR = require('jsqr');
const ts = require(path.join(DESKTOP_ROOT, 'node_modules', 'typescript'));

// Resource registry ensuring 100% deterministic cleanup of temp dirs, servers, sockets & timers.
const tempDirs = new Set();
const activeServers = new Set();
const activeSockets = new Set();

function makeTempDir(prefix = 'oauth-local-qr-chaos-') {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
    tempDirs.add(dir);
    return dir;
}

const serverSockets = new Map();

async function closeServer(srv) {
    if (!srv) return;
    activeServers.delete(srv);
    const socks = serverSockets.get(srv);
    if (socks) {
        for (const s of socks) {
            try { s.destroy(); } catch { /* ignore */ }
        }
        serverSockets.delete(srv);
    }
    try { srv.closeAllConnections?.(); } catch { /* ignore */ }
    await new Promise((resolve) => {
        try { srv.close(() => resolve()); } catch { resolve(); }
    });
}

test.after(async () => {
    for (const sock of activeSockets) {
        try { sock.destroy(); } catch { /* ignore */ }
    }
    activeSockets.clear();
    for (const srv of [...activeServers]) {
        await closeServer(srv);
    }
    for (const dir of tempDirs) {
        try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* ignore */ }
    }
    tempDirs.clear();
});

async function startLocalHttpServer(handler) {
    const srv = http.createServer(handler);
    srv.on('connection', (sock) => {
        activeSockets.add(sock);
        sock.on('close', () => activeSockets.delete(sock));
    });
    await new Promise((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', resolve);
    });
    activeServers.add(srv);
    return { server: srv, port: srv.address().port };
}

async function startLocalTcpServer(onSocket) {
    const socks = new Set();
    const srv = net.createServer((sock) => {
        socks.add(sock);
        activeSockets.add(sock);
        sock.on('close', () => {
            socks.delete(sock);
            activeSockets.delete(sock);
        });
        onSocket(sock);
    });
    serverSockets.set(srv, socks);
    await new Promise((resolve, reject) => {
        srv.once('error', reject);
        srv.listen(0, '127.0.0.1', resolve);
    });
    activeServers.add(srv);
    return { server: srv, port: srv.address().port };
}

/**
 * Resolve real curl binary once, then install an offline-enforcing curl shim on PATH
 * that rewrites Google/Antigravity HTTPS origins to `http://127.0.0.1:<port>` and
 * immediately aborts (exit 7) any non-loopback target so zero packets can ever leave localhost.
 */
function findRealCurl() {
    for (const candidate of ['/usr/bin/curl', '/bin/curl', '/opt/homebrew/bin/curl', '/usr/local/bin/curl']) {
        if (fs.existsSync(candidate)) return candidate;
    }
    throw new Error('Real curl binary not found');
}
const REAL_CURL = findRealCurl();

async function withLoopbackCurlGuard(targetPort, fn) {
    const binDir = makeTempDir('curl-loopback-shim-');
    const shimPath = path.join(binDir, 'curl');
    const helperPath = path.join(binDir, 'curl-shim.mjs');
    const nodeBin = process.execPath;

    const helperCode = `
import { spawn } from 'node:child_process';

const REAL_CURL = ${JSON.stringify(REAL_CURL)};
const MOCK_ORIGIN = 'http://127.0.0.1:${targetPort}';
const REWRITE_ORIGINS = [
    'https://oauth2.googleapis.com',
    'https://www.googleapis.com',
    'https://daily-cloudcode-pa.googleapis.com',
    'https://antigravity-cli-auto-updater-974169037036.us-central1.run.app',
    'https://api.ipify.org',
];

function rewriteUrl(str) {
    let out = str;
    for (const orig of REWRITE_ORIGINS) {
        out = out.split(orig).join(MOCK_ORIGIN);
    }
    return out;
}

function assertLoopbackOnly(text) {
    const urlMatches = text.match(/https?:\\/\\/[^"\\s\\\\]+/gi) || [];
    for (const raw of urlMatches) {
        let u;
        try { u = new URL(raw); } catch { process.exit(7); }
        if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') {
            process.stderr.write('Blocked non-loopback egress in chaos test: ' + raw + '\\n');
            process.exit(7);
        }
    }
}

const rawArgs = process.argv.slice(2).map(rewriteUrl);
for (const a of rawArgs) assertLoopbackOnly(a);

let stdinBuf = '';
if (rawArgs.includes('-K')) {
    for await (const chunk of process.stdin) stdinBuf += chunk.toString('utf8');
    stdinBuf = rewriteUrl(stdinBuf);
    assertLoopbackOnly(stdinBuf);
}

const child = spawn(REAL_CURL, rawArgs, { stdio: ['pipe', 'inherit', 'inherit'] });
if (rawArgs.includes('-K')) {
    child.stdin.end(stdinBuf);
} else {
    child.stdin.end();
}
child.on('exit', (code) => process.exit(code ?? 1));
child.on('error', () => process.exit(1));
`;
    fs.writeFileSync(helperPath, helperCode, { mode: 0o600 });
    fs.writeFileSync(
        shimPath,
        `#!/bin/sh\nexec "${nodeBin}" "${helperPath}" "$@"\n`,
        { mode: 0o755 }
    );

    const prevPath = process.env.PATH;
    const prevSecret = process.env.ANTIGRAVITY_OAUTH_CLIENT_SECRET;
    process.env.PATH = `${binDir}${path.delimiter}${prevPath || ''}`;
    process.env.ANTIGRAVITY_OAUTH_CLIENT_SECRET = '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6';
    try {
        return await fn();
    } finally {
        process.env.PATH = prevPath;
        if (prevSecret === undefined) delete process.env.ANTIGRAVITY_OAUTH_CLIENT_SECRET;
        else process.env.ANTIGRAVITY_OAUTH_CLIENT_SECRET = prevSecret;
    }
}

async function importTsModule(relPath) {
    const absPath = path.join(DESKTOP_ROOT, relPath);
    const source = fs.readFileSync(absPath, 'utf8');
    const transpiled = ts.transpileModule(source, {
        compilerOptions: {
            module: ts.ModuleKind.ESNext,
            target: ts.ScriptTarget.ES2022,
            strict: true,
        },
        fileName: absPath,
    });
    const dir = makeTempDir('ts-mod-');
    const outPath = path.join(dir, `${path.basename(relPath, '.ts')}.mjs`);
    const resolvedOutput = transpiled.outputText.replace(
        /from\s+(['"])(\.\.?\/[^'"]+)\1/g,
        (_, q, rel) => `from ${q}${pathToFileURL(path.resolve(path.dirname(absPath), rel)).href}${q}`
    );
    fs.writeFileSync(outPath, resolvedOutput, 'utf8');
    return import(pathToFileURL(outPath).href);
}

// ============================================================================
// SECTION 1: farm/core/credentials.mjs & ops/scripts/verify-credentials.mjs (aa07793)
// ============================================================================

test('credentials chaos: UTF-8 BOM, mixed CRLF/CR/LF, comments, null/primitive JSON, and early-row recovery under dirty tail', () => {
    const dir = makeTempDir('cred-dirty-');
    const file = path.join(dir, 'accounts-2fa.jsonl');

    // Construct extreme mixed-delimiter & dirty ledger:
    // - Leading UTF-8 BOM (\uFEFF) on row 1
    // - Lone \r (CR), \r\n (CRLF), and \n (LF) mixed line endings
    // - Comment lines (#..., //...), corrupt fragments, NUL bytes
    // - Valid non-object JSON literals: null, 123, true, "str", ["array"]
    // - Early row (N-6) holds full credentials, followed by credential-less events & half-written crash tail
    const rawContent =
        '\uFEFF' + JSON.stringify({ email: 'BOM_User@Gmail.com', password: 'Bom#Pass!1', totpSecret: 'JBSWY3DPEHPK3PXP' }) + '\r\n' +
        '\r\n   \t  \n' +
        '# operational comment line\n' +
        '// second comment line\r\n' +
        'null\n' +
        '12345\r\n' +
        '"stray-json-string"\n' +
        '["stray","array"]\n' +
        'true\n' +
        JSON.stringify({ email: 'early@gmail.com', stage: 'form-done', password: 'Early$Password99' }) + '\r' +
        JSON.stringify({ email: 'EARLY@gmail.com', stage: '2fa-done', totpSecret: 'MFRGGZDFMZTWQ2LK' }) + '\r' +
        JSON.stringify({ email: 'early@gmail.com', stage: 'final' }) + '\r\n' +
        JSON.stringify({ email: 'early@gmail.com', stage: 'login-check', password: '' }) + '\n' +
        JSON.stringify({ email: 'early@gmail.com', stage: 'exit-meta', totpSecret: '' }) + '\n' +
        '}{corrupted_delimiter\x00_binary\n' +
        '{"email":"early@gmail.com","password":"TruncatedCrashAtEOF';

    fs.writeFileSync(file, rawContent, { mode: 0o600 });

    const all = readAll(file);
    assert.ok(all.length >= 6, `Expected valid JSON objects to survive dirty lines, got ${all.length}`);

    // UTF-8 BOM first row must NOT be silently dropped
    const bomCred = loadCredentials('  bom_user@gmail.com  ', file);
    assert.ok(bomCred, 'UTF-8 BOM prefixed first record must be recovered');
    assert.equal(bomCred.password, 'Bom#Pass!1');
    assert.equal(bomCred.totpSecret, 'JBSWY3DPEHPK3PXP');
    assert.equal(hasFullCredentials('bom_user@gmail.com', file), true);

    // Lone-\r separated early rows with trailing credential-less events + truncated crash line
    const earlyCred = loadCredentials('early@gmail.com', file);
    assert.ok(earlyCred, 'Early-row credentials separated by CR/CRLF before dirty tail must be recovered');
    assert.equal(earlyCred.password, 'Early$Password99');
    assert.equal(earlyCred.totpSecret, 'MFRGGZDFMZTWQ2LK');
    assert.equal(earlyCred.rows, 5);
    assert.equal(assertPersisted('early@gmail.com', { requireTotp: true }, file).password, 'Early$Password99');

    const st = stats(file);
    assert.deepEqual(st, { total: 2, withPassword: 2, withTotp: 2, full: 2 });
});

test('credentials chaos: hard gate assertPersisted & persistCredentials never silently pass empty or corrupt-only ledgers', () => {
    const dir = makeTempDir('cred-gate-');
    const missingFile = path.join(dir, 'nonexistent.jsonl');
    assert.deepEqual(readAll(missingFile), []);
    assert.throws(
        () => assertPersisted('ghost@gmail.com', {}, missingFile),
        (err) => err && err.code === 'CRED_NOT_FOUND'
    );

    const corruptOnlyFile = path.join(dir, 'corrupt-only.jsonl');
    fs.writeFileSync(
        corruptOnlyFile,
        '\uFEFF\n# comment\n{"email":"broken@gmail.com"\nnull\n123\n{"email":"nopass@gmail.com","stage":"final","password":""}\n',
        { mode: 0o600 }
    );

    // Truncated JSON for broken@gmail.com must never count as persisted
    assert.throws(
        () => assertPersisted('broken@gmail.com', {}, corruptOnlyFile),
        (err) => err && err.code === 'CRED_NOT_FOUND'
    );
    // Record present with empty password must fail with CRED_NO_PASSWORD
    assert.throws(
        () => assertPersisted('nopass@gmail.com', {}, corruptOnlyFile),
        (err) => err && err.code === 'CRED_NO_PASSWORD'
    );

    // persistCredentials input validation guards
    assert.throws(
        () => persistCredentials({ email: '   ', password: 'abc' }, corruptOnlyFile),
        (err) => err && err.code === 'CRED_NO_EMAIL'
    );
    assert.throws(
        () => persistCredentials({ email: 'u@gmail.com', password: '' }, corruptOnlyFile),
        (err) => err && err.code === 'CRED_NO_PASSWORD'
    );

    // Write password-only account -> passes basic gate, fails requireTotp gate
    const w1 = persistCredentials({ email: 'PwOnly@Gmail.com', password: 'Secret!Pw1' }, corruptOnlyFile);
    assert.equal(w1.written, true);
    assert.equal(hasPasswordOnly('pwonly@gmail.com', corruptOnlyFile), true);
    assert.equal(hasFullCredentials('pwonly@gmail.com', corruptOnlyFile), false);
    assert.throws(
        () => assertPersisted('pwonly@gmail.com', { requireTotp: true }, corruptOnlyFile),
        (err) => err && err.code === 'CRED_NO_TOTP'
    );

    // Later row adds totpSecret via append, followed by post-login event row without creds & dirty crash tail
    fs.appendFileSync(corruptOnlyFile, JSON.stringify({ email: 'pwonly@gmail.com', totpSecret: 'NB2W45DFOIZA====' }) + '\n');
    fs.appendFileSync(corruptOnlyFile, JSON.stringify({ email: 'pwonly@gmail.com', stage: 'antigravity-oauth' }) + '\n');
    fs.appendFileSync(corruptOnlyFile, '{"email":"pwonly@gmail.com","corrupt_tail');

    const verified = assertPersisted('pwonly@gmail.com', { requireTotp: true }, corruptOnlyFile);
    assert.equal(verified.password, 'Secret!Pw1');
    assert.equal(verified.totpSecret, 'NB2W45DFOIZA====');
    assert.equal(verified.rows, 3);
    assert.equal(fs.statSync(corruptOnlyFile).mode & 0o777, 0o600);
});

test('credentials chaos: concurrent persist + corrupt tail injection + parallel readback consistency', async () => {
    const dir = makeTempDir('cred-race-');
    const file = path.join(dir, 'nested', 'accounts-2fa.jsonl');
    const totalAccounts = 30;

    const tasks = [];
    for (let i = 0; i < totalAccounts; i++) {
        tasks.push((async () => {
            const email = `acct_${i}@gmail.com`;
            const has2fa = i % 2 === 0;
            persistCredentials(
                {
                    email,
                    password: `P@ss_${i}_!#`,
                    totpSecret: has2fa ? `TOTPSECRET${String(i).padStart(4, '0')}` : '',
                },
                file
            );
            // Interleave credential-less event rows + corrupted crash lines after valid credential write
            fs.appendFileSync(file, JSON.stringify({ email, stage: 'login-check' }) + '\n');
            fs.appendFileSync(file, `{"email":"${email}","half_crash_${i}\n`);
            const got = assertPersisted(email, { requireTotp: has2fa }, file);
            assert.equal(got.password, `P@ss_${i}_!#`);
        })());
    }
    await Promise.all(tasks);

    const summary = stats(file);
    assert.equal(summary.total, totalAccounts);
    assert.equal(summary.withPassword, totalAccounts);
    assert.equal(summary.withTotp, totalAccounts / 2);
    assert.equal(summary.full, totalAccounts / 2);
});

test('verify-credentials.mjs chaos: isolated ledger cross-check detects missing password & missing 2FA under dirty JSONL', async () => {
    const fakeRoot = makeTempDir('verify-creds-root-');
    fs.mkdirSync(path.join(fakeRoot, 'farm', 'core'), { recursive: true });
    fs.mkdirSync(path.join(fakeRoot, 'farm', 'state'), { recursive: true });
    fs.mkdirSync(path.join(fakeRoot, 'ops', 'scripts'), { recursive: true });

    fs.copyFileSync(
        path.join(REPO_ROOT, 'farm', 'core', 'credentials.mjs'),
        path.join(fakeRoot, 'farm', 'core', 'credentials.mjs')
    );
    fs.copyFileSync(
        path.join(REPO_ROOT, 'ops', 'scripts', 'verify-credentials.mjs'),
        path.join(fakeRoot, 'ops', 'scripts', 'verify-credentials.mjs')
    );

    const qrLedger = path.join(fakeRoot, 'farm', 'state', 'accounts-qr.jsonl');
    const credLedger = path.join(fakeRoot, 'farm', 'state', 'accounts-2fa.jsonl');
    const scriptPath = path.join(fakeRoot, 'ops', 'scripts', 'verify-credentials.mjs');

    const runVerify = () =>
        new Promise((resolve) => {
            const child = spawn(process.execPath, [scriptPath], { stdio: ['ignore', 'pipe', 'pipe'] });
            let stdout = '';
            let stderr = '';
            child.stdout.on('data', (d) => { stdout += d; });
            child.stderr.on('data', (d) => { stderr += d; });
            child.on('close', (code) => resolve({ code, stdout, stderr }));
        });

    // Scenario A: All built accounts have full matching credentials (even with early-row creds, non-built noise & corrupt tail)
    fs.writeFileSync(
        qrLedger,
        '\uFEFF' + JSON.stringify({ email: 'ok1@gmail.com', stage: '2fa-done', totpSecret: 'T1' }) + '\r\n' +
        JSON.stringify({ email: 'ok1@gmail.com', stage: 'final' }) + '\n' +
        JSON.stringify({ email: 'ok2@gmail.com', stage: 'signup-done' }) + '\n' +
        JSON.stringify({ email: 'abandoned@gmail.com', stage: 'form-start' }) + '\n' +
        'null\n' +
        '{"corrupt_tail',
        { mode: 0o600 }
    );
    fs.writeFileSync(
        credLedger,
        '\uFEFF' + JSON.stringify({ email: 'ok1@gmail.com', password: 'P1', totpSecret: 'T1' }) + '\r\n' +
        JSON.stringify({ email: 'ok1@gmail.com', stage: 'login-check' }) + '\n' +
        JSON.stringify({ email: 'ok2@gmail.com', password: 'P2' }) + '\n' +
        '{"half_crash',
        { mode: 0o600 }
    );
    const resOk = await runVerify();
    assert.equal(resOk.code, 0, `Expected exit 0 when all built accounts match, got ${resOk.code}: ${resOk.stdout} ${resOk.stderr}`);
    assert.match(resOk.stdout, /全部齐全/);

    // Scenario B: Built account missing password + built account missing 2FA -> must exit 1 and list both
    fs.appendFileSync(qrLedger, '\n' + JSON.stringify({ email: 'lostpw@gmail.com', stage: 'final' }) + '\n');
    fs.appendFileSync(qrLedger, JSON.stringify({ email: 'lost2fa@gmail.com', stage: '2fa-done', totpSecret: 'SECRET2FA' }) + '\n');
    fs.appendFileSync(credLedger, '\n' + JSON.stringify({ email: 'lost2fa@gmail.com', password: 'OnlyPassword' }) + '\n');

    const resFail = await runVerify();
    assert.equal(resFail.code, 1);
    assert.match(resFail.stdout, /lostpw@gmail\.com/);
    assert.match(resFail.stdout, /lost2fa@gmail\.com/);
});

// ============================================================================
// SECTION 2: farm/core/antigravity-oauth.mjs (5f637ee)
// ============================================================================

test('antigravity-oauth chaos: startCallbackServer blocks CSRF state tampering, survives concurrent flood & half-open sockets, and closes with zero socket leak', async () => {
    const state = newState();
    assert.equal(state.length, 64);

    const cb = await startCallbackServer({ state, timeoutMs: 15000 });
    try {
        const authUrl = new URL(buildAuthUrl({ redirectUri: cb.redirectUri, state, loginHint: 'u@gmail.com' }));
        assert.equal(authUrl.searchParams.get('client_id'), CLIENT_ID);
        assert.equal(authUrl.searchParams.get('state'), state);
        assert.equal(authUrl.searchParams.get('access_type'), 'offline');
        assert.equal(authUrl.searchParams.get('prompt'), 'consent');
        for (const sc of SCOPES) assert.ok(authUrl.searchParams.get('scope').includes(sc));

        // Open a raw half-open stalling TCP client to verify close() forcefully tears down active sockets
        const halfOpen = net.connect(cb.port, '127.0.0.1');
        activeSockets.add(halfOpen);
        await new Promise((resolve) => halfOpen.once('connect', resolve));
        halfOpen.write('GET /oauth-callback?state=partial HTTP/1.1\r\nHost: 127.0.0.1\r\n');

        const hit = (urlPath) =>
            new Promise((resolve, reject) => {
                const req = http.get(
                    { host: '127.0.0.1', port: cb.port, path: urlPath, headers: { Connection: 'keep-alive' } },
                    (res) => {
                        let body = '';
                        res.on('data', (d) => { body += d; });
                        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, body }));
                    }
                );
                req.on('error', reject);
            });

        // Wrong path -> 404
        const r404 = await hit('/favicon.ico');
        assert.equal(r404.status, 404);

        // Concurrent storm of 20 tampered CSRF / parameter-pollution attacks (including error=access_denied with wrong state!)
        const mutatedState = (state[0] === 'a' ? 'b' : 'a') + state.slice(1);
        const attackPaths = [
            '/oauth-callback',
            '/oauth-callback?code=steal_no_state',
            `/oauth-callback?state=${mutatedState}&code=csrf_forged`,
            `/oauth-callback?state=${state.slice(0, 63)}&code=short_state`,
            `/oauth-callback?state=${state}&state=${mutatedState}&code=dup_state`,
            `/oauth-callback?state=${state}&code=c1&code=c2`,
            `/oauth-callback?state=${state}&code=`,
            `/oauth-callback?state=${mutatedState}&error=access_denied`, // Attacker trying to abort session without valid state!
            `/oauth-callback-extra?state=${state}&code=wrong_subpath`,
        ];
        const flood = Array.from({ length: 24 }, (_, idx) => hit(attackPaths[idx % attackPaths.length]));
        const floodResults = await Promise.all(flood);
        for (const fr of floodResults) {
            assert.equal(fr.status, 403, 'Every tampered callback must be rejected with 403 without killing the listener');
            assert.equal(fr.headers['cache-control'], 'no-store');
            assert.equal(fr.headers['referrer-policy'], 'no-referrer');
        }

        // Legitimate callback arrives after the attack storm and succeeds
        const validResp = await hit(`/oauth-callback?state=${encodeURIComponent(state)}&code=4%2F0AdChaosAuthCode_OK`);
        assert.equal(validResp.status, 200);
        const settled = await cb.waitForCode();
        assert.deepEqual(settled, { ok: true, code: '4/0AdChaosAuthCode_OK' });

        // Once HTTP listener won the race, a late acceptFromBrowser call must NOT overwrite or return a conflicting second code
        const lateBrowser = cb.acceptFromBrowser(`${cb.redirectUri}?state=${state}&code=SECOND_CONFLICTING_CODE`);
        assert.deepEqual(lateBrowser, settled, 'Second callback arrival via acceptFromBrowser must be ignored in favor of winner');
    } finally {
        cb.close();
    }

    // Verify listening socket and half-open sockets are 100% closed with zero residual listener
    await new Promise((r) => setTimeout(r, 30));
    await assert.rejects(
        new Promise((resolve, reject) => {
            const probe = net.connect(cb.port, '127.0.0.1', () => {
                probe.destroy();
                resolve('still-listening');
            });
            probe.once('error', reject);
        }),
        (err) => err && (err.code === 'ECONNREFUSED' || err.code === 'ECONNRESET')
    );
});

test('antigravity-oauth chaos: startCallbackServer timeout & acceptFromBrowser first-arrival race release sockets cleanly', async () => {
    // 1. Timeout must resolve waitForCode AND close listening socket automatically
    const state1 = newState();
    const cbTimeout = await startCallbackServer({ state: state1, timeoutMs: 80 });
    try {
        const timeoutPort = cbTimeout.port;
        const timeoutRes = await cbTimeout.waitForCode();
        assert.equal(timeoutRes.ok, false);
        assert.match(timeoutRes.error, /超时/);

        await new Promise((r) => setTimeout(r, 30));
        await assert.rejects(
            new Promise((resolve, reject) => {
                const probe = net.connect(timeoutPort, '127.0.0.1', () => {
                    probe.destroy();
                    resolve('leaked-listener');
                });
                probe.once('error', reject);
            }),
            (err) => err && (err.code === 'ECONNREFUSED' || err.code === 'ECONNRESET')
        );
    } finally {
        cbTimeout.close();
    }

    // 2. acceptFromBrowser winning the race must settle waitForCode immediately
    const state2 = newState();
    const cbBrowser = await startCallbackServer({ state: state2, timeoutMs: 10000 });
    try {
        const judged = cbBrowser.acceptFromBrowser(`${cbBrowser.redirectUri}?state=${state2}&code=BROWSER_FIRST_CODE`);
        assert.deepEqual(judged, { ok: true, code: 'BROWSER_FIRST_CODE' });
        const waited = await Promise.race([
            cbBrowser.waitForCode(),
            new Promise((_, rej) => setTimeout(() => rej(new Error('waitForCode hung after acceptFromBrowser won')), 250)),
        ]);
        assert.deepEqual(waited, { ok: true, code: 'BROWSER_FIRST_CODE' });
    } finally {
        cbBrowser.close();
    }

    // 3. Google callback with valid state + error=access_denied settles immediately as terminal failure
    const state3 = newState();
    const cbDenied = await startCallbackServer({ state: state3, timeoutMs: 10000 });
    try {
        await new Promise((resolve, reject) => {
            http.get(`http://127.0.0.1:${cbDenied.port}/oauth-callback?state=${state3}&error=access_denied`, (res) => {
                res.resume();
                res.on('end', resolve);
            }).on('error', reject);
        });
        const deniedRes = await cbDenied.waitForCode();
        assert.equal(deniedRes.ok, false);
        assert.match(deniedRes.error, /access_denied/);
    } finally {
        cbDenied.close();
    }
});

test('antigravity-oauth chaos: mock 127.0.0.1:0 token/userinfo/RPC fault injection (timeout, half-TCP RST, 502 HTML, missing refresh_token, secret redaction & curl -K newline defense)', async () => {
    // 1. Half-open TCP disconnect / truncated HTTP body on raw TCP server
    const { server: rstServer, port: rstPort } = await startLocalTcpServer((sock) => {
        sock.once('data', () => {
            sock.write(
                'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 4096\r\n\r\n' +
                '{"access_token":"ya29.LEAKED_AT_99999","refresh_token":"1//LEAKED_RT_88888'
            );
            sock.destroy();
        });
    });

    await withLoopbackCurlGuard(rstPort, async () => {
        await assert.rejects(
            exchangeCode({ code: 'auth_code_rst', redirectUri: 'http://localhost:12345/oauth-callback' }),
            (err) => {
                assert.ok(err instanceof OAuthError);
                assert.equal(err.stage, 'exchange');
                assert.ok(!err.message.includes('LEAKED_AT_99999'), 'Must redact access token on TCP truncation');
                assert.ok(!err.message.includes('LEAKED_RT_88888'), 'Must redact refresh token on TCP truncation');
                return true;
            }
        );
    });
    await closeServer(rstServer);

    // 2. Timeout fault injection on local curlRequest (server accepts TCP and stalls)
    const { server: hangServer, port: hangPort } = await startLocalTcpServer((sock) => {
        // Drain incoming bytes but intentionally never write HTTP response so curl hits max-time
        sock.resume();
    });
    const t0 = Date.now();
    const timeoutResp = await curlRequest({ url: `http://127.0.0.1:${hangPort}/token`, method: 'POST', timeoutMs: 1 });
    assert.equal(timeoutResp.ok, false);
    assert.equal(timeoutResp.status, 0);
    assert.ok(Date.now() - t0 < 8000, 'curlRequest must abort promptly on max-time timeout');
    await closeServer(hangServer);

    // 3. curl -K newline injection defense: header containing \n / \r (both unquoted & quoted directives) must not inject curl directives
    const injectedFile = path.join(makeTempDir('curl-cfg-inj-'), 'pwned.txt');
    const observedUrls = [];
    const { server: injServer, port: injPort } = await startLocalHttpServer((req, res) => {
        observedUrls.push(req.url || '');
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ ok: true }));
    });
    for (const payload of [
        `benign\noutput = ${injectedFile}\nurl = http://127.0.0.1:${injPort}/injected`,
        `benign"\r\noutput = "${injectedFile.replace(/\\/g, '\\\\')}"\r\nurl = "http://127.0.0.1:${injPort}/injected`,
    ]) {
        await curlRequest({
            url: `http://127.0.0.1:${injPort}/safe`,
            headers: { 'X-Chaos': payload },
            timeoutMs: 3,
        });
    }
    assert.equal(fs.existsSync(injectedFile), false, 'curl -K config injection must NOT create output file');
    assert.ok(!observedUrls.includes('/injected'), 'curl -K config injection must NOT override target URL');
    await closeServer(injServer);

    // 4. Multi-mode HTTP mock server: 502 HTML with leaked tokens, missing refresh_token, VALIDATION_REQUIRED with evil URL, onboardUser loop
    let mode = '502-html';
    let onboardCalls = 0;
    const { server: mockOauth, port: mockPort } = await startLocalHttpServer((req, res) => {
        const u = req.url || '';
        if (mode === '502-html') {
            res.writeHead(502, { 'content-type': 'text/html' });
            res.end('<html><body>502 Bad Gateway ya29.SECRET_ACCESS_TOKEN 1//SECRET_REFRESH_TOKEN GOCSPX-SECRET_CLIENT ABCDEFGHIJKLMNOPQRSTUVWXYZ234567</body></html>');
            return;
        }
        if (u.startsWith('/token')) {
            if (mode === 'no-rt') {
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({
                    access_token: 'ya29.mock_access_no_rt',
                    expires_in: 3599,
                    token_type: 'Bearer',
                    scope: 'openid https://www.googleapis.com/auth/userinfo.email',
                }));
                return;
            }
            if (mode === 'oauth-err') {
                res.writeHead(400, { 'content-type': 'application/json' });
                res.end(JSON.stringify({
                    error: 'invalid_grant',
                    error_description: 'Token revoked 1//REVOKED_RT_SECRET_12345 ya29.OLD_AT_999',
                }));
                return;
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({
                access_token: 'ya29.mock_good_at',
                refresh_token: '1//mock_good_rt',
                expires_in: 3600,
                token_type: 'Bearer',
                scope: SCOPES.join(' '),
            }));
            return;
        }
        if (u.startsWith('/oauth2/v2/userinfo')) {
            if (mode === 'userinfo-no-email') {
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ id: '123', name: 'NoEmail' }));
                return;
            }
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ id: '42', email: 'target@gmail.com', name: 'Target' }));
            return;
        }
        if (u.includes('v1internal:loadCodeAssist')) {
            if (mode === 'rpc-403-evil-validation-url') {
                res.writeHead(403, { 'content-type': 'application/json' });
                res.end(JSON.stringify({
                    error: {
                        message: 'Validation required',
                        details: [{
                            reason: 'VALIDATION_REQUIRED',
                            metadata: { validation_url: 'https://accounts.google.com.evil.attacker.invalid/phish' },
                        }],
                    },
                }));
                return;
            }
            if (mode === 'onboard-flow') {
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify(
                    onboardCalls >= 1
                        ? { cloudaicompanionProject: { id: 'ag-proj-777' }, currentTier: { tier: 'free-tier', usesGcpTos: true } }
                        : { allowedTiers: [{ tier: 'free-tier', isDefault: true, usesGcpTos: false }] }
                ));
                return;
            }
        }
        if (u.includes('v1internal:onboardUser')) {
            onboardCalls += 1;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ done: true, response: {} }));
            return;
        }
        if (u.includes('v1internal:fetchAvailableModels')) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({
                models: { ' Gemini-2.5-Pro ': {}, 'claude-sonnet-4-5': {} },
                webSearchModelIds: ['gemini-2.5-pro'],
            }));
            return;
        }
        res.writeHead(500).end('not-found');
    });

    await withLoopbackCurlGuard(mockPort, async () => {
        assert.equal(clientSecret(), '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6');

        // 502 HTML non-JSON response on token, refresh, userinfo, fetchHubVersion & ensureProject
        for (const fn of [
            () => exchangeCode({ code: 'c', redirectUri: 'http://localhost:1/oauth-callback' }),
            () => refreshAccessToken({ refreshToken: '1//rt' }),
            () => getUserInfo({ accessToken: 'ya29.at' }),
            () => ensureProject({ accessToken: 'ya29.at', version: '1.5.19' }),
        ]) {
            await assert.rejects(fn, (err) => {
                assert.ok(err instanceof OAuthError);
                assert.equal(err.httpStatus, 502);
                assert.ok(!/SECRET_ACCESS_TOKEN|SECRET_REFRESH_TOKEN|SECRET_CLIENT|ABCDEFGHIJKLMNOPQRSTUVWXYZ234567/.test(err.message));
                return true;
            });
        }
        // fetchHubVersion falls back cleanly to HUB.fallbackVersion on 502 HTML
        assert.equal(await fetchHubVersion(), HUB.fallbackVersion);

        // OAuth 400 invalid_grant redacts embedded refresh/access tokens
        mode = 'oauth-err';
        await assert.rejects(
            refreshAccessToken({ refreshToken: '1//REVOKED_RT_SECRET_12345' }),
            (err) => {
                assert.equal(err.oauthError, 'invalid_grant');
                assert.ok(!err.message.includes('REVOKED_RT_SECRET_12345'));
                assert.ok(!err.message.includes('OLD_AT_999'));
                return true;
            }
        );

        // Missing refresh_token & missing aicode scope detection
        mode = 'no-rt';
        const partialTok = await exchangeCode({ code: 'c', redirectUri: 'http://localhost:1/oauth-callback' });
        assert.equal(partialTok.refresh_token, '');
        assert.equal(scopeLacksAicode(partialTok.scope), true);

        // Userinfo 200 JSON missing email must reject
        mode = 'userinfo-no-email';
        await assert.rejects(getUserInfo({ accessToken: 'ya29.at' }), (err) => err instanceof OAuthError && err.stage === 'userinfo');

        // 403 VALIDATION_REQUIRED with phishing validation_url must strip phishing URL and return 'required'
        mode = 'rpc-403-evil-validation-url';
        const chal = await ensureProject({ accessToken: 'ya29.at', version: '1.5.19' });
        assert.deepEqual(chal, { eligibility: 'verification', validationUrl: 'required', projectId: '' });

        // Full onboardUser -> re-loadCodeAssist -> fetchAvailableModels -> gatewayAuthJson flow
        mode = 'onboard-flow';
        const goodTok = await exchangeCode({ code: 'c_ok', redirectUri: 'http://localhost:1/oauth-callback' });
        assert.equal(goodTok.refresh_token, '1//mock_good_rt');
        assert.equal(scopeLacksAicode(goodTok.scope), false);
        const ui = await getUserInfo({ accessToken: goodTok.access_token });
        assert.equal(ui.email, 'target@gmail.com');
        const proj = await ensureProject({ accessToken: goodTok.access_token, version: '1.5.30' });
        assert.equal(proj.eligibility, 'ready');
        assert.equal(proj.projectId, 'ag-proj-777');
        const models = await fetchAvailableModels({ accessToken: goodTok.access_token, version: '1.5.30', projectId: proj.projectId });
        assert.deepEqual(models.models.sort(), ['claude-sonnet-4-5', 'gemini-2.5-pro']);

        const gwDir = makeTempDir('gw-auth-');
        const gwJson = gatewayAuthJson({ email: ui.email, tokens: goodTok, expiresAt: 1800000000, projectId: proj.projectId });
        const gwPath = writeGatewayAuthFile({ dir: gwDir, email: ui.email, auth: gwJson });
        assert.equal(fs.statSync(gwPath).mode & 0o777, 0o600);
        assert.equal(JSON.parse(fs.readFileSync(gwPath, 'utf8')).project_id, 'ag-proj-777');
    });

    await closeServer(mockOauth);

    // sanitizeValidationUrl standalone adversarial fuzzing
    for (const evil of [
        'http://accounts.google.com/signin',
        'javascript:alert(1)',
        'https://accounts.google.com:8443/signin',
        'https://user:pass@accounts.google.com/signin',
        'https://evil.com/https://accounts.google.com',
        'https://accounts.google.com/signin\r\nSet-Cookie: a=b',
        'https://accounts.google.com/' + 'a'.repeat(8200),
    ]) {
        assert.equal(sanitizeValidationUrl(evil), '', `Must reject unsafe validation URL: ${evil.slice(0, 60)}`);
    }
    assert.equal(
        sanitizeValidationUrl('https://accounts.google.com/signin/continue?flow=antigravity'),
        'https://accounts.google.com/signin/continue?flow=antigravity'
    );
    assert.match(antigravityUserAgent('1.5.25'), /^antigravity\/cli\/1\.5\.25 \(.*cl=1031513713.*\)$/);
});

// ============================================================================
// SECTION 3: recovery-phone.mjs, browsing-labels.mjs & browsing-settings-store.mjs (5f637ee)
// ============================================================================

test('browsing-labels & browsing-settings-store chaos: prototype pollution, zero-width/Emoji/control injection, optimistic lock storm & atomic disk snapshot recovery', async () => {
    // 1. Prototype pollution & exotic character fuzzing against store & RPC wrapper
    const sentinelBefore = Object.keys(Object.prototype);
    const noQueryStore = createBrowsingSettingsStore({
        query() {
            assert.fail('Malicious or malformed settings must be rejected before executing SQL');
        },
    });

    const fixedUuid = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
    const hostileSettings = [
        JSON.parse('{"__proto__":{"pollutedChaos":1},"name":"Clean","mode":"private"}'),
        JSON.parse('{"constructor":{"prototype":{"pollutedChaos":1}},"name":"Clean","mode":"private"}'),
        Object.assign(Object.create(null), { name: 'NullProto', mode: 'private' }),
        { name: 'Zero\u200BWidth', mode: 'private' },
        { name: 'Zero\u200DJoiner', mode: 'persistent' },
        { name: 'Bidi\u202EOverride', mode: 'private' },
        { name: 'Null\u0000Byte', mode: 'private' },
        { name: 'Tab\tControl', mode: 'private' },
        { name: 'Newline\nInject', mode: 'private' },
        { name: 'Emoji🔥Label', mode: 'private' },
        { name: 'Family👨‍👩‍👧‍👦Tag', mode: 'private' },
        { name: "<script>alert('x')</script>", mode: 'private' },
        { name: "Work'; DROP TABLE browsing.labels;--", mode: 'private' },
        { name: '汉'.repeat(49), mode: 'private' },
        { name: 'ValidName', mode: 'private', group: 'Zero\u2060WordJoiner' },
        { name: 'ValidName', mode: 'private', [Symbol('secret')]: 1 },
    ];

    for (const payload of hostileSettings) {
        await assert.rejects(noQueryStore.create('owner_1', payload), { statusCode: 400 });
        await assert.rejects(noQueryStore.update('owner_1', fixedUuid, 1, payload), { statusCode: 400 });
    }
    assert.equal(({}).pollutedChaos, undefined);
    assert.deepEqual(Object.keys(Object.prototype), sentinelBefore);

    // 2. Atomic file-backed transactional PG simulator with fault injection, truncation recovery & high-concurrency races
    const snapDir = makeTempDir('browsing-atomic-snap-');
    const snapFile = path.join(snapDir, 'browsing-labels.json');

    function writeSnapshotAtomic(rowsMap) {
        const tmp = `${snapFile}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify([...rowsMap.values()]), { mode: 0o600 });
        fs.renameSync(tmp, snapFile);
    }

    function loadSnapshotSafe() {
        if (!fs.existsSync(snapFile)) return new Map();
        const raw = fs.readFileSync(snapFile, 'utf8');
        const parsed = JSON.parse(raw);
        return new Map(parsed.map((r) => [`${r.owner_id}:${r.id}`, r]));
    }

    let failNextConnect = true;
    let injectDbFault = null;
    let connectAttempts = 0;
    const memRows = new Map();

    const makeMockDb = () => ({
        async query(sql, params) {
            // Yield microtask/timer jitter to interleave concurrent racers realistically
            await new Promise((r) => setTimeout(r, Math.floor(Math.random() * 4)));
            if (injectDbFault) {
                const err = injectDbFault;
                injectDbFault = null;
                throw err;
            }
            if (sql.startsWith('SELECT')) {
                const [owner] = params;
                const rows = [...memRows.values()]
                    .filter((r) => r.owner_id === owner)
                    .sort((a, b) => a.id.localeCompare(b.id))
                    .map((r) => ({ id: r.id, version: r.version, settings: structuredClone(r.settings) }));
                return { rows };
            }
            if (sql.startsWith('INSERT')) {
                const [owner, id, json] = params;
                const row = { owner_id: owner, id, version: 1, settings: JSON.parse(json) };
                memRows.set(`${owner}:${id}`, row);
                writeSnapshotAtomic(memRows);
                return { rows: [{ id, version: 1, settings: structuredClone(row.settings) }] };
            }
            if (sql.startsWith('UPDATE')) {
                const [owner, id, ver, json] = params;
                const key = `${owner}:${id}`;
                const cur = memRows.get(key);
                if (!cur || cur.version !== ver) return { rows: [] };
                cur.version += 1;
                cur.settings = JSON.parse(json);
                writeSnapshotAtomic(memRows);
                return { rows: [{ id, version: cur.version, settings: structuredClone(cur.settings) }] };
            }
            if (sql.startsWith('DELETE')) {
                const [owner, id, ver] = params;
                const key = `${owner}:${id}`;
                const cur = memRows.get(key);
                if (!cur || cur.version !== ver) return { rows: [] };
                memRows.delete(key);
                writeSnapshotAtomic(memRows);
                return { rows: [{ id, version: cur.version, settings: structuredClone(cur.settings) }] };
            }
            throw new Error('Unexpected SQL: ' + sql);
        },
    });

    const env = {
        CAMOUFOX_BROWSING_SETTINGS_PG_URL: 'postgresql://vault_user:SUPER_SECRET_PG_PASS@127.0.0.1:5432/browsing',
        CAMOUFOX_BROWSING_SETTINGS_OWNER: 'desktop_owner_01',
    };
    const labels = createBrowsingLabels({
        localDesktop: true,
        env,
        connectStore: async () => {
            connectAttempts += 1;
            await new Promise((r) => setTimeout(r, 10));
            if (failNextConnect) {
                throw new Error('ECONNREFUSED postgresql://vault_user:SUPER_SECRET_PG_PASS@127.0.0.1:5432/browsing');
            }
            return createBrowsingSettingsStore(makeMockDb());
        },
    });
    assert.deepEqual(env, {}, 'Sensitive PG env vars must be scrubbed immediately');

    // Wave 1: 15 concurrent callers hit transient connection failure -> all get 503 with ZERO PG password leak
    const wave1 = await Promise.allSettled(
        Array.from({ length: 15 }, () => labels.run({ action: 'list' }, true))
    );
    assert.equal(connectAttempts, 1, 'Concurrent initial requests must share single pending connect promise');
    for (const r of wave1) {
        assert.equal(r.status, 'rejected');
        assert.equal(r.reason.status, 503);
        assert.ok(!String(r.reason.message).includes('SUPER_SECRET_PG_PASS'));
    }

    // Wave 2: Connection recovers; 20 concurrent creates succeed & reuse the single reconnected store
    failNextConnect = false;
    const created = await Promise.all(
        Array.from({ length: 20 }, (_, i) =>
            labels.run({ action: 'create', settings: { name: `工作区 (${i})`, mode: i % 2 === 0 ? 'persistent' : 'private', group: '默认分组' } }, true)
        )
    );
    assert.equal(connectAttempts, 2);
    assert.equal(new Set(created.map((c) => c.id)).size, 20);

    // Wave 3: 25 concurrent updates racing against version 1 of item 0 -> EXACTLY 1 wins (v2), 24 reject with 409
    const target = created[0];
    const updateRace = await Promise.allSettled(
        Array.from({ length: 25 }, (_, i) =>
            labels.run({ action: 'update', id: target.id, version: 1, settings: { name: `竞态胜者 ${i}`, mode: 'persistent' } }, true)
        )
    );
    const winners = updateRace.filter((r) => r.status === 'fulfilled');
    const losers = updateRace.filter((r) => r.status === 'rejected');
    assert.equal(winners.length, 1, 'Optimistic version lock must admit exactly 1 concurrent update');
    assert.equal(winners[0].value.version, 2);
    assert.equal(losers.length, 24);
    for (const l of losers) assert.equal(l.reason.status, 409);

    // Wave 4: Concurrent update(v2) vs remove(v2) race -> strictly 1 succeeds, 1 conflicts (409)
    const delVsUpd = await Promise.allSettled([
        labels.run({ action: 'update', id: target.id, version: 2, settings: { name: '存活更新', mode: 'private' } }, true),
        labels.run({ action: 'remove', id: target.id, version: 2 }, true),
    ]);
    assert.equal(delVsUpd.filter((r) => r.status === 'fulfilled').length, 1);
    assert.equal(delVsUpd.filter((r) => r.status === 'rejected' && r.reason.status === 409).length, 1);

    // Wave 5: Corrupted stored DB record (simulated storage truncation/tampering) -> safely degraded to 400, never exposed raw
    const victim = created[1];
    memRows.get(`desktop_owner_01:${victim.id}`).settings = { name: 'Bad\u0000Truncated', mode: 'corrupted_mode', leakedCookie: 'SID=123' };
    await assert.rejects(labels.run({ action: 'list' }, true), { status: 400, message: 'Browsing labels unavailable' });

    // Restore from valid last atomic disk snapshot and verify full consistency
    const recovered = loadSnapshotSafe();
    memRows.clear();
    for (const [k, v] of recovered) memRows.set(k, v);
    const listedAfterRecovery = await labels.run({ action: 'list' }, true);
    assert.ok(listedAfterRecovery.length >= 19);
    assert.deepEqual(fs.readdirSync(snapDir).filter((n) => n.endsWith('.tmp')), [], 'Zero leftover atomic .tmp files');
});

test('recovery-phone.mjs chaos: vnCarrier fuzzing, edgeJson 502/non-JSON budget exhaustion & bindRecoveryPhone instant halt on risk-page/rejection with lease release', async () => {
    let edgeMode = '502-storm';
    const releasedLeases = [];
    let allocateCount = 0;

    const { server: edgeSrv, port: edgePort } = await startLocalHttpServer((req, res) => {
        const u = req.url || '';
        if (edgeMode === '502-storm') {
            res.writeHead(502, { 'content-type': 'text/html' });
            res.end('<html>502 Bad Gateway Edge Tunnel Warming</html>');
            return;
        }
        if (edgeMode === 'edge-envelope') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({ kind: 'edge', status: 'reconnecting' }));
            return;
        }
        if (u.startsWith('/api/v1/sms/pool/allocate')) {
            allocateCount += 1;
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({
                lease_id: `lease_${allocateCount}`,
                device_id: `dev_${allocateCount}`,
                phone: '+84329876543', // Viettel prefix 32
                country: 'VN',
                expires_at: new Date(Date.now() + 900000).toISOString(),
            }));
            return;
        }
        if (u.startsWith('/api/v1/sms/messages')) {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end(JSON.stringify({
                messages: [{
                    created_at: new Date(Date.now() - 3600 * 1000).toISOString(), // 1h ago -> fresh!
                    contact_number: 'Shopee',
                    message_text: 'Ma xac thuc Shopee cua ban la 991122',
                }],
            }));
            return;
        }
        if (u.startsWith('/api/v1/sms/pool/release')) {
            let body = '';
            req.on('data', (d) => { body += d; });
            req.on('end', () => {
                try { releasedLeases.push(JSON.parse(body)); } catch { /* ignore */ }
                res.writeHead(200, { 'content-type': 'application/json' });
                res.end(JSON.stringify({ released: true }));
            });
            return;
        }
        res.writeHead(404).end();
    });

    // Isolate farm/state/phone-usage.jsonl by running an isolated temp module copy WITHOUT pre-creating farm/state
    // so recordPhone's auto-mkdir (0o700) + 0o600 persistence is chaos-tested from cold state!
    const isolatedRoot = makeTempDir('recovery-phone-root-');
    fs.mkdirSync(path.join(isolatedRoot, 'farm', 'core'), { recursive: true });
    fs.copyFileSync(
        path.join(REPO_ROOT, 'farm', 'core', 'recovery-phone.mjs'),
        path.join(isolatedRoot, 'farm', 'core', 'recovery-phone.mjs')
    );
    fs.copyFileSync(
        path.join(REPO_ROOT, 'farm', 'core', 'phone-dedupe.mjs'),
        path.join(isolatedRoot, 'farm', 'core', 'phone-dedupe.mjs')
    );

    const prevEdge = process.env.PHONE_EDGE_BASE;
    process.env.PHONE_EDGE_BASE = `http://127.0.0.1:${edgePort}`;
    try {
        const RP = await import(pathToFileURL(path.join(isolatedRoot, 'farm', 'core', 'recovery-phone.mjs')).href);
        const isolatedPhoneUsage = path.join(isolatedRoot, 'farm', 'state', 'phone-usage.jsonl');

        // 0. Cold-directory recordPhone + BOM/CR/null-line resilience in recoveryPhones()
        RP.recordPhone({ kind: 'recovery-phone', ok: true, phone: '+84901112222' });
        assert.equal(fs.existsSync(isolatedPhoneUsage), true, 'recordPhone must auto-create missing farm/state dir');
        assert.equal(fs.statSync(isolatedPhoneUsage).mode & 0o777, 0o600);
        const existingRow = fs.readFileSync(isolatedPhoneUsage, 'utf8').trim();
        fs.writeFileSync(
            isolatedPhoneUsage,
            '\uFEFF' + existingRow + '\r' +
            'null\r\n' +
            '["recovery-phone"]\n' +
            JSON.stringify({ kind: 'recovery-phone', ok: true, phone: '+84912223333' }) + '\r' +
            '{"kind":"recovery-phone","truncated_tail',
            { mode: 0o600 }
        );
        const reservedSet = RP.recoveryPhones();
        assert.equal(reservedSet.has('+84901112222'), true);
        assert.equal(reservedSet.has('+84912223333'), true);

        // 1. vnCarrier adversarial fuzzing across formats & carriers
        assert.equal(RP.vnCarrier('+84 32 123 4567'), 'viettel');
        assert.equal(RP.vnCarrier('098-765-4321'), 'viettel');
        assert.equal(RP.vnCarrier('+84 (0)90 111 2222'), 'mobifone');
        assert.equal(RP.vnCarrier('84819998888'), 'vinaphone');
        assert.equal(RP.vnCarrier('052 333 4444'), 'vietnamobile');
        assert.equal(RP.vnCarrier('+84991234567'), 'gmobile');
        assert.equal(RP.vnCarrier(''), '');
        assert.equal(RP.vnCarrier(null), '');
        assert.equal(RP.vnCarrier('not-a-phone-🔥'), '');

        // 2. edgeJson under 502 non-JSON HTML & {kind:'edge'} envelope returns null immediately when budgetMs <= 0
        assert.equal(await RP.edgeJson('GET', '/api/v1/sms/messages', null, -1), null);
        edgeMode = 'edge-envelope';
        assert.equal(await RP.edgeJson('GET', '/api/v1/sms/messages', null, -1), null);

        // 3. bindRecoveryPhone encountering risk/reCAPTCHA challenge halts immediately (NEVER interacts with CAPTCHA) and releases lease!
        edgeMode = 'normal';
        const fakeRiskPage = {
            async goto() {},
            async waitForTimeout() {},
            locator() { return { first: () => ({ async count() { return 0; } }), async count() { return 0; } }; },
            getByText() { return { first: () => ({ async click() {} }) }; },
        };
        const fakeRiskUi = {
            async waitPathSettled() { return '/challenge/recaptcha'; },
            async pagePath() { return '/challenge/recaptcha'; },
            async bodyText() { return 'Our systems have detected unusual traffic from your computer network.'; },
            async typeInto() { assert.fail('Must never type on risk/CAPTCHA page'); },
            async clickButton() { assert.fail('Must never click on risk/CAPTCHA page'); },
        };
        const riskRes = await RP.bindRecoveryPhone(fakeRiskPage, () => {}, {
            account: 'u1@gmail.com',
            exit: { org: 'Viettel Group' },
            ui: fakeRiskUi,
        });
        assert.equal(riskRes.ok, false);
        assert.equal(riskRes.result, 'risk-page');
        assert.equal(releasedLeases.length, 1, 'Failed recovery-phone attempt on risk page must release phone lease');
        assert.equal(releasedLeases[0].lease_id, 'lease_1');
        assert.equal(RP.recoveryPhones().has('+84329876543'), false, 'Unbound number must not be marked reserved');

        // 4. bindRecoveryPhone encountering Google number rejection halts without retry and releases lease
        const fakeRejectPage = {
            async goto() {},
            async waitForTimeout() {},
            locator(sel) {
                const n = sel === 'input[type="tel"]' ? 1 : 0;
                return { first: () => ({ async count() { return n; } }), async count() { return n; } };
            },
        };
        const fakeRejectUi = {
            async waitPathSettled() { return '/phone'; },
            async pagePath() { return '/phone'; },
            async bodyText() { return 'This phone number cannot be used for verification. Try another.'; },
            async typeInto() { return true; },
            async clickButton() { return true; },
        };
        // Shorten waitForTimeout in fakeRejectPage so the 12-poll sent check runs instantaneously
        const rejRes = await RP.bindRecoveryPhone(fakeRejectPage, () => {}, {
            account: 'u2@gmail.com',
            exit: { org: 'Viettel' },
            ui: fakeRejectUi,
        });
        assert.equal(rejRes.ok, false);
        assert.equal(rejRes.result, 'rejected-by-google');
        assert.equal(releasedLeases.length, 2, 'Rejected phone number must also be released back to pool');
    } finally {
        if (prevEdge === undefined) delete process.env.PHONE_EDGE_BASE;
        else process.env.PHONE_EDGE_BASE = prevEdge;
        await closeServer(edgeSrv);
    }
});

// ============================================================================
// SECTION 4: proxyQr.ts, qrCode.ts & ProxyQrModal.tsx (066ae98, 86678e1)
// ============================================================================

/** Encode QrMatrix -> real PNG binary buffer via pngjs -> decode PNG via pngjs -> scan via jsqr. */
function roundTripMatrixViaPngAndJsQr(matrix, scale = 4, quietZone = 4) {
    const total = matrix.size + quietZone * 2;
    const width = total * scale;
    const height = width;
    const png = new PNG({ width, height });
    png.data.fill(255);

    for (let y = 0; y < matrix.size; y++) {
        for (let x = 0; x < matrix.size; x++) {
            if (!matrix.modules[y][x]) continue;
            const px0 = (x + quietZone) * scale;
            const py0 = (y + quietZone) * scale;
            for (let dy = 0; dy < scale; dy++) {
                for (let dx = 0; dx < scale; dx++) {
                    const idx = ((py0 + dy) * width + (px0 + dx)) * 4;
                    png.data[idx] = 0;
                    png.data[idx + 1] = 0;
                    png.data[idx + 2] = 0;
                    png.data[idx + 3] = 255;
                }
            }
        }
    }

    const pngBuffer = PNG.sync.write(png);
    assert.ok(pngBuffer.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])));
    const parsedPng = PNG.sync.read(pngBuffer);
    const decoded = jsQR(new Uint8ClampedArray(parsedPng.data), parsedPng.width, parsedPng.height, {
        inversionAttempts: 'dontInvert',
    });
    assert.ok(decoded, `jsQR failed to decode pngjs PNG (v=${matrix.version}, size=${matrix.size})`);
    return decoded.data;
}

/** Parse SVG path emitted by qrMatrixToSvgPath (`M{x},{y}h{run}v1h-{run}z`) back into boolean matrix. */
function reconstructGridFromSvgPath(svgPath, size, quietZone = 4) {
    const grid = Array.from({ length: size }, () => Array(size).fill(false));
    const re = /M(\d+),(\d+)h(\d+)v1h-(\d+)z/g;
    let m;
    let matchedLen = 0;
    while ((m = re.exec(svgPath)) !== null) {
        matchedLen += m[0].length;
        const x0 = Number(m[1]) - quietZone;
        const y0 = Number(m[2]) - quietZone;
        const run = Number(m[3]);
        assert.equal(run, Number(m[4]));
        for (let dx = 0; dx < run; dx++) {
            assert.equal(grid[y0][x0 + dx], false, 'SVG dark runs must never overlap');
            grid[y0][x0 + dx] = true;
        }
    }
    assert.equal(matchedLen, svgPath.length, 'Entire SVG path must match compact M/h/v/h/z grammar');
    return grid;
}

test('ProxyQrModal.tsx contract invariant (86678e1 & 066ae98): defaults to standard generic SOCKS5 format, blocks sealed credentials & stays 100% offline', () => {
    const modalSource = fs.readFileSync(
        path.join(DESKTOP_ROOT, 'src', 'components', 'ProxyQrModal.tsx'),
        'utf8'
    );

    // 86678e1 invariant: default format state MUST be "standard" (generic socks5://), NOT "shadowrocket"
    assert.match(modalSource, /useState<ProxyQrFormat>\(\s*"standard"\s*\)/);
    assert.doesNotMatch(modalSource, /useState<ProxyQrFormat>\(\s*"shadowrocket"\s*\)/);

    // Tab order invariant: standard tab appears before shadowrocket tab
    const stdTabIdx = modalSource.indexOf('switchFormat("standard")');
    const srTabIdx = modalSource.indexOf('switchFormat("shadowrocket")');
    assert.ok(stdTabIdx > 0 && srTabIdx > stdTabIdx, 'Standard SOCKS5 tab must precede Shadowrocket tab');

    // Offline & sealed security invariants
    assert.match(modalSource, /if\s*\(\s*!hasLoadedProxy\s*\|\|\s*isSealed\s*\)\s*return\s+null/);
    assert.doesNotMatch(modalSource, /https?:\/\/|api\.qrserver|chart\.googleapis|fetch\s*\(/);
});

test('proxyQr.ts & qrCode.ts chaos: special-char credentials, IPv6 literals, invalid ports, capacity overflow & 100% pngjs+jsqr closed-loop URI recovery', async () => {
    const {
        normalizeQrProxyKind,
        isQrSupportedProxyKind,
        buildProxyShareUri,
        buildProxyPlainLine,
    } = await importTsModule('src/proxyQr.ts');
    const { encodeQrMatrix, qrMatrixToSvgPath } = await importTsModule('src/qrCode.ts');

    // 1. Invalid ports, hosts, and unsupported proxy kinds strictly rejected
    for (const badPort of [0, -1, -65535, 65536, 999999, NaN, Infinity, -Infinity, 1080.5, Number('abc')]) {
        assert.equal(buildProxyShareUri({ kind: 'socks5', host: '1.2.3.4', port: badPort }, 'standard'), null);
        assert.equal(buildProxyPlainLine({ kind: 'socks5', host: '1.2.3.4', port: badPort }), null);
    }
    for (const badHost of ['', '   ', '\t\n']) {
        assert.equal(buildProxyShareUri({ kind: 'socks5', host: badHost, port: 1080 }, 'standard'), null);
    }
    for (const badKind of ['wireguard', 'wg', 'ss', 'shadowsocks', 'vmess', 'vless', 'trojan', '', '   ', null, undefined]) {
        assert.equal(isQrSupportedProxyKind(badKind), false);
        assert.equal(normalizeQrProxyKind(badKind), null);
        assert.equal(buildProxyShareUri({ kind: badKind ?? '', host: '1.2.3.4', port: 1080 }, 'standard'), null);
    }

    // 2. Adversarial credentials (@ : / ? # % & = + spaces quotes non-ASCII Emoji) + IPv6 literals ([2001:db8::1] & unbracketed)
    const chaosCases = [
        {
            proxy: {
                kind: 'SOCKS5H',
                host: '[2001:db8::1]',
                port: 1080,
                username: 'u@dom.ain:port/path?q=1#frag%25',
                password: 'p@ss:w/rd?x=1&y=2#z%00+space "quote" 🔐',
                name: '东京 IPv6 #1 (2001:db8::1) / 住宅?测试%OK',
            },
            expectHostPort: '[2001:db8::1]:1080',
        },
        {
            proxy: {
                kind: 'socks',
                host: '  2001:db8:85a3::8a2e:370:7334  ',
                port: 65535,
                username: '账号_αβγ_テスト',
                password: '密码:100%@/?#🇯🇵',
                name: 'MaxPort#65535',
            },
            expectHostPort: '[2001:db8:85a3::8a2e:370:7334]:65535',
        },
        {
            proxy: {
                kind: 'https',
                host: '::1',
                port: 1,
                username: '',
                password: 'only_pass:@/?#%',
                name: 'EmptyUserWithPass',
            },
            expectHostPort: '[::1]:1',
        },
        {
            proxy: {
                kind: 'socks5',
                host: '[fe80::1]',
                port: 10808,
                username: null,
                password: null,
                name: null,
            },
            expectHostPort: '[fe80::1]:10808',
        },
    ];

    for (const { proxy, expectHostPort } of chaosCases) {
        // Standard URI format (default in ProxyQrModal after 86678e1)
        const stdUri = buildProxyShareUri(proxy, 'standard');
        assert.ok(stdUri, 'Expected valid standard URI');
        assert.ok(!stdUri.includes('[['), `IPv6 literal must never be double-bracketed: ${stdUri}`);

        // Parse standard URI back via WHATWG URL to prove zero delimiter ambiguity on @ : / ? # %
        const parsedStd = new URL(stdUri);
        const normKind = normalizeQrProxyKind(proxy.kind);
        assert.equal(parsedStd.protocol, `${normKind}:`);
        assert.equal(parsedStd.host, expectHostPort);
        assert.equal(decodeURIComponent(parsedStd.username), proxy.username ?? '');
        assert.equal(decodeURIComponent(parsedStd.password), proxy.password ?? '');
        const expectedRemark = String(proxy.name ?? '').trim();
        assert.equal(parsedStd.hash ? decodeURIComponent(parsedStd.hash.slice(1)) : '', expectedRemark);

        // Closed-loop QR matrix -> SVG equivalence + pngjs PNG encode/decode -> jsQR scan -> exact URI match!
        const stdMatrix = encodeQrMatrix(stdUri, 'M');
        const svgGrid = reconstructGridFromSvgPath(qrMatrixToSvgPath(stdMatrix, 4), stdMatrix.size, 4);
        assert.deepEqual(svgGrid, stdMatrix.modules, 'SVG path modules must match QR boolean matrix 100%');
        const scannedStd = roundTripMatrixViaPngAndJsQr(stdMatrix, 4, 4);
        assert.equal(scannedStd, stdUri);

        // Shadowrocket URI format closed-loop via pngjs + jsQR + Base64 UTF-8 decode
        const srUri = buildProxyShareUri(proxy, 'shadowrocket');
        assert.ok(srUri);
        const srMatrix = encodeQrMatrix(srUri, 'Q');
        const scannedSr = roundTripMatrixViaPngAndJsQr(srMatrix, 4, 4);
        assert.equal(scannedSr, srUri);

        const [srLeft, srHash = ''] = scannedSr.split('#');
        const srScheme = normKind === 'socks5' ? 'socks' : normKind;
        assert.ok(srLeft.startsWith(`${srScheme}://`));
        const decodedRaw = Buffer.from(srLeft.slice(`${srScheme}://`.length), 'base64').toString('utf8');
        const hasAuth = Boolean((proxy.username ?? '').length || (proxy.password ?? '').length);
        const expectedRaw = hasAuth ? `${proxy.username ?? ''}:${proxy.password ?? ''}@${expectHostPort}` : expectHostPort;
        assert.equal(decodedRaw, expectedRaw);
        assert.equal(srHash ? decodeURIComponent(srHash) : '', expectedRemark);
    }

    // 3. Exact Version-20 byte capacity boundary & overflow RangeError across all 4 EC levels
    const exactMaxBytesByEc = { H: 382, Q: 482, M: 666, L: 858 };
    for (const [ecl, maxBytes] of Object.entries(exactMaxBytesByEc)) {
        const prefix = `socks5://u:p@127.0.0.1:1080#`;
        const maxPayload = prefix + 'Z'.repeat(maxBytes - Buffer.byteLength(prefix, 'utf8'));
        assert.equal(Buffer.byteLength(maxPayload, 'utf8'), maxBytes);

        const matrix = encodeQrMatrix(maxPayload, ecl);
        assert.equal(matrix.version, 20);
        assert.equal(matrix.size, 20 * 4 + 17);
        const scannedMax = roundTripMatrixViaPngAndJsQr(matrix, 3, 4);
        assert.equal(scannedMax, maxPayload, `Max-capacity V20 (${ecl}, ${maxBytes}B) must round-trip via pngjs+jsQR`);

        const overflowPayload = maxPayload + 'X';
        assert.throws(
            () => encodeQrMatrix(overflowPayload, ecl),
            (err) => err instanceof RangeError && /QR payload too long/.test(err.message),
            `Expected RangeError at ${maxBytes + 1} bytes for EC level ${ecl}`
        );
    }
});
