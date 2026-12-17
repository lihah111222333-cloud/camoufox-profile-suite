import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import test from 'node:test';
import { fileURLToPath, pathToFileURL } from 'node:url';
import zlib from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function findFreePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.unref();
        srv.on('error', reject);
        srv.listen(0, '127.0.0.1', () => {
            const addr = srv.address();
            const port = typeof addr === 'object' && addr ? addr.port : 0;
            srv.close(() => resolve(port));
        });
    });
}

async function waitForHttpReady(url, { headers = {}, insecure = false, timeoutMs = 25_000, proc = null, stderrChunks = null } = {}) {
    const deadline = Date.now() + timeoutMs;
    let lastErr = null;
    const parsed = new URL(url);
    const transport = parsed.protocol === 'https:' ? https : http;
    while (Date.now() < deadline) {
        if (proc && proc.exitCode !== null) {
            const stderrText = stderrChunks ? Buffer.concat(stderrChunks).toString('utf8') : '';
            throw new Error(`Process for ${url} exited early (code=${proc.exitCode}): ${stderrText}`);
        }
        try {
            const status = await new Promise((resolve, reject) => {
                const req = transport.request(parsed, {
                    method: 'GET',
                    headers,
                    rejectUnauthorized: !insecure,
                    timeout: 2000
                }, (res) => {
                    res.resume();
                    res.on('end', () => resolve(res.statusCode || 0));
                });
                req.on('timeout', () => req.destroy(new Error('timeout')));
                req.on('error', reject);
                req.end();
            });
            if (status >= 200 && status < 500) return status;
        } catch (err) {
            lastErr = err;
        }
        await new Promise((r) => setTimeout(r, 150));
    }
    throw new Error(`Timed out waiting for ${url}: ${lastErr?.message || 'not ready'}`);
}

function httpsJsonRequest(baseUrl, reqPath, {
    method = 'GET',
    headers = {},
    body = null,
    cookie = ''
} = {}) {
    const parsed = new URL(reqPath, baseUrl);
    const payload = body === null
        ? null
        : (Buffer.isBuffer(body) ? body : Buffer.from(typeof body === 'string' ? body : JSON.stringify(body), 'utf8'));
    return new Promise((resolve, reject) => {
        const req = (parsed.protocol === 'https:' ? https : http).request(parsed, {
            method,
            rejectUnauthorized: false,
            headers: {
                ...(payload && !headers['Content-Type'] && !headers['content-type']
                    ? { 'Content-Type': 'application/json; charset=utf-8' }
                    : {}),
                ...(payload ? { 'Content-Length': String(payload.length) } : {}),
                ...(cookie ? { Cookie: cookie } : {}),
                ...headers
            }
        }, (res) => {
            const chunks = [];
            res.on('data', (c) => chunks.push(c));
            res.on('end', () => {
                const raw = Buffer.concat(chunks);
                let json = null;
                try {
                    json = JSON.parse(raw.toString('utf8'));
                } catch {}
                resolve({
                    status: res.statusCode || 0,
                    headers: res.headers,
                    raw,
                    json
                });
            });
        });
        req.on('error', reject);
        if (payload) req.end(payload);
        else req.end();
    });
}

function buildTarOctalHeader({ name, typeFlag = '0', size = 0, linkName = '', prefix = '' }) {
    const buf = Buffer.alloc(512, 0);
    buf.write(name, 0, Math.min(100, Buffer.byteLength(name)), 'utf8');
    buf.write('0000644\0', 100, 8, 'ascii');
    buf.write('0000000\0', 108, 8, 'ascii');
    buf.write('0000000\0', 116, 8, 'ascii');
    const sizeOct = size.toString(8).padStart(11, '0') + '\0';
    buf.write(sizeOct, 124, 12, 'ascii');
    buf.write('14700000000\0', 136, 12, 'ascii');
    buf.fill(0x20, 148, 156);
    buf[156] = typeFlag.charCodeAt(0);
    if (linkName) {
        buf.write(linkName, 157, Math.min(100, Buffer.byteLength(linkName)), 'utf8');
    }
    buf.write('ustar\0', 257, 6, 'ascii');
    buf.write('00', 263, 2, 'ascii');
    if (prefix) {
        buf.write(prefix, 345, Math.min(155, Buffer.byteLength(prefix)), 'utf8');
    }
    let sum = 0;
    for (let i = 0; i < 512; i += 1) sum += buf[i];
    const chk = sum.toString(8).padStart(6, '0') + '\0 ';
    buf.write(chk, 148, 8, 'ascii');
    return buf;
}

function formatPaxRecord(key, value) {
    const body = ` ${key}=${value}\n`;
    let len = Buffer.byteLength(body, 'utf8') + 2;
    while (true) {
        const candidate = `${len}${body}`;
        const actual = Buffer.byteLength(candidate, 'utf8');
        if (actual === len) return Buffer.from(candidate, 'utf8');
        len = actual;
    }
}

function pad512(buf) {
    const rem = buf.length % 512;
    if (rem === 0) return buf;
    return Buffer.concat([buf, Buffer.alloc(512 - rem, 0)]);
}

test('Isolated audit 1: PAX extended headers (long UTF-8 paths, PAX size override, global PAX attack, premature stream error)', async () => {
    const {
        createTarSecurityAuditTransform,
        exportProfileSyncStream,
        importProfileSyncStream
    } = await import(pathToFileURL(path.join(REPO_ROOT, 'fingerprint/desktop/profile-sync.mjs')).href);
    const {
        createSyncEnvelopeReadStream,
        encodeSyncStreamHeader,
        readSyncStreamHeader
    } = await import(pathToFileURL(path.join(REPO_ROOT, 'fingerprint/shared/zstd-stream-sync.mjs')).href);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-iso-pax-'));
    try {
        // 1A. Real profile with >140-byte deeply nested IndexedDB + Chinese UTF-8 paths (triggers PAX 'x' / GNU 'L')
        const srcProfDir = path.join(tmpDir, 'src-prof');
        const dstProfDir = path.join(tmpDir, 'dst-prof');
        const deepRelDir = path.join(
            'storage',
            'default',
            'https+++accounts.google.com+signin+v2+challenge+pwd',
            'idb',
            '3870112724rsegmnoittet-es-书签与配置-超长路径隔离测试目录'
        );
        const deepRelFile = path.join(deepRelDir, '隔离测试_会话状态快照_超长文件名验证_0123456789abcdef.sqlite');
        assert.ok(Buffer.byteLength(deepRelFile, 'utf8') > 150, 'path must exceed 100B ustar name field');
        fs.mkdirSync(path.join(srcProfDir, deepRelDir), { recursive: true });
        const expectedPayload = Buffer.from('SQLite format 3\0' + 'long-path-utf8-verified!'.repeat(256), 'utf8');
        fs.writeFileSync(path.join(srcProfDir, deepRelFile), expectedPayload);

        const srcState = {
            profiles: [{ id: 'prof-long-utf8', name: '超长路径中文环境', allow_no_proxy: true }],
            projects: [],
            proxies: []
        };
        const exported = await exportProfileSyncStream({
            state: srcState,
            profileId: 'prof-long-utf8',
            resolveProfileDir: () => srcProfDir,
            isProfileRunning: () => false
        });
        assert.equal(exported.hasDataStream, true);

        const dstState = { profiles: [], projects: [], proxies: [] };
        const imported = await importProfileSyncStream({
            state: dstState,
            saveState: () => {},
            bundle: exported.bundle,
            compressedStream: exported.stream,
            resolveProfileDir: () => dstProfDir,
            isProfileRunning: () => false
        });
        await exported.waitArchiveDone();
        assert.equal(imported.ok, true);
        assert.deepEqual(fs.readFileSync(path.join(dstProfDir, deepRelFile)), expectedPayload);

        // 1B. Crafted global PAX ('g') header attempting path override -> MUST be rejected inline!
        const globalPaxPayload = formatPaxRecord('path', '../../etc/passwd');
        const globalPaxTar = Buffer.concat([
            buildTarOctalHeader({ name: 'pax_global_header', typeFlag: 'g', size: globalPaxPayload.length }),
            pad512(globalPaxPayload),
            buildTarOctalHeader({ name: 'prefs.js', typeFlag: '0', size: 4 }),
            pad512(Buffer.from('evil')),
            Buffer.alloc(1024, 0)
        ]);
        const compressedGlobalPax = zlib.zstdCompressSync(globalPaxTar);
        await assert.rejects(
            () => importProfileSyncStream({
                state: { profiles: [], projects: [], proxies: [] },
                saveState: () => {},
                bundle: exported.bundle,
                compressedStream: Readable.from([compressedGlobalPax]),
                resolveProfileDir: () => path.join(tmpDir, 'dst-evil-g'),
                isProfileRunning: () => false
            }),
            /全局 PAX 头|archive_unsupported_entry|archive_symlink_rejected/
        );

        // 1C. Crafted PAX ('x') size override with ustar header size=0 -> valid file succeeds without header desync!
        const body600 = Buffer.from('A'.repeat(600), 'utf8');
        const paxSizePayload = Buffer.concat([
            formatPaxRecord('path', 'storage/pax-size-override.txt'),
            formatPaxRecord('size', String(body600.length))
        ]);
        const validPaxSizeTar = Buffer.concat([
            buildTarOctalHeader({ name: 'PaxHeader/pax-size', typeFlag: 'x', size: paxSizePayload.length }),
            pad512(paxSizePayload),
            buildTarOctalHeader({ name: 'placeholder', typeFlag: '0', size: 0 }),
            pad512(body600),
            buildTarOctalHeader({ name: 'second-file.txt', typeFlag: '0', size: 5 }),
            pad512(Buffer.from('hello')),
            Buffer.alloc(1024, 0)
        ]);
        const dstPaxSizeDir = path.join(tmpDir, 'dst-pax-size');
        const paxImported = await importProfileSyncStream({
            state: { profiles: [], projects: [], proxies: [] },
            saveState: () => {},
            bundle: exported.bundle,
            compressedStream: Readable.from([zlib.zstdCompressSync(validPaxSizeTar)]),
            resolveProfileDir: () => dstPaxSizeDir,
            isProfileRunning: () => false
        });
        assert.equal(paxImported.ok, true);
        assert.equal(fs.readFileSync(path.join(dstPaxSizeDir, 'storage/pax-size-override.txt'), 'utf8'), 'A'.repeat(600));
        assert.equal(fs.readFileSync(path.join(dstPaxSizeDir, 'second-file.txt'), 'utf8'), 'hello');

        // 1D. Dangling PAX ('x') header followed immediately by EOF zero blocks -> rejected!
        const danglingPaxTar = Buffer.concat([
            buildTarOctalHeader({ name: 'PaxHeader/dangling', typeFlag: 'x', size: paxSizePayload.length }),
            pad512(paxSizePayload),
            Buffer.alloc(1024, 0)
        ]);
        await assert.rejects(
            () => new Promise((resolve, reject) => {
                const audit = createTarSecurityAuditTransform();
                audit.on('error', reject);
                audit.on('end', resolve);
                audit.resume();
                audit.end(danglingPaxTar);
            }),
            /缺少对应的文件条目|不完整/
        );

        // 1E. Prematurely closed HTTP-like stream during async gap before consumer pipes payloadStream -> zero uncaught error, clean rejection!
        const { headerBuf } = encodeSyncStreamHeader({
            meta: { bundle: exported.bundle },
            hasPayloadStream: true,
            ldm: true
        });
        const fakeHttpReq = new Readable({
            read() {}
        });
        fakeHttpReq.complete = false;
        const hdrPromise = readSyncStreamHeader(fakeHttpReq);
        fakeHttpReq.push(Buffer.concat([headerBuf, Buffer.from([0x28, 0xb5, 0x2f, 0xfd])]));
        const parsedHdr = await hdrPromise;
        // Simulate abrupt TCP close BEFORE consumer attaches .on('error') or pipeline()!
        fakeHttpReq.destroy();
        await new Promise((r) => setTimeout(r, 40));

        // Now wrap in createSyncEnvelopeReadStream & attempt import -> must reject cleanly without hanging!
        const envAfterDrop = createSyncEnvelopeReadStream({
            headerBuf,
            payloadStream: parsedHdr.payloadStream
        });
        await assert.rejects(
            () => new Promise((resolve, reject) => {
                envAfterDrop.on('error', reject);
                envAfterDrop.on('end', resolve);
                envAfterDrop.resume();
            }),
            /prematurely|aborted/i
        );

        // Verify zero residual .sync-stage-* directories left behind in tmpDir!
        const leftovers = fs.readdirSync(tmpDir).filter((n) => n.startsWith('.sync-stage-'));
        assert.deepEqual(leftovers, [], 'zero leaked .sync-stage-* directories after adversarial rejections');
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('Isolated audit 2: Full flat-deployed Cloud Server + OTA hot-patched Desktop Client child-process isolation', async () => {
    const isoRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-iso-e2e-'));
    const children = [];

    const spawnTracked = (cmd, args, opts) => {
        const proc = spawn(cmd, args, opts);
        children.push(proc);
        return proc;
    };

    try {
        // 1. Package real flat cloud release tarball (/opt/camoufox-cloud layout, zero repo links!)
        const cloudTarball = path.join(isoRoot, 'cloud-release.tar.gz');
        execFileSync(
            process.execPath,
            [path.join(REPO_ROOT, 'ops/scripts/publish-cloud-release.mjs'), '--dry-run', '--out', cloudTarball],
            { cwd: REPO_ROOT, stdio: 'pipe' }
        );
        const cloudOptDir = path.join(isoRoot, 'opt-camoufox-cloud');
        fs.mkdirSync(cloudOptDir, { recursive: true });
        execFileSync('tar', ['-xzf', cloudTarball, '-C', cloudOptDir]);

        // Copy node_modules symlink/access ONLY for external npm package `ws` so flat /opt/camoufox-cloud has zero repo JS files
        const repoNodeModules = path.join(REPO_ROOT, 'node_modules');
        if (fs.existsSync(repoNodeModules)) {
            fs.symlinkSync(repoNodeModules, path.join(cloudOptDir, 'node_modules'));
        }

        // Generate isolated self-signed TLS cert + sha256 fingerprint
        const tlsDir = path.join(isoRoot, 'tls');
        fs.mkdirSync(tlsDir, { recursive: true });
        const tlsKey = path.join(tlsDir, 'key.pem');
        const tlsCert = path.join(tlsDir, 'cert.pem');
        execFileSync('openssl', [
            'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
            '-keyout', tlsKey, '-out', tlsCert,
            '-days', '1', '-subj', '/CN=127.0.0.1'
        ], { stdio: 'pipe' });
        const certPem = fs.readFileSync(tlsCert, 'utf8');
        const derB64 = certPem.replace(/-----BEGIN CERTIFICATE-----|-----END CERTIFICATE-----|\s+/g, '');
        const tlsFingerprintSha256 = crypto.createHash('sha256').update(Buffer.from(derB64, 'base64')).digest('hex').toUpperCase();

        // 2. Spawn isolated Cloud Studio Backend child process from flat cloudOptDir
        const backendPort = await findFreePort();
        const gatewayPort = await findFreePort();
        const updatePort = await findFreePort();
        const internalToken = crypto.randomBytes(24).toString('hex');
        const cloudBackendHome = path.join(isoRoot, 'cloud-backend-home');
        const cloudDataDir = path.join(cloudOptDir, 'cloud-server', 'data');
        fs.mkdirSync(cloudBackendHome, { recursive: true });
        fs.mkdirSync(cloudDataDir, { recursive: true });

        const backendStderr = [];
        const cloudBackend = spawnTracked(process.execPath, [path.join(cloudOptDir, 'desktop', 'server.mjs')], {
            cwd: cloudOptDir,
            env: {
                ...process.env,
                NODE_ENV: 'production',
                HOME: cloudBackendHome,
                XDG_STATE_HOME: path.join(cloudBackendHome, '.local', 'state'),
                CAMOUFOX_UI_HOST: '127.0.0.1',
                CAMOUFOX_UI_PORT: String(backendPort),
                CAMOUFOX_CLOUD_MODE: '1',
                CAMOUFOX_DISABLE_DIRECT_EGRESS: '1',
                CAMOUFOX_DISABLE_AUTO_RESTART: '1',
                CAMOUFOX_DISABLE_BROWSER_AUTOINSTALL: '1',
                CAMOUFOX_DISABLE_AUTO_FONTS: '1',
                STUDIO_INTERNAL_TOKEN: internalToken
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        cloudBackend.stderr.on('data', (c) => backendStderr.push(c));

        await waitForHttpReady(`http://127.0.0.1:${backendPort}/api/health`, {
            headers: { 'X-Studio-Internal-Token': internalToken },
            proc: cloudBackend,
            stderrChunks: backendStderr
        });

        // 3. Spawn isolated Cloud Gateway child process from flat cloudOptDir (HTTPS + Knock-Free Update port)
        const credsFile = path.join(cloudDataDir, 'initial-admin.json');
        const gatewayStderr = [];
        const cloudGateway = spawnTracked(process.execPath, [path.join(cloudOptDir, 'cloud-server', 'gateway.mjs')], {
            cwd: cloudOptDir,
            env: {
                ...process.env,
                NODE_ENV: 'production',
                HOME: cloudBackendHome,
                XDG_STATE_HOME: path.join(cloudBackendHome, '.local', 'state'),
                CLOUD_HOST: '127.0.0.1',
                CLOUD_PORT: String(gatewayPort),
                CLOUD_UPDATE_HOST: '127.0.0.1',
                CLOUD_UPDATE_PORT: String(updatePort),
                STUDIO_BACKEND_URL: `http://127.0.0.1:${backendPort}`,
                CLOUD_DATA_DIR: cloudDataDir,
                CLOUD_DB_PATH: path.join(cloudDataDir, 'cloud-gateway.sqlite'),
                CLOUD_INIT_CREDS_FILE: credsFile,
                CLOUD_TLS_CERT: tlsCert,
                CLOUD_TLS_KEY: tlsKey,
                CAMOUFOX_DISABLE_DIRECT_EGRESS: '1',
                CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE: '1',
                CAMOUFOX_BANDWIDTH_UP_MBPS: '1000',
                CAMOUFOX_BANDWIDTH_DOWN_MBPS: '1000',
                STUDIO_INTERNAL_TOKEN: internalToken
            },
            stdio: ['ignore', 'pipe', 'pipe']
        });
        cloudGateway.stderr.on('data', (c) => gatewayStderr.push(c));

        const gatewayBaseUrl = `https://127.0.0.1:${gatewayPort}`;
        const updateBaseUrl = `https://127.0.0.1:${updatePort}`;
        await waitForHttpReady(`${gatewayBaseUrl}/api/health`, { insecure: true, proc: cloudGateway, stderrChunks: gatewayStderr });
        await waitForHttpReady(`${updateBaseUrl}/download`, { insecure: true, proc: cloudGateway, stderrChunks: gatewayStderr });

        const credsRaw = fs.readFileSync(credsFile, 'utf8');
        let adminUser = 'admin';
        let adminPass = '';
        try {
            const parsedCreds = JSON.parse(credsRaw);
            adminUser = parsedCreds.username || 'admin';
            adminPass = parsedCreds.password || '';
        } catch {
            adminUser = /Username\s*:\s*(\S+)/i.exec(credsRaw)?.[1] || 'admin';
            adminPass = /Password\s*:\s*(\S+)/i.exec(credsRaw)?.[1] || '';
        }
        assert.ok(adminPass, 'isolated gateway must bootstrap admin credentials');

        // Login as admin & create a regular member user + group + proxy + empty profile + populated profile
        const loginRes = await httpsJsonRequest(gatewayBaseUrl, '/api/auth/login', {
            method: 'POST',
            body: { username: adminUser, password: adminPass }
        });
        assert.equal(loginRes.status, 200);
        const rawSetCookie = Array.isArray(loginRes.headers['set-cookie'])
            ? loginRes.headers['set-cookie'][0]
            : loginRes.headers['set-cookie'];
        const adminCookie = String(rawSetCookie || '').split(';')[0].trim();
        assert.ok(adminCookie.startsWith('cfx_cloud_token='));

        // Seed proxy + project + empty profile on cloud so no-direct-egress policy is satisfied
        const proxyAddRes = await httpsJsonRequest(gatewayBaseUrl, '/api/proxies', {
            method: 'POST',
            cookie: adminCookie,
            body: {
                name: 'iso-socks',
                kind: 'socks5',
                host: '198.51.100.25',
                port: 1080
            }
        });
        assert.ok(proxyAddRes.status === 200 || proxyAddRes.status === 201, `proxy create failed: ${JSON.stringify(proxyAddRes.json)}`);
        const proxyId = proxyAddRes.json?.proxy?.id;
        assert.ok(proxyId);

        const projRes = await httpsJsonRequest(gatewayBaseUrl, '/api/projects', {
            method: 'POST',
            cookie: adminCookie,
            body: { name: 'IsolationGroup' }
        });
        assert.ok(projRes.status === 200 || projRes.status === 201);
        const projectId = projRes.json?.project?.id;
        assert.ok(projectId);

        // Create an EMPTY metadata-only profile on cloud (never launched yet -> no browser-data on disk!)
        const emptyProfRes = await httpsJsonRequest(gatewayBaseUrl, '/api/profiles', {
            method: 'POST',
            cookie: adminCookie,
            body: {
                name: '空数据目录新建环境',
                project_id: projectId,
                proxy_id: proxyId
            }
        });
        assert.equal(emptyProfRes.status, 201);
        const emptyProfileId = emptyProfRes.json?.profile?.id;
        assert.ok(emptyProfileId);

        // Create a regular member user granted launch + create_profile on projectId
        const memberRes = await httpsJsonRequest(gatewayBaseUrl, '/api/admin/users', {
            method: 'POST',
            cookie: adminCookie,
            body: {
                username: 'iso_member_01',
                password: 'IsoMember#2026!Pass',
                role: 'member',
                project_grants: [{
                    project_id: projectId,
                    perms: ['view', 'launch', 'create_profile', 'edit_profile']
                }]
            }
        });
        assert.equal(memberRes.status, 201);

        const memberLoginRes = await httpsJsonRequest(gatewayBaseUrl, '/api/auth/login', {
            method: 'POST',
            body: { username: 'iso_member_01', password: 'IsoMember#2026!Pass' }
        });
        assert.equal(memberLoginRes.status, 200);
        const memberCookie = String(
            Array.isArray(memberLoginRes.headers['set-cookie'])
                ? memberLoginRes.headers['set-cookie'][0]
                : memberLoginRes.headers['set-cookie']
        ).split(';')[0].trim();

        // 4. Train a real 16 MiB (16,777,216 bytes) Zstd dictionary inside the isolated flat cloudOptDir!
        const resolveSuiteStateDir = (homeDir) => process.platform === 'darwin'
            ? path.join(homeDir, 'Library', 'Caches', 'CamoufoxStudio')
            : path.join(homeDir, '.local', 'state', 'gmail-account-creator');
        const isolatedCloudProfilesDir = path.join(resolveSuiteStateDir(cloudBackendHome), 'profiles');
        fs.mkdirSync(isolatedCloudProfilesDir, { recursive: true });
        const trainRes = await httpsJsonRequest(gatewayBaseUrl, '/api/admin/sync/dict/train', {
            method: 'POST',
            cookie: adminCookie,
            body: { profilesDirs: [isolatedCloudProfilesDir] }
        });
        assert.equal(trainRes.status, 200, `train failed: ${JSON.stringify(trainRes.json)}`);
        assert.equal(trainRes.json?.manifest?.current?.size, 16 * 1024 * 1024, 'trained dict must be exact 16 MiB');
        const trainedDictSha1 = trainRes.json.manifest.current.sha256;

        // 5. Build real OTA Hot-Patch tarballs (admin + client) & extract into an isolated .app directory!
        const { buildAppHotPatch } = await import(pathToFileURL(path.join(REPO_ROOT, 'ops/scripts/publish-app-release.mjs')).href);
        const adminPatch = buildAppHotPatch('admin', '1.1.79');
        const clientPatch = buildAppHotPatch('client', '1.1.79');
        try {
            // Publish admin patch onto isolated gateway & test knock-free update port (:updatePort) auth + download + mid-stream abort!
            const patchBuf = fs.readFileSync(adminPatch.filePath);
            const pubRes = await httpsJsonRequest(
                gatewayBaseUrl,
                `/api/admin/releases/publish?version=1.1.79&edition=admin&platform=macos-arm64&kind=patch&filename=${encodeURIComponent(adminPatch.filename)}&sha256=${adminPatch.sha256}`,
                {
                    method: 'POST',
                    cookie: adminCookie,
                    headers: { 'Content-Type': 'application/octet-stream' },
                    body: patchBuf
                }
            );
            assert.equal(pubRes.status, 200);

            // Authenticate on knock-free updatePort with member credentials (no knock!)
            const updAuth = await httpsJsonRequest(updateBaseUrl, '/api/releases/auth', {
                method: 'POST',
                body: { username: 'iso_member_01', password: 'IsoMember#2026!Pass' }
            });
            assert.equal(updAuth.status, 200);
            assert.ok(updAuth.json?.updateToken?.startsWith('cfx_upd_v1.'));

            // Abort mid-download on knock-free updatePort to ensure zero ERR_HTTP_HEADERS_SENT crash!
            await new Promise((resolve) => {
                const dlUrl = new URL(`/api/releases/download/${encodeURIComponent(adminPatch.filename)}`, updateBaseUrl);
                const req = https.request(dlUrl, {
                    method: 'GET',
                    rejectUnauthorized: false,
                    headers: { Authorization: `Bearer ${updAuth.json.updateToken}` }
                }, (res) => {
                    res.once('data', () => {
                        res.destroy();
                        resolve();
                    });
                });
                req.on('error', () => resolve());
                req.end();
            });
            // Confirm knock-free updatePort is still alive right after abrupt mid-download disconnect
            const latestAfterAbort = await httpsJsonRequest(updateBaseUrl, '/api/releases/latest?edition=admin&platform=macos-arm64', {
                headers: { Authorization: `Bearer ${updAuth.json.updateToken}` }
            });
            assert.equal(latestAfterAbort.status, 200);
            assert.equal(latestAfterAbort.json?.release?.version, '1.1.79');

            // Extract admin OTA patch into isolated macOS .app bundle layout (with zero repo parent access!)
            const isolatedAppSuite = path.join(isoRoot, 'Camoufox Studio.app', 'Contents', 'Resources', 'resources', 'suite');
            fs.mkdirSync(isolatedAppSuite, { recursive: true });
            execFileSync('tar', ['-xzf', adminPatch.filePath, '-C', isolatedAppSuite]);
            if (fs.existsSync(repoNodeModules)) {
                fs.symlinkSync(repoNodeModules, path.join(isolatedAppSuite, 'node_modules'));
            }

            // Also verify client OTA patch cold-boots cleanly as a real child process in isolated dir!
            const isolatedClientSuite = path.join(isoRoot, 'Client-OTA-Check.app', 'Contents', 'Resources', 'resources', 'suite');
            fs.mkdirSync(isolatedClientSuite, { recursive: true });
            execFileSync('tar', ['-xzf', clientPatch.filePath, '-C', isolatedClientSuite]);
            if (fs.existsSync(repoNodeModules)) {
                fs.symlinkSync(repoNodeModules, path.join(isolatedClientSuite, 'node_modules'));
            }
            assert.ok(fs.existsSync(path.join(isolatedClientSuite, 'shared', 'zstd-stream-sync.mjs')));
            assert.ok(fs.existsSync(path.join(isolatedClientSuite, 'shared', 'query-traffic-attribution.js')));
            const clientEditionPort = await findFreePort();
            const clientEditionHome = path.join(isoRoot, 'client-edition-home');
            fs.mkdirSync(clientEditionHome, { recursive: true });
            const clientEditionStderr = [];
            const clientEditionProc = spawnTracked(process.execPath, [path.join(isolatedClientSuite, 'desktop', 'server.mjs')], {
                cwd: isolatedClientSuite,
                env: {
                    ...process.env,
                    NODE_ENV: 'production',
                    HOME: clientEditionHome,
                    XDG_STATE_HOME: path.join(clientEditionHome, '.local', 'state'),
                    CAMOUFOX_UI_HOST: '127.0.0.1',
                    CAMOUFOX_UI_PORT: String(clientEditionPort),
                    CAMOUFOX_DISABLE_BROWSER_AUTOINSTALL: '1',
                    CAMOUFOX_DISABLE_AUTO_FONTS: '1',
                    CAMOUFOX_EDITION: 'client'
                },
                stdio: ['ignore', 'pipe', 'pipe']
            });
            clientEditionProc.stderr.on('data', (c) => clientEditionStderr.push(c));
            await waitForHttpReady(`http://127.0.0.1:${clientEditionPort}/api/health`, {
                proc: clientEditionProc,
                stderrChunks: clientEditionStderr
            });

            // 6. Boot isolated Desktop Client (`desktop/server.mjs`) from `isolatedAppSuite`!
            const desktopPort = await findFreePort();
            const desktopHome = path.join(isoRoot, 'desktop-client-home');
            fs.mkdirSync(desktopHome, { recursive: true });
            const desktopProc = spawnTracked(process.execPath, [path.join(isolatedAppSuite, 'desktop', 'server.mjs')], {
                cwd: isolatedAppSuite,
                env: {
                    ...process.env,
                    NODE_ENV: 'production',
                    HOME: desktopHome,
                    XDG_STATE_HOME: path.join(desktopHome, '.local', 'state'),
                    CAMOUFOX_UI_HOST: '127.0.0.1',
                    CAMOUFOX_UI_PORT: String(desktopPort),
                    CAMOUFOX_DISABLE_BROWSER_AUTOINSTALL: '1',
                    CAMOUFOX_DISABLE_AUTO_FONTS: '1',
                    CAMOUFOX_ADMIN_GATE_ENFORCE: '1',
                    CAMOUFOX_TELEMETRY_FLUSH_MS: '500',
                    CAMOUFOX_TELEMETRY_LOG_FLUSH_MS: '500'
                },
                stdio: ['ignore', 'pipe', 'pipe']
            });
            const desktopStderr = [];
            desktopProc.stderr.on('data', (c) => desktopStderr.push(c));

            const desktopBaseUrl = `http://127.0.0.1:${desktopPort}`;
            await waitForHttpReady(`${desktopBaseUrl}/api/health`, { proc: desktopProc, stderrChunks: desktopStderr });

            const callDesktopRpc = async (method, params = {}) => {
                const r = await httpsJsonRequest(desktopBaseUrl, '/rpc', {
                    method: 'POST',
                    headers: {
                        Origin: desktopBaseUrl,
                        Referer: `${desktopBaseUrl}/`
                    },
                    body: { method, params }
                });
                return r;
            };

            // Unlock unified login gate on isolated desktop app against isolated HTTPS gateway
            const gateLogin = await callDesktopRpc('admin_gate_login', {
                serverUrl: gatewayBaseUrl,
                tlsFingerprintSha256,
                username: adminUser,
                password: adminPass
            });
            assert.equal(gateLogin.status, 200, `admin_gate_login failed: ${JSON.stringify(gateLogin.json)}`);
            assert.ok(
                gateLogin.json?.result?.role === 'owner' || gateLogin.json?.result?.role === 'admin',
                `unexpected admin role: ${gateLogin.json?.result?.role}`
            );

            // 7. Test Admin Bidirectional Pull of EMPTY profile (`emptyProfileId`) -> must succeed cleanly!
            const pullEmptyAdmin = await callDesktopRpc('cloud_sync_pull', {
                profileIds: [emptyProfileId]
            });
            assert.equal(pullEmptyAdmin.status, 200, `cloud_sync_pull empty failed: ${JSON.stringify(pullEmptyAdmin.json)}`);
            assert.equal(pullEmptyAdmin.json?.result?.ok, true);
            assert.equal(
                pullEmptyAdmin.json?.result?.results?.[0]?.ok,
                true,
                `pullEmptyAdmin results[0] failed: ${JSON.stringify(pullEmptyAdmin.json?.result)}`
            );
            assert.equal(pullEmptyAdmin.json?.result?.results?.[0]?.profileId, emptyProfileId);

            // Populate local browser data (with >130B UTF-8 IndexedDB path + SQLite + prefs.js) & Admin Streaming Push -> Cloud!
            const desktopStateDir = resolveSuiteStateDir(desktopHome);
            const localProfDir = path.join(desktopStateDir, 'profiles', emptyProfileId, 'browser-data');
            const nestedUtf8Dir = path.join(
                localProfDir,
                'storage',
                'default',
                'https+++mail.google.com+mail+u+0',
                'idb',
                '隔离测试_超长目录_浏览器动态流压缩同步验证_2026'
            );
            fs.mkdirSync(nestedUtf8Dir, { recursive: true });
            const dynamicBlob = Buffer.from(
                JSON.stringify({
                    cookies: Array.from({ length: 120 }, (_, i) => ({
                        name: `SID_${i}`,
                        domain: '.google.com',
                        path: '/',
                        value: `dynamic_token_value_${i}_${'x'.repeat(64)}`
                    }))
                }),
                'utf8'
            );
            fs.writeFileSync(path.join(nestedUtf8Dir, '动态会话数据_超长文件名_9876543210.json'), dynamicBlob);
            fs.writeFileSync(path.join(localProfDir, 'prefs.js'), 'user_pref("network.proxy.type", 1);\n'.repeat(80));

            const pushAdminRes = await callDesktopRpc('cloud_sync_push', {
                profileIds: [emptyProfileId],
                mode: 'upsert'
            });
            assert.equal(pushAdminRes.status, 200, `cloud_sync_push failed: ${JSON.stringify(pushAdminRes.json)}`);
            assert.equal(pushAdminRes.json?.result?.ok, true);
            assert.equal(pushAdminRes.json?.result?.results?.[0]?.ok, true);
            assert.ok(pushAdminRes.json?.result?.results?.[0]?.wireBytes > 0);

            // Verify isolated desktop app automatically fetched & cached the 16 MiB dictionary on disk!
            const desktopDictDir = path.join(desktopStateDir, 'sync-dicts', 'objects');
            assert.ok(
                fs.existsSync(path.join(desktopDictDir, `${trainedDictSha1}.zdict`)),
                'isolated desktop app must cache 16 MiB server dictionary in <stateDir>/sync-dicts/objects'
            );

            // 8. Test User-side `createLocalCloudSyncManager` from isolated suite:
            //    - Pull empty profile (verify cacheHit === false, codec === 'none')
            //    - Pull populated profile via CFX2 16M dict stream
            //    - Auto-reknock retry on streaming push when knock firewall blocks first attempt!
            const { createLocalCloudSyncManager } = await import(
                pathToFileURL(path.join(isolatedAppSuite, 'desktop', 'local-cloud-sync.mjs')).href
            );
            const { streamCloudGatewayRequest } = await import(
                pathToFileURL(path.join(isolatedAppSuite, 'desktop', 'cloud-bridge.mjs')).href
            );

            // Create a second empty profile on cloud to test user pull of brand-new empty profile
            const emptyUserProfRes = await httpsJsonRequest(gatewayBaseUrl, '/api/profiles', {
                method: 'POST',
                cookie: adminCookie,
                body: {
                    name: '用户端首次拉取空环境',
                    project_id: projectId,
                    proxy_id: proxyId
                }
            });
            assert.equal(emptyUserProfRes.status, 201);
            const emptyUserProfileId = emptyUserProfRes.json?.profile?.id;
            assert.ok(emptyUserProfileId);

            const memberSyncRoot = path.join(isoRoot, 'member-client');
            fs.mkdirSync(memberSyncRoot, { recursive: true });
            let memberState = { profiles: [], projects: [], proxies: [] };
            let simulateFirewallDropNextPush = false;
            let knockPacketsReceived = 0;

            // Ephemeral UDP listener to count real knock sequence packets during auto-reknock!
            const udpSocket = (await import('node:dgram')).default.createSocket('udp4');
            await new Promise((resolve) => udpSocket.bind(0, '127.0.0.1', resolve));
            const knockPort = udpSocket.address().port;
            udpSocket.on('message', () => { knockPacketsReceived += 1; });
            const knockToken = Buffer.from(JSON.stringify({
                host: '127.0.0.1',
                ports: [knockPort, knockPort, knockPort],
                secret: 'iso-knock-secret'
            }), 'utf8').toString('base64url');

            const memberSync = createLocalCloudSyncManager({
                stateDir: memberSyncRoot,
                getCloudConfig: () => ({
                    serverUrl: gatewayBaseUrl,
                    tlsFingerprintSha256,
                    knockToken
                }),
                getSessionCookie: () => memberCookie,
                getAccountUser: () => 'iso_member_01',
                loadStudioState: () => memberState,
                saveStudioState: (next) => { memberState = next; },
                resolveProfileDir: (prof) => path.join(memberSyncRoot, 'profiles', prof.id),
                isProfileRunning: () => false,
                streamGatewayRequest: async (srvUrl, opts) => {
                    if (simulateFirewallDropNextPush && opts?.path === '/api/sync/push-profile') {
                        simulateFirewallDropNextPush = false;
                        // Destroy bodyStream to simulate closed firewall ECONNREFUSED mid-connect
                        if (opts.bodyStream && !opts.bodyStream.destroyed) {
                            opts.bodyStream.destroy();
                        }
                        const e = new Error('connect ECONNREFUSED 127.0.0.1');
                        e.code = 'ECONNREFUSED';
                        throw e;
                    }
                    return streamCloudGatewayRequest(srvUrl, opts);
                }
            });

            try {
                // 8A. First pull of brand-new empty cloud profile -> action='created', cacheHit=false, codec='none'
                const emptyPull = await memberSync.pullAndPrepareProfile({
                    profileId: emptyUserProfileId,
                    acquireLease: false
                });
                assert.equal(emptyPull.ok, true);
                assert.equal(emptyPull.action, 'created');
                assert.equal(emptyPull.cacheHit, false, 'brand-new empty profile pull must NOT be misreported as cacheHit');
                assert.equal(emptyPull.codec, 'none');

                // 8B. Pull populated profile `emptyProfileId` with 16 MiB dict streaming
                const popPull = await memberSync.pullAndPrepareProfile({
                    profileId: emptyProfileId,
                    acquireLease: true
                });
                assert.equal(popPull.ok, true);
                assert.equal(popPull.cacheHit, false);
                assert.equal(popPull.codec, 'tar.zst');
                const pulledUtf8File = path.join(
                    memberSyncRoot,
                    'profiles',
                    emptyProfileId,
                    'storage',
                    'default',
                    'https+++mail.google.com+mail+u+0',
                    'idb',
                    '隔离测试_超长目录_浏览器动态流压缩同步验证_2026',
                    '动态会话数据_超长文件名_9876543210.json'
                );
                assert.deepEqual(fs.readFileSync(pulledUtf8File), dynamicBlob);

                // Unchanged close -> 0-byte push skips upload & releases lease cleanly
                const unchangedPush = await memberSync.pushProfileToCloud(emptyProfileId, {
                    leaseToken: popPull.leaseToken,
                    baseArchiveSha256: popPull.baseArchiveSha256
                });
                assert.equal(unchangedPush.ok, true);
                assert.equal(unchangedPush.unchanged, true);
                assert.equal(unchangedPush.wireBytes, 0);

                // Second pull without changes -> 0-byte archiveUnchanged cacheHit + new lease!
                const cachedPull = await memberSync.pullAndPrepareProfile({
                    profileId: emptyProfileId,
                    acquireLease: true
                });
                assert.equal(cachedPull.cacheHit, true);
                assert.equal(cachedPull.compressedBytes, 0);

                // Modify local profile & simulate expired knock firewall window right on streaming push!
                fs.writeFileSync(
                    path.join(memberSyncRoot, 'profiles', emptyProfileId, 'cookies-updated.json'),
                    JSON.stringify({ updatedAt: Date.now(), items: Array.from({ length: 50 }, (_, i) => `cookie_${i}`) })
                );
                simulateFirewallDropNextPush = true;
                const pushAfterReknock = await memberSync.pushProfileToCloud(emptyProfileId, {
                    leaseToken: cachedPull.leaseToken,
                    baseArchiveSha256: cachedPull.baseArchiveSha256
                });
                assert.equal(pushAfterReknock.ok, true);
                assert.ok(knockPacketsReceived >= 3, `expected >=3 UDP knock packets on push auto-reknock, got ${knockPacketsReceived}`);
            } finally {
                memberSync.dispose();
                udpSocket.close();
            }

            // 9. Mid-stream abrupt TCP disconnect storm + dictionary eviction (428 dict_missing recovery) + 16M Telemetry!
            const { encodeSyncStreamHeader } = await import(
                pathToFileURL(path.join(isolatedAppSuite, 'shared', 'zstd-stream-sync.mjs')).href
            );
            const { createDesktopTelemetry } = await import(
                pathToFileURL(path.join(isolatedAppSuite, 'desktop', 'telemetry.mjs')).href
            );

            // 9A. Fire 4 abrupt mid-stream TCP disconnects against /api/sync/push-profile
            await Promise.all(Array.from({ length: 4 }, (_, idx) => new Promise((resolve) => {
                const { headerBuf } = encodeSyncStreamHeader({
                    meta: {
                        bundle: {
                            format: 'camoufox-profile-sync-v1',
                            profile: { id: emptyProfileId, name: `Abrupt-${idx}` }
                        },
                        dataOnly: true
                    },
                    hasPayloadStream: true,
                    dictSha256: trainedDictSha1,
                    ldm: true
                });
                const u = new URL('/api/sync/push-profile', gatewayBaseUrl);
                const req = https.request(u, {
                    method: 'POST',
                    rejectUnauthorized: false,
                    headers: {
                        Cookie: memberCookie,
                        'Content-Type': 'application/vnd.camoufox.sync-stream',
                        'Transfer-Encoding': 'chunked'
                    }
                });
                req.on('error', () => resolve());
                req.write(headerBuf);
                req.write(Buffer.from([0x28, 0xb5, 0x2f, 0xfd, 0x00, 0x01]));
                setTimeout(() => {
                    req.destroy();
                    resolve();
                }, 35);
            })));

            // Wait briefly and verify activeUploads === 0 & activeDownloads === 0 on /api/sync/load!
            await new Promise((r) => setTimeout(r, 300));
            const loadSnap = await httpsJsonRequest(gatewayBaseUrl, '/api/sync/load', {
                cookie: memberCookie
            });
            assert.equal(loadSnap.status, 200);
            assert.equal(loadSnap.json?.activeUploads, 0, 'activeUploads counter must return to 0 after abrupt mid-stream socket drops');
            assert.equal(loadSnap.json?.activeDownloads, 0, 'activeDownloads counter must remain 0');

            // Verify zero residual .sync-stage-* dirs in cloud backend profiles dir!
            if (fs.existsSync(isolatedCloudProfilesDir)) {
                const stageLeftovers = [];
                for (const ent of fs.readdirSync(isolatedCloudProfilesDir, { withFileTypes: true })) {
                    if (ent.name.startsWith('.sync-stage-')) stageLeftovers.push(ent.name);
                    if (ent.isDirectory()) {
                        for (const sub of fs.readdirSync(path.join(isolatedCloudProfilesDir, ent.name))) {
                            if (sub.startsWith('.sync-stage-')) stageLeftovers.push(`${ent.name}/${sub}`);
                        }
                    }
                }
                assert.deepEqual(stageLeftovers, [], 'cloud backend must have 0 leaked .sync-stage-* directories');
            }

            // 9B. Telemetry 16M-dict streaming upload + real TCP firewall knock-retry + 428 dict rotation recovery!
            const telemetryStateDir = path.join(isoRoot, 'telemetry-client-state');
            fs.mkdirSync(telemetryStateDir, { recursive: true });
            let telFirewallLocked = false;
            let telKnocks = 0;

            // Real TCP firewall proxy in front of HTTPS gateway: drops connections when locked until knock unlocks it!
            const firewallSockets = new Set();
            const telFirewallServer = net.createServer((clientSock) => {
                firewallSockets.add(clientSock);
                clientSock.once('close', () => firewallSockets.delete(clientSock));
                if (telFirewallLocked) {
                    clientSock.destroy();
                    return;
                }
                const upstream = net.connect(gatewayPort, '127.0.0.1');
                firewallSockets.add(upstream);
                upstream.once('close', () => firewallSockets.delete(upstream));
                clientSock.pipe(upstream);
                upstream.pipe(clientSock);
                clientSock.on('error', () => upstream.destroy());
                upstream.on('error', () => clientSock.destroy());
            });
            await new Promise((resolve) => telFirewallServer.listen(0, '127.0.0.1', resolve));
            const telFirewallPort = telFirewallServer.address().port;
            const telFirewallUrl = `https://127.0.0.1:${telFirewallPort}`;

            const telClient = createDesktopTelemetry({
                edition: 'admin',
                appVersion: '1.1.79',
                stateDir: telemetryStateDir,
                flushIntervalMs: 60_000,
                logFlushIntervalMs: 60_000,
                postKnockWaitMs: 20,
                getCloudConfig: () => ({
                    serverUrl: telFirewallUrl,
                    tlsFingerprintSha256,
                    knockToken
                }),
                sendKnockFn: async () => {
                    telKnocks += 1;
                    telFirewallLocked = false;
                }
            });

            try {
                for (let i = 0; i < 12; i += 1) {
                    telClient.capture({
                        level: 'info',
                        category: 'isolated-audit',
                        message: `Telemetry 16M LDM streaming event #${i} (${'payload_segment_'.repeat(20)})`,
                        context: { seq: i, nodeVersion: process.version }
                    });
                }
                telClient.captureLogs({
                    source: 'isolated-test',
                    content: Array.from(
                        { length: 16 },
                        (_, i) => `[2026-12-18] Isolated 16M LDM log line #${i} ${'repeat_block_'.repeat(20)}`
                    ).join('\n')
                });

                // First flush discovers X-Sync-Dict-Sha256 & downloads 16M dict
                const f1 = await telClient.flush();
                assert.equal(f1.ok, true, `initial telemetry flush failed: ${JSON.stringify(f1)}`);

                // Wait for background 16M dict fetch to finish
                await telClient.waitForPendingDictSync();
                const telDictFile = path.join(telemetryStateDir, 'sync-dicts', 'objects', `${trainedDictSha1}.zdict`);
                const waitDeadline = Date.now() + 10_000;
                while (!fs.existsSync(telDictFile) && Date.now() < waitDeadline) {
                    await new Promise((r) => setTimeout(r, 100));
                }
                assert.ok(fs.existsSync(telDictFile), 'telemetry client must cache 16 MiB dictionary');

                // Lock the TCP firewall BEFORE streaming zstd-16m-ldm logs -> must auto-knock, rebuild stream, and succeed!
                telFirewallLocked = true;
                const fl1 = await telClient.flushLogs();
                assert.equal(fl1.ok, true, `telemetry zstd-16m-ldm knock-retry failed: ${JSON.stringify(fl1)}`);
                assert.equal(telKnocks, 1, 'telemetry zstd-16m-ldm streaming upload must auto-knock and rebuild stream on connection reset');
                assert.equal(fl1.requestEncoding, 'zstd-16m-ldm', 'telemetry logs must stream with zstd-16m-ldm');

                // Rotate server 16 MiB dictionary 3 times (exceeding maxPrevious=2 so trainedDictSha1 is evicted -> forces 428 dict_missing recovery!)
                for (let rot = 0; rot < 3; rot += 1) {
                    fs.writeFileSync(
                        path.join(localProfDir, `rotation-seed-${rot}.json`),
                        JSON.stringify({ rot, entropy: crypto.randomBytes(512).toString('hex') })
                    );
                    await callDesktopRpc('cloud_sync_push', { profileIds: [emptyProfileId], mode: 'upsert' });
                    const tr = await httpsJsonRequest(gatewayBaseUrl, '/api/admin/sync/dict/train', {
                        method: 'POST',
                        cookie: adminCookie,
                        body: { profilesDirs: [isolatedCloudProfilesDir], dictBytes: 131072 }
                    });
                    assert.equal(tr.status, 200);
                }

                // Now telemetry client STILL holds evicted trainedDictSha1 -> flushing must hit 428, auto-fetch gen 4 dict, and succeed!
                telClient.captureLogs({
                    source: 'dict-rotation-test',
                    content: Array.from(
                        { length: 10 },
                        (_, i) => `Post-eviction 428 auto-recovery log line #${i} ${'rotated_dict_'.repeat(25)}`
                    ).join('\n')
                });
                const flAfterEvict = await telClient.flushLogs();
                assert.equal(flAfterEvict.ok, true, `telemetry 428 recovery failed: ${JSON.stringify(flAfterEvict)}`);
                assert.equal(flAfterEvict.requestEncoding, 'zstd-16m-ldm');

                // Verify server telemetry compression stats confirm rxLargeDictHits >= 2 & ingested logs exist!
                const compStats = await httpsJsonRequest(gatewayBaseUrl, '/api/admin/telemetry/compression', {
                    cookie: adminCookie
                });
                assert.equal(compStats.status, 200);
                assert.ok(
                    compStats.json?.largeSyncDict?.stats?.rxLargeDictHits >= 2,
                    `expected rxLargeDictHits >= 2, got ${JSON.stringify(compStats.json?.largeSyncDict)}`
                );
            } finally {
                telClient.dispose();
                for (const s of firewallSockets) {
                    try { s.destroy(); } catch {}
                }
                await new Promise((resolve) => telFirewallServer.close(resolve));
            }

            // Ensure none of the isolated child processes crashed or logged unhandled exceptions!
            assert.equal(cloudBackend.exitCode, null, `cloudBackend exited unexpectedly: ${Buffer.concat(backendStderr).toString('utf8')}`);
            assert.equal(cloudGateway.exitCode, null, `cloudGateway exited unexpectedly: ${Buffer.concat(gatewayStderr).toString('utf8')}`);
            assert.equal(desktopProc.exitCode, null, `desktopProc exited unexpectedly: ${Buffer.concat(desktopStderr).toString('utf8')}`);
        } finally {
            if (adminPatch?.tmpRoot) fs.rmSync(adminPatch.tmpRoot, { recursive: true, force: true });
            if (clientPatch?.tmpRoot) fs.rmSync(clientPatch.tmpRoot, { recursive: true, force: true });
        }
    } finally {
        for (const proc of children.reverse()) {
            if (proc && proc.exitCode === null) {
                try { proc.kill('SIGTERM'); } catch {}
            }
        }
        await Promise.all(children.map((proc) => new Promise((resolve) => {
            if (!proc || proc.exitCode !== null) {
                resolve();
                return;
            }
            const t = setTimeout(() => {
                try { proc.kill('SIGKILL'); } catch {}
                resolve();
            }, 3000);
            proc.once('exit', () => {
                clearTimeout(t);
                resolve();
            });
        })));
        fs.rmSync(isoRoot, { recursive: true, force: true });
    }
});
