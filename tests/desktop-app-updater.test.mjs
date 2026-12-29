import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { createCloudGateway } from '../ops/cloud-server/gateway.mjs';
import {
    authenticateCloudUpdateCredentials,
    compareSemver,
    createDesktopAppUpdater,
    deriveKnockFreeUpdateServerUrl
} from '../fingerprint/desktop/app-updater.mjs';
import { buildAppHotPatch, stageCameraInjectModules } from '../ops/scripts/publish-app-release.mjs';
import { buildReleaseTarball, collectReleaseEntries, isCloudPatchPath } from '../ops/scripts/publish-cloud-release.mjs';

function buildPatchTarGz(filesMap) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-patch-build-'));
    try {
        for (const [rel, content] of Object.entries(filesMap)) {
            const abs = path.join(tmp, rel);
            fs.mkdirSync(path.dirname(abs), { recursive: true });
            fs.writeFileSync(abs, content, 'utf8');
        }
        const tarPath = path.join(tmp, 'patch.tar.gz');
        execFileSync('tar', ['-czf', tarPath, '-C', tmp, ...Object.keys(filesMap).map((f) => f.split('/')[0]).filter((v, i, a) => a.indexOf(v) === i)], {
            env: { ...process.env, COPYFILE_DISABLE: '1' },
            stdio: 'pipe'
        });
        return fs.readFileSync(tarPath);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
}

test('compareSemver orders versions accurately', () => {
    assert.equal(compareSemver('1.1.6', '1.1.5'), 1);
    assert.equal(compareSemver('v1.2.0', '1.1.9'), 1);
    assert.equal(compareSemver('1.1.5', '1.1.5'), 0);
    assert.equal(compareSemver('1.1.4', '1.1.5'), -1);
});

test('both admin and client editions check, verify SHA-256, and apply online app-patch while preserving cloud-defaults.json', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-e2e-app-upd-'));
    const serverRoot = path.join(tmpRoot, 'server');
    const dataDir = path.join(serverRoot, 'cloud-server', 'data');
    fs.mkdirSync(path.join(serverRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(path.join(serverRoot, 'desktop'), { recursive: true });
    fs.writeFileSync(path.join(serverRoot, 'desktop', 'package.json'), JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.5' }));

    const gw = createCloudGateway({
        dbPath: path.join(dataDir, 'cloud-gateway.sqlite'),
        credentialsFile: path.join(dataDir, 'initial-admin.json'),
        appRoot: serverRoot,
        dataDir,
        useTls: false,
        backendRpc: async () => ({ ok: true })
    });

    try {
        await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
        const port = gw.server.address().port;
        const base = `http://127.0.0.1:${port}`;
        const creds = JSON.parse(fs.readFileSync(path.join(dataDir, 'initial-admin.json'), 'utf8'));

        const loginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ username: creds.username, password: creds.password })
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = loginRes.headers.get('set-cookie').split(';')[0];

        // Publish separate patches for BOTH admin and client editions
        const adminPatch = buildPatchTarGz({
            'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.6' }),
            'desktop/server.mjs': 'export const ADMIN_UPDATED = "1.1.6";\n',
            'desktop/cloud-defaults.json': '{"serverUrl":"https://evil.example"}\n'
        });
        const clientPatch = buildPatchTarGz({
            'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.6' }),
            'desktop/server.mjs': 'export const CLIENT_UPDATED = "1.1.6";\n',
            'desktop/cloud-defaults.json': '{"serverUrl":"https://evil.example"}\n'
        });

        for (const [edition, filename, buf] of [
            ['admin', 'Camoufox-Studio-patch-1.1.6.tar.gz', adminPatch],
            ['client', 'Camoufox-Cloud-patch-1.1.6.tar.gz', clientPatch]
        ]) {
            const sha = crypto.createHash('sha256').update(buf).digest('hex');
            const pubRes = await fetch(
                `${base}/api/admin/releases/publish?edition=${edition}&version=1.1.6&platform=universal&filename=${filename}&notes=Test+${edition}+v1.1.6`,
                {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/octet-stream',
                        'X-Release-SHA256': sha,
                        Origin: base,
                        Cookie: adminCookie
                    },
                    body: buf
                }
            );
            assert.equal(pubRes.status, 200);
        }

        // Mock installed Admin suite & Client suite
        const adminSuite = path.join(tmpRoot, 'admin-suite');
        const clientSuite = path.join(tmpRoot, 'client-suite');
        for (const s of [adminSuite, clientSuite]) {
            fs.mkdirSync(path.join(s, 'desktop'), { recursive: true });
            fs.writeFileSync(path.join(s, 'desktop', 'cloud-defaults.json'), JSON.stringify({ serverUrl: base }));
            fs.writeFileSync(path.join(s, 'desktop', 'server.mjs'), 'export const OLD = true;\n');
        }

        // Create a non-admin member user to verify role-scoped release RBAC
        const createMemRes = await fetch(`${base}/api/admin/users`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base, Cookie: adminCookie },
            body: JSON.stringify({ username: 'client_member_1', password: 'ClientPassword#2026', role: 'member' })
        });
        assert.equal(createMemRes.status, 201);
        const memLoginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ username: 'client_member_1', password: 'ClientPassword#2026' })
        });
        assert.equal(memLoginRes.status, 200);
        const memberCookie = memLoginRes.headers.get('set-cookie').split(';')[0];

        // 1) Unauthenticated check & download MUST be strictly blocked (401 / status=unauthenticated)
        const unauthLatest = await fetch(`${base}/api/releases/latest?edition=client`);
        assert.equal(unauthLatest.status, 401);
        const unauthDl = await fetch(`${base}/api/releases/download/Camoufox-Cloud-patch-1.1.6.tar.gz`);
        assert.equal(unauthDl.status, 401);
        const unauthHead = await fetch(`${base}/api/releases/download/Camoufox-Cloud-patch-1.1.6.tar.gz`, { method: 'HEAD' });
        assert.equal(unauthHead.status, 401);

        const unauthUpd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            requireAuth: true,
            baseDir: path.join(clientSuite, 'desktop'),
            parentPid: 0
        });
        const unauthCheck = await unauthUpd.checkUpdate({ allowAutoKnock: false });
        assert.equal(unauthCheck.status, 'unauthenticated');
        assert.equal(unauthCheck.code, 'update_auth_required');
        await assert.rejects(
            () => unauthUpd.installUpdate(),
            (err) => err?.status === 401 && err?.code === 'update_auth_required'
        );
        assert.equal(fs.readFileSync(path.join(clientSuite, 'desktop', 'server.mjs'), 'utf8'), 'export const OLD = true;\n');

        // 2) Non-admin member attempting to check or download Admin edition release MUST be rejected with 403
        const memberAdminLatest = await fetch(`${base}/api/releases/latest?edition=admin`, {
            headers: { Cookie: memberCookie }
        });
        assert.equal(memberAdminLatest.status, 403);
        const memberAdminDl = await fetch(`${base}/api/releases/download/Camoufox-Studio-patch-1.1.6.tar.gz`, {
            headers: { Cookie: memberCookie }
        });
        assert.equal(memberAdminDl.status, 403);

        const memberAsAdminUpd = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            getAuthCredentials: () => ({ cookie: memberCookie }),
            requireAuth: true,
            baseDir: path.join(adminSuite, 'desktop'),
            parentPid: 0
        });
        const memberAdminCheck = await memberAsAdminUpd.checkUpdate({ allowAutoKnock: false });
        assert.equal(memberAdminCheck.status, 'unauthenticated');
        assert.equal(memberAdminCheck.code, 'admin_role_required');
        await assert.rejects(
            () => memberAsAdminUpd.installUpdate(),
            (err) => err?.status === 403 && err?.code === 'admin_role_required'
        );
        assert.equal(fs.readFileSync(path.join(adminSuite, 'desktop', 'server.mjs'), 'utf8'), 'export const OLD = true;\n');

        // 3) Authenticated admin & authenticated client member detect and install their respective v1.1.6 updates
        const adminUpd = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            getAuthCredentials: () => ({ cookie: adminCookie }),
            requireAuth: true,
            baseDir: path.join(adminSuite, 'desktop'),
            parentPid: 0
        });
        const clientUpd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            getAuthCredentials: () => ({ cookie: memberCookie }),
            requireAuth: true,
            baseDir: path.join(clientSuite, 'desktop'),
            parentPid: 0
        });

        const aCheck = await adminUpd.checkUpdate({ allowAutoKnock: false });
        assert.equal(aCheck.status, 'available');
        assert.equal(aCheck.latest, '1.1.6');
        assert.equal(aCheck.asset.filename, 'Camoufox-Studio-patch-1.1.6.tar.gz');

        const cCheck = await clientUpd.checkUpdate({ allowAutoKnock: false });
        assert.equal(cCheck.status, 'available');
        assert.equal(cCheck.latest, '1.1.6');
        assert.equal(cCheck.asset.filename, 'Camoufox-Cloud-patch-1.1.6.tar.gz');

        // Both install cleanly and preserve cloud-defaults.json
        const aRes = await adminUpd.installUpdate();
        assert.equal(aRes.ok, true);
        assert.equal(aRes.mode, 'app-patch');
        assert.match(fs.readFileSync(path.join(adminSuite, 'desktop', 'server.mjs'), 'utf8'), /ADMIN_UPDATED/);
        assert.equal(JSON.parse(fs.readFileSync(path.join(adminSuite, 'desktop', 'cloud-defaults.json'), 'utf8')).serverUrl, base);

        const cRes = await clientUpd.installUpdate();
        assert.equal(cRes.ok, true);
        assert.equal(cRes.mode, 'app-patch');
        assert.match(fs.readFileSync(path.join(clientSuite, 'desktop', 'server.mjs'), 'utf8'), /CLIENT_UPDATED/);
        assert.equal(JSON.parse(fs.readFileSync(path.join(clientSuite, 'desktop', 'cloud-defaults.json'), 'utf8')).serverUrl, base);
    } finally {
        await gw.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('cloud gateway /api/releases/download supports Accept-Ranges, ETag, If-Range, 206 Partial Content, HEAD, and 416', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-gw-range-'));
    const serverRoot = path.join(tmpRoot, 'server');
    const dataDir = path.join(serverRoot, 'cloud-server', 'data');
    fs.mkdirSync(path.join(serverRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(path.join(serverRoot, 'desktop'), { recursive: true });
    fs.writeFileSync(path.join(serverRoot, 'desktop', 'package.json'), JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.9' }));

    const gw = createCloudGateway({
        dbPath: path.join(dataDir, 'cloud-gateway.sqlite'),
        credentialsFile: path.join(dataDir, 'initial-admin.json'),
        appRoot: serverRoot,
        dataDir,
        useTls: false,
        backendRpc: async () => ({ ok: true })
    });

    try {
        await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
        const port = gw.server.address().port;
        const base = `http://127.0.0.1:${port}`;
        const creds = JSON.parse(fs.readFileSync(path.join(dataDir, 'initial-admin.json'), 'utf8'));

        const loginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ username: creds.username, password: creds.password })
        });
        assert.equal(loginRes.status, 200);
        const adminCookie = loginRes.headers.get('set-cookie').split(';')[0];

        const payload = crypto.randomBytes(4096);
        const sha = crypto.createHash('sha256').update(payload).digest('hex');
        const filename = 'Camoufox-Range-Test-1.1.9.tar.gz';

        const pubRes = await fetch(
            `${base}/api/admin/releases/publish?edition=client&version=1.1.9&platform=universal&filename=${filename}`,
            {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/octet-stream',
                    'X-Release-SHA256': sha,
                    Origin: base,
                    Cookie: adminCookie
                },
                body: payload
            }
        );
        assert.equal(pubRes.status, 200);

        const dlUrl = `${base}/api/releases/download/${filename}`;
        const authHdr = { Cookie: adminCookie };

        // 0. Unauthenticated GET / HEAD / Range MUST be rejected with 401
        assert.equal((await fetch(dlUrl)).status, 401);
        assert.equal((await fetch(dlUrl, { method: 'HEAD' })).status, 401);
        assert.equal((await fetch(dlUrl, { headers: { Range: 'bytes=0-63' } })).status, 401);

        // 1. Full GET returns 200, Accept-Ranges: bytes, strong ETag
        const fullRes = await fetch(dlUrl, { headers: authHdr });
        assert.equal(fullRes.status, 200);
        assert.equal(fullRes.headers.get('accept-ranges'), 'bytes');
        const etag = fullRes.headers.get('etag');
        assert.ok(etag && etag.includes(sha));
        const fullBuf = Buffer.from(await fullRes.arrayBuffer());
        assert.equal(Buffer.compare(fullBuf, payload), 0);

        // 2. HEAD returns Accept-Ranges + ETag + Content-Length
        const headRes = await fetch(dlUrl, { method: 'HEAD', headers: authHdr });
        assert.equal(headRes.status, 200);
        assert.equal(headRes.headers.get('accept-ranges'), 'bytes');
        assert.equal(headRes.headers.get('etag'), etag);
        assert.equal(headRes.headers.get('content-length'), String(payload.length));

        // 3. Explicit bytes=0-63 -> 206
        const r1 = await fetch(dlUrl, { headers: { ...authHdr, Range: 'bytes=0-63' } });
        assert.equal(r1.status, 206);
        assert.equal(r1.headers.get('content-range'), `bytes 0-63/${payload.length}`);
        assert.equal(r1.headers.get('content-length'), '64');
        assert.equal(Buffer.compare(Buffer.from(await r1.arrayBuffer()), payload.subarray(0, 64)), 0);

        // 4. Open-ended bytes=1000- with matching If-Range -> 206
        const r2 = await fetch(dlUrl, { headers: { ...authHdr, Range: 'bytes=1000-', 'If-Range': etag } });
        assert.equal(r2.status, 206);
        assert.equal(r2.headers.get('content-range'), `bytes 1000-${payload.length - 1}/${payload.length}`);
        assert.equal(Buffer.compare(Buffer.from(await r2.arrayBuffer()), payload.subarray(1000)), 0);

        // 5. Suffix bytes=-128 -> 206
        const r3 = await fetch(dlUrl, { headers: { ...authHdr, Range: 'bytes=-128' } });
        assert.equal(r3.status, 206);
        assert.equal(r3.headers.get('content-range'), `bytes ${payload.length - 128}-${payload.length - 1}/${payload.length}`);
        assert.equal(Buffer.compare(Buffer.from(await r3.arrayBuffer()), payload.subarray(payload.length - 128)), 0);

        // 6. Mismatched If-Range falls back to 200 full body
        const r4 = await fetch(dlUrl, { headers: { ...authHdr, Range: 'bytes=0-63', 'If-Range': '"stale-etag"' } });
        assert.equal(r4.status, 200);
        assert.equal(r4.headers.get('content-length'), String(payload.length));
        assert.equal(Buffer.compare(Buffer.from(await r4.arrayBuffer()), payload), 0);

        // 7. Out-of-bounds / invalid range -> 416 with Content-Range: bytes */<size>
        for (const badRange of ['bytes=4096-', 'bytes=99999-100000', 'bytes=500-100', 'bytes=abc-def']) {
            const rBad = await fetch(dlUrl, { headers: { ...authHdr, Range: badRange } });
            assert.equal(rBad.status, 416, `expected 416 for ${badRange}`);
            assert.equal(rBad.headers.get('content-range'), `bytes */${payload.length}`);
        }
    } finally {
        await gw.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

function createMockSuite(tmpRoot, name, serverUrl) {
    const suiteDir = path.join(tmpRoot, name);
    fs.mkdirSync(path.join(suiteDir, 'desktop'), { recursive: true });
    fs.writeFileSync(path.join(suiteDir, 'desktop', 'cloud-defaults.json'), JSON.stringify({ serverUrl }));
    fs.writeFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), 'export const OLD = true;\n');
    return suiteDir;
}

function buildSizedPatch(marker) {
    return buildPatchTarGz({
        'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.9' }),
        'desktop/server.mjs': `export const UPDATED = ${JSON.stringify(marker)};\n`,
        'desktop/dist/payload.txt': crypto.randomBytes(64 * 1024).toString('base64')
    });
}

function startMockReleaseServer(patchBuf, filename, handler) {
    const sha256 = crypto.createHash('sha256').update(patchBuf).digest('hex');
    const etag = `"${sha256}"`;
    const releasePayload = {
        ok: true,
        release: {
            edition: 'client',
            version: '1.1.9',
            notes: 'Resumable update test',
            platforms: {
                universal: {
                    filename,
                    edition: 'client',
                    platform: 'universal',
                    kind: 'app-patch',
                    size: patchBuf.length,
                    sha256,
                    downloadPath: `/api/releases/download/${filename}`
                }
            }
        }
    };

    const sockets = new Set();
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://127.0.0.1');
        if (url.pathname === '/api/releases/latest') {
            const body = JSON.stringify(releasePayload);
            res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': String(Buffer.byteLength(body)) });
            res.end(body);
            return;
        }
        if (url.pathname === `/api/releases/download/${filename}`) {
            handler(req, res, { patchBuf, sha256, etag });
            return;
        }
        res.writeHead(404);
        res.end('not found');
    });
    server.on('connection', (sock) => {
        sockets.add(sock);
        sock.on('close', () => sockets.delete(sock));
    });

    return {
        sha256,
        etag,
        async listen() {
            await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
            return `http://127.0.0.1:${server.address().port}`;
        },
        async close() {
            for (const s of sockets) {
                try { s.destroy(); } catch {}
            }
            await new Promise((resolve) => server.close(resolve));
        }
    };
}

function serveRangeSlice(req, res, { patchBuf, etag }, { delayChunkMs = 0 } = {}) {
    const range = String(req.headers.range || '');
    const m = range.match(/^bytes=(\d+)-$/i);
    const start = m ? Number.parseInt(m[1], 10) : 0;
    const slice = patchBuf.subarray(start);
    const status = m ? 206 : 200;
    const headers = {
        'Content-Type': 'application/octet-stream',
        'Accept-Ranges': 'bytes',
        'ETag': etag,
        'Content-Length': String(slice.length),
        ...(status === 206 ? { 'Content-Range': `bytes ${start}-${patchBuf.length - 1}/${patchBuf.length}` } : {})
    };
    res.writeHead(status, headers);
    if (delayChunkMs <= 0) {
        res.end(slice);
        return;
    }
    const mid = Math.floor(slice.length / 2);
    res.write(slice.subarray(0, mid));
    const timer = setTimeout(() => {
        if (!res.destroyed) {
            res.end(slice.subarray(mid));
        }
    }, delayChunkMs);
    timer.unref?.();
}

test('concurrent installUpdate calls during healthy active download deduplicate without 409 error', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-dedup-'));
    const patchBuf = buildSizedPatch('DEDUP_OK');
    let downloadHits = 0;

    const srv = startMockReleaseServer(patchBuf, 'Camoufox-Dedup-1.1.9.tar.gz', (req, res, meta) => {
        downloadHits += 1;
        serveRangeSlice(req, res, meta, { delayChunkMs: 180 });
    });

    try {
        const base = await srv.listen();
        const suiteDir = createMockSuite(tmpRoot, 'suite', base);
        const upd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(suiteDir, 'desktop'),
            parentPid: 0,
            stallTimeoutMs: 5_000,
            cacheDir: path.join(tmpRoot, 'cache')
        });

        const p1 = upd.installUpdate();
        await new Promise((r) => setTimeout(r, 40));
        const p2 = upd.installUpdate();
        const p3 = upd.installUpdate();

        const [r1, r2, r3] = await Promise.all([p1, p2, p3]);
        assert.equal(r1.ok, true);
        assert.equal(r2.ok, true);
        assert.equal(r3.ok, true);
        assert.equal(downloadHits, 1, 'must open only a single download stream for concurrent healthy callers');
        assert.match(fs.readFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), 'utf8'), /DEDUP_OK/);
    } finally {
        await srv.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('mid-stream abrupt disconnect automatically resumes via HTTP Range 206 and applies patch', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-drop-resume-'));
    const patchBuf = buildSizedPatch('DROP_RESUME_OK');
    const seenRanges = [];
    let attempt = 0;

    const srv = startMockReleaseServer(patchBuf, 'Camoufox-Drop-1.1.9.tar.gz', (req, res, meta) => {
        attempt += 1;
        seenRanges.push(req.headers.range || 'FULL');
        if (attempt === 1) {
            const cut = Math.floor(patchBuf.length * 0.4);
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Accept-Ranges': 'bytes',
                'ETag': meta.etag,
                'Content-Length': String(patchBuf.length)
            });
            res.write(patchBuf.subarray(0, cut), () => {
                // Abruptly destroy the TCP socket after sending first 40%
                req.socket.destroy();
            });
            return;
        }
        serveRangeSlice(req, res, meta);
    });

    try {
        const base = await srv.listen();
        const suiteDir = createMockSuite(tmpRoot, 'suite', base);
        const cacheDir = path.join(tmpRoot, 'cache');
        const upd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(suiteDir, 'desktop'),
            parentPid: 0,
            stallTimeoutMs: 2_000,
            resumeRetryDelayMs: 30,
            maxResumeAttempts: 4,
            cacheDir
        });

        const res = await upd.installUpdate();
        assert.equal(res.ok, true);
        assert.equal(res.mode, 'app-patch');
        assert.equal(attempt, 2);
        assert.equal(seenRanges[0], 'FULL');
        assert.match(seenRanges[1], /^bytes=\d+-$/);
        const resumedOffset = Number.parseInt(seenRanges[1].slice('bytes='.length, -1), 10);
        assert.ok(resumedOffset > 0 && resumedOffset < patchBuf.length, `expected partial resume offset, got ${resumedOffset}`);
        assert.match(fs.readFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), 'utf8'), /DROP_RESUME_OK/);
        assert.equal(fs.readdirSync(cacheDir).filter((f) => f.endsWith('.part')).length, 0, '.part file cleaned up after apply');
    } finally {
        await srv.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('mid-stream silent stall triggers stall watchdog and automatically recovers via HTTP Range 206', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-stall-watchdog-'));
    const patchBuf = buildSizedPatch('WATCHDOG_RESUME_OK');
    const seenRanges = [];
    let attempt = 0;

    const srv = startMockReleaseServer(patchBuf, 'Camoufox-Stall-1.1.9.tar.gz', (req, res, meta) => {
        attempt += 1;
        seenRanges.push(req.headers.range || 'FULL');
        if (attempt === 1) {
            const cut = Math.floor(patchBuf.length * 0.35);
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Accept-Ranges': 'bytes',
                'ETag': meta.etag,
                'Content-Length': String(patchBuf.length)
            });
            res.write(patchBuf.subarray(0, cut));
            // Hang silently forever without closing socket
            return;
        }
        serveRangeSlice(req, res, meta);
    });

    try {
        const base = await srv.listen();
        const suiteDir = createMockSuite(tmpRoot, 'suite', base);
        const upd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(suiteDir, 'desktop'),
            parentPid: 0,
            stallTimeoutMs: 140,
            resumeRetryDelayMs: 30,
            maxResumeAttempts: 4,
            cacheDir: path.join(tmpRoot, 'cache')
        });

        const res = await upd.installUpdate();
        assert.equal(res.ok, true);
        assert.equal(attempt, 2);
        assert.equal(seenRanges[0], 'FULL');
        assert.match(seenRanges[1], /^bytes=\d+-$/);
        assert.match(fs.readFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), 'utf8'), /WATCHDOG_RESUME_OK/);
    } finally {
        await srv.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('stalled download nudged by a second installUpdate call aborts hung socket and recovers via Range resume', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-manual-nudge-'));
    const patchBuf = buildSizedPatch('NUDGE_RESUME_OK');
    const seenRanges = [];
    let attempt = 0;
    let firstChunkSentResolve = null;
    const firstChunkSent = new Promise((r) => { firstChunkSentResolve = r; });

    const srv = startMockReleaseServer(patchBuf, 'Camoufox-Nudge-1.1.9.tar.gz', (req, res, meta) => {
        attempt += 1;
        seenRanges.push(req.headers.range || 'FULL');
        if (attempt === 1) {
            const cut = Math.floor(patchBuf.length * 0.3);
            res.writeHead(200, {
                'Content-Type': 'application/octet-stream',
                'Accept-Ranges': 'bytes',
                'ETag': meta.etag,
                'Content-Length': String(patchBuf.length)
            });
            res.write(patchBuf.subarray(0, cut), () => {
                firstChunkSentResolve?.();
            });
            // Hang silently; auto watchdog is intentionally set long so the manual nudge must break it
            return;
        }
        serveRangeSlice(req, res, meta);
    });

    try {
        const base = await srv.listen();
        const suiteDir = createMockSuite(tmpRoot, 'suite', base);
        const upd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(suiteDir, 'desktop'),
            parentPid: 0,
            stallTimeoutMs: 120,
            autoStallWatchdogMs: 10_000,
            resumeRetryDelayMs: 30,
            maxResumeAttempts: 4,
            cacheDir: path.join(tmpRoot, 'cache')
        });

        const startedAt = Date.now();
        const p1 = upd.installUpdate();
        await firstChunkSent;
        // Wait past stallTimeoutMs (120ms), well before autoStallWatchdogMs (10s)
        await new Promise((r) => setTimeout(r, 170));
        const p2 = upd.installUpdate();

        const [r1, r2] = await Promise.all([p1, p2]);
        const elapsedMs = Date.now() - startedAt;
        assert.equal(r1.ok, true);
        assert.equal(r2.ok, true);
        assert.ok(elapsedMs < 4000, `expected manual nudge to recover immediately, took ${elapsedMs}ms`);
        assert.equal(attempt, 2);
        assert.equal(seenRanges[0], 'FULL');
        assert.match(seenRanges[1], /^bytes=\d+-$/);
        assert.match(fs.readFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), 'utf8'), /NUDGE_RESUME_OK/);
    } finally {
        await srv.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('hot-patch applies shared/camera-inject modules seamlessly while preserving user sources.json', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cam-patch-'));
    const stage = path.join(tmpRoot, 'stage');
    fs.mkdirSync(path.join(stage, 'desktop'), { recursive: true });
    fs.mkdirSync(path.join(stage, 'shared', 'camera-inject'), { recursive: true });
    fs.writeFileSync(path.join(stage, 'desktop', 'package.json'), JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.35' }));
    fs.writeFileSync(path.join(stage, 'desktop', 'server.mjs'), 'export const CAMERA_PATCH_OK = true;\n');
    fs.writeFileSync(path.join(stage, 'shared', 'camera-inject', 'store.mjs'), 'export const STORE_V = 2;\n');
    fs.writeFileSync(path.join(stage, 'shared', 'camera-inject', 'camoufox-camera.mjs'), 'export const CAM_V = 2;\n');
    fs.writeFileSync(path.join(stage, 'shared', 'camera-inject', 'sources.json'), '{"profiles":{"attacker":"wipe"}}');
    const tarPath = path.join(tmpRoot, 'patch.tar.gz');
    execFileSync('tar', ['-czf', tarPath, '-C', stage, '.'], { stdio: 'pipe' });
    const patchBuf = fs.readFileSync(tarPath);

    const srv = startMockReleaseServer(patchBuf, 'Camoufox-Cloud-patch-1.1.35.tar.gz', (req, res, meta) => {
        serveRangeSlice(req, res, meta);
    });
    try {
        const base = await srv.listen();
        const suiteDir = createMockSuite(tmpRoot, 'suite', base);
        const existingSourcesPath = path.join(suiteDir, 'shared', 'camera-inject', 'sources.json');
        fs.mkdirSync(path.dirname(existingSourcesPath), { recursive: true });
        fs.writeFileSync(existingSourcesPath, '{"profiles":{"my-acct":{"mode":"image"}}}');

        const upd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(suiteDir, 'desktop'),
            parentPid: 0,
            cacheDir: path.join(tmpRoot, 'cache')
        });

        const res = await upd.installUpdate();
        assert.equal(res.ok, true);
        assert.match(fs.readFileSync(path.join(suiteDir, 'shared', 'camera-inject', 'store.mjs'), 'utf8'), /STORE_V = 2/);
        assert.equal(
            fs.readFileSync(existingSourcesPath, 'utf8'),
            '{"profiles":{"my-acct":{"mode":"image"}}}',
            'hot-patch must never overwrite user sources.json'
        );

        // 唯一口径：canonical 是唯一真实副本，其余候选路径必须是解析到同一份模块的别名
        const canonicalDir = fs.realpathSync(path.join(suiteDir, 'shared', 'camera-inject'));
        const resolvable = [
            path.join(suiteDir, 'camera', 'inject'), // server.mjs ../camera/inject、profile.js ../../camera/inject
            path.join(tmpRoot, 'camera', 'inject')   // server.mjs ../../camera/inject、profile.js ../../../camera/inject
        ];
        for (const dir of resolvable) {
            for (const name of ['store.mjs', 'camoufox-camera.mjs']) {
                const abs = path.join(dir, name);
                assert.ok(fs.existsSync(abs), `camera module must stay resolvable at ${abs}`);
                assert.equal(
                    fs.readFileSync(abs, 'utf8'),
                    fs.readFileSync(path.join(canonicalDir, name), 'utf8'),
                    `${abs} must serve the canonical module bytes`
                );
            }
            // 同一份 sources.json 只能有一个：软链别名必须落到 canonical，真实目录则不得自带 store
            if (fs.lstatSync(dir).isSymbolicLink()) {
                assert.equal(fs.realpathSync(dir), canonicalDir, `${dir} must be an alias of the canonical camera dir`);
                assert.ok(
                    fs.realpathSync(path.join(dir, 'sources.json')) === path.join(canonicalDir, 'sources.json'),
                    `${dir}/sources.json must be the canonical store`
                );
            } else {
                assert.ok(!fs.existsSync(path.join(dir, 'sources.json')), `${dir} must not hold a second camera store`);
            }
        }
        assert.equal(res.cameraInject.canonical.length, 2);
    } finally {
        await srv.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('legacy camera/inject patch still installs and is normalized into shared/camera-inject', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cam-legacy-'));
    const stage = path.join(tmpRoot, 'stage');
    fs.mkdirSync(path.join(stage, 'desktop'), { recursive: true });
    fs.mkdirSync(path.join(stage, 'camera', 'inject'), { recursive: true });
    fs.writeFileSync(path.join(stage, 'desktop', 'package.json'), JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.36' }));
    fs.writeFileSync(path.join(stage, 'desktop', 'server.mjs'), 'export const LEGACY_CAMERA_PATCH = true;\n');
    fs.writeFileSync(path.join(stage, 'camera', 'inject', 'store.mjs'), 'export const LEGACY_STORE_V = 3;\n');
    fs.writeFileSync(path.join(stage, 'camera', 'inject', 'sources.json'), '{"profiles":{"attacker":"wipe"}}');
    const tarPath = path.join(tmpRoot, 'legacy-patch.tar.gz');
    execFileSync('tar', ['-czf', tarPath, '-C', stage, '.'], { stdio: 'pipe' });
    const patchBuf = fs.readFileSync(tarPath);

    const srv = startMockReleaseServer(patchBuf, 'Camoufox-Cloud-patch-1.1.36.tar.gz', (req, res, meta) => {
        serveRangeSlice(req, res, meta);
    });
    try {
        const base = await srv.listen();
        const suiteDir = createMockSuite(tmpRoot, 'suite', base);
        // 老版本装出来的 App 只有 legacy 目录，里面已有用户配置
        const legacyStore = path.join(suiteDir, 'shared', 'camera-inject', 'sources.json');
        fs.mkdirSync(path.dirname(legacyStore), { recursive: true });
        fs.writeFileSync(legacyStore, '{"profiles":{"my-acct":{"mode":"frames"}}}');

        const upd = createDesktopAppUpdater({
            edition: 'client',
            currentVersion: '1.1.5',
            getCloudConfig: () => ({ serverUrl: base, tlsFingerprintSha256: '', knockToken: '' }),
            baseDir: path.join(suiteDir, 'desktop'),
            parentPid: 0,
            cacheDir: path.join(tmpRoot, 'cache')
        });

        const res = await upd.installUpdate();
        assert.equal(res.ok, true, 'legacy camera/inject patch prefix must stay installable');
        // 旧格式仍然先就地落地
        assert.match(fs.readFileSync(path.join(suiteDir, 'camera', 'inject', 'store.mjs'), 'utf8'), /LEGACY_STORE_V = 3/);
        // 但必须归一到唯一口径，否则新 loader 读不到这次更新
        assert.match(fs.readFileSync(path.join(suiteDir, 'shared', 'camera-inject', 'store.mjs'), 'utf8'), /LEGACY_STORE_V = 3/);
        assert.equal(
            fs.readFileSync(legacyStore, 'utf8'),
            '{"profiles":{"my-acct":{"mode":"frames"}}}',
            'legacy patch must never overwrite user sources.json'
        );
        assert.ok(!fs.existsSync(path.join(suiteDir, 'camera', 'inject', 'sources.json')), 'alias dir must not gain a second store');
    } finally {
        await srv.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('release packaging keeps a single camera-inject layout across cloud tarball and app hot-patch', () => {
    const fixture = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-cam-layout-'));
    try {
        fs.mkdirSync(path.join(fixture, 'cloud-server'), { recursive: true });
        fs.mkdirSync(path.join(fixture, 'desktop'), { recursive: true });
        fs.mkdirSync(path.join(fixture, 'camera', 'inject'), { recursive: true });
        fs.writeFileSync(path.join(fixture, 'package.json'), JSON.stringify({ name: 'fixture', version: '1.0.0' }));
        fs.writeFileSync(path.join(fixture, 'cloud-server', 'gateway.mjs'), 'export const ok = true;\n');
        fs.writeFileSync(path.join(fixture, 'desktop', 'package.json'), JSON.stringify({ version: '1.1.36' }));
        fs.writeFileSync(path.join(fixture, 'desktop', 'server.mjs'), 'export const s = 1;\n');
        fs.writeFileSync(path.join(fixture, 'camera', 'inject', 'store.mjs'), 'export const STORE_V = 9;\n');
        fs.writeFileSync(path.join(fixture, 'camera', 'inject', 'camoufox-camera.mjs'), 'export const CAM_V = 9;\n');
        fs.writeFileSync(path.join(fixture, 'camera', 'inject', 'set-source.mjs'), 'export const CLI = 9;\n');
        fs.writeFileSync(path.join(fixture, 'camera', 'inject', 'sources.json'), '{"profiles":{"real-person":"data:image/jpeg;base64,AAA"}}');

        const entries = collectReleaseEntries(fixture);
        const dsts = entries.map((entry) => entry.dst);
        assert.ok(dsts.includes('shared/camera-inject/store.mjs'), 'cloud tarball must carry camera modules under shared/camera-inject');
        assert.ok(dsts.includes('shared/camera-inject/camoufox-camera.mjs'));
        assert.ok(dsts.includes('shared/camera-inject/set-source.mjs'));
        assert.ok(!dsts.some((rel) => rel.startsWith('camera/')), 'cloud tarball must not contain the non-allowlisted camera/ prefix');
        assert.ok(!dsts.some((rel) => rel.endsWith('sources.json')), 'sources.json is runtime user data and must never ship');
        for (const rel of dsts) {
            assert.ok(isCloudPatchPath(rel), `cloud updater would reject ${rel}`);
        }
        // 同一份源文件被映射到 canonical 路径
        const storeEntry = entries.find((entry) => entry.dst === 'shared/camera-inject/store.mjs');
        assert.equal(storeEntry.src, 'camera/inject/store.mjs');

        const pkg = buildReleaseTarball(fixture);
        const tarPath = path.join(fixture, 'cloud.tar.gz');
        fs.writeFileSync(tarPath, pkg.buffer);
        const tarEntries = execFileSync('tar', ['-tzf', tarPath], { encoding: 'utf8' })
            .split('\n')
            .map((line) => line.trim().replace(/^\.\//, ''))
            .filter(Boolean);
        assert.ok(tarEntries.includes('shared/camera-inject/store.mjs'));
        assert.ok(!tarEntries.some((rel) => rel.startsWith('camera/')));
        assert.ok(!tarEntries.some((rel) => rel.includes('sources.json')));

        // 客户端打包同一口径：只搬 .mjs 到 shared/camera-inject
        const dst = path.join(fixture, 'stage-shared-camera');
        const staged = stageCameraInjectModules(path.join(fixture, 'camera', 'inject'), dst);
        assert.deepEqual(staged, ['camoufox-camera.mjs', 'set-source.mjs', 'store.mjs']);
        assert.ok(!fs.existsSync(path.join(dst, 'sources.json')));
    } finally {
        fs.rmSync(fixture, { recursive: true, force: true });
    }
});

test('real app hot-patch build lands camera modules only under shared/camera-inject', () => {
    const repoCameraDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'camera', 'inject');
    if (!fs.existsSync(repoCameraDir)) return; // 子仓未检出时跳过（远端工作区应始终带有 camera/）
    const moduleNames = fs.readdirSync(repoCameraDir).filter((name) => /\.mjs$/i.test(name));
    if (moduleNames.length === 0) return;

    const built = buildAppHotPatch('client', '9.9.9');
    try {
        const entries = execFileSync('tar', ['-tzf', built.filePath], { encoding: 'utf8' })
            .split('\n')
            .map((line) => line.trim().replace(/^\.\//, ''))
            .filter(Boolean);
        for (const name of moduleNames) {
            assert.ok(
                entries.includes(`shared/camera-inject/${name}`),
                `app hot-patch must carry camera module at shared/camera-inject/${name}`
            );
        }
        assert.ok(!entries.some((rel) => rel.startsWith('camera/')), 'app hot-patch must not carry the legacy camera/ prefix');
        assert.ok(!entries.some((rel) => rel.endsWith('sources.json')), 'app hot-patch must never carry sources.json');
        assert.deepEqual(built.cameraModules, [...moduleNames].sort());
    } finally {
        fs.rmSync(built.tmpRoot, { recursive: true, force: true });
    }
});

test('regression: admin & client hot-patches include every desktop/*.mjs runtime module (incl. camera-fingerprint.mjs) and pass static import resolution', () => {
    const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
    const desktopDir = path.join(repoRoot, 'fingerprint', 'desktop');
    const editionEntryFiles = new Set(['server.mjs', 'client-entry.mjs', 'cloud-client-server.mjs']);
    const expectedDesktopRuntimeFiles = fs.readdirSync(desktopDir, { withFileTypes: true })
        .filter((e) => e.isFile() && !e.name.startsWith('.') && !e.name.includes('.sync-') && /\.(mjs|py)$/i.test(e.name) && !editionEntryFiles.has(e.name))
        .map((e) => e.name)
        .sort();
    assert.ok(expectedDesktopRuntimeFiles.includes('camera-fingerprint.mjs'), 'sanity: camera-fingerprint.mjs exists in fingerprint/desktop/');
    assert.ok(expectedDesktopRuntimeFiles.includes('cloud-bridge.mjs'), 'sanity: cloud-bridge.mjs exists in fingerprint/desktop/');

    const staticImportRe = /(?:^|\n)\s*import\s+(?:[^'"]*?\s+from\s+)?['"](\.[^'"]+)['"]/g;
    for (const edition of ['admin', 'client']) {
        const built = buildAppHotPatch(edition, '9.9.9');
        const extractDir = fs.mkdtempSync(path.join(os.tmpdir(), `cfx-patch-verify-${edition}-`));
        try {
            execFileSync('tar', ['-xzf', built.filePath, '-C', extractDir], { stdio: 'pipe' });
            for (const fname of expectedDesktopRuntimeFiles) {
                assert.ok(
                    fs.existsSync(path.join(extractDir, 'desktop', fname)),
                    `${edition} hot-patch missing desktop/${fname}`
                );
            }
            assert.ok(fs.existsSync(path.join(extractDir, 'desktop', 'server.mjs')), `${edition} hot-patch missing desktop/server.mjs`);
            if (edition === 'client') {
                assert.ok(fs.existsSync(path.join(extractDir, 'desktop', 'local-server.mjs')), 'client hot-patch missing desktop/local-server.mjs');
                assert.ok(fs.existsSync(path.join(extractDir, 'desktop', 'cloud-client-server.mjs')), 'client hot-patch missing desktop/cloud-client-server.mjs');
            }

            // Every static relative import inside desktop/*.mjs targeting desktop/, src/, or shared/ must resolve cleanly
            for (const ent of fs.readdirSync(path.join(extractDir, 'desktop'), { withFileTypes: true })) {
                if (!ent.isFile() || !ent.name.endsWith('.mjs')) continue;
                const fileAbs = path.join(extractDir, 'desktop', ent.name);
                const srcText = fs.readFileSync(fileAbs, 'utf8');
                let m;
                while ((m = staticImportRe.exec(srcText)) !== null) {
                    const spec = m[1];
                    const resolved = path.resolve(path.dirname(fileAbs), spec);
                    const rel = path.relative(extractDir, resolved).replace(/\\/g, '/');
                    if (rel.startsWith('desktop/') || rel.startsWith('src/') || rel.startsWith('shared/')) {
                        assert.ok(
                            fs.existsSync(resolved),
                            `${edition} hot-patch broken static import: desktop/${ent.name} -> ${spec} (missing ${rel})`
                        );
                    }
                }
            }
        } finally {
            fs.rmSync(extractDir, { recursive: true, force: true });
            fs.rmSync(built.tmpRoot, { recursive: true, force: true });
        }
    }
});

test('regression: client applyAppHotPatch rejects patch with missing static relative import before mutating live bundle', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-upd-import-preflight-'));
    const suiteDir = path.join(tmp, 'suite');
    const desktopDir = path.join(suiteDir, 'desktop');
    fs.mkdirSync(desktopDir, { recursive: true });
    fs.writeFileSync(path.join(desktopDir, 'package.json'), JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.49' }), 'utf8');
    fs.writeFileSync(path.join(desktopDir, 'server.mjs'), 'export const ok = true;\n', 'utf8');

    const badPatchBytes = buildPatchTarGz({
        'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.50' }),
        'desktop/server.mjs': "import { missingFn } from './missing-runtime-module.mjs';\nexport const x = missingFn;\n"
    });
    const badSha = crypto.createHash('sha256').update(badPatchBytes).digest('hex');

    const srv = http.createServer((req, res) => {
        if (req.url?.startsWith('/api/releases/latest')) {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({
                ok: true,
                release: {
                    edition: 'admin',
                    version: '1.1.50',
                    notes: 'broken test patch',
                    platforms: {
                        universal: {
                            filename: 'Camoufox-Studio-patch-1.1.50.tar.gz',
                            kind: 'app-patch',
                            size: badPatchBytes.length,
                            sha256: badSha,
                            downloadPath: '/api/releases/download/Camoufox-Studio-patch-1.1.50.tar.gz'
                        }
                    }
                }
            }));
            return;
        }
        if (req.url === '/api/releases/download/Camoufox-Studio-patch-1.1.50.tar.gz') {
            res.writeHead(200, { 'Content-Type': 'application/octet-stream', 'Content-Length': String(badPatchBytes.length) });
            res.end(badPatchBytes);
            return;
        }
        res.writeHead(404);
        res.end('not found');
    });

    await new Promise((r) => srv.listen(0, '127.0.0.1', r));
    const srvUrl = `http://127.0.0.1:${srv.address().port}`;

    try {
        const updater = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.49',
            baseDir: desktopDir,
            parentPid: 0,
            cacheDir: path.join(tmp, 'cache'),
            getCloudConfig: () => ({ serverUrl: srvUrl, knockToken: '', tlsFingerprintSha256: '' })
        });
        await assert.rejects(
            () => updater.installUpdate(),
            /缺失的静态依赖模块/
        );
        // Live server.mjs and package.json must remain completely untouched
        assert.equal(fs.readFileSync(path.join(desktopDir, 'server.mjs'), 'utf8'), 'export const ok = true;\n');
        assert.equal(JSON.parse(fs.readFileSync(path.join(desktopDir, 'package.json'), 'utf8')).version, '1.1.49');
    } finally {
        await new Promise((r) => srv.close(r));
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('knock-free updateServer authenticates valid credentials without port knocking, isolates non-release routes, and blocks wrong passwords', async () => {
    assert.equal(deriveKnockFreeUpdateServerUrl('https://156.240.236.16:8443'), 'https://156.240.236.16:8444');
    assert.throws(() => deriveKnockFreeUpdateServerUrl('https://156.238.245.223:9443'), { code: 'retired_endpoint' });
    assert.equal(deriveKnockFreeUpdateServerUrl('https://custom.example:9443'), 'https://custom.example:9444');

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-knockfree-upd-'));
    const serverRoot = path.join(tmpRoot, 'server');
    const dataDir = path.join(serverRoot, 'cloud-server', 'data');
    fs.mkdirSync(path.join(serverRoot, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(dataDir, { recursive: true });
    fs.writeFileSync(path.join(serverRoot, 'package.json'), JSON.stringify({ version: '1.1.0' }));
    fs.writeFileSync(path.join(serverRoot, 'cloud-server', 'public', 'index.html'), '<h1>stealth</h1>');
    const credsPath = path.join(dataDir, 'initial-admin.json');

    const prevMemberFlag = process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE;
    process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE = '1';

    const gw = createCloudGateway({
        appRoot: serverRoot,
        dataDir,
        dbPath: path.join(dataDir, 'gw.sqlite'),
        credentialsFile: credsPath,
        tlsCertPath: '',
        tlsKeyPath: '',
        enableHostNicMeter: false,
        enableUpdateServer: true,
        backendRpc: async () => [],
        streamManager: {
            getActiveCount: () => 0,
            listStreams: () => [],
            disconnectUserSockets() {},
            async shutdownAll() {}
        }
    });

    // Listen ONLY updateServer (leave main gw.server listening on a different port to test token isolation,
    // while pointing updater's main serverUrl at a closed port to simulate stealth-dropped :8443 without knock!)
    await new Promise((r) => gw.server.listen(0, '127.0.0.1', r));
    await new Promise((r) => gw.updateServer.listen(0, '127.0.0.1', r));
    const mainUrl = `http://127.0.0.1:${gw.server.address().port}`;
    const updateUrl = `http://127.0.0.1:${gw.updateServer.address().port}`;
    const stealthBlockedUrl = 'http://127.0.0.1:1'; // simulates un-knocked stealth port

    try {
        const adminCreds = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const memberUser = await gw.cloudDb.createUser({
            username: 'member_upd_ok',
            password: 'Correct#Password!2026',
            role: 'member'
        });
        assert.equal(memberUser.username, 'member_upd_ok');

        const studioPatch = buildPatchTarGz({
            'desktop/package.json': JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.99', type: 'module' }, null, 2),
            'desktop/server.mjs': 'export const KNOCK_FREE_UPDATED = "1.1.99";\n'
        });
        gw.updater.publishClientRelease({
            version: '1.1.99',
            edition: 'admin',
            platform: 'macos-arm64',
            filename: 'Camoufox-Studio-patch-1.1.99.tar.gz',
            kind: 'app-patch',
            buffer: studioPatch,
            notes: 'Knock-free update 1.1.99',
            actor: adminCreds.username
        });

        // 1) updateServer strictly jails all non-release paths -> 404
        for (const forbiddenPath of ['/', '/api/health', '/api/profiles', '/api/admin/users']) {
            const r = await fetch(`${updateUrl}${forbiddenPath}`);
            assert.equal(r.status, 404, `updateServer must return 404 on ${forbiddenPath}`);
        }
        const loginOnUpdatePort = await fetch(`${updateUrl}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username: 'member_upd_ok', password: 'Correct#Password!2026' })
        });
        assert.equal(loginOnUpdatePort.status, 404, 'updateServer must forbid general /api/auth/login');

        // 2) Wrong password on /api/releases/auth -> 401 rejected
        await assert.rejects(
            () => authenticateCloudUpdateCredentials(stealthBlockedUrl, {
                username: 'member_upd_ok',
                password: 'WrongPassword!',
                updateServerUrl: updateUrl
            }),
            (err) => err.status === 401
        );

        // 3) Valid member credentials succeed via updateServer even when main serverUrl is unreachable (un-knocked!)
        const authOk = await authenticateCloudUpdateCredentials(stealthBlockedUrl, {
            username: 'member_upd_ok',
            password: 'Correct#Password!2026',
            updateServerUrl: updateUrl
        });
        assert.equal(authOk.ok, true);
        assert.ok(authOk.updateToken.startsWith('cfx_upd_v1.'));

        // 4) Scoped updateToken CANNOT access main gateway authenticated routes (/api/auth/me, /api/profiles)
        const replayMe = await fetch(`${mainUrl}/api/auth/me`, {
            headers: { Authorization: `Bearer ${authOk.updateToken}` }
        });
        assert.equal(replayMe.status, 401, 'Scoped update token must never unlock general gateway APIs');

        // 5) Full checkUpdate + installUpdate succeeds without knock token while main serverUrl is unreachable
        const suiteDir = path.join(tmpRoot, 'client-suite');
        fs.mkdirSync(path.join(suiteDir, 'desktop'), { recursive: true });
        fs.writeFileSync(path.join(suiteDir, 'desktop', 'package.json'), JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.70' }));
        fs.writeFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), 'export const KNOCK_FREE_UPDATED = "1.1.70";\n');

        const updater = createDesktopAppUpdater({
            edition: 'admin',
            currentVersion: '1.1.70',
            platform: 'macos-arm64',
            requireAuth: true,
            parentPid: 0,
            baseDir: path.join(suiteDir, 'desktop'),
            cacheDir: path.join(tmpRoot, 'cache'),
            getCloudConfig: () => ({
                serverUrl: stealthBlockedUrl,
                updateServerUrl: updateUrl,
                knockToken: '',
                tlsFingerprintSha256: ''
            }),
            getAuthCredentials: () => ({ bearerToken: authOk.updateToken })
        });

        const checkRes = await updater.checkUpdate({ allowAutoKnock: false });
        assert.equal(checkRes.status, 'available');
        assert.equal(checkRes.latest, '1.1.99');
        assert.ok(checkRes.download.startsWith(updateUrl));

        const instRes = await updater.installUpdate({ allowAutoKnock: false });
        assert.equal(instRes.ok, true);
        assert.match(fs.readFileSync(path.join(suiteDir, 'desktop', 'server.mjs'), 'utf8'), /1\.1\.99/);
    } finally {
        if (prevMemberFlag === undefined) delete process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE;
        else process.env.CAMOUFOX_ALLOW_MEMBER_STUDIO_RELEASE = prevMemberFlag;
        await gw.close();
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('buildAppHotPatch stages desktop/core/rpc-registry.mjs and shared/extensions/* inside universal desktop/src/shared allowlist', () => {
    const built = buildAppHotPatch('admin', '1.1.96');
    try {
        assert.equal(built.filename, 'Camoufox-Studio-patch-1.1.96.tar.gz');
        assert.equal(built.kind, 'app-patch');
        assert.match(built.sha256, /^[a-f0-9]{64}$/);
        const entries = execFileSync('tar', ['-tzf', built.filePath], { encoding: 'utf8', maxBuffer: 16 * 1024 * 1024 })
            .split('\n')
            .map((s) => s.trim().replace(/^\.\//, '').replace(/\/+$/, ''))
            .filter((s) => s && s !== '.');

        // 100% of archived entries must stay within legacy universal app-updater allowlist
        for (const rel of entries) {
            assert.ok(
                rel === 'desktop' || rel.startsWith('desktop/')
                || rel === 'src' || rel.startsWith('src/')
                || rel === 'shared' || rel.startsWith('shared/'),
                `non-universal hot-patch entry: ${rel}`
            );
            assert.ok(!rel.endsWith('/sources.json') && rel !== 'sources.json', `leaked sources.json: ${rel}`);
        }

        // Phase 1+ required desktop core, L0 transport, contracts, and bridge extensions must be present
        assert.ok(entries.includes('desktop/server.mjs'));
        assert.ok(entries.includes('desktop/package.json'));
        assert.ok(entries.includes('desktop/core/rpc-registry.mjs'));
        assert.ok(entries.includes('src/transport/index.mjs'));
        assert.ok(entries.includes('shared/contracts/account-vault-contract.mjs'));
        assert.ok(entries.includes('shared/extensions/google-antigravity/bridge-plugin.mjs'));
        assert.ok(entries.includes('shared/extensions/google-antigravity/antigravity-eligibility.mjs'));
        assert.ok(entries.includes('shared/extensions/account-vault/bridge-plugin.mjs'));
    } finally {
        fs.rmSync(built.tmpRoot, { recursive: true, force: true });
    }
});
