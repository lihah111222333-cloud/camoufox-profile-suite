import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { createCloudUpdater } from '../cloud-server/updater.mjs';
import { buildReleaseTarball, collectReleaseFiles, publishRelease } from '../scripts/publish-cloud-release.mjs';

function makeTarHeader(name, size, typeFlag = '0', linkName = '') {
    const header = Buffer.alloc(512, 0);
    header.write(name, 0, 100, 'utf8');
    header.write('0000644\0', 100, 8, 'ascii');
    header.write('0000000\0', 108, 8, 'ascii');
    header.write('0000000\0', 116, 8, 'ascii');
    header.write(`${size.toString(8).padStart(11, '0')}\0`, 124, 12, 'ascii');
    header.write(`${Math.floor(Date.now() / 1000).toString(8).padStart(11, '0')}\0`, 136, 12, 'ascii');
    header.fill(0x20, 148, 156); // checksum placeholder spaces
    header.write(typeFlag, 156, 1, 'ascii');
    if (linkName) {
        header.write(linkName, 157, 100, 'utf8');
    }
    header.write('ustar\0', 257, 6, 'ascii');
    header.write('00', 263, 2, 'ascii');

    let checksum = 0;
    for (let i = 0; i < 512; i++) checksum += header[i];
    header.write(`${checksum.toString(8).padStart(6, '0')}\0 `, 148, 8, 'ascii');
    return header;
}

function buildCustomTarGz(entries) {
    const chunks = [];
    for (const ent of entries) {
        const typeFlag = ent.typeFlag || '0';
        const content = typeFlag === '0' ? Buffer.from(ent.content || '', 'utf8') : Buffer.alloc(0);
        const header = makeTarHeader(ent.name, content.length, typeFlag, ent.linkName || '');
        chunks.push(header);
        if (content.length > 0) {
            chunks.push(content);
            const pad = (512 - (content.length % 512)) % 512;
            if (pad > 0) chunks.push(Buffer.alloc(pad, 0));
        }
    }
    chunks.push(Buffer.alloc(1024, 0)); // EOF blocks
    return zlib.gzipSync(Buffer.concat(chunks));
}

function createMockAppRoot() {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-updater-test-'));
    fs.mkdirSync(path.join(root, 'cloud-server', 'public'), { recursive: true });
    fs.mkdirSync(path.join(root, 'cloud-server', 'data'), { recursive: true });
    fs.mkdirSync(path.join(root, 'desktop'), { recursive: true });
    fs.mkdirSync(path.join(root, 'src'), { recursive: true });
    fs.mkdirSync(path.join(root, 'shared'), { recursive: true });

    fs.writeFileSync(path.join(root, 'package.json'), JSON.stringify({ name: 'test-app', version: '1.0.0', type: 'module' }, null, 2));
    fs.writeFileSync(path.join(root, 'desktop', 'package.json'), JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.1', type: 'module' }, null, 2));
    fs.writeFileSync(path.join(root, 'cloud-server', 'gateway.mjs'), 'export const VERSION_TAG = "v1";\n');
    fs.writeFileSync(path.join(root, 'cloud-server', 'public', 'index.html'), '<h1>v1</h1>\n');
    fs.writeFileSync(path.join(root, 'cloud-server', 'data', 'cloud-gateway.sqlite'), 'LIVE_DB_BYTES');
    fs.writeFileSync(path.join(root, 'cloud-server', 'data', 'initial-admin.json'), '{"username":"admin1234567"}');
    fs.writeFileSync(path.join(root, 'desktop', 'server.mjs'), 'export const DESKTOP_V = 1;\n');
    fs.writeFileSync(path.join(root, '.env'), 'SECRET_KEY=keep-me\n');

    return root;
}

function sha256(buf) {
    return crypto.createHash('sha256').update(buf).digest('hex');
}

test('rejects path traversal, absolute paths, symlinks, hardlinks, .env, and cloud-server/data/ without touching live files', async () => {
    const appRoot = createMockAppRoot();
    try {
        const updater = createCloudUpdater({
            appRoot,
            restartDelayMs: 5,
            restartHook: () => {}
        });

        // 1. Path traversal ../evil.mjs
        const traversalBuf = buildCustomTarGz([
            { name: '../evil.mjs', content: 'console.log("pwned");\n' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(traversalBuf),
            (err) => err.code === 'PATH_TRAVERSAL_FORBIDDEN'
        );

        // 2. Absolute path /etc/evil.mjs
        const absBuf = buildCustomTarGz([
            { name: '/tmp/evil.mjs', content: 'console.log("pwned");\n' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(absBuf),
            (err) => err.code === 'ABSOLUTE_PATH_FORBIDDEN'
        );

        // 3. Symlink inside allowlisted dir
        const symlinkBuf = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: '<h1>ok</h1>\n' },
            { name: 'cloud-server/evil-link', typeFlag: '2', linkName: '/etc/passwd' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(symlinkBuf),
            (err) => err.code === 'SYMLINK_FORBIDDEN'
        );

        // 4. Hardlink inside allowlisted dir
        const hardlinkBuf = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: '<h1>ok</h1>\n' },
            { name: 'cloud-server/hard-link', typeFlag: '1', linkName: 'cloud-server/public/index.html' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(hardlinkBuf),
            (err) => err.code === 'HARDLINK_FORBIDDEN'
        );

        // 5. cloud-server/data/ overwrite attempt
        const dataOverwriteBuf = buildCustomTarGz([
            { name: 'cloud-server/data/cloud-gateway.sqlite', content: 'CORRUPTED' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(dataOverwriteBuf),
            (err) => err.code === 'PROTECTED_PATH_FORBIDDEN'
        );

        // 6. .env overwrite attempt
        const envOverwriteBuf = buildCustomTarGz([
            { name: '.env', content: 'SECRET_KEY=hijacked\n' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(envOverwriteBuf),
            (err) => err.code === 'PROTECTED_PATH_FORBIDDEN'
        );

        // 7. Non-allowlisted path
        const outsideBuf = buildCustomTarGz([
            { name: 'random-dir/file.txt', content: 'nope' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(outsideBuf),
            (err) => err.code === 'PATH_NOT_ALLOWLISTED'
        );

        // 8. SHA-256 mismatch rejected
        const validStaticBuf = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: '<h1>v2</h1>\n' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(validStaticBuf, { sha256: '0'.repeat(64) }),
            (err) => err.code === 'SHA256_MISMATCH'
        );

        // Verify live files remain completely untouched
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>v1</h1>\n');
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'data', 'cloud-gateway.sqlite'), 'utf8'), 'LIVE_DB_BYTES');
        assert.equal(fs.readFileSync(path.join(appRoot, '.env'), 'utf8'), 'SECRET_KEY=keep-me\n');
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});

test('broken JS syntax in staged tarball fails node --check preflight and leaves live files untouched', async () => {
    const appRoot = createMockAppRoot();
    try {
        let restarted = false;
        const updater = createCloudUpdater({
            appRoot,
            restartDelayMs: 5,
            restartHook: () => { restarted = true; }
        });

        const brokenCloudBuf = buildCustomTarGz([
            { name: 'cloud-server/gateway.mjs', content: 'export const broken = (;\n' },
            { name: 'cloud-server/public/index.html', content: '<h1>should-not-apply</h1>\n' }
        ]);

        await assert.rejects(
            () => updater.applyTarballBuffer(brokenCloudBuf, { sha256: sha256(brokenCloudBuf) }),
            (err) => err.code === 'SYNTAX_CHECK_FAILED' && err.failedFile === 'cloud-server/gateway.mjs'
        );

        const brokenDesktopBuf = buildCustomTarGz([
            { name: 'desktop/server.mjs', content: 'function bad( { return 1 }\n' }
        ]);
        await assert.rejects(
            () => updater.applyTarballBuffer(brokenDesktopBuf),
            (err) => err.code === 'SYNTAX_CHECK_FAILED' && err.failedFile === 'desktop/server.mjs'
        );

        assert.equal(restarted, false);
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'gateway.mjs'), 'utf8'), 'export const VERSION_TAG = "v1";\n');
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>v1</h1>\n');
        assert.equal(fs.readFileSync(path.join(appRoot, 'desktop', 'server.mjs'), 'utf8'), 'export const DESKTOP_V = 1;\n');
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});

test('static-only update hot-updates live with restartRequired: false and zero downtime', async () => {
    const appRoot = createMockAppRoot();
    try {
        let restartCount = 0;
        const updater = createCloudUpdater({
            appRoot,
            getActiveStreamCount: () => 3,
            restartDelayMs: 5,
            restartHook: () => { restartCount += 1; }
        });

        const staticBuf = buildCustomTarGz([
            { name: 'cloud-server/public/index.html', content: '<h1>v2-hot</h1>\n' }
        ]);
        const res = await updater.applyTarballBuffer(staticBuf, {
            sha256: sha256(staticBuf),
            actor: 'owner-admin'
        });

        assert.equal(res.ok, true);
        assert.equal(res.hotReloaded, true);
        assert.equal(res.restartRequired, false);
        assert.equal(res.deferred, false);
        assert.equal(res.mode, 'static-live');
        assert.ok(res.backupFile);
        assert.equal(restartCount, 0);
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>v2-hot</h1>\n');

        const status = updater.getStatus();
        assert.equal(status.version, '1.1.1');
        assert.equal(status.activeStreams, 3);
        assert.equal(status.pendingRestart, null);
        assert.equal(status.release.staticOnly, true);
        assert.equal(status.release.appliedBy, 'owner-admin');
        assert.equal(status.backups.length, 1);
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});

test('code update with active streams defers restart and auto-triggers restartHook when streams drain to 0', async () => {
    const appRoot = createMockAppRoot();
    try {
        let activeStreams = 1;
        const restartEvents = [];
        const updater = createCloudUpdater({
            appRoot,
            getActiveStreamCount: () => activeStreams,
            restartDelayMs: 10,
            restartHook: (info) => {
                restartEvents.push(info);
            }
        });

        const codeBuf = buildCustomTarGz([
            { name: 'cloud-server/gateway.mjs', content: 'export const VERSION_TAG = "v2";\n' },
            { name: 'desktop/package.json', content: JSON.stringify({ name: 'camoufox-studio-ui', version: '1.1.2', type: 'module' }, null, 2) }
        ]);

        const res = await updater.applyTarballBuffer(codeBuf, {
            sha256: sha256(codeBuf),
            deferWhenBusy: true,
            actor: 'release-bot'
        });

        assert.equal(res.ok, true);
        assert.equal(res.restartRequired, true);
        assert.equal(res.deferred, true);
        assert.equal(res.mode, 'deferred-restart');
        assert.equal(res.version, '1.1.2');
        assert.equal(restartEvents.length, 0);

        const statusWhileBusy = updater.getStatus();
        assert.ok(statusWhileBusy.pendingRestart);
        assert.equal(statusWhileBusy.pendingRestart.version, '1.1.2');
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'gateway.mjs'), 'utf8'), 'export const VERSION_TAG = "v2";\n');

        // Still 1 stream -> should not trigger
        const stillBusy = updater.notifyStreamCountChanged(1);
        assert.equal(stillBusy.scheduled, false);
        assert.equal(restartEvents.length, 0);

        // Streams drop to 0 -> triggers restartHook automatically
        activeStreams = 0;
        const drained = updater.notifyStreamCountChanged(0);
        assert.equal(drained.scheduled, true);

        await new Promise((r) => setTimeout(r, 60));
        assert.equal(restartEvents.length, 1);
        assert.equal(restartEvents[0].version, '1.1.2');
        assert.equal(restartEvents[0].trigger, 'streams-drained');
        assert.equal(updater.getStatus().pendingRestart, null);
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});

test('rollback restores previous live file contents cleanly and preserves cloud-server/data/', async () => {
    const appRoot = createMockAppRoot();
    try {
        const restartEvents = [];
        const updater = createCloudUpdater({
            appRoot,
            getActiveStreamCount: () => 0,
            restartDelayMs: 5,
            restartHook: (info) => restartEvents.push(info)
        });

        const v2Buf = buildCustomTarGz([
            { name: 'cloud-server/gateway.mjs', content: 'export const VERSION_TAG = "v2-buggy";\n' },
            { name: 'cloud-server/public/index.html', content: '<h1>v2</h1>\n' },
            { name: 'desktop/package.json', content: JSON.stringify({ name: 'camoufox-studio-ui', version: '1.2.0', type: 'module' }, null, 2) }
        ]);

        const applyRes = await updater.applyTarballBuffer(v2Buf, { force: true });
        assert.equal(applyRes.ok, true);
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'gateway.mjs'), 'utf8'), 'export const VERSION_TAG = "v2-buggy";\n');
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>v2</h1>\n');

        await new Promise((r) => setTimeout(r, 30));

        // Mutate live DB to confirm rollback NEVER overwrites cloud-server/data/
        fs.writeFileSync(path.join(appRoot, 'cloud-server', 'data', 'cloud-gateway.sqlite'), 'LIVE_DB_AFTER_V2');

        const rb = await updater.rollback({ backupName: applyRes.backupFile, force: true, actor: 'ops' });
        assert.equal(rb.ok, true);
        assert.equal(rb.rolledBackTo, applyRes.backupFile);
        assert.equal(rb.version, '1.1.1');
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'gateway.mjs'), 'utf8'), 'export const VERSION_TAG = "v1";\n');
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>v1</h1>\n');
        assert.equal(fs.readFileSync(path.join(appRoot, 'cloud-server', 'data', 'cloud-gateway.sqlite'), 'utf8'), 'LIVE_DB_AFTER_V2');

        await new Promise((r) => setTimeout(r, 30));
        assert.ok(restartEvents.length >= 2);
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});

test('git checkUpstream and applyGitPull detect upstream commits and apply validated update', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-updater-git-test-'));
    const bareRemote = path.join(tmp, 'remote.git');
    const authorRepo = path.join(tmp, 'author');
    const liveRepo = path.join(tmp, 'live');

    try {
        const gitEnv = {
            ...process.env,
            GIT_AUTHOR_NAME: 'Test',
            GIT_AUTHOR_EMAIL: 'test@example.com',
            GIT_COMMITTER_NAME: 'Test',
            GIT_COMMITTER_EMAIL: 'test@example.com'
        };
        execFileSync('git', ['init', '--bare', bareRemote], { env: gitEnv, stdio: 'ignore' });
        execFileSync('git', ['clone', bareRemote, authorRepo], { env: gitEnv, stdio: 'ignore' });
        execFileSync('git', ['checkout', '-b', 'main'], { cwd: authorRepo, env: gitEnv, stdio: 'ignore' });

        fs.mkdirSync(path.join(authorRepo, 'cloud-server', 'public'), { recursive: true });
        fs.mkdirSync(path.join(authorRepo, 'desktop'), { recursive: true });
        fs.writeFileSync(path.join(authorRepo, 'desktop', 'package.json'), JSON.stringify({ name: 'ui', version: '1.0.0' }));
        fs.writeFileSync(path.join(authorRepo, 'cloud-server', 'public', 'index.html'), '<h1>git-v1</h1>');
        execFileSync('git', ['add', '.'], { cwd: authorRepo, env: gitEnv, stdio: 'ignore' });
        execFileSync('git', ['commit', '-m', 'init v1'], { cwd: authorRepo, env: gitEnv, stdio: 'ignore' });
        execFileSync('git', ['push', '-u', 'origin', 'main'], { cwd: authorRepo, env: gitEnv, stdio: 'ignore' });

        execFileSync('git', ['clone', '-b', 'main', bareRemote, liveRepo], { env: gitEnv, stdio: 'ignore' });

        // Push v2 static update to remote
        fs.writeFileSync(path.join(authorRepo, 'cloud-server', 'public', 'index.html'), '<h1>git-v2</h1>');
        execFileSync('git', ['add', '.'], { cwd: authorRepo, env: gitEnv, stdio: 'ignore' });
        execFileSync('git', ['commit', '-m', 'update index to v2'], { cwd: authorRepo, env: gitEnv, stdio: 'ignore' });
        execFileSync('git', ['push', 'origin', 'main'], { cwd: authorRepo, env: gitEnv, stdio: 'ignore' });

        const updater = createCloudUpdater({
            appRoot: liveRepo,
            restartDelayMs: 5,
            restartHook: () => {}
        });

        const check = await updater.checkUpstream({ remote: 'origin', branch: 'main' });
        assert.equal(check.isGitRepo, true);
        assert.equal(check.upToDate, false);
        assert.equal(check.behindCount, 1);
        assert.equal(check.commits[0].subject, 'update index to v2');

        const pullRes = await updater.applyGitPull({ remote: 'origin', branch: 'main', actor: 'git-admin' });
        assert.equal(pullRes.ok, true);
        assert.equal(pullRes.hotReloaded, true);
        assert.equal(pullRes.restartRequired, false);
        assert.equal(fs.readFileSync(path.join(liveRepo, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>git-v2</h1>');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('client release manifest publish + safe asset resolution rejects traversal and latest.json', () => {
    const appRoot = createMockAppRoot();
    try {
        const updater = createCloudUpdater({ appRoot });
        assert.equal(updater.getLatestClientRelease(), null);

        const dmgPayload = Buffer.from('FAKE_DMG_BINARY_DATA_V112');
        const pub = updater.publishClientRelease({
            version: '1.1.2',
            platform: 'macos-arm64',
            filename: 'CamoufoxStudio-1.1.2-arm64.dmg',
            buffer: dmgPayload,
            notes: 'Hot-update release distribution test',
            actor: 'release-admin'
        });

        assert.equal(pub.ok, true);
        assert.equal(pub.release.version, '1.1.2');
        assert.equal(pub.asset.sha256, sha256(dmgPayload));

        const latest = updater.getLatestClientRelease();
        assert.equal(latest.version, '1.1.2');
        assert.equal(latest.platforms['macos-arm64'].filename, 'CamoufoxStudio-1.1.2-arm64.dmg');

        const resolved = updater.resolveReleaseAsset('CamoufoxStudio-1.1.2-arm64.dmg');
        assert.ok(resolved);
        assert.equal(resolved.size, dmgPayload.length);
        assert.equal(fs.readFileSync(resolved.filePath).equals(dmgPayload), true);

        // Unsafe / traversal / manifest names must all return null
        assert.equal(updater.resolveReleaseAsset('../cloud-gateway.sqlite'), null);
        assert.equal(updater.resolveReleaseAsset('../../.env'), null);
        assert.equal(updater.resolveReleaseAsset('latest.json'), null);
        assert.equal(updater.resolveReleaseAsset('subdir/file.dmg'), null);
        assert.equal(updater.resolveReleaseAsset('does-not-exist.dmg'), null);

        // Publishing with traversal filename throws
        assert.throws(
            () => updater.publishClientRelease({
                version: '1.1.2',
                platform: 'win-x64',
                filename: '../evil.exe',
                buffer: Buffer.from('x')
            }),
            (err) => err.code === 'INVALID_FILENAME'
        );
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});

test('publish-cloud-release CLI packager excludes cloud-server/data/ and produces a valid tarball accepted by updater', async () => {
    const srcRoot = createMockAppRoot();
    const targetRoot = createMockAppRoot();
    try {
        fs.writeFileSync(path.join(srcRoot, 'cloud-server', 'public', 'index.html'), '<h1>packaged-v2</h1>\n');
        fs.writeFileSync(path.join(srcRoot, 'cloud-server', 'data', 'secret.sqlite'), 'DO_NOT_SHIP');

        const files = collectReleaseFiles(srcRoot);
        assert.ok(files.includes('cloud-server/public/index.html'));
        assert.ok(files.includes('desktop/server.mjs'));
        assert.ok(!files.some((f) => f.startsWith('cloud-server/data/')));
        assert.ok(!files.includes('.env'));

        const pkg = buildReleaseTarball(srcRoot);
        assert.equal(pkg.version, '1.1.1');
        assert.equal(pkg.sha256.length, 64);

        const updater = createCloudUpdater({
            appRoot: targetRoot,
            restartDelayMs: 5,
            restartHook: () => {}
        });
        const applyRes = await updater.applyTarballBuffer(pkg.buffer, { sha256: pkg.sha256 });
        assert.equal(applyRes.ok, true);
        assert.equal(applyRes.hotReloaded, true);
        assert.equal(applyRes.restartRequired, false);
        assert.equal(fs.readFileSync(path.join(targetRoot, 'cloud-server', 'public', 'index.html'), 'utf8'), '<h1>packaged-v2</h1>\n');
        assert.equal(fs.existsSync(path.join(targetRoot, 'cloud-server', 'data', 'secret.sqlite')), false);
    } finally {
        fs.rmSync(srcRoot, { recursive: true, force: true });
        fs.rmSync(targetRoot, { recursive: true, force: true });
    }
});

test('on-host patch validates all imports and omits only identical dependencies', async (t) => {
    const src = createMockAppRoot();
    const liveRoot = createMockAppRoot();
    t.after(() => {
        for (const dir of [src, liveRoot]) fs.rmSync(dir, { recursive: true, force: true });
    });
    const include = ['desktop/server.mjs'];
    const patch = { liveRoot, include };
    const file = 'shared/settings.mjs';
    const source = "import '../shared/settings.mjs';\n";
    fs.writeFileSync(path.join(src, include[0]), source);
    const build = () => buildReleaseTarball(src, { patch });
    assert.throws(build, /static import completeness/);
    fs.writeFileSync(path.join(src, file), 'export default true;\n');
    assert.throws(build, /dependency missing or different/);
    fs.writeFileSync(path.join(liveRoot, file), 'export default false;\n');
    assert.throws(build, /dependency missing or different/);
    fs.copyFileSync(path.join(src, file), path.join(liveRoot, file));
    assert.throws(() => buildReleaseTarball(src, { patch: { liveRoot, include: [] } }), /Empty cloud patch/);
    assert.throws(() => buildReleaseTarball(src, { patch: { liveRoot, include: [...include, '.env'] } }), /not staged/);
    await assert.rejects(publishRelease({ patch, server: 'https://remote.invalid' }, src), /local gateway/);

    const pkg = build();
    assert.deepEqual(pkg.files, include);
    const updater = createCloudUpdater({ appRoot: liveRoot, restartHook: () => {} });
    const applied = await updater.applyTarballBuffer(pkg.buffer, { sha256: pkg.sha256 });
    assert.equal(applied.fileCount, 1);
    assert.deepEqual(applied.changedFiles, include);
    assert.equal(fs.readFileSync(path.join(liveRoot, include[0]), 'utf8'), source);
    assert.ok(buildReleaseTarball(src).files.includes(file));
});

test('regression: multi-platform universal hot-patch overwrite synchronizes SHA-256 across all platform slots', () => {
    const appRoot = createMockAppRoot();
    try {
        const updater = createCloudUpdater({ appRoot });
        const buf1 = Buffer.from('UNIVERSAL_PATCH_BUILD_1');
        const buf2 = Buffer.from('UNIVERSAL_PATCH_BUILD_2_NEW_GZIP_HEADER');
        const expectedSha2 = sha256(buf2);

        updater.publishClientRelease({
            version: '1.1.76',
            edition: 'admin',
            platform: 'macos-arm64',
            filename: 'Camoufox-Studio-patch-1.1.76.tar.gz',
            kind: 'app-patch',
            buffer: buf1
        });
        updater.publishClientRelease({
            version: '1.1.76',
            edition: 'admin',
            platform: 'windows-x64',
            filename: 'Camoufox-Studio-patch-1.1.76.tar.gz',
            kind: 'app-patch',
            buffer: buf2
        });
        // Even after publishing client edition, admin platforms & assets must match disk SHA-256
        updater.publishClientRelease({
            version: '1.1.76',
            edition: 'client',
            platform: 'macos-arm64',
            filename: 'Camoufox-Cloud-patch-1.1.76.tar.gz',
            kind: 'app-patch',
            buffer: Buffer.from('CLIENT_PATCH')
        });

        const latest = updater.getLatestClientRelease();
        assert.equal(latest.editions.admin.platforms['macos-arm64'].sha256, expectedSha2);
        assert.equal(latest.editions.admin.platforms['windows-x64'].sha256, expectedSha2);
        assert.equal(latest.assets['Camoufox-Studio-patch-1.1.76.tar.gz'].sha256, expectedSha2);
        const diskFile = updater.resolveReleaseAsset('Camoufox-Studio-patch-1.1.76.tar.gz');
        assert.equal(sha256(fs.readFileSync(diskFile.filePath)), expectedSha2);
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});

test('P1-7 regression: resolveReleaseAsset locates product-scoped metadata in manifest.products', () => {
    const appRoot = createMockAppRoot();
    try {
        const releasesDir = path.join(appRoot, 'cloud-server', 'data', 'releases');
        fs.mkdirSync(releasesDir, { recursive: true });
        const payload = Buffer.from('OPERATOR_WINDOWS_INSTALLER_BYTES');
        const digest = sha256(payload);
        const filename = 'Camoufox-Operator-1.2.3-x64-setup.exe';
        fs.writeFileSync(path.join(releasesDir, filename), payload);
        // Write manifest with asset registered ONLY under manifest.products (not editions/platforms/assets)
        fs.writeFileSync(
            path.join(releasesDir, 'latest.json'),
            JSON.stringify({
                version: '1.1.95',
                platforms: {},
                editions: {},
                products: {
                    'operator-client': {
                        product: 'operator-client',
                        edition: 'client',
                        version: '1.2.3',
                        platforms: {
                            'windows-x64': {
                                filename,
                                size: payload.length,
                                sha256: digest
                            }
                        }
                    }
                },
                assets: {}
            }, null, 2)
        );

        const updater = createCloudUpdater({ appRoot });
        const resolved = updater.resolveReleaseAsset(filename);
        assert.ok(resolved);
        assert.equal(resolved.product, 'operator-client');
        assert.equal(resolved.edition, 'client');
        assert.equal(resolved.version, '1.2.3');
        assert.equal(resolved.etag, `"${digest}"`);
    } finally {
        fs.rmSync(appRoot, { recursive: true, force: true });
    }
});
