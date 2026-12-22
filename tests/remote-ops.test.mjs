import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
    buildEnsureDepsSnippet,
    buildRsyncPullDistArgs,
    buildRsyncPushArgs,
    buildUiCachedSnippet,
    parseCliArgs,
    resolveTestCommand,
    shellQuote,
    shouldExecuteDirectly
} from '../ops/scripts/remote-ops.mjs';
import { buildReleaseTarball, collectReleaseFiles } from '../ops/scripts/publish-cloud-release.mjs';

test('shouldExecuteDirectly delegates on local macOS and executes locally on Linux/TP5/CI', () => {
    assert.equal(shouldExecuteDirectly({}, 'darwin'), false);
    assert.equal(shouldExecuteDirectly({ CAMOUFOX_REMOTE_EXEC: '1' }, 'darwin'), true);
    assert.equal(shouldExecuteDirectly({ CAMOUFOX_FORCE_LOCAL: '1' }, 'darwin'), true);
    assert.equal(shouldExecuteDirectly({ CI: 'true' }, 'darwin'), true);
    assert.equal(shouldExecuteDirectly({}, 'linux'), true);
});

test('scoped Studio sync installs only selected runtime files and rejects paths outside the manifest', () => {
    const target = fs.mkdtempSync(path.join(os.tmpdir(), 'studio-scoped-sync-'));
    const sync = (...args) => execFileSync(process.execPath, [
        'ops/scripts/sync-studio-app.mjs', '--no-restart', ...args
    ], { env: { ...process.env, CAMOUFOX_STUDIO_APP_SUITE: target }, stdio: 'pipe' });
    try {
        assert.throws(() => sync('--only=desktop/server.mjs', '--only=../outside.mjs'), /runtime manifest/);
        assert.deepEqual(fs.readdirSync(target), []);
        sync('--only=desktop/server.mjs', '--only=desktop/browser-hud.py');
        assert.deepEqual(fs.readdirSync(target), ['desktop']);
        assert.deepEqual(fs.readdirSync(path.join(target, 'desktop')).sort(), ['browser-hud.py', 'server.mjs']);
        for (const file of ['desktop/server.mjs', 'desktop/browser-hud.py']) {
            assert.deepEqual(fs.readFileSync(path.join(target, file)), fs.readFileSync(file));
        }
        assert.throws(() => sync('--only=desktop/dist/../vendor'), /runtime manifest/);
        if (fs.existsSync('desktop/dist/index.html') && fs.existsSync('desktop/dist/assets')) {
            const previous = path.join(target, 'desktop/dist/assets/previous.js');
            fs.mkdirSync(path.dirname(previous), { recursive: true });
            fs.writeFileSync(previous, 'open window');
            sync('--only=desktop/dist', '--only=desktop/package.json');
            assert.equal(fs.readFileSync(previous, 'utf8'), 'open window');
            assert.deepEqual(fs.readdirSync(path.join(target, 'desktop')).sort(), ['browser-hud.py', 'dist', 'package.json', 'server.mjs']);
            for (const file of ['desktop/dist/index.html', ...fs.readdirSync('desktop/dist/assets').map(f => 'desktop/dist/assets/' + f)]) {
                if (fs.statSync(file).isFile()) assert.deepEqual(fs.readFileSync(path.join(target, file)), fs.readFileSync(file));
            }
        } else {
            assert.throws(() => sync('--only=desktop/dist'), /Missing Studio UI/);
        }
    } finally {
        fs.rmSync(target, { recursive: true, force: true });
    }
});

test('buildRsyncPushArgs excludes local artifacts/secrets and includes .env.example before .env.*', () => {
    const args = buildRsyncPushArgs({
        repoRoot: '/tmp/fake-repo',
        host: 'tp5',
        remoteDir: '/root/build-workspaces/camoufox-profile-suite'
    });
    assert.ok(args.includes('-az'));
    assert.ok(args.includes('--delete'));
    assert.ok(args.includes('fingerprint/desktop/vendor/netd/'));
    assert.ok(args.includes('fingerprint/desktop/src-tauri/target/'));
    assert.ok(args.includes('ops/cloud-server/data/'));
    assert.ok(args.includes('fingerprint/desktop/dist/'));
    assert.ok(args.includes('farm/state/'));
    assert.ok(args.includes('farm/state/**'));
    assert.ok(args.includes('**/account-outbox/'));
    assert.ok(args.includes('**/account-upload-queue/'));
    assert.ok(args.includes('*.vault-meta.json'));
    assert.ok(args.includes('.venv/'));
    assert.ok(args.includes('camera/assets/'));
    assert.ok(args.includes('camera/inject/sources.json'));

    const includeIdx = args.indexOf('.env.example');
    const excludeEnvWildcardIdx = args.indexOf('.env.*');
    assert.ok(includeIdx > 0, 'must include .env.example');
    assert.ok(excludeEnvWildcardIdx > includeIdx, '--include .env.example must precede --exclude .env.*');
    assert.equal(args[args.length - 2], '/tmp/fake-repo/');
    assert.equal(args[args.length - 1], 'tp5:/root/build-workspaces/camoufox-profile-suite/');
});

test('buildRsyncPullDistArgs pulls only fingerprint/desktop/dist/', () => {
    const args = buildRsyncPullDistArgs({
        repoRoot: '/tmp/fake-repo',
        host: 'tp5',
        remoteDir: '/root/build-workspaces/camoufox-profile-suite'
    });
    assert.equal(args[args.length - 2], 'tp5:/root/build-workspaces/camoufox-profile-suite/fingerprint/desktop/dist/');
    assert.equal(args[args.length - 1], '/tmp/fake-repo/fingerprint/desktop/dist/');
});

test('resolveTestCommand maps named suites and arbitrary file paths safely', () => {
    assert.match(resolveTestCommand([]).cmd, /tests\/security/);
    assert.equal(resolveTestCommand(['security']).cmd, 'cd tests/security && node --test');
    assert.equal(resolveTestCommand(['version-guard']).cmd, 'node --test tests/version-guard.test.mjs');
    assert.equal(
        resolveTestCommand(['tests/a b.test.mjs', 'tests/c.test.mjs']).cmd,
        "node --test 'tests/a b.test.mjs' tests/c.test.mjs"
    );
});

test('parseCliArgs parses flags and passes through exec/deploy args cleanly', () => {
    const parsed = parseCliArgs(['build:ui', '--host', 'tp5', '--no-pull-dist', '--skip-sync', '--force-build']);
    assert.equal(parsed.command, 'build:ui');
    assert.equal(parsed.host, 'tp5');
    assert.equal(parsed.pullDist, false);
    assert.equal(parsed.skipSync, true);
    assert.equal(parsed.forceBuild, true);

    const execParsed = parseCliArgs(['exec', '--ensure-deps=both', '--', 'node', '-v']);
    assert.equal(execParsed.command, 'exec');
    assert.equal(execParsed.ensureDeps, 'both');
    assert.deepEqual(execParsed.restArgs, ['node', '-v']);

    const deployParsed = parseCliArgs(['deploy:cloud', '--dry-run', '--server', 'https://156.240.236.16:8443']);
    assert.equal(deployParsed.command, 'deploy:cloud');
    assert.deepEqual(deployParsed.restArgs, ['--dry-run', '--server', 'https://156.240.236.16:8443']);
    assert.equal(shellQuote("a'b"), "'a'\\''b'");
});

test('remote build snippets pin fixed reusable caches and short-circuit unchanged UI inputs', () => {
    const depsSnippet = buildEnsureDepsSnippet('both', '/root/build-workspaces/camoufox-profile-suite');
    assert.match(depsSnippet, /\$CAMOUFOX_REMOTE_CACHE_DIR\/state\/lockhash-/);
    assert.match(depsSnippet, /--prefer-offline/);
    assert.match(depsSnippet, /--no-save --no-package-lock/);

    const uiSnippet = buildUiCachedSnippet({ remoteDir: '/root/build-workspaces/camoufox-profile-suite', forceBuild: false });
    assert.match(uiSnippet, /--incremental --tsBuildInfoFile "\$tsbuildinfo"/);
    assert.match(uiSnippet, /vite build --emptyOutDir/);
    assert.match(uiSnippet, /UI build cache HIT/);
    assert.match(uiSnippet, /if \[ 0 -eq 0 \]/);

    const forcedSnippet = buildUiCachedSnippet({ remoteDir: '/root/build-workspaces/camoufox-profile-suite', forceBuild: true });
    assert.match(forcedSnippet, /if \[ 1 -eq 0 \]/);
});

test('publish-cloud-release dereferences intra-repo 1+3 symlinks as regular files and ignores external symlinks', () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-rel-symlink-test-'));
    const outsideFile = path.join(os.tmpdir(), `cfx-outside-${Date.now()}.txt`);
    fs.writeFileSync(outsideFile, 'SECRET_OUTSIDE');
    try {
        fs.mkdirSync(path.join(tmpRoot, 'ops', 'cloud-server', 'public'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'dist'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'fingerprint', 'src', 'camoufox'), { recursive: true });
        fs.mkdirSync(path.join(tmpRoot, 'src'), { recursive: true });

        fs.writeFileSync(path.join(tmpRoot, 'package.json'), JSON.stringify({ name: 'test', version: '1.0.0' }));
        fs.writeFileSync(path.join(tmpRoot, 'ops', 'cloud-server', 'gateway.mjs'), 'export const ok = true;\n');
        fs.writeFileSync(path.join(tmpRoot, 'ops', 'cloud-server', 'public', 'index.html'), '<h1>ok</h1>\n');
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'package.json'), JSON.stringify({ version: '1.2.3' }));
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'server.mjs'), 'export const s = 1;\n');
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'desktop', 'dist', 'index.html'), '<div>ui</div>\n');
        fs.writeFileSync(path.join(tmpRoot, 'fingerprint', 'src', 'camoufox', 'profile.js'), 'export const p = 1;\n');

        // 1+3 intra-repo symlinks
        fs.symlinkSync('ops/cloud-server', path.join(tmpRoot, 'cloud-server'));
        fs.symlinkSync('fingerprint/desktop', path.join(tmpRoot, 'desktop'));
        fs.symlinkSync('../fingerprint/src/camoufox', path.join(tmpRoot, 'src', 'camoufox'));
        // External symlink that MUST be ignored
        fs.symlinkSync(outsideFile, path.join(tmpRoot, 'src', 'escape.js'));

        const files = collectReleaseFiles(tmpRoot);
        assert.ok(files.includes('cloud-server/gateway.mjs'));
        assert.ok(files.includes('desktop/server.mjs'));
        assert.ok(files.includes('desktop/dist/index.html'));
        assert.ok(files.includes('src/camoufox/profile.js'));
        assert.ok(!files.includes('src/escape.js'));

        const pkg = buildReleaseTarball(tmpRoot);
        assert.equal(pkg.version, '1.2.3');

        // Verify tar contains zero symlink entries ('l')
        const tarPath = path.join(tmpRoot, 'check.tar.gz');
        fs.writeFileSync(tarPath, pkg.buffer);
        const listing = execFileSync('tar', ['-tvzf', tarPath], { encoding: 'utf8' });
        for (const line of listing.split('\n').filter(Boolean)) {
            assert.notEqual(line[0], 'l', `Tarball must not contain symlink entries: ${line}`);
        }
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
        fs.rmSync(outsideFile, { force: true });
    }
});
