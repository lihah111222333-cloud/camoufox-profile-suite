import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import test from 'node:test';

import {
    classifyChangedScopes,
    compareMainVersions,
    incrementMainVersion,
    parseMainVersion,
    syncVersionFiles
} from '../ops/scripts/version-guard.mjs';

test('parseMainVersion / incrementMainVersion / compareMainVersions handle 1.0.01 format', () => {
    assert.deepEqual(parseMainVersion('1.0.01'), { major: 1, minor: 0, patch: 1, width: 2 });
    assert.equal(incrementMainVersion('1.0.01'), '1.0.02');
    assert.equal(incrementMainVersion('1.0.09'), '1.0.10');
    assert.equal(incrementMainVersion('1.0.99'), '1.0.100');
    assert.ok(compareMainVersions('1.0.02', '1.0.01') > 0);
    assert.equal(compareMainVersions('1.0.01', '1.0.01'), 0);
    assert.throws(() => parseMainVersion('1.0.1'), /Invalid main repo version/);
});

test('classifyChangedScopes maps ops, fingerprint, biz, and farm sub-repos accurately', () => {
    assert.deepEqual(classifyChangedScopes(['fingerprint/desktop/server.mjs']), ['fingerprint']);
    assert.deepEqual(classifyChangedScopes(['farm/core/flow.js']), ['farm']);
    assert.deepEqual(classifyChangedScopes(['biz/scripts/dump-page.mjs']), ['biz']);
    assert.deepEqual(classifyChangedScopes(['ops/cloud-server/gateway.mjs']), ['ops']);
    assert.deepEqual(
        classifyChangedScopes(['fingerprint/src/camoufox/client.js', 'biz/scripts/dump-page.mjs', 'farm/core/runner.js']),
        ['biz', 'farm', 'fingerprint']
    );
});

test('pre-commit and commit-msg hooks auto-bind sub-repo commits to main repo version', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'main-repo-guard-'));
    try {
        const git = (args, opts = {}) => execFileSync('git', args, {
            cwd: tmp,
            encoding: 'utf8',
            env: {
                ...process.env,
                GIT_AUTHOR_NAME: 'Test',
                GIT_AUTHOR_EMAIL: 'test@example.com',
                GIT_COMMITTER_NAME: 'Test',
                GIT_COMMITTER_EMAIL: 'test@example.com'
            },
            ...opts
        });

        git(['init', '-b', 'main']);
        fs.mkdirSync(path.join(tmp, 'ops', 'scripts'), { recursive: true });
        fs.mkdirSync(path.join(tmp, 'fingerprint'), { recursive: true });
        fs.mkdirSync(path.join(tmp, 'biz'), { recursive: true });
        fs.mkdirSync(path.join(tmp, '.githooks'), { recursive: true });

        fs.copyFileSync(path.resolve('ops/scripts/version-guard.mjs'), path.join(tmp, 'ops/scripts/version-guard.mjs'));
        fs.copyFileSync(path.resolve('.githooks/pre-commit'), path.join(tmp, '.githooks/pre-commit'));
        fs.copyFileSync(path.resolve('.githooks/commit-msg'), path.join(tmp, '.githooks/commit-msg'));
        fs.chmodSync(path.join(tmp, '.githooks/pre-commit'), 0o755);
        fs.chmodSync(path.join(tmp, '.githooks/commit-msg'), 0o755);

        fs.writeFileSync(path.join(tmp, 'package.json'), JSON.stringify({ name: 'test-main', version: '1.0.1' }, null, 2) + '\n');
        fs.writeFileSync(path.join(tmp, 'repo-manifest.json'), JSON.stringify({ version: '1.0.01' }, null, 2) + '\n');
        fs.writeFileSync(path.join(tmp, 'VERSION'), '1.0.01\n');
        for (const sub of ['ops', 'fingerprint', 'biz']) {
            fs.writeFileSync(path.join(tmp, sub, 'subrepo.json'), JSON.stringify({ id: sub, boundMainVersion: '1.0.01' }, null, 2) + '\n');
        }
        git(['config', 'core.hooksPath', '.githooks']);

        // Commit 1: initial binding locks at 1.0.01
        git(['add', '.']);
        git(['commit', '-m', 'chore: initial split']);
        assert.equal(fs.readFileSync(path.join(tmp, 'VERSION'), 'utf8').trim(), '1.0.01');
        const msg1 = git(['log', '-1', '--pretty=%B']);
        assert.match(msg1, /^\[v1\.0\.01\] chore: initial split/);
        assert.match(msg1, /Main-Version: 1\.0\.01/);

        // Commit 2: modifying a file in fingerprint/ auto-bumps to 1.0.02 and syncs subrepo.json
        fs.writeFileSync(path.join(tmp, 'fingerprint', 'demo.js'), 'export const x = 1;\n');
        git(['add', 'fingerprint/demo.js']);
        git(['commit', '-m', 'fix: fingerprint tweak']);
        assert.equal(fs.readFileSync(path.join(tmp, 'VERSION'), 'utf8').trim(), '1.0.02');
        assert.equal(JSON.parse(fs.readFileSync(path.join(tmp, 'fingerprint', 'subrepo.json'), 'utf8')).boundMainVersion, '1.0.02');
        assert.equal(JSON.parse(fs.readFileSync(path.join(tmp, 'package.json'), 'utf8')).mainVersion, '1.0.02');
        const msg2 = git(['log', '-1', '--pretty=%B']);
        assert.match(msg2, /^\[v1\.0\.02\] fix: fingerprint tweak/);
        assert.match(msg2, /Sub-Scopes: fingerprint/);

        // syncVersionFiles helper direct check
        const changed = syncVersionFiles('1.0.05', { repoRoot: tmp });
        assert.ok(changed.includes('VERSION'));
        assert.equal(fs.readFileSync(path.join(tmp, 'VERSION'), 'utf8').trim(), '1.0.05');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
