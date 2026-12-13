import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const child = fileURLToPath(new URL('./local-profile-restart-child.mjs', import.meta.url));
for (const point of ['edit-before', 'edit-after', 'stage-before', 'stage-after', 'removed', 'final-before', 'final-after']) {
    test(`fresh process recovers after ${point} interruption`, t => {
        const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'local-restart-')));
        t.after(() => fs.rmSync(root, { recursive: true, force: true }));
        const nonce = randomUUID();
        fs.writeFileSync(path.join(root, '.restart-test'), nonce, { flag: 'wx', mode: 0o600 });
        const profiles = path.join(root, 'profiles');
        const stateDir = path.join(root, 'state');
        for (const dir of [stateDir, profiles]) fs.mkdirSync(dir, { mode: 0o700 });
        const leaseDir = path.join(profiles, '.camoufox-leases~');
        const staging = path.join(leaseDir, '~deleting');
        const id = `target-${nonce}`;
        const sibling = `sibling-${nonce}`;
        const run = phase => {
            // No inherited app configuration, NODE_OPTIONS, credentials, database or listener settings.
            const result = spawnSync(process.execPath, [child, phase, point], {
                cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
                env: { HOME: root, TMPDIR: root, PATH: '/usr/bin:/bin', NODE_ENV: 'test', TEST_NONCE: nonce },
            });
            assert.ifError(result.error);
            assert.equal(result.signal, phase === 'crash' ? 'SIGKILL' : null, result.stderr);
            assert.equal(result.status, phase === 'crash' ? null : 0, result.stderr);
        };
        const inspect = () => {
            const state = JSON.parse(fs.readFileSync(path.join(stateDir, 'desktop-state.json'), 'utf8'));
            assert.deepEqual(state.profiles.find(p => p.id === sibling), {
                id: sibling, name: 'old', serial_number: 2, origin: 'local', shared_with: 0,
            });
            assert.deepEqual(state.credentials[sibling], []);
            assert.deepEqual(state.cookies[sibling], []);
            assert.deepEqual(fs.readFileSync(path.join(profiles, sibling, 'profile.json')), fs.readFileSync(path.join(root, 'sibling-baseline')));
            assert.equal(state.trash.some(p => p.id === sibling), false);
            return state;
        };
        run('crash');
        assert.equal(fs.readFileSync(path.join(root, 'checkpoint'), 'utf8'), point);
        const before = inspect();
        const editing = point.startsWith('edit-');
        const staged = () => fs.readdirSync(staging).filter(name => /^[a-f0-9]{64}\./.test(name));
        assert.equal(fs.existsSync(path.join(profiles, id)), editing || point === 'stage-before');
        if (!editing) {
            assert.equal(staged().length, Number(point === 'stage-after'));
            assert.equal(before.trash.filter(p => p.id === id).length, Number(point !== 'final-after'));
            assert.equal(before.profiles.some(p => p.id === id), false);
        }
        for (const key of ['cookies', 'credentials']) assert.equal(Object.hasOwn(before[key], id), point !== 'final-after');
        // A crash just before replacement can leave an unpublished, private temporary file.
        const temps = () => fs.readdirSync(stateDir).filter(name => /^\.desktop-state\.json\..+\.tmp$/.test(name));
        const leftovers = temps();
        assert.equal(leftovers.length, Number(point === 'edit-before' || point === 'final-before'));
        for (const file of leftovers) assert.equal(fs.statSync(path.join(stateDir, file)).mode & 0o077, 0);
        run('recover');
        const after = inspect();
        assert.equal(after.trash.some(p => p.id === id), false);
        assert.equal(after.profiles.filter(p => p.id === id).length, Number(editing));
        assert.equal(fs.existsSync(path.join(profiles, id)), editing);
        if (editing) assert.equal(after.profiles.find(p => p.id === id).name, 'new');
        else assert.deepEqual(fs.readdirSync(staging), []);
        assert.equal(fs.existsSync(path.join(leaseDir, id)), false);
        for (const key of ['cookies', 'credentials']) assert.equal(Object.hasOwn(after[key], id), editing);
        const action = editing ? 'profile.display' : 'profile.purge';
        assert.equal(after.audit.filter(e => e.target_id === id && e.action === action).length, 1);
        if (leftovers.length) t.diagnostic(`unpublished private temporary files after restart: ${temps().length}`);
    });
}
