// Child only. Unlike local-profile-fixture.mjs, this fixture must reopen a parent-owned
// temporary root after a process exit; it never creates or cleans the root itself.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';

const [phase, point] = process.argv.slice(2);
assert.ok(['crash', 'recover', 'writer', 'observer'].includes(phase));
assert.ok(['edit-before', 'edit-after', 'stage-before', 'stage-after', 'removed', 'final-before', 'final-after'].includes(point));
const root = process.cwd();
assert.equal(process.env.NODE_ENV, 'test');
assert.match(path.basename(root), /^local-restart-[A-Za-z0-9]{6}$/);
assert.equal(process.env.HOME, root);
assert.equal(process.env.TMPDIR, root);
assert.equal(fs.statSync(root).mode & 0o077, 0);
assert.match(process.env.TEST_NONCE || '', /^[a-f0-9-]{36}$/);
assert.equal(fs.readFileSync(path.join(root, '.restart-test'), 'utf8'), process.env.TEST_NONCE);
const profiles = path.join(root, 'profiles');
const stateDir = path.join(root, 'state');
const stateFile = path.join(stateDir, 'desktop-state.json');
const staging = path.join(profiles, '.camoufox-leases~', '~deleting');
for (const dir of [stateDir, profiles]) {
    assert.equal(fs.realpathSync(dir), dir);
    assert.ok(fs.lstatSync(dir).isDirectory());
}
Object.assign(process.env, {
    CAMOUFOX_UI_DESKTOP: '1', CAMOUFOX_UI_HOST: '127.0.0.1', CAMOUFOX_CLOUD_MODE: '0',
    CAMOUFOX_DISABLE_AUTO_RESTART: '1', CAMOUFOX_EDITION: 'admin', CAMOUFOX_ADMIN_GATE_ENFORCE: '0',
    CAMOUFOX_STORAGE_DIR: profiles, CAMOUFOX_PROFILES_DIR: profiles, GMAIL_CREATOR_STATE_DIR: stateDir,
    CAMOUFOX_BROWSING_SETTINGS_PG_URL: '', CAMOUFOX_STUDIO_FORCE_LISTEN: '0',
});
const { __serverTestHooks: H } = await import('../desktop/server.mjs');
assert.equal(H.server.listening, false);
const id = `target-${process.env.TEST_NONCE}`;
const sibling = `sibling-${process.env.TEST_NONCE}`;
const dir = path.join(profiles, id);
const rpc = (method, params) => H.handleRpc(method, params, true);
const edit = () => rpc('update_local_profile_display', { id, name: 'new', project_id: null });
const purge = () => rpc('purge_local_profile', { id, confirm_id: id });
const state = H.loadState();
const editing = point.startsWith('edit-');
if (phase === 'observer') {
    // Loading state is sufficient to run startup recovery. Do not change the profile.
    assert.equal(state.profiles.find(p => p.id === id)?.name, 'old');
    assert.equal(state.audit.some(e => e.target_id === id && e.action === 'profile.display'), false);
} else if (phase === 'crash' || phase === 'writer') {
    assert.equal(state.profiles.length, 0);
    for (const [index, key] of [id, sibling].entries()) {
        const folder = path.join(profiles, key);
        fs.mkdirSync(folder, { mode: 0o700 });
        fs.writeFileSync(path.join(folder, 'profile.json'), JSON.stringify({ id: key, _storageGeneration: randomUUID() }), { flag: 'wx', mode: 0o600 });
        state.profiles.push({ id: key, name: 'old', serial_number: index + 1, origin: 'local', shared_with: 0 });
        state.credentials[key] = [];
        state.cookies[key] = [];
    }
    H.saveState(state, { immediate: true });
    if (!editing) await rpc('delete_local_profile', { id, confirm_id: id });
    fs.writeFileSync('sibling-baseline', fs.readFileSync(path.join(profiles, sibling, 'profile.json')), { flag: 'wx', mode: 0o600 });
    // Do not invoke process.exit: that runs the service's normal exit flush.
    // The only possible signal recipient is this disposable child itself.
    const interrupt = () => {
        fs.writeFileSync('checkpoint', point, { flag: 'wx', mode: 0o600 });
        process.kill(process.pid, 'SIGKILL');
    };
    const rename = fs.renameSync;
    const remove = fs.rmSync;
    let commits = 0;
    fs.renameSync = (from, to) => {
        let at;
        if (to === stateFile && path.dirname(from) === stateDir) {
            commits++;
            if (editing && commits === 1) at = 'edit';
            if (!editing && commits === 3) at = 'final';
        } else if (from === dir && path.dirname(to) === staging) at = 'stage';
        if (phase === 'writer' && at === 'edit') {
            // Freeze this live writer at publication, with a real receipt, while another
            // isolated process runs startup cleanup against the exact same synthetic data.
            const receipt = fs.readdirSync(stateDir).filter(file =>
                file.startsWith(`${path.basename(from, '.tmp')}.`) && file.endsWith('.owner'));
            assert.equal(receipt.length, 1);
            const snapshots = [from, path.join(stateDir, receipt[0])].map(file => ({
                file, inode: fs.statSync(file).ino, bytes: fs.readFileSync(file),
            }));
            const observer = spawnSync(process.execPath, [process.argv[1], 'observer', point], {
                cwd: root, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'],
                env: { HOME: root, TMPDIR: root, PATH: '/usr/bin:/bin', NODE_ENV: 'test', TEST_NONCE: process.env.TEST_NONCE },
            });
            assert.ifError(observer.error);
            assert.equal(observer.status, 0, observer.stderr);
            for (const { file, inode, bytes } of snapshots) {
                assert.equal(fs.statSync(file).ino, inode);
                assert.deepEqual(fs.readFileSync(file), bytes);
            }
            fs.writeFileSync('observed-live', 'ok', { flag: 'wx', mode: 0o600 });
            return rename(from, to);
        }
        if (point === `${at}-before`) interrupt();
        const result = rename(from, to);
        if (point === `${at}-after`) interrupt();
        return result;
    };
    fs.rmSync = (file, options) => {
        const result = remove(file, options);
        if (point === 'removed' && options?.recursive && path.dirname(file) === staging && /^[a-f0-9]{64}\./.test(path.basename(file))) interrupt();
        return result;
    };
    await (editing ? edit() : purge());
    if (phase === 'crash') assert.fail('interruption checkpoint not reached');
    assert.equal(fs.readFileSync('observed-live', 'utf8'), 'ok');
} else {
    assert.equal(fs.readFileSync('checkpoint', 'utf8'), point);
    const count = (action) => state.audit.filter(e => e.action === action && e.target_id === id).length;
    if (editing) {
        const applied = point === 'edit-after';
        assert.equal(state.profiles.find(p => p.id === id)?.name, applied ? 'new' : 'old');
        assert.equal(count('profile.display'), Number(applied));
        if (!applied) await edit();
        else {
            // Exercise the normal lease path without replaying a committed mutation.
            const { acquireProfileLease, releaseProfileLease, locateProfile } = await import('../src/camoufox/profile-storage.js');
            releaseProfileLease(acquireProfileLease(locateProfile(id, profiles)));
        }
    } else {
        const row = state.trash.find(p => p.id === id);
        if (point === 'final-after') {
            assert.equal(row, undefined);
            assert.equal(count('profile.purge'), 1);
            await assert.rejects(purge(), { status: 409 });
        } else {
            assert.equal(row?.localDeletion?.pending, true);
            assert.equal(row.localDeletion.detached, ['removed', 'final-before'].includes(point));
            assert.equal(count('profile.purge'), 0);
            await assert.rejects(rpc('restore_profile', { id }), { status: 409 });
            await purge();
        }
    }
}
