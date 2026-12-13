import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
    H, rpc, disk, profilesDir, stateDir, fixture, acquireProfileLease, releaseProfileLease, locateProfile
} from './local-profile-fixture.mjs';

const file = path.join(stateDir, 'desktop-state.json');
const leaseDir = path.join(profilesDir, '.camoufox-leases~');
const staging = path.join(leaseDir, '~deleting');
const sibling = fixture();
const sentinel = fs.readFileSync(sibling.meta);
const siblingRecord = disk().profiles.find(p => p.id === sibling.id);
const trash = p => rpc('delete_local_profile', p.confirm);
const purge = p => rpc('purge_local_profile', p.confirm);
const restore = p => rpc('restore_profile', { id: p.id });
const edit = p => rpc('update_local_profile_display', { id: p.id, name: 'updated', project_id: null });
const target = p => disk().trash.find(row => row.id === p.id)?.localDeletion;

// Exercise a fresh deserialize without touching process configuration or real profiles.
function reload() {
    const previous = H.loadState();
    const replacement = file + '.reload';
    fs.copyFileSync(file, replacement);
    fs.renameSync(replacement, file);
    assert.notEqual(H.loadState(), previous);
}

function released(p) {
    const lease = acquireProfileLease(locateProfile(p.id, profilesDir));
    releaseProfileLease(lease);
    assert.equal(fs.existsSync(path.join(leaseDir, p.id)), false);
}

test.afterEach(() => {
    assert.deepEqual(fs.readFileSync(sibling.meta), sentinel);
    const state = disk();
    assert.deepEqual(state.profiles.find(p => p.id === sibling.id), siblingRecord);
    assert.ok(Object.hasOwn(state.cookies, sibling.id) && Object.hasOwn(state.credentials, sibling.id));
    assert.deepEqual(fs.readdirSync(stateDir).filter(n => n.startsWith('.desktop-state.json.')), []);
});

// Fail exactly one matching operation in this test process. All predicates are
// scoped to the fixture's private directory. Always undo the mock before retry.
async function fault(method, match, operation, code = 'EIO') {
    const original = fs[method];
    let fired = false;
    fs[method] = (...args) => {
        if (!fired && match(...args)) {
            fired = true;
            throw Object.assign(new Error('synthetic I/O fault'), { code });
        }
        return original(...args);
    };
    try { return await operation(); } finally {
        fs[method] = original;
        assert.ok(fired, `missed ${method} fault`);
    }
}

function failCommit(number, operation) {
    return fault('renameSync', (_, to) => to === file && --number === 0, operation, 'ENOSPC');
}

test('ENOSPC during display commit publishes neither partial state nor an audit event', async () => {
    const p = fixture();
    const before = disk();
    await assert.rejects(failCommit(1, () => edit(p)), { status: 409 });
    assert.deepEqual(disk(), before);
    assert.equal(H.loadState().profiles.find(row => row.id === p.id).name, 'old');
    released(p);
    await edit(p);
    reload();
    assert.equal(H.loadState().profiles.find(row => row.id === p.id).name, 'updated');
});

test('failed preflush retains an earlier unrelated deferred update for retry', async () => {
    const p = fixture();
    const state = H.loadState();
    state.uiPrefs.theme = 'dark';
    H.saveState(state);
    await assert.rejects(failCommit(1, () => trash(p)), { status: 409 });
    released(p);
    assert.equal(target(p), undefined);
    // Replacing the file with an identical snapshot must not evict a pending change.
    fs.copyFileSync(file, file + '.copy');
    fs.renameSync(file + '.copy', file);
    assert.equal(H.loadState().uiPrefs.theme, 'dark');
    await trash(p);
    assert.equal(disk().uiPrefs.theme, 'dark');
    await restore(p);
});

test('staging rename failure leaves original intact and retryable after reload', async () => {
    const p = fixture();
    await trash(p);
    await assert.rejects(fault('renameSync', (from, to) => from === p.dir && path.dirname(to) === staging,
        () => purge(p)), { code: 'local_profile_partial' });
    assert.ok(fs.existsSync(p.meta));
    assert.ok(target(p).pending && !target(p).detached);
    released(p);
    reload();
    await assert.rejects(restore(p));
    await purge(p);
    assert.equal(target(p), undefined);
});

for (const step of [1, 2, 3]) {
    test(`ENOSPC at purge write ${step}: reloaded retry removes only the requested item`, async () => {
        const p = fixture();
        await trash(p);
        await assert.rejects(failCommit(step, () => purge(p)), { status: 409 });
        assert.equal(!!target(p).pending, step !== 1);
        assert.equal(!!target(p).detached, step === 3);
        assert.equal(fs.existsSync(p.dir), step === 1);
        released(p);
        reload();
        await purge(p);
        assert.equal(target(p), undefined);
        assert.equal(fs.existsSync(p.dir), false);
        assert.equal(disk().audit.filter(e => e.action === 'profile.purge' && e.target_id === p.id).length, 1);
    });
}

test('interrupted recursive removal can resume after metadata has disappeared', async () => {
    const p = fixture();
    fs.writeFileSync(path.join(p.dir, 'remaining'), 'fixture', { mode: 0o600 });
    await trash(p);
    await assert.rejects(fault('rmSync', (dir, opts) => {
        if (!opts?.recursive || path.dirname(dir) !== staging || !/^[a-f0-9]{64}\./.test(path.basename(dir))) return false;
        fs.unlinkSync(path.join(dir, 'profile.json'));
        return true;
    }, () => purge(p)), { code: 'local_profile_partial' });
    released(p);
    reload();
    await assert.rejects(restore(p));
    await purge(p);
    assert.deepEqual(fs.readdirSync(staging), []);
});

test('transient lease cleanup failure must not strand the profile under a live process lease', async () => {
    const p = fixture();
    await fault('rmSync', file => path.dirname(file) === path.join(leaseDir, p.id),
        () => trash(p).catch(error => assert.equal(error.code, 'local_profile_unverified')));
    released(p);
    reload();
    assert.ok(target(p));
    await purge(p);
    assert.equal(target(p), undefined);
});

test('interleaved requests admit only one trash and purge and cannot restore a deleted item', async () => {
    const p = fixture();
    const statuses = async operations => (await Promise.allSettled(operations)).map(result => result.status);
    assert.deepEqual(await statuses([trash(p), trash(p), edit(p)]), ['fulfilled', 'rejected', 'rejected']);
    assert.equal(disk().trash.filter(row => row.id === p.id).length, 1);
    assert.deepEqual(await statuses([purge(p), restore(p), purge(p)]), ['fulfilled', 'rejected', 'rejected']);
    assert.equal(target(p), undefined);
    assert.equal(fs.existsSync(p.dir), false);
    released(p);
});
