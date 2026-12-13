// SPDX-License-Identifier: AGPL-3.0-or-later
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { H, rpc, disk, profilesDir, stateDir, fixture } from './local-profile-fixture.mjs';

const file = path.join(stateDir, 'desktop-state.json');
const leaseRoot = path.join(profilesDir, '.camoufox-leases~');
const sibling = fixture();
const siblingMeta = fs.readFileSync(sibling.meta);
const siblingRow = disk().profiles.find(p => p.id === sibling.id);
const trash = p => rpc('delete_local_profile', p.confirm);
const purge = p => rpc('purge_local_profile', p.confirm);
const restore = p => rpc('restore_profile', { id: p.id });
const edit = (p, name) => rpc('update_local_profile_display', { id: p.id, name, project_id: null });
const row = p => disk().trash.find(r => r.id === p.id);
const unverified = { status: 409, code: 'local_profile_unverified' };
const partial = { status: 409, code: 'local_profile_partial' };
const busy = { status: 409, code: 'local_profile_busy' };

function checkSibling() {
    const state = disk();
    assert.deepEqual(state.profiles.find(r => r.id === sibling.id), siblingRow);
    assert.deepEqual(fs.readFileSync(sibling.meta), siblingMeta);
    assert.deepEqual(state.credentials[sibling.id], []);
    assert.deepEqual(state.cookies[sibling.id], []);
    assert.ok(!state.trash.some(r => r.id === sibling.id));
    assert.deepEqual(fs.readdirSync(stateDir).filter(n => n.startsWith('.desktop-state.json.')), []);
}
test.afterEach(checkSibling);

function reload() {
    const old = H.loadState();
    const copy = file + '.reload';
    fs.copyFileSync(file, copy, fs.constants.COPYFILE_EXCL);
    fs.renameSync(copy, file);
    assert.notEqual(H.loadState(), old);
}

// No disk filling, permission changes, process manipulation or lock removal.
// Repeatedly fail only operations on the selected private fixture path.
async function sustained(method, code, match, operation) {
    const original = fs[method];
    let failures = 0;
    fs[method] = (...args) => {
        if (!match(...args)) return original(...args);
        failures++;
        throw Object.assign(new Error('fixture I/O failure'), { code });
    };
    try { await operation(); } finally { fs[method] = original; }
    assert.ok(failures >= 2, `expected sustained ${method} failure`);
    return failures;
}

function failWrites(operation, skip = 0) {
    return sustained('renameSync', 'ENOSPC', (from, to) =>
        to === file && path.dirname(from) === stateDir && path.basename(from).startsWith('.desktop-state.json.')
        && skip-- <= 0, operation);
}

function failCleanup(p, operation) {
    const directory = path.join(leaseRoot, p.id);
    return sustained('rmSync', 'EIO', marker => path.dirname(marker) === directory
        && path.basename(marker).startsWith(`${process.pid}-`), operation);
}

test('repeated failed preflush preserves the disk snapshot and earlier in-memory changes until a successful save', async () => {
    const p = fixture();
    const state = H.loadState();
    const before = fs.readFileSync(file);
    const key = 'sustained-test-theme';
    state.uiPrefs.theme = key;
    H.saveState(state);
    await failWrites(async () => {
        for (let n = 0; n < 3; n++) {
            await assert.rejects(trash(p), unverified);
            assert.deepEqual(fs.readFileSync(file), before);
            assert.equal(H.loadState().uiPrefs.theme, key);
            assert.equal(fs.existsSync(path.join(leaseRoot, p.id)), false);
            checkSibling();
        }
    });
    await edit(p, 'saved');
    reload();
    assert.equal(H.loadState().uiPrefs.theme, key);
    assert.equal(disk().profiles.find(r => r.id === p.id).name, 'saved');
    await trash(p);
    await restore(p);
});

test('repeated commit failures never publish display edits or trash records', async () => {
    const p = fixture();
    const before = fs.readFileSync(file);
    await failWrites(async () => {
        for (const operation of [() => edit(p, 'discard'), () => trash(p), () => edit(p, 'discard-again')]) {
            await assert.rejects(operation(), unverified);
            assert.deepEqual(fs.readFileSync(file), before);
            assert.equal(H.loadState().profiles.find(r => r.id === p.id).name, 'old');
            assert.ok(fs.existsSync(p.meta));
            checkSibling();
        }
    });
    reload();
    await edit(p, 'recovered');
    assert.equal(disk().profiles.find(r => r.id === p.id).name, 'recovered');
});

for (const [skip, detached] of [[1, false], [2, true]]) {
    test(`persistent purge write failure after ${skip} commits retains a retryable checkpoint`, async () => {
        const p = fixture();
        await trash(p);
        const initial = row(p).localDeletion;
        await failWrites(async () => {
            await assert.rejects(purge(p), partial);
            const checkpoint = fs.readFileSync(file);
            assert.deepEqual(row(p).localDeletion, { ...initial, pending: true, detached });
            assert.ok(!fs.existsSync(p.dir));
            assert.ok(Object.hasOwn(disk().credentials, p.id));
            for (let n = 0; n < 2; n++) {
                await assert.rejects(purge(p), partial);
                await assert.rejects(restore(p), unverified);
                assert.deepEqual(fs.readFileSync(file), checkpoint);
                assert.equal(fs.existsSync(path.join(leaseRoot, p.id)), false);
                checkSibling();
            }
        }, skip);
        reload();
        await purge(p);
        reload();
        assert.equal(row(p), undefined);
        assert.ok(!Object.hasOwn(disk().credentials, p.id));
        assert.ok(!Object.hasOwn(disk().cookies, p.id));
        assert.equal(disk().audit.filter(e => e.action === 'profile.purge' && e.target_id === p.id).length, 1);
        await assert.rejects(purge(p), unverified);
    });
}

test('sustained cleanup error after trash can report failure after commit; live owner remains protected', async () => {
    const p = fixture();
    const count = await failCleanup(p, () => assert.rejects(trash(p), unverified));
    assert.equal(count, 2);
    const after = fs.readFileSync(file);
    assert.ok(row(p).localDeletion && !row(p).localDeletion.pending);
    assert.ok(fs.existsSync(p.meta));
    reload();
    // Lifting the fault does not abandon a lease owned by a still-live process.
    await assert.rejects(restore(p), busy);
    await assert.rejects(purge(p), busy);
    assert.deepEqual(fs.readFileSync(file), after);
    assert.ok(fs.existsSync(p.meta));
    const other = fixture();
    await trash(other);
    await restore(other);
    assert.ok(row(p));
});

test('persistent purge lease cleanup failure retains pending state and refuses a same-process retry', async () => {
    const p = fixture();
    await trash(p);
    const count = await failCleanup(p, () => assert.rejects(purge(p), partial));
    assert.equal(count, 3); // staged removal, then the normal release and its one retry
    assert.equal(row(p).localDeletion.detached, true);
    assert.ok(row(p).localDeletion.pending);
    assert.ok(!fs.existsSync(p.dir));
    const checkpoint = fs.readFileSync(file);
    reload();
    await assert.rejects(restore(p), unverified);
    await assert.rejects(purge(p), partial);
    assert.deepEqual(fs.readFileSync(file), checkpoint);
    assert.ok(Object.hasOwn(disk().credentials, p.id));
    assert.equal(disk().audit.filter(e => e.action === 'profile.purge' && e.target_id === p.id).length, 0);
});
