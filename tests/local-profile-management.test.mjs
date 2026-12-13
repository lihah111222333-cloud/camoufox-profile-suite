import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { H, rpc, disk, profilesDir, stateDir, fixture, acquireProfileLease, releaseProfileLease, locateProfile } from './local-profile-fixture.mjs';

const state = H.loadState();

test('display-only save rejects unknown fields, invalid grouping and non-desktop callers', async () => {
    const { id, meta } = fixture();
    const original = fs.readFileSync(meta);
    const update = { id, name: ' 中文名称 ', project_id: 'group' };
    const method = 'update_local_profile_display';
    await assert.rejects(H.handleRpc(method, update), { status: 403 });
    for (const changes of [{ name: ' ' }, { project_id: 'missing' }, { id: '../test' }, { proxy_id: null }]) {
        await assert.rejects(rpc(method, { ...update, ...changes }));
    }
    await rpc(method, update);
    const record = disk().profiles.find(p => p.id === id);
    assert.equal(record.name, '中文名称');
    assert.equal(record.project_id, 'group');
    assert.equal(record.notes, 'unchanged');
    assert.deepEqual(fs.readFileSync(meta), original);
    await rpc(method, { ...update, project_id: null });
    assert.equal(disk().profiles.find(p => p.id === id).project_id, null);
});

test('rejects running, shared, leased, linked, and mismatched profiles', async () => {
    const { id, dir, meta, confirm } = fixture();
    const row = state.profiles.find(p => p.id === id);
    const reject = () => assert.rejects(rpc('delete_local_profile', confirm));
    row.running = true;
    await reject();
    row.running = false;
    row.shared_with = 1;
    await reject();
    row.shared_with = 0;
    const lease = acquireProfileLease(locateProfile(id, profilesDir));
    try { await reject(); } finally { releaseProfileLease(lease); }
    fs.symlinkSync(stateDir, path.join(dir, 'outside'));
    await reject();
    fs.unlinkSync(path.join(dir, 'outside'));
    fs.writeFileSync(meta, JSON.stringify({ id: 'wrong', _storageGeneration: randomUUID() }));
    await reject();
    assert.ok(fs.existsSync(meta));
    assert.ok(state.profiles.includes(row));
});

test('trash is reversible; permanent deletion is explicit and scoped to the original generation', async () => {
    const { id, dir, meta, confirm } = fixture();
    const other = fixture();
    await assert.rejects(rpc('delete_local_profile', { id, confirm_id: other.id }));
    await assert.rejects(rpc('purge_local_profile', confirm));
    await rpc('delete_local_profile', confirm);
    assert.ok(fs.existsSync(meta));
    await assert.rejects(H.handleRpc('purge_profile', { id }));
    await rpc('restore_profile', { id, origin: 'local' });
    assert.equal(disk().profiles.find(p => p.id === id).localDeletion, undefined);
    await rpc('delete_local_profile', confirm);
    const original = fs.readFileSync(meta);
    fs.writeFileSync(meta, JSON.stringify({ id, _storageGeneration: randomUUID() }));
    await assert.rejects(rpc('purge_local_profile', confirm));
    assert.ok(fs.existsSync(meta));
    fs.writeFileSync(meta, original);
    await rpc('purge_local_profile', confirm);
    assert.ok(!fs.existsSync(dir));
    assert.ok(fs.existsSync(other.meta));
    const saved = disk();
    assert.ok(!saved.trash.some(p => p.id === id));
    for (const key of ['credentials', 'cookies']) {
        assert.ok(!Object.hasOwn(saved[key], id));
        assert.ok(Object.hasOwn(saved[key], other.id));
    }
});

test('failed removal retains retry identity and blocks legacy purge and restore', async () => {
    const { id, confirm } = fixture();
    await rpc('delete_local_profile', confirm);
    const rm = fs.rmSync;
    try {
        fs.rmSync = (file, options) => {
            if (options?.recursive && path.dirname(file) === path.join(profilesDir, '.camoufox-leases~', '~deleting')
                && /^[a-f0-9]{64}\./.test(path.basename(file))) {
                throw new Error('simulated removal failure');
            }
            return rm(file, options);
        };
        await assert.rejects(rpc('purge_local_profile', confirm), { code: 'local_profile_partial' });
    } finally { fs.rmSync = rm; }
    assert.equal(disk().trash.find(p => p.id === id).localDeletion.pending, true);
    await assert.rejects(rpc('restore_profile', { id }));
    await assert.rejects(H.handleRpc('purge_profile', { id }));
    await rpc('purge_local_profile', confirm);
    assert.ok(!disk().trash.some(p => p.id === id));
});
