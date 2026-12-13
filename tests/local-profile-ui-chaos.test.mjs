import test from 'node:test';
import assert from 'node:assert/strict';
import * as ui from '../fingerprint/desktop/src/localProfile.ts';

const row = { id: 'example-id', name: '演示', project_id: null, origin: 'local', local_profile_managed: true,
    shared_with: 0, permissions: ['edit_profile', 'delete_profile'], running: false, lock: null };

test('active profile cannot be restored or purged even with a stale allowed flag', () => {
    assert.equal(ui.canManage(row, 'restore'), false);
    assert.equal(ui.canManage({ ...row, local_purge_allowed: true }, 'purge'), false);
    assert.equal(ui.canManage({ ...row, local_purge_allowed: true }, 'edit'), false);
});

test('partial deletion blocks restore/edit/trash while allowing explicit retry only with proof', () => {
    const partial = { ...row, deleted_at: 'yesterday', local_purge_pending: true };
    for (const action of ['edit', 'trash', 'restore', 'purge']) assert.equal(ui.canManage(partial, action), false);
    assert.equal(ui.canManage({ ...partial, local_purge_allowed: true }, 'purge'), true);
    assert.equal(ui.canManage({ ...partial, local_purge_allowed: true, running: true }, 'purge'), false);
});

test('stale or missing confirmation target must not be submitted', () => {
    assert.equal(ui.sameLocalTarget(row, { ...row }), true);
    for (const patch of [{ name: 'other' }, { id: 'other' }, { project_id: 'other' }, { origin: 'team' },
        { deleted_at: 'now' }, { local_purge_pending: true }, { local_purge_allowed: true }]) {
        assert.equal(ui.sameLocalTarget(row, { ...row, ...patch }), false);
    }
    assert.equal(ui.sameLocalTarget(row, undefined), false);
});

test('same-turn duplicate submission is dropped; exception releases the guard for deliberate retry', async () => {
    const submit = ui.singleLocalMutation();
    let calls = 0;
    let reject;
    const first = submit(async () => { calls++; await new Promise((_, fail) => { reject = fail; }); });
    await submit(async () => { calls++; });
    assert.equal(calls, 1);
    reject(new Error('synthetic failure'));
    await assert.rejects(first, /synthetic failure/);
    await submit(async () => { calls++; });
    assert.equal(calls, 2);
});

test('late refresh cannot overwrite a later success or a later failure', () => {
    const begin = ui.latestLocalRefresh();
    const initial = begin();
    const mutation = begin();
    assert.equal(initial(), false);
    assert.equal(mutation(), true);
    const retry = begin();
    assert.equal(mutation(), false);
    assert.equal(retry(), true);
});

test('refresh failure retains the partial-deletion warning and hides raw service errors', () => {
    const warning = ui.localProfileFailure({ code: 'local_profile_partial' }, true);
    const notice = ui.trashRefreshFailure(warning, true);
    assert.match(notice, /未全部删除/);
    assert.match(notice, /刷新失败/);
    assert.match(ui.trashRefreshFailure(null, false), /refresh/i);
    assert.doesNotMatch(ui.localProfileFailure(new Error('internal detail'), false), /internal detail/);
});

test('committed changes with pending cleanup are not presented as retryable mutations', () => {
    const messages = { edit: '已保存', trash: '已移入', restore: '已还原', purge: '已永久删除' };
    for (const [action, phrase] of Object.entries(messages)) {
        const result = { ok: true, cleanup_pending: true };
        const notice = ui.localCommitNotice(action, result, true);
        assert.ok(notice.includes(phrase));
        assert.match(notice, /已提交.*清理尚未完成.*请勿重复操作/);
        assert.match(ui.localCommitNotice(action, result, false), /committed.*cleanup is pending.*Do not repeat/);
        assert.doesNotMatch(ui.localCommitNotice(action, { ok: true }, true), /清理尚未完成/);
        assert.throws(() => ui.localCommitNotice(action, { ok: false, cleanup_pending: true }, true));
        assert.match(ui.trashRefreshFailure(notice, true), /请勿重复操作.*刷新失败/);
    }
    assert.doesNotMatch(ui.localProfileFailure({ code: 'local_profile_partial' }, true), /已提交|已永久删除/);
});
