import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { canManage, deletionPrompt, localProfileFailure, managed, validDisplayName } from '../fingerprint/desktop/src/localProfile.ts';

const row = { id: 'example-id', name: '阅读', origin: 'local', local_profile_managed: true, shared_with: 0,
    permissions: ['edit_profile', 'delete_profile'], running: false, lock: null };
const source = name => readFileSync(new URL(`../fingerprint/desktop/src/${name}`, import.meta.url), 'utf8');

test('local profile UI checks capability, permissions and active state per operation', () => {
    for (const action of ['edit', 'trash']) {
        assert.equal(canManage(row, action), true);
        assert.equal(canManage(row, action, true), false);
        for (const changes of [{ origin: 'team' }, { origin: 'shared' }, { local_profile_managed: false },
            { running: true }, { lock: {} }, { shared_with: 1 }, { permissions: [] }, { deleted_at: 'yesterday' }]) {
            assert.equal(canManage({ ...row, ...changes }, action), false);
        }
    }
    assert.equal(canManage({ ...row, permissions: ['edit_profile'] }, 'trash'), false);
    assert.equal(canManage({ ...row, permissions: ['delete_profile'] }, 'edit'), false);
});

test('trash requires directory proof and partial deletion disables restore, not explicit retry', () => {
    const trash = { ...row, deleted_at: 'yesterday' };
    assert.equal(canManage(trash, 'purge'), false);
    assert.equal(canManage(trash, 'restore'), true);
    const partial = { ...trash, local_purge_allowed: true, local_purge_pending: true };
    assert.equal(canManage(partial, 'restore'), false);
    assert.equal(canManage(partial, 'purge'), true);
    assert.equal(canManage({ ...partial, running: true }, 'purge'), false);
    assert.equal(managed({ ...partial, local_profile_managed: false }), true);
    assert.match(localProfileFailure({ code: 'local_profile_partial' }, true), /重试/);
    assert.doesNotMatch(localProfileFailure(new Error('secret'), false), /secret/);
});

test('display labels use Unicode length, no control characters and no sensitive fields', () => {
    assert.equal(validDisplayName('  '), false);
    assert.equal(validDisplayName('a\nb'), false);
    assert.equal(validDisplayName('🪴'.repeat(80)), true);
    assert.equal(validDisplayName('读'.repeat(81)), false);
    const editor = source('components/LocalProfileDisplay.tsx');
    assert.match(editor, /api\.updateLocalProfileDisplay\(initial\.id, name\.trim\(\), project \|\| null\)/);
    assert.doesNotMatch(editor, /saveProfile|account_|proxy_id|fp_seed|localStorage/);
    assert.match(source('api.ts'), /"update_local_profile_display", \{ id, name, project_id \}/);
});

test('both deletion steps ask for exact ID and distinguish recoverable and permanent scope', () => {
    const soft = deletionPrompt(row, false, true);
    const hard = deletionPrompt(row, true, true);
    for (const prompt of [soft, hard]) {
        assert.equal(prompt.requiredValue, row.id);
        assert.ok(prompt.detail.includes(row.name) && prompt.detail.includes(row.id));
        assert.equal(prompt.danger, true);
    }
    assert.match(soft.detail, /可还原/);
    assert.match(hard.detail, /不可撤销.*专属目录.*不清理.*备份/);
    assert.match(source('components/Ask.tsx'), /value\.trim\(\) !== request\.requiredValue/);
    assert.match(source('App.tsx'), /if \(managed\(p\)\) return trashOne\(p\)/);
    const trash = source('components/Trash.tsx');
    assert.match(trash, /rows\.filter\(p => !managed\(p\)\)/);
    assert.match(trash, /for \(const p of legacy\)/);
    assert.match(trash, /api\.purgeLocalProfile\(p\.id, confirmation\)/);
});
