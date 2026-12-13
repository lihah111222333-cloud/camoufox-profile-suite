import assert from 'node:assert/strict';
import test from 'node:test';
import { createBrowsingSettingsStore } from '../desktop/browsing-settings-store.mjs';

const id = '12345678-1234-4321-8123-123456789abc';
const settings = { name: '阅读 1', mode: 'private', group: '个人' };

test('labels reject foreign fields, invalid keys, versions and values before querying', async () => {
    const store = createBrowsingSettingsStore({ query() { assert.fail('unexpected SQL'); } });
    for (const input of [null, [], {}, { ...settings, mode: null }, { ...settings, mode: 'unknown' },
        { ...settings, name: '   ' }, { ...settings, group: 'A'.repeat(49) }, { ...settings, group: {} },
        { ...settings, name: 'https://example.org/' }, { ...settings, name: 'a@example.org' },
        ...['ownerId', 'cookies', 'profile', 'token', 'password', 'account', 'url', 'session', 'version']
            .map(key => ({ ...settings, [key]: 'x' }))]) {
        await assert.rejects(store.create('a', input), { statusCode: 400 });
        await assert.rejects(store.update('a', id, 1, input), { statusCode: 400 });
    }
    for (const owner of [undefined, '', 'a b', 'a/b', 'x'.repeat(129)]) {
        await assert.rejects(store.list(owner), { statusCode: 400 });
    }
    for (const version of [undefined, '1', -1, 0, 1.5, 2147483648]) {
        await assert.rejects(store.remove('a', id, version), { statusCode: 400 });
    }
    await assert.rejects(store.remove('a', 'not-a-uuid', 1), { statusCode: 400 });
});

test('create binds only normalized metadata and list projects only public fields', async () => {
    let saved;
    const store = createBrowsingSettingsStore({ async query(sql, params) {
        assert.ok(!sql.includes('ownerA') && !sql.includes(settings.name));
        if (!saved) {
            assert.match(sql, /INSERT INTO browsing\.labels \(owner_id, id, settings\)\s+VALUES \(\$1, \$2, \$3::jsonb\)/);
            assert.equal(params[0], 'ownerA');
            assert.match(params[1], /^[0-9a-f-]{36}$/);
            assert.deepEqual(JSON.parse(params[2]), settings);
            saved = { id: params[1], version: 1, settings, owner_id: 'ownerA' };
        } else {
            assert.match(sql, /SELECT id, version, settings FROM browsing\.labels\s+WHERE owner_id = \$1/);
            assert.deepEqual(params, ['ownerA']);
        }
        return { rows: [saved] };
    } });
    const row = await store.create('ownerA', { ...settings, name: `  ${settings.name} ` });
    assert.deepEqual(row, { id: saved.id, version: 1, settings });
    assert.deepEqual(await store.list('ownerA'), [row]);
});

test('update and remove bind owner and version in one statement; no match always conflicts', async () => {
    const next = { name: 'Work', mode: 'persistent' };
    let current = { id, version: 1, settings };
    const store = createBrowsingSettingsStore({ async query(sql, params) {
        assert.match(sql, /WHERE owner_id = \$1 AND id = \$2 AND version = \$3\s+RETURNING id, version, settings/);
        const [owner, key, version, payload] = params;
        if (!current || owner !== 'ownerA' || key !== id || version !== current.version) return { rows: [] };
        if (sql.startsWith('UPDATE')) {
            assert.match(sql, /SET settings = \$4::jsonb, version = version \+ 1/);
            current = { id, version: version + 1, settings: JSON.parse(payload) };
            return { rows: [current] };
        }
        assert.match(sql, /^DELETE FROM browsing\.labels/);
        const deleted = current;
        current = null;
        return { rows: [deleted] };
    } });
    const conflict = { statusCode: 409 };
    await assert.rejects(store.update('ownerB', id, 1, next), conflict);
    await assert.rejects(store.remove('ownerB', id, 1), conflict);
    const updated = await store.update('ownerA', id, 1, next);
    assert.deepEqual(updated, { id, version: 2, settings: next });
    await assert.rejects(store.update('ownerA', id, 1, settings), conflict);
    await assert.rejects(store.remove('ownerA', id, 1), conflict);
    assert.deepEqual(await store.remove('ownerA', id, 2), updated);
    await assert.rejects(store.remove('ownerA', id, 2), conflict);
});
