import assert from 'node:assert/strict';
import test from 'node:test';
import { lstat, readFile, realpath } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { createBrowsingSettingsStore } from '../desktop/browsing-settings-store.mjs';

// Deliberately no connection URL or fallback to a host's configured database.
const socket = process.env.BROWSING_TEST_PG_SOCKET;
test('disposable PostgreSQL: migration, Unicode labels, ownership and stale versions', {
    skip: socket ? false : 'requires an explicit, disposable PostgreSQL Unix socket',
}, async () => {
    const suffix = socket.match(/^\/[^\r\n]*\/browsing-pg-([a-f0-9]{16})$/)?.[1];
    assert.ok(suffix, 'expected an absolute, randomized test socket directory');
    assert.equal(await realpath(socket), socket);
    const dir = await lstat(socket);
    assert.ok(dir.isDirectory() && (dir.mode & 0o077) === 0, 'private test directory required');
    assert.ok((await lstat(`${socket}/.s.PGSQL.5432`)).isSocket());
    const database = `browsing_test_${suffix}`;
    const { Client } = createRequire(new URL('../desktop/browsing-settings-store.mjs', import.meta.url))('pg');
    const client = new Client({
        host: socket, port: 5432, database, user: 'browsing_test', password: 'unused-test-only',
        ssl: false, connectionTimeoutMillis: 3000, options: '-c statement_timeout=5000',
    });
    const migration = await readFile(new URL('../desktop/migrations/001-browsing-settings.sql', import.meta.url), 'utf8');
    // Keep all DDL inside the outer test transaction, including on assertion failure.
    assert.match(migration, /\nBEGIN;[\s\S]+\nCOMMIT;\s*$/);
    const ddl = migration.replace('\nBEGIN;', '').replace(/\nCOMMIT;\s*$/, '');
    assert.doesNotMatch(ddl, /\b(?:COMMIT|ROLLBACK|END)\b/i);
    await client.connect();
    try {
        await client.query('BEGIN');
        const { rows } = await client.query(`SELECT current_database() AS db, current_user AS role_name,
            inet_server_addr() IS NULL AS local_socket,
            NOT EXISTS (SELECT FROM pg_namespace WHERE nspname NOT IN ('public', 'information_schema')
                AND nspname !~ '^pg_') AND NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace) AS empty`);
        assert.deepEqual(rows, [{ db: database, role_name: 'browsing_test', local_socket: true, empty: true }]);
        await client.query(ddl);
        const store = createBrowsingSettingsStore(client);
        const settings = { name: '工作一', group: '阅读', mode: 'persistent' };
        const row = await store.create('ownerA', settings);
        assert.deepEqual(row.settings, settings);
        assert.equal(row.version, 1);
        assert.deepEqual(await store.list('ownerA'), [row]);
        assert.deepEqual(await store.list('ownerB'), []);
        const conflict = { statusCode: 409 };
        await assert.rejects(store.update('ownerB', row.id, 1, settings), conflict);
        await assert.rejects(store.remove('ownerB', row.id, 1), conflict);
        const next = { name: '阅读二', mode: 'private' };
        const updated = await store.update('ownerA', row.id, 1, next);
        assert.deepEqual(updated, { id: row.id, version: 2, settings: next });
        await assert.rejects(store.update('ownerA', row.id, 1, settings), conflict);
        await assert.rejects(store.remove('ownerA', row.id, 1), conflict);
        assert.deepEqual(await store.remove('ownerA', row.id, 2), updated);
        assert.deepEqual(await store.list('ownerA'), []);
        // Check the database constraint independently of the JS validator.
        await assert.rejects(client.query(`INSERT INTO browsing.labels (owner_id, id, settings)
            VALUES ($1, $2, $3::jsonb)`, ['ownerA', row.id, JSON.stringify({ ...settings, extra: true })]),
        { code: '23514' });
    } finally {
        try { await client.query('ROLLBACK'); } finally { await client.end(); }
    }
});
