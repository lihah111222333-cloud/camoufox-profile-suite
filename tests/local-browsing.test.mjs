import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createBrowsingLabels } from '../fingerprint/desktop/browsing-labels.mjs';

const config = () => ({
    CAMOUFOX_BROWSING_SETTINGS_PG_URL: 'postgresql://example.invalid/isolated',
    CAMOUFOX_BROWSING_SETTINGS_OWNER: 'local-owner',
});
const source = name => readFileSync(new URL(`../fingerprint/desktop/${name}`, import.meta.url), 'utf8');

test('labels are opt-in and only accepted from local desktop RPC', async () => {
    let connections = 0;
    const connectStore = async () => { connections++; throw new Error('unexpected connection'); };
    for (const [localDesktop, env] of [[false, config()], [true, {}], [true, { ...config(), CAMOUFOX_BROWSING_SETTINGS_OWNER: '' }]]) {
        const labels = createBrowsingLabels({ localDesktop, env, connectStore });
        assert.equal(labels.enabled, false);
        await assert.rejects(labels.run({ action: 'list' }, true), { status: 403 });
    }
    const env = config();
    const labels = createBrowsingLabels({ localDesktop: true, env, connectStore });
    assert.deepEqual(env, {});
    await assert.rejects(labels.run({ action: 'list' }, false), { status: 403 });
    for (const params of [{ action: 'list', owner: 'foreign' }, { action: 'remove' }, { action: 'open' }, { action: '__proto__' }]) {
        await assert.rejects(labels.run(params, true), { status: 400 });
    }
    assert.equal(connections, 0);
});

test('settings CRUD uses only host ownership, reuse one pool and preserve versions', async () => {
    const calls = [];
    let connections = 0;
    const labels = createBrowsingLabels({ localDesktop: true, env: config(), connectStore: async () => {
        connections++;
        return Object.fromEntries(['list', 'create', 'update', 'remove'].map(action => [action, (...args) => calls.push([action, ...args])]));
    } });
    const settings = { name: '阅读', mode: 'private' };
    await labels.run({ action: 'list' }, true);
    await labels.run({ action: 'create', settings }, true);
    await labels.run({ action: 'update', id: 'a', version: 2, settings }, true);
    await labels.run({ action: 'remove', id: 'a', version: 3 }, true);
    assert.equal(connections, 1);
    assert.deepEqual(calls, [['list', 'local-owner'], ['create', 'local-owner', settings],
        ['update', 'local-owner', 'a', 2, settings], ['remove', 'local-owner', 'a', 3]]);
});

test('database errors never return driver details and stale records are not overwritten', async () => {
    for (const [statusCode, status] of [[400, 400], [409, 409], [500, 503]]) {
        const labels = createBrowsingLabels({ localDesktop: true, env: config(), connectStore: async () => ({
            list() { throw Object.assign(new Error('driver diagnostics'), { statusCode }); },
        }) });
        await assert.rejects(labels.run({ action: 'list' }, true), { status, message: 'Browsing labels unavailable' });
    }
});

test('browser entry is native-only and resolves only locally registered workspace IDs', () => {
    const native = source('src-tauri/src/firefox_menu.rs');
    assert.match(native, /app\.on_menu_event/);
    assert.match(native, /if !dialog\([\s\S]+store\.create\(\)/);
    assert.match(native, /"-private-window"/);
    assert.match(native, /app\.path\(\)\.app_local_data_dir\(\)/);
    assert.match(native, /entries\.lock\(\)\.unwrap\(\)\.get\(key\)\.cloned\(\)/);
    assert.match(native, /let Ok\(path\) = store\.resolve\(&id\) else \{[^}]*return;\s*\};\s*launch\(Some\(&path\)\)/);
    assert.match(native, /\["-no-remote", "-profile"\]\)\.arg\(directory\)/);
    assert.doesNotMatch(native, /tauri::command|--?remote-debugging|--?marionette|--?new-tab|\.settings|remove_dir/);
    const ui = source('src/components/LocalBrowsing.tsx');
    assert.match(ui, /about:profiles/);
    assert.match(ui, /setPersistent\(false\)/);
    assert.doesNotMatch(ui, /localStorage|window\.open|fetch\(|\.launch\(/);
    const server = source('server.mjs');
    assert.match(server, /localBrowsingDesktop = !STRICT_NO_DIRECT_EGRESS && HOST === '127\.0\.0\.1'/);
    assert.match(server, /rpcMethod !== 'browsing_labels'/);
    assert.doesNotMatch(server.match(/const ADMIN_GATE_LOCKED_ALLOWED_RPC_METHODS = new Set\(\[[\s\S]*?\]\)/)[0], /browsing_labels/);
});
