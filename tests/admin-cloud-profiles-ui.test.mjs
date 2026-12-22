// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { adminCloudScope, cloudOnlyProfiles, filterProfiles } from '../fingerprint/desktop/src/profileList.ts';

const executablePath = process.env.CAMOUFOX_UI_TEST_EXECUTABLE;
const dist = new URL('../fingerprint/desktop/dist/', import.meta.url);

test('only unlocked admin and owner workspaces have an account- and server-specific cloud list', () => {
    const user = { username: 'principal', role: 'admin' };
    const shell = { edition: 'admin', admin_gate_unlocked: true, admin_gate_user: user };
    const scope = adminCloudScope(shell);
    assert.ok(scope);
    assert.ok(adminCloudScope({ ...shell, admin_gate_user: { ...user, role: 'owner' } }));
    for (const patch of [{ edition: 'client' }, { admin_gate_unlocked: false }, { admin_gate_user: null },
        { admin_gate_user: { ...user, role: 'member' } }]) {
        assert.equal(adminCloudScope({ ...shell, ...patch }), null);
    }
    assert.notEqual(adminCloudScope({ ...shell, admin_gate_server_url: 'https://other.example' }), scope);
    assert.notEqual(adminCloudScope({ ...shell, admin_gate_user: { ...user, username: 'second' } }), scope);
});

test('deduplication uses only IDs, and cloud metadata follows the same filters as local profiles', () => {
    const local = { id: 'local', name: 'Example', serial_number: 9, tags: [], origin: 'local' };
    const cloud = { ...local, id: 'new', project_name: 'Team', tags: ['blue'], status: 'Ready',
        proxy_label: 'example.org', local_session_active: true };
    const rows = cloudOnlyProfiles([local], [local, cloud, cloud]);
    assert.deepEqual(rows.map(p => p.id), ['new']);
    assert.equal(rows[0].origin, 'cloud');
    for (const q of ['#9', 'example', 'TEAM', 'blue', 'example.org']) {
        assert.deepEqual(filterProfiles(rows, q, 'blue', 'ready', true), rows);
    }
    assert.deepEqual(filterProfiles(rows, '', '\u0000none', '', false), []);
    assert.deepEqual(filterProfiles(rows, '', '', 'other', false), []);
    assert.deepEqual(filterProfiles([local], '', '', '', true), []);
    assert.equal(cloudOnlyProfiles([], [{ id: 'legacy', name: 'Older gateway', tags: [] }]).length, 1);
});

// Run after ui:build on TP5. Only the RPC responses are simulated.
test('Studio admin home lists user-created profiles without enabling local actions on them', {
    skip: !executablePath && 'Set CAMOUFOX_UI_TEST_EXECUTABLE to the installed TP5 browser after ui:build'
}, async (t) => {
    const { firefox } = await import('playwright-core');
    const browser = await firefox.launch({ executablePath, headless: true });
    t.after(() => browser.close());
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    const calls = [];
    page.on('pageerror', err => errors.push(err.message));
    const local = {
        id: 'p1', origin: 'local', name: 'Local copy', serial_number: 9, running: false,
        tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture'
    };
    const cloud = {
        id: 'p2', name: 'Member profile', serial_number: 9, account_email: 'test@example.org',
        tags: ['blue'], project_name: 'Cloud project', local_session_active: true, running: false,
        notes: 'Created by member', proxy_label: 'socks5://192.0.2.5:1080'
    };
    const shell = {
        mode: 'local', edition: 'admin', admin_gate_required: true, admin_gate_unlocked: true,
        admin_gate_user: { username: 'principal', role: 'owner' }, agent_ready: true, core_ready: true
    };
    let unavailable = false;
    const profiles = [local];
    await page.route('**/*', async route => {
        const req = route.request();
        const url = new URL(req.url());
        if (url.origin !== 'http://127.0.0.1:5274') return route.abort();
        if (url.pathname === '/' || url.pathname.startsWith('/assets/')) {
            return route.fulfill({ path: fileURLToPath(new URL(url.pathname.slice(1) || 'index.html', dist)) });
        }
        if (url.pathname !== '/rpc') return route.abort();
        const { method, params } = req.postDataJSON();
        calls.push(method);
        if (method === 'cloud_sync_list_cloud' && !params.adminWorkspace) errors.push('Wrong workspace');
        if (method === 'cloud_sync_pull') {
            if (!params.adminWorkspace || params.mode !== 'upsert' || params.profileIds?.[0] !== 'p2') {
                errors.push(`Unexpected pull params: ${JSON.stringify(params)}`);
            }
            profiles.push({ ...local, id: 'p2', name: 'Synced copy' });
            return route.fulfill({
                json: {
                    ok: true,
                    result: {
                        ok: true,
                        results: [{
                            profileId: 'p2',
                            profileName: 'Synced copy',
                            ok: true,
                            action: 'created',
                            wireBytes: 2048,
                            rawBytes: 8192,
                            savedPct: 75
                        }]
                    }
                }
            });
        }
        if (method === 'cloud_sync_list_cloud' && unavailable) {
            return route.fulfill({ status: 403, json: { ok: false, message: 'Forbidden' } });
        }
        const result = {
            shell_state: shell, get_ui_prefs: { language: 'zh', update_auto: 'off' },
            profiles, projects: [{ id: 'proj', name: 'Local project', origin: 'local', profile_count: 1 }],
            proxies: [], personas: [],
            cloud_sync_list_cloud: { ok: true, profiles: [{ ...cloud, id: 'p1' }, cloud] }
        }[method] ?? null;
        return route.fulfill({ json: { ok: true, result } });
    });
    await page.goto('http://127.0.0.1:5274/');
    const rows = page.locator('.grid tbody tr[data-row]');
    const remote = rows.filter({ hasText: 'Member profile' });
    await rows.filter({ hasText: 'Local copy' }).waitFor();
    await remote.waitFor();
    assert.equal(await rows.count(), 2);
    assert.match(await remote.innerText(), /仅云端/);
    assert.match(await remote.innerText(), /设备占用中/);
    assert.match(await page.locator('.head').innerText(), /2 个环境/);
    assert.equal(await remote.locator('input').count(), 0);
    assert.deepEqual(await remote.locator('button').allTextContents(), ['⬇ 同步到本地', '云端控制台']);
    const selectAll = page.locator('.grid thead input');
    await selectAll.check();
    assert.equal(await rows.locator('input:checked').count(), 1);
    await selectAll.uncheck();
    await page.locator('.toolbar .search').fill('TEST@example.org');
    await rows.filter({ hasText: 'Local copy' }).waitFor({ state: 'hidden' });
    assert.equal(await remote.count(), 1);
    assert.equal(await selectAll.isDisabled(), true);
    await page.locator('.toolbar .search').fill('');
    await page.getByText('Local project', { exact: true }).click();
    await remote.waitFor({ state: 'hidden' });
    assert.equal(await rows.count(), 1);
    await page.locator('.sidebar nav').getByText('环境', { exact: true }).click();
    await remote.waitFor();
    cloud.notes = 'Changed remotely';
    // Wait for the real 15-second poll rather than forcing a refresh through the toolbar.
    await remote.getByText(/Changed remotely/).waitFor({ timeout: 22_000 });
    unavailable = true;
    await page.locator('.toolbar [aria-label="刷新"]').click();
    await page.getByText(/云端环境加载失败/).waitFor();
    assert.equal(await remote.count(), 0);
    assert.equal(await rows.count(), 1);
    unavailable = false;
    await page.getByRole('button', { name: '重试', exact: true }).click();
    await remote.waitFor();
    assert.ok(!calls.some(m => ['cloud_sync_pull', 'cloud_sync_push', 'cloud_local_pull', 'launch', 'save_profile'].includes(m)));
    await remote.getByRole('button', { name: '⬇ 同步到本地', exact: true }).click();
    await rows.filter({ hasText: 'Synced copy' }).waitFor();
    assert.equal(await remote.count(), 0);
    assert.equal(await rows.count(), 2);
    assert.ok(calls.includes('cloud_sync_pull'));
    assert.ok(!calls.some(m => ['cloud_sync_push', 'cloud_local_pull', 'launch', 'save_profile'].includes(m)));
    assert.deepEqual(errors, []);
});
