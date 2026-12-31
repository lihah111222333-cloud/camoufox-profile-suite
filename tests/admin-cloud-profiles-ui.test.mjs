// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import { adminCloudScope, cloudOnlyProfiles, filterProfiles, groupCloudProfiles } from '../fingerprint/desktop/src/profileList.ts';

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

test('project rows count local copies once, resolve synced folders and reject ambiguous matches', () => {
    const projects = [
        { id: 'one', origin: 'local', name: 'Team A' },
        { id: 'two', origin: 'local', name: 'Team B' },
        { id: 'team', origin: 'team', name: 'Outside' }
    ];
    const cloud = [
        { id: 'here', project_id: 'one', project_name: 'changed name' },
        { id: 'moved', project_id: 'one', project_name: 'changed name' },
        { id: 'new', project_id: 'one', project_name: 'changed name' },
        { id: 'reuse', project_id: 'origin', project_name: ' team b ' },
        { id: 'other', project_id: 'team', project_name: 'Outside' },
        { id: 'flat', project_id: null, project_name: null }
    ];
    const rows = cloudOnlyProfiles([{ id: 'here' }], cloud, ['moved']);
    const grouped = groupCloudProfiles(projects, cloud, rows);
    assert.deepEqual([...grouped].map(([id, list]) => [id, list.map(row => row.id)]), [
        ['one', ['new']], ['two', ['reuse']]
    ]);
    assert.equal(groupCloudProfiles([...projects, { ...projects[1], id: 'duplicate' }], cloud, rows).has('two'), false);
    assert.equal(groupCloudProfiles(projects, [...cloud, { ...cloud[3], project_id: 'duplicate' }], rows).has('two'), false);
    assert.equal(rows.length, 4, 'unmatched profiles remain visible in the full list');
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
        tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: 'proj'
    };
    const cloud = {
        id: 'p2', name: 'Member profile', serial_number: 9, account_email: 'test@example.org',
        tags: ['blue'], project_id: 'proj', project_name: 'Cloud project', local_session_active: true, running: false,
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
            profiles: params?.projectId ? profiles.filter(p => p.project_id === params.projectId) : profiles,
            projects: [{ id: 'proj', name: 'Local project', origin: 'local', profile_count: 1 },
                { id: 'empty', name: 'Other project', origin: 'local', profile_count: 0 }],
            proxies: [], personas: [],
            cloud_sync_list_cloud: { ok: true, profiles: [{ ...cloud, id: 'p1' }, cloud], localProfileIds: profiles.map(p => p.id) }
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
    await page.locator('.head').getByText('Local project', { exact: true }).waitFor();
    await remote.waitFor();
    assert.equal(await rows.count(), 2);
    assert.match(await page.locator('.projectRow').filter({ hasText: 'Local project' }).innerText(), /1\s*\+1/);
    await page.getByText('Other project', { exact: true }).click();
    await remote.waitFor({ state: 'hidden' });
    await rows.first().waitFor({ state: 'hidden' });
    assert.equal(await rows.count(), 0);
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

test('embedded console separates ordinary and assigned rows, reports failures and discards cross-login results', {
    skip: !executablePath && 'Requires a TP5 browser and Studio build'
}, async (t) => {
    const { firefox } = await import('playwright-core');
    const browser = await firefox.launch({ executablePath, headless: true });
    t.after(() => browser.close());
    const page = await browser.newPage({ viewport: { width: 1500, height: 950 } });
    page.setDefaultTimeout(7000);
    const errors = [];
    page.on('pageerror', err => errors.push(err.message));
    const origin = 'http://127.0.0.1:5274';
    const viewer = { username: 'console-user', id: 'user-1', role: 'member' };
    const shell = {
        mode: 'local', edition: 'admin', admin_gate_required: true, admin_gate_unlocked: true,
        admin_gate_user: { username: 'studio-owner', role: 'owner' }, agent_ready: true, core_ready: true
    };
    let mode = 'both';
    await page.route('**/*', async route => {
        const req = route.request();
        const url = new URL(req.url());
        if (url.origin !== origin) return route.abort();
        const path = url.pathname;
        if (path === '/' || path.startsWith('/assets/')) {
            return route.fulfill({ path: fileURLToPath(new URL(path.slice(1) || 'index.html', dist)) });
        }
        if (path === '/cloud-proxy/') {
            return route.fulfill({ path: fileURLToPath(new URL('../ops/cloud-server/public/index.html', import.meta.url)) });
        }
        if (path === '/rpc') {
            const result = {
                shell_state: shell, get_ui_prefs: { language: 'zh', update_auto: 'off' },
                profiles: [], projects: [], proxies: [], personas: [], cloud_sync_list_cloud: { profiles: [] },
                cloud_get_config: { serverUrl: origin }, cloud_probe: { ok: true }, cloud_local_status: {}
            }[req.postDataJSON().method] ?? null;
            return route.fulfill({ json: { ok: true, result } });
        }
        if (path === '/api/auth/me') return route.fulfill({ json: { ok: true, user: viewer } });
        if (path === '/api/profiles') {
            if (mode === 'ordinary-error') return route.fulfill({ status: 502, json: { ok: false } });
            return route.fulfill({ json: { ok: true, viewerId: viewer.id, profiles: [
                { id: 'p1', name: 'Ordinary profile', permissions: ['view'], tags: [] }
            ] } });
        }
        if (path === '/api/workspaces/accounts') {
            if (mode === 'unavailable') return route.fulfill({ status: 503, json: { ok: false } });
            if (mode === 'malformed') return route.fulfill({ json: { ok: true } });
            return route.fulfill({ json: {
                ok: true, viewerId: mode === 'switched' ? 'user-2' : viewer.id,
                items: mode === 'empty' ? [] : [{ accountId: 'account-1', email: 'shown@example.org', perms: ['view'] }]
            } });
        }
        if (path.startsWith('/api/')) return route.fulfill({ json: { ok: true } });
        return route.abort();
    });
    await page.goto(origin);
    await page.locator('.sidebar nav').getByText(/云端控制台/).click();
    const consoleFrame = page.frameLocator('iframe[title="Camoufox Cloud Console"]');
    const profiles = consoleFrame.locator('#lineAProfilesCard');
    const accounts = consoleFrame.locator('#vaultWorkspacesCard');
    const status = consoleFrame.locator('#environmentStatus');
    await profiles.getByText('Ordinary profile', { exact: false }).first().waitFor();
    await accounts.getByText('shown@example.org').waitFor();
    await page.getByText(/Studio 使用 studio-owner，云端控制台使用 console-user/).waitFor();
    await consoleFrame.locator('[data-list="profiles"]:is(button)').click();
    assert.ok(await profiles.isVisible());
    assert.ok(await accounts.isHidden());
    await consoleFrame.locator('button[data-list="accounts"]').click();
    assert.ok(await accounts.isVisible());
    assert.ok(await profiles.isHidden());
    await consoleFrame.locator('button[data-list="all"]').click();
    const refresh = async next => {
        mode = next;
        await consoleFrame.locator('#btnRefreshProfiles').click();
    };
    await refresh('unavailable');
    await status.filter({ hasText: 'HTTP 503' }).waitFor();
    assert.ok(await profiles.isVisible());
    assert.ok(await accounts.isHidden());
    assert.doesNotMatch(await status.innerText(), /没有已分配/);
    await refresh('empty');
    await status.filter({ hasText: '没有已分配账号' }).waitFor();
    await refresh('malformed');
    await status.filter({ hasText: '已分配账号加载失败' }).waitFor();
    await refresh('ordinary-error');
    await status.filter({ hasText: '普通环境加载失败' }).waitFor();
    assert.ok(await accounts.isVisible());
    assert.ok(await profiles.isHidden());
    await refresh('both');
    await status.waitFor({ state: 'hidden' });
    await profiles.waitFor();
    await refresh('switched');
    await consoleFrame.locator('#loginError').filter({ hasText: '云端用户已变更' }).waitFor();
    assert.equal(await accounts.locator('tbody tr').count(), 0);
    assert.equal(await profiles.locator('tbody tr').count(), 0);
    assert.deepEqual(errors, []);
});
