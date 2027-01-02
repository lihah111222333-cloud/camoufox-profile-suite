// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import test from 'node:test';
import vm from 'node:vm';
import {
    DEFAULT_PROFILE_SORT,
    PROFILE_SORT_KEYS,
    nextSortState,
    profileSerialNumber,
    sortProfilesBySerial
} from '../fingerprint/desktop/src/profileList.ts';

const executablePath = process.env.CAMOUFOX_UI_TEST_EXECUTABLE;
const dist = new URL('../fingerprint/desktop/dist/', import.meta.url);

test('profiles default to serial descending and support ascending with unnumbered rows always last', () => {
    assert.deepEqual(DEFAULT_PROFILE_SORT, { key: 'serial', dir: 'desc' });
    assert.ok(PROFILE_SORT_KEYS.includes('serial'));

    const sample = [
        { id: 'p33', serial_number: 33, name: '木木12/29/1' },
        { id: 'p53', serial_number: 53, name: '12/31' },
        { id: 'p-none-b', name: '无编号B' },
        { id: 'p51', serial_number: 51, name: '12/31claude' },
        { id: 'p32', serial_number: 32, name: 'Muty12/29' },
        { id: 'p52', serial_number: 52, name: '12/31 Claude' },
        { id: 'p-none-a', serial_number: null, name: '无编号A' },
        { id: 'p39', serial_number: 39, name: '木木12/29/3' }
    ];

    assert.equal(profileSerialNumber(sample[0]), 33);
    assert.equal(profileSerialNumber({ serial_number: undefined }), null);
    assert.equal(profileSerialNumber({ serial_number: Number.NaN }), null);

    assert.deepEqual(
        sortProfilesBySerial(sample).map((p) => p.id),
        ['p53', 'p52', 'p51', 'p39', 'p33', 'p32', 'p-none-a', 'p-none-b']
    );
    assert.deepEqual(
        sortProfilesBySerial(sample, 'asc').map((p) => p.id),
        ['p32', 'p33', 'p39', 'p51', 'p52', 'p53', 'p-none-a', 'p-none-b']
    );
});

test('nextSortState toggles default serial sort cleanly and falls back to default from other columns', () => {
    const def = DEFAULT_PROFILE_SORT;
    // Clicking serial from default desc -> asc -> desc (never drops to unsorted null)
    const s1 = nextSortState(def, 'serial', 'desc', def);
    assert.deepEqual(s1, { key: 'serial', dir: 'asc' });
    const s2 = nextSortState(s1, 'serial', 'desc', def);
    assert.deepEqual(s2, { key: 'serial', dir: 'desc' });

    // Clicking another column cycles asc -> desc -> back to default serial desc
    const n1 = nextSortState(def, 'name', 'asc', def);
    assert.deepEqual(n1, { key: 'name', dir: 'asc' });
    const n2 = nextSortState(n1, 'name', 'asc', def);
    assert.deepEqual(n2, { key: 'name', dir: 'desc' });
    const n3 = nextSortState(n2, 'name', 'asc', def);
    assert.deepEqual(n3, { key: 'serial', dir: 'desc' });

    // Tables without a default sort (e.g. Proxies) keep legacy 3-state cycle
    const legacy = { key: null, dir: 'asc' };
    const p1 = nextSortState(legacy, 'name', 'asc', legacy);
    const p2 = nextSortState(p1, 'name', 'asc', legacy);
    const p3 = nextSortState(p2, 'name', 'asc', legacy);
    assert.deepEqual([p1, p2, p3], [
        { key: 'name', dir: 'asc' },
        { key: 'name', dir: 'desc' },
        { key: null, dir: 'asc' }
    ]);
});

test('Cloud Console renderProfiles sorts by serial_number desc by default and supports serial_asc', () => {
    const indexHtml = fs.readFileSync(
        new URL('../ops/cloud-server/public/index.html', import.meta.url),
        'utf8'
    );
    const startIdx = indexHtml.indexOf('function setHtmlIfChanged(el, nextHtml)');
    const endIdx = indexHtml.indexOf('function renderProjects()');
    assert.ok(startIdx > 0 && endIdx > startIdx);
    const extractedJs = indexHtml.slice(startIdx, endIdx);

    const makeEl = (id, initialValue = '') => {
        let html = '';
        const classes = new Set();
        return {
            id,
            value: initialValue,
            textContent: '',
            classList: {
                add: (c) => classes.add(c),
                remove: (c) => classes.delete(c),
                toggle: (c, force) => (force ? classes.add(c) : classes.delete(c))
            },
            get innerHTML() { return html; },
            set innerHTML(v) { html = String(v ?? ''); }
        };
    };

    const elements = {
        vaultWorkspacesCard: makeEl('vaultWorkspacesCard'),
        vaultWorkspacesBody: makeEl('vaultWorkspacesBody'),
        vaultWorkspacesCount: makeEl('vaultWorkspacesCount'),
        lineAProfilesCard: makeEl('lineAProfilesCard'),
        filterProject: makeEl('filterProject'),
        sortProfiles: makeEl('sortProfiles', 'serial_desc'),
        localSyncBar: makeEl('localSyncBar'),
        profilesSubtitle: makeEl('profilesSubtitle'),
        profilesBody: makeEl('profilesBody')
    };

    const state = {
        isAdmin: true,
        me: { id: 'admin-1', username: 'admin', role: 'owner' },
        profileSort: 'serial_desc',
        vaultWorkspaces: [],
        profiles: [
            { id: 'p33', serial_number: 33, name: 'Row33', persona_id: 'm', permissions: ['view'] },
            { id: 'p53', serial_number: 53, name: 'Row53', persona_id: 'm', permissions: ['view'] },
            { id: 'p-none', name: 'RowNone', persona_id: 'm', permissions: ['view'] },
            { id: 'p32', serial_number: 32, name: 'Row32', persona_id: 'm', permissions: ['view'] },
            { id: 'p51', serial_number: 51, name: 'Row51', persona_id: 'm', permissions: ['view'] }
        ],
        localSync: {}
    };

    const sandbox = {
        document: { getElementById: (id) => elements[id] || null },
        state,
        vaultLaunchingIds: new Set(),
        vaultStoppingIds: new Set(),
        vaultRotatingIds: new Set(),
        launchingIds: new Set(),
        localBusyIds: new Set(),
        leaseReleaseInFlight: new Set(),
        esc: (s) => String(s ?? ''),
        hasActiveProxyOverride: () => false,
        formatShortIsoTime: (iso) => String(iso || ''),
        formatSyncBytes: (b) => `${Number(b || 0)} B`,
        renderVaultCredentialControls: () => '',
        renderVaultExitCell: () => '',
        renderProfileProxyCell: () => '',
        canCreateProfile: () => true
    };

    vm.createContext(sandbox);
    vm.runInContext(`${extractedJs}\nthis.renderProfiles = renderProfiles;`, sandbox);

    const extractOrder = (html) => [...html.matchAll(/<strong>#(\d*)\s+([^<]+)<\/strong>/g)].map((m) => m[2].trim());

    sandbox.renderProfiles();
    assert.deepEqual(extractOrder(elements.profilesBody.innerHTML), ['Row53', 'Row51', 'Row33', 'Row32', 'RowNone']);

    elements.sortProfiles.value = 'serial_asc';
    sandbox.renderProfiles();
    assert.deepEqual(extractOrder(elements.profilesBody.innerHTML), ['Row32', 'Row33', 'Row51', 'Row53', 'RowNone']);
});

test('Studio UI defaults to serial descending and toggles ascending via toolbar and table header', {
    skip: !executablePath && 'Set CAMOUFOX_UI_TEST_EXECUTABLE to the installed TP5 browser after ui:build'
}, async (t) => {
    const { firefox } = await import('playwright-core');
    const browser = await firefox.launch({ executablePath, headless: true });
    t.after(() => browser.close());
    const page = await browser.newPage({ viewport: { width: 1400, height: 900 } });
    page.setDefaultTimeout(6000);
    const errors = [];
    const savedPrefs = [];
    page.on('pageerror', (err) => errors.push(err.message));

    const profiles = [
        { id: 'p33', origin: 'local', serial_number: 33, name: '木木12/29/1', running: false, tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: null },
        { id: 'p53', origin: 'local', serial_number: 53, name: '12/31', running: false, tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: null },
        { id: 'p-none', origin: 'local', name: '无编号环境', running: false, tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: null },
        { id: 'p51', origin: 'local', serial_number: 51, name: '12/31claude', running: false, tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: null },
        { id: 'p32', origin: 'local', serial_number: 32, name: 'Muty12/29', running: false, tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: null },
        { id: 'p52', origin: 'local', serial_number: 52, name: '12/31 Claude', running: false, tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: null },
        { id: 'p39', origin: 'local', serial_number: 39, name: '木木12/29/3', running: false, tags: [], permissions: ['edit_profile'], lock: null, proxy: null, persona_id: 'fixture', project_id: null }
    ];
    const shell = {
        mode: 'local', edition: 'admin', admin_gate_required: false, admin_gate_unlocked: true,
        agent_ready: true, core_ready: true
    };

    await page.route('**/*', async (route) => {
        const req = route.request();
        const url = new URL(req.url());
        if (url.origin !== 'http://127.0.0.1:5274') return route.abort();
        if (url.pathname === '/' || url.pathname.startsWith('/assets/')) {
            return route.fulfill({ path: fileURLToPath(new URL(url.pathname.slice(1) || 'index.html', dist)) });
        }
        if (url.pathname !== '/rpc') return route.abort();
        const { method, params } = req.postDataJSON();
        if (method === 'set_ui_prefs') savedPrefs.push(params?.patch);
        const result = {
            shell_state: shell,
            get_ui_prefs: { language: 'zh', update_auto: 'off' },
            set_ui_prefs: { language: 'zh', update_auto: 'off' },
            profiles,
            projects: [],
            proxies: [],
            personas: []
        }[method] ?? null;
        return route.fulfill({ json: { ok: true, result } });
    });

    await page.goto('http://127.0.0.1:5274/');
    const rows = page.locator('.grid tbody tr[data-row]');
    await rows.first().waitFor();
    assert.equal(await rows.count(), 7);

    const readSerialOrder = async () => rows.evaluateAll((els) =>
        els.map((tr) => tr.querySelector('.serialBadge')?.textContent?.trim() ?? 'NONE')
    );

    // Default: serial descending (#53 -> #32, NONE last)
    assert.deepEqual(await readSerialOrder(), ['#53', '#52', '#51', '#39', '#33', '#32', 'NONE']);

    // Toolbar dropdown shows 编号：从大到小 and switches to 编号：从小到大
    const sortCombo = page.getByRole('combobox', { name: '排序方式' });
    assert.match(await sortCombo.innerText(), /编号：从大到小/);
    await sortCombo.dispatchEvent('mousedown', { button: 0 });
    await page.getByRole('option', { name: '编号：从小到大' }).click();
    assert.deepEqual(await readSerialOrder(), ['#32', '#33', '#39', '#51', '#52', '#53', 'NONE']);
    assert.match(await sortCombo.innerText(), /编号：从小到大/);

    // Clicking the table header "编号" toggles straight back to descending
    await page.locator('.grid thead .sortHead', { hasText: '编号' }).click();
    assert.deepEqual(await readSerialOrder(), ['#53', '#52', '#51', '#39', '#33', '#32', 'NONE']);
    assert.match(await sortCombo.innerText(), /编号：从大到小/);

    // Clicking "名称" 3 times returns to default serial descending (never unsorted)
    const nameHead = page.locator('.grid thead .sortHead', { hasText: '名称' });
    await nameHead.click();
    assert.match(await sortCombo.innerText(), /名称：A → Z/);
    await nameHead.click();
    assert.match(await sortCombo.innerText(), /名称：Z → A/);
    await nameHead.click();
    assert.deepEqual(await readSerialOrder(), ['#53', '#52', '#51', '#39', '#33', '#32', 'NONE']);
    assert.match(await sortCombo.innerText(), /编号：从大到小/);

    assert.ok(savedPrefs.length >= 2, 'Sort choices should persist via set_ui_prefs');
    assert.deepEqual(errors, []);
});
