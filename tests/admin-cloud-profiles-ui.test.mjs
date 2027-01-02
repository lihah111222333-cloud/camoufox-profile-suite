// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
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

test('Cloud Browser Environments search filters both ordinary profiles and Account Vault workspaces with cross-list hints', () => {
    const indexHtml = fs.readFileSync(
        new URL('../ops/cloud-server/public/index.html', import.meta.url),
        'utf8'
    );
    const startIdx = indexHtml.indexOf('function setHtmlIfChanged(el, nextHtml)');
    const endIdx = indexHtml.indexOf('function renderProjects()');
    assert.ok(startIdx > 0 && endIdx > startIdx);
    const extractedJs = indexHtml.slice(startIdx, endIdx);

    const makeEl = (id) => {
        const classes = new Set();
        return {
            id,
            value: '',
            textContent: '',
            innerHTML: '',
            dataset: id === 'tab-profiles' ? { list: 'all' } : {},
            classList: {
                add: (c) => classes.add(c),
                remove: (c) => classes.delete(c),
                toggle: (c, force) => {
                    if (force === undefined) {
                        if (classes.has(c)) classes.delete(c);
                        else classes.add(c);
                    } else if (force) classes.add(c);
                    else classes.delete(c);
                },
                contains: (c) => classes.has(c)
            }
        };
    };

    const els = {
        'tab-profiles': makeEl('tab-profiles'),
        filterEnvSearch: makeEl('filterEnvSearch'),
        btnClearEnvSearch: makeEl('btnClearEnvSearch'),
        filterProject: makeEl('filterProject'),
        ordinaryCount: makeEl('ordinaryCount'),
        assignedCount: makeEl('assignedCount'),
        vaultWorkspacesCard: makeEl('vaultWorkspacesCard'),
        vaultWorkspacesBody: makeEl('vaultWorkspacesBody'),
        vaultWorkspacesCount: makeEl('vaultWorkspacesCount'),
        lineAProfilesCard: makeEl('lineAProfilesCard'),
        profilesBody: makeEl('profilesBody'),
        localSyncBar: makeEl('localSyncBar'),
        profilesSubtitle: makeEl('profilesSubtitle')
    };
    els.btnClearEnvSearch.classList.add('hidden');

    const state = {
        isAdmin: true,
        me: { id: 'u1', username: 'kz5fecnkp6yn', role: 'owner' },
        listErrors: {},
        vaultWorkspaces: [
            {
                accountId: 'acc-uuid-1',
                email: 'ferrallsheeks989@gmail.com',
                acctId: 'acct-d71d651c3dd3',
                deviceId: 'acct-d71d651c3dd3',
                stage: 'created',
                eligibility: 'verification',
                exitIp: '103.156.2.184',
                grantNote: '越南住宅',
                perms: ['view', 'launch_cloud', 'reveal_credentials'],
                status: 'idle'
            }
        ],
        profiles: [
            {
                id: 'prof-32',
                serial_number: 32,
                name: '木木/12/29/2',
                project_id: 'proj-ph',
                project_name: '木木菲律宾',
                account_email: 'jaminaramos53@gmail.com',
                notes: 'Jam',
                persona_id: 'macos-m2',
                proxy_id: 'px-ph',
                proxy: { name: 'ph-32', host: '103.218.98.40', port: 9856, country: 'PH', last_ip: '103.218.98.40' },
                permissions: ['view', 'launch']
            },
            {
                id: 'prof-52',
                serial_number: 52,
                name: '12/31 MultiStack',
                project_id: 'proj-ph',
                project_name: '木木菲律宾',
                account_email: 'johnrexlorejo24@gmail.com',
                account_entries: [
                    { id: 'e-g', platform: 'Google', email: 'johnrexlorejo24@gmail.com', has_password: true },
                    { id: 'e-c', platform: 'Claude', email: 'claude.ops52@anthropic-team.org', has_rt: true },
                    { id: 'e-o', platform: 'GPT', email: 'gpt.ops52@openai-team.org', has_rt: true }
                ],
                notes: 'xjcp q4ui',
                persona_id: 'win11',
                proxy_id: 'px-52',
                permissions: ['view', 'launch']
            }
        ],
        localSync: { localRunnerReady: true, vaultLocal: {} }
    };

    const sandbox = {
        document: { getElementById: (id) => els[id] || null },
        state,
        proxyChecks: new Map(),
        vaultLaunchingIds: new Set(),
        vaultStoppingIds: new Set(),
        vaultRotatingIds: new Set(),
        launchingIds: new Set(),
        localBusyIds: new Set(),
        leaseReleaseInFlight: new Set(),
        esc: (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
        hasActiveProxyOverride: (po) => Boolean(po && po.enabled !== false && po.host),
        vaultProxyCheckKey: (w) => `vault:${w.accountId}`,
        formatShortIsoTime: (iso) => String(iso || ''),
        formatSyncBytes: (b) => `${Number(b || 0)} B`,
        renderVaultCredentialControls: () => '<span>creds</span>',
        renderVaultExitCell: () => '<span>exit</span>',
        renderProfileProxyCell: () => '<span>proxy</span>',
        canCreateProfile: () => true
    };

    vm.createContext(sandbox);
    vm.runInContext(`${extractedJs}\nthis.renderProfiles = renderProfiles;`, sandbox);

    // 1. Default render (empty query): both tables shown
    sandbox.renderProfiles();
    assert.equal(els.btnClearEnvSearch.classList.contains('hidden'), true);
    assert.equal(els.vaultWorkspacesCard.classList.contains('hidden'), false);
    assert.equal(els.lineAProfilesCard.classList.contains('hidden'), false);
    assert.equal(els.ordinaryCount.textContent, '2');
    assert.equal(els.assignedCount.textContent, '1');

    // 2. Search ordinary profile by email or #serial in "all" tab -> hides empty Vault card so match jumps to top
    for (const q of ['jaminaramos53', '#32', '木木 Jam', '103.218.98.40']) {
        els.filterEnvSearch.value = q;
        sandbox.renderProfiles();
        assert.equal(els.btnClearEnvSearch.classList.contains('hidden'), false);
        assert.equal(els.vaultWorkspacesCard.classList.contains('hidden'), true, `Vault card must hide for query "${q}"`);
        assert.equal(els.lineAProfilesCard.classList.contains('hidden'), false);
        assert.match(els.profilesBody.innerHTML, /jaminaramos53@gmail\.com/);
        assert.doesNotMatch(els.profilesBody.innerHTML, /johnrexlorejo24@gmail\.com/);
        assert.equal(els.ordinaryCount.textContent, '1/2');
        assert.equal(els.assignedCount.textContent, '0/1');
    }

    // 2b. Search ordinary profile by secondary account_entries platform ("claude", "gpt") or secondary email
    for (const q of ['claude', 'GPT', 'claude.ops52@anthropic-team.org', 'gpt.ops52']) {
        els.filterEnvSearch.value = q;
        sandbox.renderProfiles();
        assert.equal(els.lineAProfilesCard.classList.contains('hidden'), false);
        assert.match(els.profilesBody.innerHTML, /12\/31 MultiStack/);
        assert.doesNotMatch(els.profilesBody.innerHTML, /jaminaramos53@gmail\.com/);
        assert.equal(els.ordinaryCount.textContent, '1/2');
    }

    // 3. On "accounts" tab with ordinary-only match -> shows cross-list switch button
    els['tab-profiles'].dataset.list = 'accounts';
    els.filterEnvSearch.value = 'jaminaramos53';
    sandbox.renderProfiles();
    assert.equal(els.vaultWorkspacesCard.classList.contains('hidden'), false);
    assert.match(els.vaultWorkspacesBody.innerHTML, /data-action="switch-env-list" data-list="profiles"/);

    // 4. Search Vault account by acctId or exitIp in "all" tab -> hides empty Ordinary card
    els['tab-profiles'].dataset.list = 'all';
    for (const q of ['acct-d71d651c3dd3', '103.156.2.184', '越南住宅']) {
        els.filterEnvSearch.value = q;
        sandbox.renderProfiles();
        assert.equal(els.vaultWorkspacesCard.classList.contains('hidden'), false);
        assert.equal(els.lineAProfilesCard.classList.contains('hidden'), true);
        assert.match(els.vaultWorkspacesBody.innerHTML, /ferrallsheeks989@gmail\.com/);
        assert.equal(els.vaultWorkspacesCount.textContent, '1 / 1');
        assert.equal(els.ordinaryCount.textContent, '0/2');
        assert.equal(els.assignedCount.textContent, '1/1');
    }

    // 5. Group filter mismatch hint when searching ordinary profile hidden by another selected project
    els['tab-profiles'].dataset.list = 'profiles';
    els.filterProject.value = 'proj-kh';
    els.filterEnvSearch.value = 'jaminaramos53';
    sandbox.renderProfiles();
    assert.match(els.profilesBody.innerHTML, /<td colspan="6"/);
    assert.match(els.profilesBody.innerHTML, /data-action="reset-project-filter"/);

    // 6. Clearing search restores counts and visibility
    els['tab-profiles'].dataset.list = 'all';
    els.filterProject.value = '';
    els.filterEnvSearch.value = '';
    sandbox.renderProfiles();
    assert.equal(els.btnClearEnvSearch.classList.contains('hidden'), true);
    assert.equal(els.vaultWorkspacesCard.classList.contains('hidden'), false);
    assert.equal(els.lineAProfilesCard.classList.contains('hidden'), false);
    assert.equal(els.ordinaryCount.textContent, '2');
    assert.equal(els.assignedCount.textContent, '1');
});

test('Ordinary profiles table renders on-demand password & 2FA controls, enforces reveal_secrets RBAC, and reveals without raw leaks', async () => {
    const indexHtml = fs.readFileSync(
        new URL('../ops/cloud-server/public/index.html', import.meta.url),
        'utf8'
    );

    // Verify 6-column #lineAProfilesCard header and strict CSP (zero inline on*= attributes in HTML)
    const tableMatch = indexHtml.match(/<div id="lineAProfilesCard"[\s\S]*?<thead>([\s\S]*?)<\/thead>/);
    assert.ok(tableMatch, '#lineAProfilesCard thead must exist');
    const headers = [...tableMatch[1].matchAll(/<th[^>]*>([\s\S]*?)<\/th>/g)].map((m) => m[1].trim());
    assert.deepEqual(headers, [
        '名称 / 分组',
        '凭据 (按需查看)',
        '设备指纹',
        '代理出口（必填）',
        '运行状态',
        '操作'
    ]);
    const htmlBeforeScript = indexHtml.slice(0, indexHtml.indexOf('<script>'));
    assert.doesNotMatch(htmlBeforeScript, /\bon(?:click|change|input|submit|keydown|keyup)\s*=/i);
    assert.doesNotMatch(indexHtml, /\bon(?:click|change|input|submit|keydown|keyup)\s*=\s*["']/i);

    const revealStart = indexHtml.indexOf('function clearOrdinaryRevealedSecrets()');
    const revealEnd = indexHtml.indexOf("window.addEventListener('beforeunload'");
    assert.ok(revealStart > 0 && revealEnd > revealStart);
    const revealJs = indexHtml.slice(revealStart, revealEnd);

    const renderStart = indexHtml.indexOf('function setHtmlIfChanged(el, nextHtml)');
    const renderEnd = indexHtml.indexOf('function renderProjects()');
    assert.ok(renderStart > 0 && renderEnd > renderStart);
    const renderJs = indexHtml.slice(renderStart, renderEnd);

    const makeEl = (id) => {
        const classes = new Set();
        return {
            id,
            value: '',
            textContent: '',
            innerHTML: '',
            dataset: id === 'tab-profiles' ? { list: 'profiles' } : {},
            classList: {
                add: (c) => classes.add(c),
                remove: (c) => classes.delete(c),
                toggle: (c, force) => {
                    if (force === undefined) {
                        if (classes.has(c)) classes.delete(c);
                        else classes.add(c);
                    } else if (force) classes.add(c);
                    else classes.delete(c);
                },
                contains: (c) => classes.has(c)
            }
        };
    };

    const els = {
        'tab-profiles': makeEl('tab-profiles'),
        filterEnvSearch: makeEl('filterEnvSearch'),
        btnClearEnvSearch: makeEl('btnClearEnvSearch'),
        filterProject: makeEl('filterProject'),
        sortProfiles: makeEl('sortProfiles'),
        ordinaryCount: makeEl('ordinaryCount'),
        assignedCount: makeEl('assignedCount'),
        vaultWorkspacesCard: makeEl('vaultWorkspacesCard'),
        vaultWorkspacesBody: makeEl('vaultWorkspacesBody'),
        vaultWorkspacesCount: makeEl('vaultWorkspacesCount'),
        lineAProfilesCard: makeEl('lineAProfilesCard'),
        profilesBody: makeEl('profilesBody'),
        localSyncBar: makeEl('localSyncBar'),
        profilesSubtitle: makeEl('profilesSubtitle')
    };
    els.sortProfiles.value = 'serial_desc';

    const apiCalls = [];
    const state = {
        isAdmin: false,
        me: { id: 'member-1', username: 'member1', role: 'member' },
        profileSort: 'serial_desc',
        listErrors: {},
        vaultWorkspaces: [],
        profiles: [
            {
                id: 'prof-multi',
                serial_number: 40,
                name: 'MultiPlatformEnv',
                account_email: 'g40@gmail.com',
                has_password: true,
                has_totp: true,
                has_rt: true,
                account_entries: [
                    {
                        id: 'acct-google',
                        platform: 'Google',
                        email: 'g40@gmail.com',
                        has_password: true,
                        has_totp: false,
                        has_rt: true
                    },
                    {
                        id: 'acct-claude',
                        platform: 'Claude',
                        email: 'claude40@team.io',
                        has_password: false,
                        has_totp: true,
                        has_rt: true
                    }
                ],
                persona_id: 'macos-m2',
                proxy_id: 'px-1',
                permissions: ['view', 'launch', 'edit_profile', 'reveal_secrets']
            },
            {
                id: 'prof-full',
                serial_number: 30,
                name: 'FullCredsEnv',
                account_email: 'full@example.org',
                has_password: true,
                has_totp: true,
                has_rt: true,
                // Even if legacy/mock objects carry fields, raw values must NEVER render prior to reveal
                account_password: 'RAW_UNREVEALED_PW_LEAK',
                account_totp: 'RAW_UNREVEALED_SEED_LEAK',
                account_rt: 'RAW_UNREVEALED_RT_LEAK',
                persona_id: 'macos-m2',
                proxy_id: 'px-1',
                permissions: ['view', 'launch', 'edit_profile', 'reveal_secrets']
            },
            {
                id: 'prof-empty-editable',
                serial_number: 20,
                name: 'EmptyEditableEnv',
                persona_id: 'win11',
                proxy_id: 'px-1',
                has_password: false,
                has_totp: false,
                permissions: ['view', 'launch', 'edit_profile', 'reveal_secrets']
            },
            {
                id: 'prof-masked',
                serial_number: 10,
                name: 'MaskedNoPermEnv',
                has_password: true,
                has_totp: true,
                persona_id: 'win11',
                proxy_id: 'px-1',
                permissions: ['view', 'launch', 'edit_profile']
            },
            {
                id: 'prof-empty-readonly',
                serial_number: 5,
                name: 'EmptyReadonlyEnv',
                has_password: false,
                has_totp: false,
                persona_id: 'win11',
                proxy_id: 'px-1',
                permissions: ['view', 'launch']
            }
        ],
        localSync: {}
    };

    const intervals = [];
    const sandbox = {
        document: {
            getElementById: (id) => els[id] || null,
            querySelector: () => null
        },
        state,
        ordinaryRevealedSecrets: new Map(),
        ordinaryTotpTickTimer: null,
        proxyChecks: new Map(),
        vaultLaunchingIds: new Set(),
        vaultStoppingIds: new Set(),
        vaultRotatingIds: new Set(),
        launchingIds: new Set(),
        localBusyIds: new Set(),
        leaseReleaseInFlight: new Set(),
        setInterval: (fn, ms) => {
            const handle = { fn, ms };
            intervals.push(handle);
            return handle;
        },
        clearInterval: (handle) => {
            const idx = intervals.indexOf(handle);
            if (idx >= 0) intervals.splice(idx, 1);
        },
        setTimeout: () => 0,
        clearTimeout: () => {},
        api: async (url, opts) => {
            apiCalls.push({ url, body: opts?.body });
            const fields = opts?.body?.fields || [];
            const entryId = opts?.body?.entryId || 'primary';
            if (url === '/api/profiles/prof-full/reveal') {
                const resp = {};
                if (fields.includes('password')) resp.password = 'Revealed#Pw2027';
                if (fields.includes('totp_code')) resp.totp_code = '482910';
                if (fields.includes('totp_secret')) resp.totp_secret = 'JBSWY3DPEHPK3PXP';
                if (fields.includes('otpauth_uri')) resp.otpauth_uri = 'otpauth://totp/Camoufox:full%40example.org?secret=JBSWY3DPEHPK3PXP';
                if (fields.includes('rt')) resp.rt = '1//0gRevealedGoogleVtToken2027';
                return { ok: true, profileId: 'prof-full', entryId, fields: resp, totpSecondsRemaining: 27 };
            }
            if (url === '/api/profiles/prof-multi/reveal') {
                const resp = {};
                if (entryId === 'acct-claude') {
                    if (fields.includes('totp_code')) resp.totp_code = '918273';
                    if (fields.includes('rt')) resp.rt = 'sk-ant-sid01-RevealedClaudeVt2027';
                } else {
                    if (fields.includes('password')) resp.password = 'MultiGoogle#Pw';
                    if (fields.includes('rt')) resp.rt = '1//0gMultiGoogleVt';
                }
                return { ok: true, profileId: 'prof-multi', entryId, fields: resp, totpSecondsRemaining: 24 };
            }
            throw new Error(`Unexpected API call: ${url}`);
        },
        showAlert: (msg) => { throw new Error(`Unexpected alert: ${msg}`); },
        copyTextToClipboard: async () => true,
        esc: (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
        hasActiveProxyOverride: () => false,
        vaultProxyCheckKey: () => '',
        formatShortIsoTime: (iso) => String(iso || ''),
        formatSyncBytes: (b) => `${Number(b || 0)} B`,
        renderVaultCredentialControls: () => '',
        renderVaultExitCell: () => '',
        renderProfileProxyCell: () => '<span>proxy</span>',
        canCreateProfile: () => false
    };

    vm.createContext(sandbox);
    vm.runInContext(
        `${revealJs}\n${renderJs}\nthis.renderProfiles = renderProfiles;\nthis.revealOrdinaryCredential = revealOrdinaryCredential;\nthis.hideOrdinaryCredential = hideOrdinaryCredential;\nthis.clearOrdinaryRevealedSecrets = clearOrdinaryRevealedSecrets;`,
        sandbox
    );

    sandbox.renderProfiles();
    const initialHtml = els.profilesBody.innerHTML;

    // Raw values never leak prior to reveal
    assert.doesNotMatch(initialHtml, /RAW_UNREVEALED_PW_LEAK/);
    assert.doesNotMatch(initialHtml, /RAW_UNREVEALED_SEED_LEAK/);
    assert.doesNotMatch(initialHtml, /RAW_UNREVEALED_RT_LEAK/);
    assert.doesNotMatch(initialHtml, /Revealed#Pw2027/);

    // Split rows to assert each profile's credential cell accurately
    const trList = [...initialHtml.matchAll(/<tr>([\s\S]*?)<\/tr>/g)].map((m) => m[1]);
    assert.equal(trList.length, 5);

    // Row 0 (#40 prof-multi): Google + Claude platform cards with per-entry reveal buttons
    assert.match(trList[0], /MultiPlatformEnv/);
    assert.match(trList[0], /Google/);
    assert.match(trList[0], /Claude/);
    assert.match(trList[0], /claude40@team\.io/);
    assert.match(trList[0], /data-action="ordinary-reveal-secret" data-id="prof-multi" data-entry-id="acct-google" data-slot="rt"[^>]*>查看 VT</);
    assert.match(trList[0], /data-action="ordinary-reveal-secret" data-id="prof-multi" data-entry-id="acct-claude" data-slot="rt"[^>]*>查看 VT</);

    // Row 1 (#30 prof-full): badges + 管理多账号 / 编辑 + 查看密码 + 动态码 + 查看种子 + 查看 VT
    assert.match(trList[1], /FullCredsEnv/);
    assert.match(trList[1], /<span class="pill">密码<\/span>/);
    assert.match(trList[1], /<span class="pill">2FA<\/span>/);
    assert.match(trList[1], /<span class="pill">VT<\/span>/);
    assert.match(trList[1], /data-action="edit-profile-creds" data-id="prof-full"[^>]*>管理多账号 \/ 编辑</);
    assert.match(trList[1], /data-action="ordinary-reveal-secret" data-id="prof-full" data-entry-id="primary" data-slot="pw"[^>]*>查看密码</);
    assert.match(trList[1], /data-action="ordinary-reveal-secret" data-id="prof-full" data-entry-id="primary" data-slot="totp_code"[^>]*>动态码</);
    assert.match(trList[1], /data-action="ordinary-reveal-secret" data-id="prof-full" data-entry-id="primary" data-slot="totp_seed"[^>]*>查看种子</);
    assert.match(trList[1], /data-action="ordinary-reveal-secret" data-id="prof-full" data-entry-id="primary" data-slot="rt"[^>]*>查看 VT</);

    // Row 2 (#20 prof-empty-editable): 未登记账密 + "+ 登记账密/VT"
    assert.match(trList[2], /EmptyEditableEnv/);
    assert.match(trList[2], /未登记账密/);
    assert.match(trList[2], /data-action="edit-profile-creds" data-id="prof-empty-editable"[^>]*>\+ 登记账密\/VT</);

    // Row 3 (#10 prof-masked): badges shown, reveal & edit blocked with "当前授权未开放凭据查看"
    assert.match(trList[3], /MaskedNoPermEnv/);
    assert.match(trList[3], /<span class="pill">密码<\/span>/);
    assert.match(trList[3], /<span class="pill">2FA<\/span>/);
    assert.match(trList[3], /当前授权未开放凭据查看/);
    assert.doesNotMatch(trList[3], /ordinary-reveal-secret/);
    assert.doesNotMatch(trList[3], /edit-profile-creds/);

    // Row 4 (#5 prof-empty-readonly): "暂无已存凭据", no registration button
    assert.match(trList[4], /EmptyReadonlyEnv/);
    assert.match(trList[4], /暂无已存凭据/);
    assert.doesNotMatch(trList[4], /edit-profile-creds/);

    // Reveal password -> calls POST /api/profiles/prof-full/reveal with { fields: ['password'], entryId: 'primary' }
    await sandbox.revealOrdinaryCredential('prof-full', 'pw');
    assert.deepEqual(JSON.parse(JSON.stringify(apiCalls[0])), {
        url: '/api/profiles/prof-full/reveal',
        body: { fields: ['password'], entryId: 'primary' }
    });
    assert.match(els.profilesBody.innerHTML, /Revealed#Pw2027/);
    assert.match(els.profilesBody.innerHTML, /data-action="ordinary-copy-secret" data-id="prof-full" data-entry-id="primary" data-slot="pw"/);
    assert.match(els.profilesBody.innerHTML, /data-action="ordinary-hide-secret" data-id="prof-full" data-entry-id="primary" data-slot="pw"/);

    // Reveal TOTP dynamic code -> calls POST /api/profiles/prof-full/reveal with { fields: ['totp_code'], entryId: 'primary' } & starts countdown
    await sandbox.revealOrdinaryCredential('prof-full', 'totp_code');
    assert.deepEqual(JSON.parse(JSON.stringify(apiCalls[1])), {
        url: '/api/profiles/prof-full/reveal',
        body: { fields: ['totp_code'], entryId: 'primary' }
    });
    assert.match(els.profilesBody.innerHTML, /482910/);
    assert.match(els.profilesBody.innerHTML, /data-ordinary-totp-countdown="prof-full::primary"/);
    assert.equal(intervals.length, 1, '1s TOTP countdown ticker should start when totp_code is revealed');

    // Reveal TOTP seed -> calls POST /api/profiles/prof-full/reveal with { fields: ['totp_secret', 'otpauth_uri'], entryId: 'primary' }
    await sandbox.revealOrdinaryCredential('prof-full', 'totp_seed');
    assert.deepEqual(JSON.parse(JSON.stringify(apiCalls[2])), {
        url: '/api/profiles/prof-full/reveal',
        body: { fields: ['totp_secret', 'otpauth_uri'], entryId: 'primary' }
    });
    assert.match(els.profilesBody.innerHTML, /JBSWY3DPEHPK3PXP/);
    assert.match(els.profilesBody.innerHTML, /otpauth:\/\/totp\/Camoufox/);

    // Reveal multi-account Claude VT & Claude live TOTP independently using entryId = 'acct-claude'
    await sandbox.revealOrdinaryCredential('prof-multi', 'acct-claude', 'rt');
    assert.deepEqual(JSON.parse(JSON.stringify(apiCalls[3])), {
        url: '/api/profiles/prof-multi/reveal',
        body: { fields: ['rt'], entryId: 'acct-claude' }
    });
    assert.match(els.profilesBody.innerHTML, /sk-ant-sid01-RevealedClaudeVt2027/);
    assert.match(els.profilesBody.innerHTML, /vault-secret-rt/);
    assert.match(els.profilesBody.innerHTML, /复制 VT/);

    await sandbox.revealOrdinaryCredential('prof-multi', 'acct-claude', 'totp_code');
    assert.match(els.profilesBody.innerHTML, /918273/);
    assert.match(els.profilesBody.innerHTML, /data-ordinary-totp-countdown="prof-multi::acct-claude"/);

    // Hide password & clear session secrets -> removes revealed values and stops ticker
    sandbox.hideOrdinaryCredential('prof-full', 'pw');
    assert.doesNotMatch(els.profilesBody.innerHTML, /Revealed#Pw2027/);
    sandbox.hideOrdinaryCredential('prof-multi', 'acct-claude', 'rt');
    assert.doesNotMatch(els.profilesBody.innerHTML, /sk-ant-sid01-RevealedClaudeVt2027/);
    sandbox.clearOrdinaryRevealedSecrets();
    sandbox.renderProfiles();
    assert.doesNotMatch(els.profilesBody.innerHTML, /482910/);
    assert.doesNotMatch(els.profilesBody.innerHTML, /918273/);
    assert.doesNotMatch(els.profilesBody.innerHTML, /JBSWY3DPEHPK3PXP/);
    assert.equal(intervals.length, 0);
});

test('openProfileCredsModal smart-pastes email----pass----totp and posts partial credential payloads safely', async () => {
    const indexHtml = fs.readFileSync(
        new URL('../ops/cloud-server/public/index.html', import.meta.url),
        'utf8'
    );
    const credsStart = indexHtml.indexOf('function isBulletMaskValue(val)');
    const credsEnd = indexHtml.indexOf('function openProfileModal(existing = null)');
    assert.ok(credsStart > 0 && credsEnd > credsStart);
    const credsJs = indexHtml.slice(credsStart, credsEnd);

    const makeInputEl = (id) => {
        const listeners = {};
        const classes = new Set();
        const isSecretInput = /^mCred(?:Password|Rt)(?:_\d+)?$/.test(id);
        return {
            id,
            value: '',
            type: isSecretInput ? 'password' : 'text',
            checked: false,
            disabled: false,
            placeholder: '',
            textContent: '',
            innerHTML: '',
            style: {},
            onclick: null,
            onchange: null,
            classList: {
                add: (c) => classes.add(c),
                remove: (c) => classes.delete(c),
                contains: (c) => classes.has(c)
            },
            addEventListener: (ev, fn) => { listeners[ev] = fn; },
            trigger: (ev, arg) => { if (listeners[ev]) listeners[ev](arg); }
        };
    };

    let modalEls = {};
    let lastModalHtml = '';
    const hydrateModalInputs = (html) => {
        for (const match of html.matchAll(/id="(mCred[A-Za-z0-9_]+)"/g)) {
            const id = match[1];
            if (!modalEls[id]) modalEls[id] = makeInputEl(id);
        }
        for (const valMatch of html.matchAll(/<input[^>]*id="(mCred[A-Za-z0-9_]+)"[^>]*value="([^"]*)"/g)) {
            const [, id, val] = valMatch;
            if (modalEls[id]) modalEls[id].value = val;
        }
    };
    const postedPayloads = [];
    const clearedIds = [];
    let reloadCount = 0;
    let lastNotice = '';

    const state = {
        isAdmin: false,
        profiles: [
            {
                id: 'prof-new-creds',
                serial_number: 18,
                name: '运营环境18',
                project_name: '东南亚组',
                account_email: '',
                has_password: false,
                has_totp: false,
                has_rt: false,
                permissions: ['view', 'launch', 'edit_profile', 'reveal_secrets']
            },
            {
                id: 'prof-existing-creds',
                serial_number: 45,
                name: '运营环境45',
                project_name: '东南亚组',
                account_email: 'old45@gmail.com',
                has_password: true,
                has_totp: true,
                has_rt: true,
                account_entries: [
                    {
                        id: 'entry-g45',
                        platform: 'Google',
                        email: 'old45@gmail.com',
                        has_password: true,
                        has_totp: true,
                        has_rt: true
                    }
                ],
                permissions: ['view', 'launch', 'edit_profile', 'reveal_secrets']
            }
        ]
    };

    const sandbox = {
        document: { getElementById: (id) => modalEls[id] || null },
        state,
        esc: (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c])),
        openModal: (html) => {
            lastModalHtml = html;
            modalEls = {};
            hydrateModalInputs(html);
            if (modalEls.mCredEntriesList) {
                Object.defineProperty(modalEls.mCredEntriesList, 'innerHTML', {
                    get() { return lastModalHtml; },
                    set(nextHtml) {
                        lastModalHtml = nextHtml;
                        for (const k of Object.keys(modalEls)) {
                            if (!['mCredEntriesList', 'mCredQuickToolbar', 'mCredErr', 'mCredSaveBtn', 'mCredModalWrap'].includes(k)) {
                                delete modalEls[k];
                            }
                        }
                        hydrateModalInputs(nextHtml);
                    }
                });
            }
        },
        closeModal: () => {},
        showNotice: (msg) => { lastNotice = msg; },
        showAlert: (msg) => { throw new Error(`Unexpected alert: ${msg}`); },
        clearOrdinaryProfileSecrets: (id) => clearedIds.push(id),
        loadProfilesOnly: async () => { reloadCount += 1; },
        api: async (url, opts) => {
            assert.equal(url, '/api/profiles');
            assert.equal(opts?.method, 'POST');
            postedPayloads.push(opts.body);
            return { ok: true, profile: { id: opts.body.id } };
        }
    };

    vm.createContext(sandbox);
    vm.runInContext(
        `${credsJs}\nthis.parseSmartCredentialPaste = parseSmartCredentialPaste;\nthis.isBulletMaskValue = isBulletMaskValue;\nthis.openProfileCredsModal = openProfileCredsModal;`,
        sandbox
    );

    const plain = (v) => JSON.parse(JSON.stringify(v));

    // 1. Unit assertions on parseSmartCredentialPaste formats (3-column & 4-column with VT/RT)
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('alice@gmail.com----MyPass-123!----JBSW Y3DP EHPK 3PXP')),
        { email: 'alice@gmail.com', password: 'MyPass-123!', totp: 'JBSW Y3DP EHPK 3PXP', rt: '' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('alice@gmail.com----MyPass-123!----JBSW Y3DP EHPK 3PXP----1//0gGoogleVtRefreshTokenXYZ')),
        { email: 'alice@gmail.com', password: 'MyPass-123!', totp: 'JBSW Y3DP EHPK 3PXP', rt: '1//0gGoogleVtRefreshTokenXYZ' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('claude@team.io----ClaudePass!----JBSWY3DPEHPK3PXP----sk-ant-sid01-ClaudeSessionVtToken')),
        { email: 'claude@team.io', password: 'ClaudePass!', totp: 'JBSWY3DPEHPK3PXP', rt: 'sk-ant-sid01-ClaudeSessionVtToken' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('gpt@team.io----GptPass!--------eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.gptPayload')),
        { email: 'gpt@team.io', password: 'GptPass!', totp: '', rt: 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.gptPayload' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('bob@gmail.com\tTabPass99\tJBSWY3DPEHPK3PXP')),
        { email: 'bob@gmail.com', password: 'TabPass99', totp: 'JBSWY3DPEHPK3PXP', rt: '' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('carol@gmail.com|PipePass88|otpauth://totp/Google:carol@gmail.com?secret=JBSWY3DPEHPK3PXP')),
        { email: 'carol@gmail.com', password: 'PipePass88', totp: 'otpauth://totp/Google:carol@gmail.com?secret=JBSWY3DPEHPK3PXP', rt: '' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('dave@gmail.com,CommaPass77,JBSWY3DPEHPK3PXP')),
        { email: 'dave@gmail.com', password: 'CommaPass77', totp: 'JBSWY3DPEHPK3PXP', rt: '' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('eve@gmail.com:ColonPass66:JBSWY3DPEHPK3PXP')),
        { email: 'eve@gmail.com', password: 'ColonPass66', totp: 'JBSWY3DPEHPK3PXP', rt: '' }
    );
    assert.deepEqual(
        plain(sandbox.parseSmartCredentialPaste('frank@gmail.com----Pass44----recovery@outlook.com----JBSWY3DPEHPK3PXP')),
        { email: 'frank@gmail.com', password: 'Pass44', totp: 'JBSWY3DPEHPK3PXP', rt: '' }
    );
    assert.equal(sandbox.isBulletMaskValue('••••••••'), true);
    assert.equal(sandbox.isBulletMaskValue('Real*Pass'), false);

    // 2. Smart-pasting 4 fields + adding a 2nd platform card (+ Claude) in openProfileCredsModal
    sandbox.openProfileCredsModal('prof-new-creds');
    assert.equal(modalEls.mCredClearPassword, undefined, 'Clear checkbox hidden when has_password is false');
    modalEls.mCredPlatform.value = 'Google';
    modalEls.mCredSmartPaste.value = 'op18@gmail.com----Sup3rS3cret!----JBSW Y3DP EHPK 3PXP----1//0gOp18VtToken';
    modalEls.mCredSmartPaste.trigger('input');
    assert.equal(modalEls.mCredEmail.value, 'op18@gmail.com');
    assert.equal(modalEls.mCredPassword.value, 'Sup3rS3cret!');
    assert.equal(modalEls.mCredTotp.value, 'JBSW Y3DP EHPK 3PXP');
    assert.equal(modalEls.mCredRt.value, '1//0gOp18VtToken');

    // Toggle password & VT visibility
    modalEls.mCredPwToggle.onclick();
    assert.equal(modalEls.mCredPassword.type, 'text');
    modalEls.mCredPwToggle.onclick();
    assert.equal(modalEls.mCredPassword.type, 'password');
    modalEls.mCredRtToggle.onclick();
    assert.equal(modalEls.mCredRt.type, 'text');

    // Click "+ Claude" in quick toolbar to add 2nd card
    modalEls.mCredQuickToolbar.trigger('click', {
        target: {
            closest: (sel) => sel === '[data-action="cred-modal-add-entry"]'
                ? { dataset: { action: 'cred-modal-add-entry', platform: 'Claude' } }
                : null
        }
    });
    assert.equal(modalEls.mCredPlatform_1.value, 'Claude');
    modalEls.mCredSmartPaste_1.value = 'op18-claude@team.io----ClaudePw88!----GEZDGNBVGY3TQOJQ----sk-ant-sid01-ClaudeVt88';
    modalEls.mCredSmartPaste_1.trigger('input');
    assert.equal(modalEls.mCredEmail_1.value, 'op18-claude@team.io');
    assert.equal(modalEls.mCredRt_1.value, 'sk-ant-sid01-ClaudeVt88');

    await modalEls.mCredSaveBtn.onclick();
    assert.equal(postedPayloads[0].id, 'prof-new-creds');
    assert.equal(postedPayloads[0].account_email, 'op18@gmail.com');
    assert.equal(postedPayloads[0].account_password, 'Sup3rS3cret!');
    assert.equal(postedPayloads[0].account_totp, 'JBSW Y3DP EHPK 3PXP');
    assert.equal(postedPayloads[0].account_rt, '1//0gOp18VtToken');
    assert.equal(postedPayloads[0].account_entries.length, 2);
    assert.equal(postedPayloads[0].account_entries[0].platform, 'Google');
    assert.equal(postedPayloads[0].account_entries[1].platform, 'Claude');
    assert.equal(postedPayloads[0].account_entries[1].rt, 'sk-ant-sid01-ClaudeVt88');
    assert.deepEqual(clearedIds, ['prof-new-creds']);
    assert.equal(reloadCount, 1);
    assert.match(lastNotice, /已保存/);

    // 3. Editing existing saved creds: zero raw secrets in DOM; untouched password & VT send '••••••••' for server preservation, while clear 2FA sends ''
    sandbox.openProfileCredsModal('prof-existing-creds');
    assert.match(lastModalHtml, /已保存密码（留空保持不变）/);
    assert.match(lastModalHtml, /已保存 2FA（留空保持不变）/);
    assert.match(lastModalHtml, /已保存 VT \/ RT（留空保持不变）/);
    assert.doesNotMatch(lastModalHtml, /••••••••/);
    modalEls.mCredClearTotp.checked = true;
    modalEls.mCredClearTotp.onchange();
    await modalEls.mCredSaveBtn.onclick();
    assert.deepEqual(plain(postedPayloads[1]), {
        id: 'prof-existing-creds',
        account_entries: [
            {
                id: 'entry-g45',
                platform: 'Google',
                email: 'old45@gmail.com',
                password: '••••••••',
                totp: '',
                rt: '••••••••'
            }
        ],
        account_email: 'old45@gmail.com',
        account_password: '••••••••',
        account_totp: '',
        account_rt: '••••••••'
    });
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
                { id: 'p1', name: 'Ordinary profile', permissions: ['view'], tags: [] },
                {
                    id: 'p2',
                    serial_number: 32,
                    name: '木木/12/29/2',
                    project_name: '木木菲律宾',
                    account_email: 'jaminaramos53@gmail.com',
                    notes: 'Jam',
                    permissions: ['view'],
                    tags: []
                }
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

    // Unified search across Ordinary profiles & Account Vault
    const envSearch = consoleFrame.locator('#filterEnvSearch');
    const clearSearch = consoleFrame.locator('#btnClearEnvSearch');
    assert.ok(await clearSearch.isHidden());
    await envSearch.fill('jaminaramos53');
    assert.ok(await clearSearch.isVisible());
    assert.ok(await accounts.isHidden(), 'Empty Vault table should hide in All view when search matches ordinary profile');
    assert.ok(await profiles.isVisible());
    assert.equal(await profiles.locator('tbody tr').count(), 1);
    await profiles.getByText('木木/12/29/2', { exact: false }).waitFor();
    assert.equal(await consoleFrame.locator('#ordinaryCount').innerText(), '1/2');
    assert.equal(await consoleFrame.locator('#assignedCount').innerText(), '0/1');

    // Cross-list jump hint when user is on Assigned Accounts tab searching an ordinary profile
    await consoleFrame.locator('button[data-list="accounts"]').click();
    assert.ok(await accounts.isVisible());
    await accounts.locator('[data-action="switch-env-list"][data-list="profiles"]').click();
    assert.ok(await profiles.isVisible());
    assert.ok(await accounts.isHidden());

    // Search matching Vault account hides empty Ordinary table in All view
    await consoleFrame.locator('button[data-list="all"]').click();
    await envSearch.fill('shown@example.org');
    assert.ok(await accounts.isVisible());
    assert.ok(await profiles.isHidden());
    assert.equal(await consoleFrame.locator('#ordinaryCount').innerText(), '0/2');
    assert.equal(await consoleFrame.locator('#assignedCount').innerText(), '1/1');

    // Clear search button restores full lists and counts
    await clearSearch.click();
    assert.equal(await envSearch.inputValue(), '');
    assert.ok(await clearSearch.isHidden());
    assert.ok(await accounts.isVisible());
    assert.ok(await profiles.isVisible());
    assert.equal(await profiles.locator('tbody tr').count(), 2);
    assert.equal(await consoleFrame.locator('#ordinaryCount').innerText(), '2');
    assert.equal(await consoleFrame.locator('#assignedCount').innerText(), '1');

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

test('embedded console ordinary profiles support credential registration, smart-paste, on-demand password/2FA reveal, search, and serial sort', {
    skip: !executablePath && 'Requires a TP5 browser and Studio build'
}, async (t) => {
    const { firefox } = await import('playwright-core');
    const browser = await firefox.launch({ executablePath, headless: true });
    t.after(() => browser.close());
    const page = await browser.newPage({ viewport: { width: 1500, height: 950 } });
    page.setDefaultTimeout(7000);
    const errors = [];
    page.on('pageerror', (err) => errors.push(err.message));

    const origin = 'http://127.0.0.1:5274';
    const viewer = { username: 'member-ops', id: 'user-ops-1', role: 'member' };
    const shell = {
        mode: 'local', edition: 'admin', admin_gate_required: true, admin_gate_unlocked: true,
        admin_gate_user: { username: 'studio-owner', role: 'owner' }, agent_ready: true, core_ready: true
    };

    const profileStore = [
        {
            id: 'p-empty',
            serial_number: 18,
            name: '菲律宾-待登记18',
            project_id: 'proj-1',
            project_name: '东南亚组',
            account_email: '',
            has_password: false,
            has_totp: false,
            has_rt: false,
            persona_id: 'macos-m2',
            proxy_id: 'px-1',
            proxy: { id: 'px-1', name: 'ph-18', kind: 'socks5', host: '103.218.98.18', port: 1080, country: 'PH', last_ip: '103.218.98.18' },
            permissions: ['view', 'launch', 'edit_profile', 'reveal_secrets'],
            tags: []
        },
        {
            id: 'p-creds',
            serial_number: 45,
            name: '菲律宾-主力号45',
            project_id: 'proj-1',
            project_name: '东南亚组',
            account_email: 'ops45@gmail.com',
            has_password: true,
            has_totp: true,
            has_rt: true,
            persona_id: 'win11-rtx3060',
            proxy_id: 'px-2',
            proxy: { id: 'px-2', name: 'ph-45', kind: 'socks5', host: '103.218.98.45', port: 1080, country: 'PH', last_ip: '103.218.98.45' },
            permissions: ['view', 'launch', 'edit_profile', 'reveal_secrets'],
            tags: []
        },
        {
            id: 'p-locked',
            serial_number: 9,
            name: '只读受限号09',
            project_id: 'proj-2',
            project_name: '外包只读组',
            account_email: 'locked09@gmail.com',
            has_password: true,
            has_totp: true,
            has_rt: true,
            persona_id: 'win11',
            proxy_id: 'px-3',
            proxy: { id: 'px-3', name: 'ph-09', kind: 'socks5', host: '103.218.98.9', port: 1080, country: 'PH', last_ip: '103.218.98.9' },
            permissions: ['view', 'launch'],
            tags: []
        }
    ];
    const secretsByKey = new Map([
        ['p-creds::primary', {
            password: 'MyLivePw!2027',
            totp_code: '654321',
            totp_secret: 'JBSWY3DPEHPK3PXP',
            rt: '1//0gOps45LiveVtToken2027'
        }]
    ]);
    const revealCalls = [];
    const savePayloads = [];

    await page.route('**/*', async (route) => {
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
        if (path === '/api/auth/me') {
            return route.fulfill({
                json: {
                    ok: true,
                    user: viewer,
                    isAdmin: false,
                    projectGrants: [{ project_id: 'proj-1', perms: ['view', 'launch', 'edit_profile', 'reveal_secrets', 'create_profile'] }],
                    profileGrants: []
                }
            });
        }
        if (path === '/api/profiles' && req.method() === 'GET') {
            return route.fulfill({ json: { ok: true, viewerId: viewer.id, profiles: profileStore } });
        }
        if (path === '/api/profiles' && req.method() === 'POST') {
            const body = req.postDataJSON();
            savePayloads.push(body);
            const target = profileStore.find((x) => x.id === body.id);
            if (target && Array.isArray(body.account_entries)) {
                const nextEntries = body.account_entries.map((entry, idx) => {
                    const eid = entry.id || `acct-${idx + 1}`;
                    const secKey = `${target.id}::${eid}`;
                    const fallbackPrimary = idx === 0 ? secretsByKey.get(`${target.id}::primary`) : null;
                    const prevSec = secretsByKey.get(secKey) || fallbackPrimary || { password: '', totp_code: '888999', totp_secret: '', rt: '' };
                    const nextPw = entry.password === '••••••••' ? prevSec.password : (entry.password || '');
                    const nextTotp = entry.totp === '••••••••' ? prevSec.totp_secret : (entry.totp || '');
                    const nextRt = entry.rt === '••••••••' ? prevSec.rt : (entry.rt || '');
                    secretsByKey.set(secKey, {
                        password: nextPw,
                        totp_code: prevSec.totp_code || '888999',
                        totp_secret: nextTotp,
                        rt: nextRt
                    });
                    if (idx === 0) {
                        secretsByKey.set(`${target.id}::primary`, secretsByKey.get(secKey));
                    }
                    return {
                        id: eid,
                        platform: entry.platform || '',
                        email: entry.email || '',
                        has_password: Boolean(nextPw),
                        has_totp: Boolean(nextTotp),
                        has_rt: Boolean(nextRt)
                    };
                });
                target.account_entries = nextEntries;
                target.account_email = nextEntries[0]?.email || '';
                target.has_password = nextEntries.some((e) => e.has_password);
                target.has_totp = nextEntries.some((e) => e.has_totp);
                target.has_rt = nextEntries.some((e) => e.has_rt);
            }
            return route.fulfill({ json: { ok: true, profile: target || { id: body.id } } });
        }
        const revealMatch = path.match(/^\/api\/profiles\/([^/]+)\/reveal$/);
        if (revealMatch && req.method() === 'POST') {
            const pid = decodeURIComponent(revealMatch[1]);
            const body = req.postDataJSON();
            const entryId = body.entryId || 'primary';
            revealCalls.push({ pid, entryId, fields: body.fields });
            const sec = secretsByKey.get(`${pid}::${entryId}`) || secretsByKey.get(`${pid}::primary`) || {};
            const fields = {};
            if (body.fields?.includes('password')) fields.password = sec.password || '';
            if (body.fields?.includes('totp_code')) fields.totp_code = sec.totp_code || '654321';
            if (body.fields?.includes('totp_secret')) fields.totp_secret = sec.totp_secret || '';
            if (body.fields?.includes('rt')) fields.rt = sec.rt || '';
            if (body.fields?.includes('otpauth_uri') && sec.totp_secret) {
                fields.otpauth_uri = `otpauth://totp/Camoufox:${encodeURIComponent(pid)}?secret=${encodeURIComponent(sec.totp_secret.replace(/\s+/g, ''))}`;
            }
            return route.fulfill({ json: { ok: true, profileId: pid, entryId, fields, totpSecondsRemaining: 28 } });
        }
        if (path === '/api/workspaces/accounts') {
            return route.fulfill({ json: { ok: true, viewerId: viewer.id, items: [] } });
        }
        if (path === '/api/projects') {
            return route.fulfill({ json: { ok: true, projects: [{ id: 'proj-1', name: '东南亚组', profile_count: 2 }] } });
        }
        if (path.startsWith('/api/')) return route.fulfill({ json: { ok: true } });
        return route.abort();
    });

    await page.goto(origin);
    await page.locator('.sidebar nav').getByText(/云端控制台/).click();
    const consoleFrame = page.frameLocator('iframe[title="Camoufox Cloud Console"]');
    const profilesCard = consoleFrame.locator('#lineAProfilesCard');
    await profilesCard.getByText('凭据 (按需查看)').waitFor();

    // 1. Default serial_desc sort (#45 -> #18 -> #9) & toggle to serial_asc (#9 -> #18 -> #45)
    const readRowNames = async () => profilesCard.locator('tbody tr td:first-child strong').allTextContents();
    assert.deepEqual(await readRowNames(), ['#45 菲律宾-主力号45', '#18 菲律宾-待登记18', '#9 只读受限号09']);
    await consoleFrame.locator('#sortProfiles').selectOption('serial_asc');
    assert.deepEqual(await readRowNames(), ['#9 只读受限号09', '#18 菲律宾-待登记18', '#45 菲律宾-主力号45']);
    await consoleFrame.locator('#sortProfiles').selectOption('serial_desc');
    assert.deepEqual(await readRowNames(), ['#45 菲律宾-主力号45', '#18 菲律宾-待登记18', '#9 只读受限号09']);

    // 2. RBAC masked row (#9 p-locked) shows "当前授权未开放凭据查看" and no reveal button
    const lockedRow = profilesCard.locator('tbody tr').filter({ hasText: '只读受限号09' });
    await lockedRow.getByText('当前授权未开放凭据查看').waitFor();
    assert.equal(await lockedRow.locator('[data-action="ordinary-reveal-secret"]').count(), 0);

    // 3. On-demand reveal for #45 (p-creds): no raw leak before reveal, then reveal password + live 2FA + seed + VT
    const credsRow = profilesCard.locator('tbody tr').filter({ hasText: '菲律宾-主力号45' });
    assert.doesNotMatch(await credsRow.innerText(), /MyLivePw!2027|654321|JBSWY3DPEHPK3PXP|1\/\/0gOps45LiveVtToken2027/);

    await credsRow.locator('[data-action="ordinary-reveal-secret"][data-slot="pw"]').click();
    await credsRow.getByText('MyLivePw!2027').waitFor();
    assert.deepEqual(revealCalls[0], { pid: 'p-creds', entryId: 'primary', fields: ['password'] });

    await credsRow.locator('[data-action="ordinary-reveal-secret"][data-slot="totp_code"]').click();
    await credsRow.getByText('654321').waitFor();
    await credsRow.locator('[data-ordinary-totp-countdown="p-creds::primary"]').waitFor();
    assert.deepEqual(revealCalls[1], { pid: 'p-creds', entryId: 'primary', fields: ['totp_code'] });

    await credsRow.locator('[data-action="ordinary-reveal-secret"][data-slot="totp_seed"]').click();
    await credsRow.getByText('JBSWY3DPEHPK3PXP', { exact: true }).waitFor();
    assert.deepEqual(revealCalls[2], { pid: 'p-creds', entryId: 'primary', fields: ['totp_secret', 'otpauth_uri'] });

    await credsRow.locator('[data-action="ordinary-reveal-secret"][data-slot="rt"]').click();
    await credsRow.getByText('1//0gOps45LiveVtToken2027').waitFor();
    assert.deepEqual(revealCalls[3], { pid: 'p-creds', entryId: 'primary', fields: ['rt'] });

    await credsRow.locator('[data-action="ordinary-hide-secret"][data-slot="pw"]').click();
    assert.doesNotMatch(await credsRow.innerText(), /MyLivePw!2027/);

    // 4. Register multi-platform credentials (Google + Claude) on #18 (p-empty) using "+ 登记账密/VT" & 4-field smart paste
    const emptyRow = profilesCard.locator('tbody tr').filter({ hasText: '菲律宾-待登记18' });
    await emptyRow.getByRole('button', { name: '+ 登记账密/VT' }).click();
    const modal = consoleFrame.locator('#modalRoot .modal');
    await modal.getByText('多平台账号凭据管理').waitFor();
    await modal.locator('#mCredPlatform').fill('Google');
    await modal.locator('#mCredSmartPaste').fill('smart18@gmail.com----SmartPw!88----JBSW Y3DP EHPK 3PXP----1//0gSmart18GoogleVt');
    assert.equal(await modal.locator('#mCredEmail').inputValue(), 'smart18@gmail.com');
    assert.equal(await modal.locator('#mCredPassword').inputValue(), 'SmartPw!88');
    assert.equal(await modal.locator('#mCredTotp').inputValue(), 'JBSW Y3DP EHPK 3PXP');
    assert.equal(await modal.locator('#mCredRt').inputValue(), '1//0gSmart18GoogleVt');

    await modal.locator('[data-action="cred-modal-add-entry"][data-platform="Claude"]').click();
    assert.equal(await modal.locator('#mCredPlatform_1').inputValue(), 'Claude');
    await modal.locator('#mCredSmartPaste_1').fill('claude18@team.io----ClaudePw!99----GEZDGNBVGY3TQOJQ----sk-ant-sid01-Claude18Vt');
    await modal.locator('#mCredSaveBtn').click();

    assert.equal(savePayloads[0].id, 'p-empty');
    assert.equal(savePayloads[0].account_entries.length, 2);
    assert.equal(savePayloads[0].account_entries[0].platform, 'Google');
    assert.equal(savePayloads[0].account_entries[0].rt, '1//0gSmart18GoogleVt');
    assert.equal(savePayloads[0].account_entries[1].platform, 'Claude');
    assert.equal(savePayloads[0].account_entries[1].email, 'claude18@team.io');
    assert.equal(savePayloads[0].account_entries[1].rt, 'sk-ant-sid01-Claude18Vt');

    await emptyRow.getByText('Claude', { exact: true }).waitFor();
    await emptyRow.locator('[data-action="ordinary-reveal-secret"][data-slot="rt"]').nth(1).click();
    await emptyRow.getByText('sk-ant-sid01-Claude18Vt').waitFor();

    // 5. Partial edit on #45: keep password & VT unchanged ('••••••••' sent for server preservation) while clearing saved 2FA -> ''
    await credsRow.locator('[data-action="edit-profile-creds"]').first().click();
    await modal.locator('#mCredClearTotp').check();
    await modal.locator('#mCredSaveBtn').click();
    assert.deepEqual(savePayloads[1], {
        id: 'p-creds',
        account_entries: [
            {
                id: 'primary',
                platform: '',
                email: 'ops45@gmail.com',
                password: '••••••••',
                totp: '',
                rt: '••••••••'
            }
        ],
        account_email: 'ops45@gmail.com',
        account_password: '••••••••',
        account_totp: '',
        account_rt: '••••••••'
    });

    // 6. Search box #filterEnvSearch filters by secondary platform ("Claude") and secondary email ("claude18@team.io") seamlessly
    await consoleFrame.locator('#filterEnvSearch').fill('claude18@team.io');
    assert.equal(await profilesCard.locator('tbody tr').count(), 1);
    await profilesCard.getByText('菲律宾-待登记18').waitFor();
    await consoleFrame.locator('#filterEnvSearch').fill('Claude');
    assert.equal(await profilesCard.locator('tbody tr').count(), 1);
    await consoleFrame.locator('#btnClearEnvSearch').click();
    assert.equal(await profilesCard.locator('tbody tr').count(), 3);

    assert.deepEqual(errors, []);
});
