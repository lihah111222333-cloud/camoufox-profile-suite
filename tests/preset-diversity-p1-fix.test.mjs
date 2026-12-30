// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression Suite for P1 Fleet Monoculture Fix:
//   - Balanced least-used device preset allocation (prevents empty persona_id collapsing onto mac-mba13-m1-8c-16g)
//   - Same-proxy / same-exit-IP hardware preset collision avoidance
//   - Edit immutability (omitted/empty persona_id on edit preserves existing hardware preset)
//   - Cloud Gateway User-Agent OS hint inference + Web Console auto-balanced default option

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-p1-preset-div-')));
const isolatedStateDir = path.join(tmpDir, 'state');
const isolatedStorageDir = path.join(tmpDir, 'storage');
const isolatedProfilesDir = path.join(tmpDir, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedStorageDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_CLOUD_MODE = '1';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_STORAGE_DIR = isolatedStorageDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const { __serverTestHooks: hooks } = await import('../fingerprint/desktop/server.mjs');
const { createCloudGateway } = await import('../ops/cloud-server/gateway.mjs');
const gatewaySource = fs.readFileSync(new URL('../ops/cloud-server/gateway.mjs', import.meta.url), 'utf8');
const consoleHtml = fs.readFileSync(new URL('../ops/cloud-server/public/index.html', import.meta.url), 'utf8');

test.after(() => {
    try {
        hooks.flushPendingStateSync();
    } catch {}
    try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {}
});

test('pickBalancedStudioPreset breaks mac-mba13-m1-8c-16g monoculture and distributes evenly across all Apple Silicon SKUs', () => {
    // Simulate production monoculture: 23 existing profiles all on mac-mba13-m1-8c-16g
    const state = {
        profiles: Array.from({ length: 23 }, (_, i) => ({
            id: `existing-${i}`,
            persona_id: 'mac-mba13-m1-8c-16g',
            proxy_id: null
        })),
        proxies: []
    };

    // Allocate 13 new macOS profiles under cloudMode=true (tp5 Linux backend serving macOS operators)
    const picked = [];
    for (let i = 0; i < 13; i++) {
        const chosen = hooks.pickBalancedStudioPreset(state, {
            targetOs: 'macos',
            cloudMode: true
        });
        assert.ok(chosen?.presetId, 'must return a valid preset');
        assert.equal(chosen.os, 'macos');
        assert.equal(
            chosen.architecture === 'arm' || /\bapple\s+m\d/i.test(String(chosen.cpuModel || '')),
            true,
            `cloud macOS auto-pick must prefer Apple Silicon SKU, got ${chosen.presetId} (${chosen.cpuModel})`
        );
        assert.notEqual(
            chosen.presetId,
            'mac-mba13-m1-8c-16g',
            'Must never re-pick heavily overused mac-mba13-m1-8c-16g while 13 other Apple Silicon SKUs have 0 usage'
        );
        picked.push(chosen.presetId);
        state.profiles.push({ id: `new-${i}`, persona_id: chosen.presetId, proxy_id: null });
    }
    assert.equal(new Set(picked).size, 13, 'All 13 newly created profiles must receive 13 completely distinct Apple Silicon SKUs');

    // Fresh empty fleet of 28 macOS profiles -> exact 2x balance across all 14 Apple Silicon SKUs
    const freshState = { profiles: [], proxies: [] };
    const counts = new Map();
    for (let i = 0; i < 28; i++) {
        const chosen = hooks.pickBalancedStudioPreset(freshState, { targetOs: 'macos', cloudMode: true });
        counts.set(chosen.presetId, (counts.get(chosen.presetId) || 0) + 1);
        freshState.profiles.push({ id: `f-${i}`, persona_id: chosen.presetId, proxy_id: null });
    }
    assert.equal(counts.size, 14, '28 allocations must cover all 14 Apple Silicon SKUs');
    for (const [presetId, cnt] of counts.entries()) {
        assert.equal(cnt, 2, `SKU ${presetId} must be balanced to exactly 2 uses, got ${cnt}`);
    }
});

test('pickBalancedStudioPreset avoids hardware preset collisions across same proxy_id and same proxy host/exit IP', () => {
    const twoSkuPool = [
        hooks.findPreset('mac-mba13-m1-8c-16g'),
        hooks.findPreset('mac-mbp14-m4-pro-14c-48g')
    ];

    // Proxy A and Proxy B have different IDs but identical exit host (shared exit IP)
    const state = {
        proxies: [
            { id: 'px-a', host: '45.64.127.195', port: 6012, last_ip: '45.64.127.195' },
            { id: 'px-b', host: '45.64.127.195', port: 6013, last_ip: '45.64.127.195' },
            { id: 'px-other', host: '103.100.108.179', port: 9714, last_ip: '103.100.108.179' }
        ],
        profiles: [
            // Even when mac-mbp14-m4-pro-14c-48g has MORE global usage (3 vs 1),
            // same-proxy avoidance MUST prevent colliding with mac-mba13-m1-8c-16g on px-a/px-b!
            { id: 'p-1', persona_id: 'mac-mba13-m1-8c-16g', proxy_id: 'px-a' },
            { id: 'p-2', persona_id: 'mac-mbp14-m4-pro-14c-48g', proxy_id: 'px-other' },
            { id: 'p-3', persona_id: 'mac-mbp14-m4-pro-14c-48g', proxy_id: 'px-other' },
            { id: 'p-4', persona_id: 'mac-mbp14-m4-pro-14c-48g', proxy_id: 'px-other' }
        ]
    };

    const onSameId = hooks.pickBalancedStudioPreset(state, { poolOverride: twoSkuPool, proxyId: 'px-a' });
    assert.equal(onSameId.presetId, 'mac-mbp14-m4-pro-14c-48g', 'Must avoid colliding with profile on same proxy_id');

    const onSameHost = hooks.pickBalancedStudioPreset(state, { poolOverride: twoSkuPool, proxyId: 'px-b' });
    assert.equal(onSameHost.presetId, 'mac-mbp14-m4-pro-14c-48g', 'Must avoid colliding with profile sharing same exit IP host');
});

test('save_profile and create_profiles diversify empty persona_id, honor explicit persona_id, and preserve preset on edit', async () => {
    // 1. 8 consecutive save_profile calls with empty persona_id & preferred_os='macos' -> 8 distinct macOS SKUs
    const createdIds = [];
    const seenPresets = new Set();
    for (let i = 0; i < 8; i++) {
        const saved = await hooks.handleRpc('save_profile', {
            profile: {
                name: `Auto Mac ${i + 1}`,
                persona_id: '',
                preferred_os: 'macos',
                allow_no_proxy: true
            }
        });
        createdIds.push(saved.id);
    }
    const allProfiles = await hooks.handleRpc('profiles', {});
    for (const id of createdIds) {
        const p = allProfiles.find((x) => x.id === id);
        assert.ok(p?.persona_id);
        seenPresets.add(p.persona_id);
    }
    assert.equal(seenPresets.size, 8, `8 consecutive empty-persona saves must yield 8 distinct presets, got ${seenPresets.size}`);

    // 2. Explicit persona_id is strictly honored
    const explicitSaved = await hooks.handleRpc('save_profile', {
        profile: {
            name: 'Explicit M2 Max',
            persona_id: 'mac-mbp16-m2-max-12c-64g',
            allow_no_proxy: true
        }
    });
    const afterExplicit = (await hooks.handleRpc('profiles', {})).find((x) => x.id === explicitSaved.id);
    assert.equal(afterExplicit.persona_id, 'mac-mbp16-m2-max-12c-64g');

    // 3. Editing existing profile with empty/omitted persona_id MUST preserve existing hardware preset (zero drift)
    await hooks.handleRpc('save_profile', {
        profile: {
            id: explicitSaved.id,
            name: 'Explicit M2 Max Renamed',
            persona_id: '',
            allow_no_proxy: true
        }
    });
    const afterEdit = (await hooks.handleRpc('profiles', {})).find((x) => x.id === explicitSaved.id);
    assert.equal(afterEdit.name, 'Explicit M2 Max Renamed');
    assert.equal(afterEdit.persona_id, 'mac-mbp16-m2-max-12c-64g', 'Edit with empty persona_id must never mutate hardware preset');

    // 4. Repeated single-item create_profiles (count=1 x 5) must NOT restart at index 0 each time
    const bulkIds = [];
    for (let i = 0; i < 5; i++) {
        const res = await hooks.handleRpc('create_profiles', {
            count: 1,
            namePattern: `SingleBulk-${i}`,
            template: { persona_id: '', preferred_os: 'macos', allow_no_proxy: true }
        });
        assert.equal(res.created.length, 1);
        bulkIds.push(res.created[0].id);
    }
    const postBulkProfiles = await hooks.handleRpc('profiles', {});
    const bulkPresets = new Set(bulkIds.map((id) => postBulkProfiles.find((x) => x.id === id)?.persona_id));
    assert.equal(bulkPresets.size, 5, `5 repeated count=1 create_profiles must yield 5 distinct presets, got ${bulkPresets.size}`);
});

test('Cloud Gateway POST /api/profiles infers preferred_os from User-Agent on empty persona_id and Web Console defaults to auto-balanced', async () => {
    // Cloud Web Console new-profile modal prepends balanced auto option and does not force option[0] (mac-mba13-m1-8c-16g)
    assert.match(
        consoleHtml,
        /!isEdit \? '<option value="" selected>自动均衡分配/,
        'Cloud Console new profile modal must default #mProfPreset to auto-balanced empty value'
    );
    assert.match(
        consoleHtml,
        /if \(!isEdit && \(!payload\.persona_id \|\| payload\.persona_id === 'auto'\)\)/,
        'Cloud Console must attach preferred_os when creating profile with auto persona_id'
    );
    assert.match(gatewaySource, /function inferPreferredOsFromUserAgent\(/);

    // Live HTTP test against createCloudGateway
    const gwDir = fs.mkdtempSync(path.join(tmpDir, 'gw-p1-'));
    const dbPath = path.join(gwDir, 'gateway.sqlite');
    const credsPath = path.join(gwDir, 'initial-admin.json');
    const saveCalls = [];
    const gw = createCloudGateway({
        dbPath,
        credentialsFile: credsPath,
        useTls: false,
        disableDirectEgress: true,
        backendRpc: async (method, params) => {
            if (method === 'proxies') return [{ id: 'px-1', kind: 'socks5', host: '1.2.3.4', port: 1080 }];
            if (method === 'profiles') return [];
            if (method === 'projects') return [{ id: 'proj-1', name: 'Default' }];
            if (method === 'save_profile') {
                saveCalls.push(params.profile);
                return { id: `prof-${saveCalls.length}`, ...params.profile };
            }
            return { ok: true };
        }
    });
    await new Promise((resolve) => gw.server.listen(0, '127.0.0.1', resolve));
    const base = `http://127.0.0.1:${gw.server.address().port}`;
    try {
        const initAdmin = JSON.parse(fs.readFileSync(credsPath, 'utf8'));
        const loginRes = await fetch(`${base}/api/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Origin: base },
            body: JSON.stringify({ username: initAdmin.username, password: initAdmin.password })
        });
        assert.equal(loginRes.status, 200);
        const cookie = loginRes.headers.get('set-cookie').split(';')[0];

        // 1. Mac UA + empty persona_id -> forwards persona_id='' & preferred_os='macos'
        const rMac = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: cookie,
                'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36'
            },
            body: JSON.stringify({ name: 'Mac Cloud Auto', proxy_id: 'px-1', persona_id: '' })
        });
        assert.equal(rMac.status, 201);
        assert.equal(saveCalls.at(-1).persona_id, '');
        assert.equal(saveCalls.at(-1).preferred_os, 'macos');

        // 2. Windows UA + omitted persona_id -> forwards persona_id='' & preferred_os='windows'
        const rWin = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: cookie,
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
            },
            body: JSON.stringify({ name: 'Win Cloud Auto', proxy_id: 'px-1' })
        });
        assert.equal(rWin.status, 201);
        assert.equal(saveCalls.at(-1).persona_id, '');
        assert.equal(saveCalls.at(-1).preferred_os, 'windows');

        // 3. Explicit persona_id -> forwarded verbatim, preferred_os stripped
        const rExplicit = await fetch(`${base}/api/profiles`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
                Origin: base,
                Cookie: cookie,
                'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)'
            },
            body: JSON.stringify({ name: 'Explicit Mac', proxy_id: 'px-1', persona_id: 'mac-mbp14-m4-pro-14c-48g' })
        });
        assert.equal(rExplicit.status, 201);
        assert.equal(saveCalls.at(-1).persona_id, 'mac-mbp14-m4-pro-14c-48g');
        assert.equal(saveCalls.at(-1).preferred_os, undefined);
    } finally {
        await gw.shutdown?.();
        gw.server.close();
    }
});
