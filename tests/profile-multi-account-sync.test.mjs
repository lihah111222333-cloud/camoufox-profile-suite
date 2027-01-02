import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// Isolate desktop state & profiles directories to a temporary workspace BEFORE importing desktop/server.mjs
const tmpWorkspace = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-multi-acct-sync-'));
process.env.NODE_ENV = 'test';
process.env.CAMOUFOX_TEST_MODE = '1';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = path.join(tmpWorkspace, 'state');
process.env.CAMOUFOX_PROFILES_DIR = path.join(tmpWorkspace, 'profiles');
fs.mkdirSync(process.env.GMAIL_CREATOR_STATE_DIR, { recursive: true, mode: 0o700 });
fs.mkdirSync(process.env.CAMOUFOX_PROFILES_DIR, { recursive: true, mode: 0o700 });

const {
    computePortableProfileMetadataDigest,
    exportProfileSyncBundle,
    exportProfileSyncStream,
    extractPortableProfileMetadata,
    importProfileSyncBundle,
    importProfileSyncStream,
    normalizeProfileAccountEntries,
    normalizeProfileAccountFields
} = await import('../fingerprint/desktop/profile-sync.mjs');

const {
    BRANDING_REDACTED_SECRET_KEYS,
    redactBrandingSnapshotSecrets,
    writeProfileStartPage
} = await import('../fingerprint/desktop/browser-branding.mjs');

const { __serverTestHooks: H } = await import('../fingerprint/desktop/server.mjs');

test.after(() => {
    try { H.flushPendingStateSync(); } catch {}
    try { fs.rmSync(tmpWorkspace, { recursive: true, force: true }); } catch {}
});

function createPopulatedProfileDir(rootDir, id = 'camoufox-multi-001') {
    fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(
        path.join(rootDir, 'profile.json'),
        JSON.stringify({ id, profileId: id, os: 'macos' }, null, 2) + '\n',
        { mode: 0o600 }
    );
    fs.writeFileSync(path.join(rootDir, 'cookies.sqlite'), 'MULTI-PLATFORM-COOKIES-SQLITE-PAYLOAD-'.repeat(40));
    fs.writeFileSync(path.join(rootDir, 'prefs.js'), 'user_pref("browser.startup.page", 3);\n');
    const storageDir = path.join(rootDir, 'storage', 'default', 'https+++claude.ai', 'ls');
    fs.mkdirSync(storageDir, { recursive: true });
    fs.writeFileSync(path.join(storageDir, 'data.sqlite'), 'CLAUDE-GPT-GOOGLE-LOCALSTORAGE');
}

function buildThreePlatformEntries() {
    return [
        {
            id: 'google-main',
            platform: '  Google\0 ',
            email: '  ops.google@example.com\0 ',
            password: 'Goog!e Pass With Spaces#1\0',
            totp: 'JBSW Y3DP EHPK 3PXP\0',
            rt: '  1//0gGoogleRefreshVtToken_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789  \0'
        },
        {
            // Unfilled empty draft card with platform ONLY -> MUST be dropped!
            id: 'empty-draft',
            platform: 'Proton',
            email: '   ',
            password: '',
            totp: '  ',
            rt: ' \0 '
        },
        {
            // Completely blank entry -> MUST be dropped!
            id: '',
            platform: '',
            email: '',
            password: '',
            totp: '',
            rt: ''
        },
        {
            id: '',
            platform: 'Claude',
            email: 'ops.claude@example.com',
            password: 'Claude#Secret!Password2',
            totp: '  otpauth://totp/Claude:ops.claude@example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Anthropic  ',
            rt: 'sk-ant-sid01-ClaudeSessionRefreshToken_LongValue_9876543210'
        },
        {
            id: 'gpt-team',
            platform: 'GPT',
            email: 'ops.gpt@example.com',
            password: 'Gpt$TeamPassword!3',
            totp: 'KRSX G5CT MVRX EZLU',
            rt: 'eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJodHRwczovL2F1dGgwLm9wZW5haS5jb20vIn0.GPT_RT_SIGNATURE_' + 'X'.repeat(512)
        }
    ];
}

test('1. Multi-entry (Google + Claude + GPT) normalization, blank-card pruning, and primary [0] mirroring', () => {
    const rawEntries = buildThreePlatformEntries();
    const norm = normalizeProfileAccountFields({
        account_entries: rawEntries,
        // Stale top-level values MUST be overwritten by normalized entries[0] in Case A
        account_email: 'stale@example.com',
        account_password: 'stale-password',
        account_totp: 'STALE',
        account_rt: 'stale-rt'
    });

    assert.equal(norm.account_entries.length, 3, 'Unfilled platform-only card and blank card must be pruned');

    const [google, claude, gpt] = norm.account_entries;
    assert.deepEqual(google, {
        id: 'google-main',
        platform: 'Google',
        email: 'ops.google@example.com',
        password: 'Goog!e Pass With Spaces#1',
        totp: 'JBSWY3DPEHPK3PXP',
        rt: '1//0gGoogleRefreshVtToken_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789'
    });

    assert.equal(claude.id, 'acct-2', 'Missing id on 2nd surviving entry should auto-generate acct-2');
    assert.equal(claude.platform, 'Claude');
    assert.equal(claude.email, 'ops.claude@example.com');
    assert.equal(claude.password, 'Claude#Secret!Password2');
    assert.equal(
        claude.totp,
        'otpauth://totp/Claude:ops.claude@example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Anthropic',
        'otpauth:// URI must stay intact and trimmed'
    );
    assert.equal(claude.rt, 'sk-ant-sid01-ClaudeSessionRefreshToken_LongValue_9876543210');

    assert.equal(gpt.id, 'gpt-team');
    assert.equal(gpt.platform, 'GPT');
    assert.equal(gpt.totp, 'KRSXG5CTMVRXEZLU');
    assert.ok(gpt.rt.startsWith('eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.'));

    // Primary entry [0] mirrors onto top-level account_email / account_password / account_totp / account_rt
    assert.equal(norm.account_email, google.email);
    assert.equal(norm.account_password, google.password);
    assert.equal(norm.account_totp, google.totp);
    assert.equal(norm.account_rt, google.rt);

    // Entry with ONLY rt (e.g. token-only account) MUST be kept!
    const rtOnly = normalizeProfileAccountEntries([
        { platform: 'Claude', email: '', password: '', totp: '', rt: 'sk-ant-token-only-vt' }
    ]);
    assert.equal(rtOnly.length, 1);
    assert.equal(rtOnly[0].id, 'acct-1');
    assert.equal(rtOnly[0].platform, 'Claude');
    assert.equal(rtOnly[0].rt, 'sk-ant-token-only-vt');

    // Clearing via empty / unfilled cards clears all mirrored top-level fields
    const cleared = normalizeProfileAccountFields(
        { account_entries: [{ id: 'acct-1', platform: 'Google', email: '', password: '', totp: '', rt: '' }] },
        norm
    );
    assert.deepEqual(cleared, {
        account_email: '',
        account_password: '',
        account_totp: '',
        account_rt: '',
        account_entries: []
    });
});

test('2. Legacy single-account synthesis & bidirectional Case B updates preserving secondary entries', () => {
    // Legacy profile from disk without account_entries or account_rt
    const legacyDiskProfile = {
        id: 'prof-legacy-1',
        name: 'Legacy Gmail',
        account_email: 'legacy.user@gmail.com',
        account_password: 'LegacyPassword!99',
        account_totp: 'JBSW Y3DP EHPK 3PXP'
    };
    const synthesized = normalizeProfileAccountFields(legacyDiskProfile);
    assert.equal(synthesized.account_email, 'legacy.user@gmail.com');
    assert.equal(synthesized.account_password, 'LegacyPassword!99');
    assert.equal(synthesized.account_totp, 'JBSWY3DPEHPK3PXP');
    assert.equal(synthesized.account_rt, '');
    assert.deepEqual(synthesized.account_entries, [
        {
            id: 'primary',
            platform: '',
            email: 'legacy.user@gmail.com',
            password: 'LegacyPassword!99',
            totp: 'JBSWY3DPEHPK3PXP',
            rt: ''
        }
    ]);

    // Legacy caller updating top-level account_password + account_rt on a 3-platform profile
    // MUST update entries[0] while keeping entries[1] (Claude) & entries[2] (GPT) intact!
    const multiExisting = normalizeProfileAccountFields({
        account_entries: buildThreePlatformEntries()
    });
    const updatedByLegacy = normalizeProfileAccountFields(
        {
            account_password: 'RotatedGooglePassword!2027',
            account_rt: '1//0gRotatedGoogleRefreshToken_NEW'
        },
        multiExisting
    );
    assert.equal(updatedByLegacy.account_entries.length, 3);
    assert.equal(updatedByLegacy.account_entries[0].id, 'google-main');
    assert.equal(updatedByLegacy.account_entries[0].platform, 'Google');
    assert.equal(updatedByLegacy.account_entries[0].email, 'ops.google@example.com');
    assert.equal(updatedByLegacy.account_entries[0].password, 'RotatedGooglePassword!2027');
    assert.equal(updatedByLegacy.account_entries[0].rt, '1//0gRotatedGoogleRefreshToken_NEW');
    assert.equal(updatedByLegacy.account_password, 'RotatedGooglePassword!2027');
    assert.equal(updatedByLegacy.account_rt, '1//0gRotatedGoogleRefreshToken_NEW');
    // Secondary entries untouched
    assert.deepEqual(updatedByLegacy.account_entries[1], multiExisting.account_entries[1]);
    assert.deepEqual(updatedByLegacy.account_entries[2], multiExisting.account_entries[2]);

    // Legacy caller clearing all 4 top-level fields drops entries[0] and promotes entries[1] (Claude)
    const afterHeadCleared = normalizeProfileAccountFields(
        {
            account_email: '',
            account_password: '',
            account_totp: '',
            account_rt: ''
        },
        updatedByLegacy
    );
    assert.equal(afterHeadCleared.account_entries.length, 2);
    assert.equal(afterHeadCleared.account_entries[0].platform, 'Claude');
    assert.equal(afterHeadCleared.account_email, 'ops.claude@example.com');
    assert.equal(afterHeadCleared.account_rt, 'sk-ant-sid01-ClaudeSessionRefreshToken_LongValue_9876543210');

    // Portable metadata digest changes whenever account_rt or secondary account_entries change
    const digestBefore = computePortableProfileMetadataDigest({ id: 'p-1', ...multiExisting });
    const digestAfterSecondaryRtEdit = computePortableProfileMetadataDigest({
        id: 'p-1',
        ...multiExisting,
        account_entries: [
            multiExisting.account_entries[0],
            { ...multiExisting.account_entries[1], rt: 'sk-ant-UPDATED-CLAUDE-VT' },
            multiExisting.account_entries[2]
        ]
    });
    assert.notEqual(digestBefore, digestAfterSecondaryRtEdit);
});

test('3. exportProfileSyncBundle / importProfileSyncBundle round-trips 3 platform entries + VT/RT intact', async () => {
    const srcRoot = path.join(tmpWorkspace, 'bundle-src');
    const dstRoot = path.join(tmpWorkspace, 'bundle-dst');
    createPopulatedProfileDir(path.join(srcRoot, 'camoufox-bundle-3acct'), 'camoufox-bundle-3acct');

    const normalized = normalizeProfileAccountFields({
        account_entries: buildThreePlatformEntries()
    });
    const srcState = {
        projects: [{ id: 'proj-ai-suite', name: 'AI Multi-Account Suite' }],
        proxies: [{
            id: 'px-us-static',
            name: 'US Static Residential',
            kind: 'socks5',
            host: '198.51.100.77',
            port: 1080,
            username: 'u1',
            password: 'p1'
        }],
        profiles: [{
            id: 'camoufox-bundle-3acct',
            name: 'Workstation #1 (Google+Claude+GPT)',
            project_id: 'proj-ai-suite',
            proxy_id: 'px-us-static',
            persona_id: 'mac-m3-pro-14-18g',
            fp_seed: 135792468,
            serial_number: 11,
            ...normalized
        }],
        trash: []
    };

    const exported = await exportProfileSyncBundle({
        state: srcState,
        profileId: 'camoufox-bundle-3acct',
        resolveProfileDir: (p) => path.join(srcRoot, p.id),
        isProfileRunning: () => false
    });

    assert.equal(exported.profile.account_rt, normalized.account_rt);
    assert.equal(exported.profile.account_entries.length, 3);
    assert.deepEqual(exported.profile.account_entries, normalized.account_entries);

    // Simulate JSON wire serialization and import into clean state
    const wireBundle = JSON.parse(JSON.stringify(exported));
    const dstState = { projects: [], proxies: [], profiles: [], trash: [] };
    const importRes = await importProfileSyncBundle({
        state: dstState,
        saveState: () => {},
        bundle: wireBundle,
        resolveProfileDir: (p) => path.join(dstRoot, p.id),
        isProfileRunning: () => false,
        mode: 'upsert'
    });

    assert.equal(importRes.ok, true);
    assert.equal(importRes.action, 'created');
    const imported = dstState.profiles.find((p) => p.id === 'camoufox-bundle-3acct');
    assert.ok(imported);
    assert.equal(imported.account_email, 'ops.google@example.com');
    assert.equal(imported.account_password, 'Goog!e Pass With Spaces#1');
    assert.equal(imported.account_totp, 'JBSWY3DPEHPK3PXP');
    assert.equal(imported.account_rt, '1//0gGoogleRefreshVtToken_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789');
    assert.deepEqual(imported.account_entries, normalized.account_entries);
    assert.ok(fs.existsSync(path.join(dstRoot, 'camoufox-bundle-3acct', 'cookies.sqlite')));

    // Also verify legacy v1.1.105 bundle import (without account_entries or account_rt) synthesizes account_entries[0]
    const legacyWireBundle = JSON.parse(JSON.stringify(exported));
    legacyWireBundle.profile.id = 'camoufox-legacy-bundle';
    delete legacyWireBundle.profile.account_entries;
    delete legacyWireBundle.profile.account_rt;
    const legacyImportRes = await importProfileSyncBundle({
        state: dstState,
        saveState: () => {},
        bundle: legacyWireBundle,
        resolveProfileDir: (p) => path.join(dstRoot, p.id),
        isProfileRunning: () => false,
        mode: 'upsert'
    });
    assert.equal(legacyImportRes.ok, true);
    const legacyImported = dstState.profiles.find((p) => p.id === 'camoufox-legacy-bundle');
    assert.equal(legacyImported.account_rt, '');
    assert.equal(legacyImported.account_entries.length, 1);
    assert.equal(legacyImported.account_entries[0].id, 'primary');
    assert.equal(legacyImported.account_entries[0].email, 'ops.google@example.com');
});

test('4. exportProfileSyncStream / importProfileSyncStream round-trips 3 platform entries + VT/RT via Zstd stream', async () => {
    const srcRoot = path.join(tmpWorkspace, 'stream-src');
    const dstRoot = path.join(tmpWorkspace, 'stream-dst');
    createPopulatedProfileDir(path.join(srcRoot, 'camoufox-stream-3acct'), 'camoufox-stream-3acct');

    const normalized = normalizeProfileAccountFields({
        account_entries: buildThreePlatformEntries()
    });
    const srcState = {
        projects: [{ id: 'proj-stream', name: 'Stream Multi-Platform' }],
        proxies: [],
        profiles: [{
            id: 'camoufox-stream-3acct',
            name: 'Stream Profile (Google+Claude+GPT)',
            project_id: 'proj-stream',
            persona_id: 'mac-m3-pro-14-18g',
            fp_seed: 246813579,
            serial_number: 22,
            ...normalized
        }],
        trash: []
    };

    const exportedStream = await exportProfileSyncStream({
        state: srcState,
        profileId: 'camoufox-stream-3acct',
        resolveProfileDir: (p) => path.join(srcRoot, p.id),
        isProfileRunning: () => false
    });

    assert.equal(exportedStream.hasDataStream, true);
    assert.ok(exportedStream.stream);
    assert.equal(exportedStream.bundle.profile.account_rt, normalized.account_rt);
    assert.deepEqual(exportedStream.bundle.profile.account_entries, normalized.account_entries);

    const dstState = { projects: [], proxies: [], profiles: [], trash: [] };
    const [importRes, archiveStats] = await Promise.all([
        importProfileSyncStream({
            state: dstState,
            saveState: () => {},
            bundle: JSON.parse(JSON.stringify(exportedStream.bundle)),
            compressedStream: exportedStream.stream,
            resolveProfileDir: (p) => path.join(dstRoot, p.id),
            isProfileRunning: () => false,
            mode: 'upsert'
        }),
        exportedStream.waitArchiveDone()
    ]);

    assert.equal(importRes.ok, true);
    assert.equal(importRes.action, 'created');
    assert.ok(archiveStats.compressedBytes > 0);

    const imported = dstState.profiles.find((p) => p.id === 'camoufox-stream-3acct');
    assert.ok(imported);
    assert.equal(imported.account_rt, normalized.account_rt);
    assert.deepEqual(imported.account_entries, normalized.account_entries);
    assert.equal(
        fs.readFileSync(path.join(dstRoot, 'camoufox-stream-3acct', 'storage', 'default', 'https+++claude.ai', 'ls', 'data.sqlite'), 'utf8'),
        'CLAUDE-GPT-GOOGLE-LOCALSTORAGE'
    );

    // Verify clientContentDigest cache-hit (archiveUnchanged=true) still exports full updated account_entries + VT
    srcState.profiles[0].account_entries[1].rt = 'sk-ant-sid01-ROTATED-CLAUDE-VT-999';
    const cachedExport = await exportProfileSyncStream({
        state: srcState,
        profileId: 'camoufox-stream-3acct',
        resolveProfileDir: (p) => path.join(srcRoot, p.id),
        isProfileRunning: () => false,
        clientContentDigest: importRes.contentDigest
    });
    assert.equal(cachedExport.archiveUnchanged, true);
    assert.equal(cachedExport.hasDataStream, false);
    assert.equal(cachedExport.bundle.profile.account_entries[1].rt, 'sk-ant-sid01-ROTATED-CLAUDE-VT-999');
});

test('5. server.mjs RPCs: save_profile, profiles, import_accounts_batch (4th token rt), autofill_profile (entryId + rt), and secret redaction', async () => {
    // 5a. save_profile + profiles list with 3 platform accounts
    const saved = await H.handleRpc('save_profile', {
        profile: {
            name: 'AI Trio Profile',
            account_entries: buildThreePlatformEntries()
        }
    });
    assert.ok(saved.id);

    const listed = await H.handleRpc('profiles', {});
    const trio = listed.find((p) => p.id === saved.id);
    assert.ok(trio);
    assert.equal(trio.account_entries.length, 3);
    assert.equal(trio.account_email, 'ops.google@example.com');
    assert.equal(trio.account_rt, '1//0gGoogleRefreshVtToken_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789');
    assert.equal(trio.account_entries[1].platform, 'Claude');
    assert.equal(trio.account_entries[2].platform, 'GPT');

    // 5b. autofill_profile entryId & field === 'rt' | 'totp' | 'password' | 'email'
    const storedProfile = H.loadState().profiles.find((p) => p.id === saved.id);
    const claudeId = trio.account_entries[1].id;
    const gptId = trio.account_entries[2].id;

    const fillGoogleDefaultRt = H.resolveProfileAutofillTarget(storedProfile, { field: 'rt' });
    assert.equal(fillGoogleDefaultRt.entryId, 'google-main');
    assert.equal(fillGoogleDefaultRt.value, '1//0gGoogleRefreshVtToken_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789');

    const fillClaudeEmail = H.resolveProfileAutofillTarget(storedProfile, { field: 'email', entryId: claudeId });
    assert.equal(fillClaudeEmail.entryId, claudeId);
    assert.equal(fillClaudeEmail.value, 'ops.claude@example.com');

    const fillClaudeTotp = H.resolveProfileAutofillTarget(storedProfile, { field: 'totp', entryId: claudeId });
    assert.match(fillClaudeTotp.value, /^\d{6}$/);

    const fillGptRt = H.resolveProfileAutofillTarget(storedProfile, { field: 'rt', entryId: gptId });
    assert.equal(fillGptRt.entryId, gptId);
    assert.ok(fillGptRt.value.startsWith('eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.'));

    // Unknown entryId falls back to entries[0] / primary
    const fillFallback = H.resolveProfileAutofillTarget(storedProfile, { field: 'email', entryId: 'non-existent-id' });
    assert.equal(fillFallback.entryId, 'google-main');
    assert.equal(fillFallback.value, 'ops.google@example.com');

    // Live RPC call when browser window is not open returns 409 AFTER validating entryId + field === 'rt'
    await assert.rejects(
        () => H.handleRpc('autofill_profile', { profileId: saved.id, field: 'rt', entryId: claudeId }),
        (err) => err?.status === 409
    );

    // 5c. import_accounts_batch supports optional 4th token `rt` in `email----pass----2fa----rt` (both raw string & item object)
    const batchRes = await H.handleRpc('import_accounts_batch', {
        autoGeo: true,
        items: [
            'batch1@gmail.com----BatchPass!1----JBSWY3DPEHPK3PXP----1//0gBatchRefreshVtToken_001',
            {
                platform: 'Claude',
                email: 'batch2@claude.ai',
                password: 'BatchPass!2',
                totp: 'KRSXG5CTMVRXEZLU',
                rt: 'sk-ant-sid01-BatchClaudeVt_002'
            },
            {
                raw: 'batch3@openai.com----BatchPass!3--------rt-without-2fa-token-003'
            }
        ]
    });
    assert.equal(batchRes.failed.length, 0);
    assert.equal(batchRes.created.length, 3);
    assert.equal(batchRes.created[0].hasRt, true);
    assert.equal(batchRes.created[2].hasTotp, false);
    assert.equal(batchRes.created[2].hasRt, true);

    const afterBatchList = await H.handleRpc('profiles', {});
    const pBatch1 = afterBatchList.find((p) => p.id === batchRes.created[0].id);
    const pBatch2 = afterBatchList.find((p) => p.id === batchRes.created[1].id);
    const pBatch3 = afterBatchList.find((p) => p.id === batchRes.created[2].id);

    assert.equal(pBatch1.account_rt, '1//0gBatchRefreshVtToken_001');
    assert.equal(pBatch1.account_entries[0].rt, '1//0gBatchRefreshVtToken_001');
    assert.equal(pBatch2.account_entries[0].platform, 'Claude');
    assert.equal(pBatch2.account_rt, 'sk-ant-sid01-BatchClaudeVt_002');
    assert.equal(pBatch3.account_totp, '');
    assert.equal(pBatch3.account_rt, 'rt-without-2fa-token-003');

    // 5d. browser-branding.mjs & server telemetry/audit secret redaction
    for (const key of ['account_rt', 'rt', 'vt', 'refresh_token']) {
        assert.ok(BRANDING_REDACTED_SECRET_KEYS.includes(key), `BRANDING_REDACTED_SECRET_KEYS must include ${key}`);
    }

    const brandingDir = fs.mkdtempSync(path.join(tmpWorkspace, 'start-page-redact-'));
    const startHtmlPath = writeProfileStartPage(brandingDir, {
        profile: trio,
        preset: { os: 'macos', deviceModel: 'MacBook Pro 14' },
        expectedSpec: {
            browserKind: 'camoufox',
            os: 'macos',
            account_password: 'TOP_SECRET_SPEC_PASSWORD',
            account_totp: 'TOP_SECRET_SPEC_TOTP',
            account_rt: 'TOP_SECRET_SPEC_ACCOUNT_RT',
            rt: 'TOP_SECRET_SPEC_RT',
            vt: 'TOP_SECRET_SPEC_VT',
            refresh_token: 'TOP_SECRET_SPEC_REFRESH_TOKEN',
            account_entries: trio.account_entries
        }
    });
    const html = fs.readFileSync(startHtmlPath, 'utf8');
    for (const forbiddenSecret of [
        'TOP_SECRET_SPEC_PASSWORD',
        'TOP_SECRET_SPEC_TOTP',
        'TOP_SECRET_SPEC_ACCOUNT_RT',
        'TOP_SECRET_SPEC_RT',
        'TOP_SECRET_SPEC_VT',
        'TOP_SECRET_SPEC_REFRESH_TOKEN',
        'Goog!e Pass With Spaces#1',
        'JBSWY3DPEHPK3PXP',
        '1//0gGoogleRefreshVtToken_ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789',
        'Claude#Secret!Password2',
        'GEZDGNBVGY3TQOJQ',
        'sk-ant-sid01-ClaudeSessionRefreshToken_LongValue_9876543210',
        'Gpt$TeamPassword!3',
        'KRSXG5CTMVRXEZLU',
        'GPT_RT_SIGNATURE_'
    ]) {
        assert.equal(html.includes(forbiddenSecret), false, `start.html leaked secret: ${forbiddenSecret}`);
    }

    const redactedSnap = redactBrandingSnapshotSecrets({
        profileId: trio.id,
        account_rt: trio.account_rt,
        vt: 'RAW_VT_SECRET',
        refresh_token: 'RAW_REFRESH_SECRET',
        account_entries: trio.account_entries
    });
    assert.equal(redactedSnap.account_rt, '[REDACTED]');
    assert.equal(redactedSnap.vt, '[REDACTED]');
    assert.equal(redactedSnap.refresh_token, '[REDACTED]');
    assert.equal(redactedSnap.account_entries[0].email, 'ops.google@example.com');
    assert.equal(redactedSnap.account_entries[0].password, '[REDACTED]');
    assert.equal(redactedSnap.account_entries[0].totp, '[REDACTED]');
    assert.equal(redactedSnap.account_entries[0].rt, '[REDACTED]');
    assert.equal(redactedSnap.account_entries[1].rt, '[REDACTED]');

    const scrubbedTelemetry = H.sanitizeRpcParamsForTelemetry('save_profile', {
        profile: {
            id: trio.id,
            account_email: trio.account_email,
            account_password: trio.account_password,
            account_totp: trio.account_totp,
            account_rt: trio.account_rt,
            account_entries: trio.account_entries
        }
    });
    const scrubbedJson = JSON.stringify(scrubbedTelemetry);
    assert.equal(scrubbedJson.includes('1//0gGoogleRefreshVtToken'), false);
    assert.equal(scrubbedJson.includes('sk-ant-sid01-ClaudeSessionRefreshToken'), false);
    assert.equal(scrubbedJson.includes('Claude#Secret!Password2'), false);

    // Ensure extractPortableProfileMetadata preserves non-secret & secret fields for authorized sync
    const portable = extractPortableProfileMetadata(trio);
    assert.equal(portable.account_rt, trio.account_rt);
    assert.equal(portable.account_entries.length, 3);
});
