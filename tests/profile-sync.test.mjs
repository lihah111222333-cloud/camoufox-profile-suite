import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';

import {
    MAX_SYNC_BUNDLE_BYTES,
    PROFILE_SYNC_FORMAT,
    ProfileSyncError,
    SYNC_ARCHIVE_CODEC_GZIP,
    SYNC_ARCHIVE_CODEC_ZSTD,
    detectArchiveCodecFromMagic,
    exportProfileSyncBundle,
    importProfileSyncBundle
} from '../fingerprint/desktop/profile-sync.mjs';
import {
    SYNC_FRAME_CONTENT_TYPE,
    createZstdDuplexManager,
    decodeSyncBinaryFrame,
    encodeSyncBinaryFrame
} from '../fingerprint/shared/zstd-duplex-dict.mjs';

function makeTempDir(prefix = 'cfx-profile-sync-test-') {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

/**
 * Craft a raw POSIX ustar .tar.gz buffer in pure JS so security tests can deterministically
 * inject path traversal (`../`), absolute paths (`/`), backslashes (`\`), symlinks (`2`),
 * and hardlinks (`1`) without host `tar` CLI rewriting them.
 */
function buildRawTar(entries) {
    const blocks = [];
    for (const entry of entries) {
        const header = Buffer.alloc(512, 0);
        const nameBuf = Buffer.from(entry.name, 'utf8');
        nameBuf.copy(header, 0, 0, Math.min(nameBuf.length, 100));

        const mode = (entry.mode ?? 0o644).toString(8).padStart(7, '0') + '\0';
        Buffer.from(mode, 'ascii').copy(header, 100);
        Buffer.from('0000000\0', 'ascii').copy(header, 108); // uid
        Buffer.from('0000000\0', 'ascii').copy(header, 116); // gid

        const payload = entry.content ? Buffer.from(entry.content) : Buffer.alloc(0);
        const typeFlag = entry.typeFlag ?? '0';
        const sizeVal = (typeFlag === '0' || typeFlag === '\0') ? payload.length : 0;
        const sizeStr = sizeVal.toString(8).padStart(11, '0') + '\0';
        Buffer.from(sizeStr, 'ascii').copy(header, 124);

        const mtime = Math.floor(Date.now() / 1000).toString(8).padStart(11, '0') + '\0';
        Buffer.from(mtime, 'ascii').copy(header, 136);

        // Checksum field filled with spaces before calculation
        header.fill(0x20, 148, 156);
        header[156] = typeFlag.charCodeAt(0);

        if (entry.linkname) {
            const linkBuf = Buffer.from(entry.linkname, 'utf8');
            linkBuf.copy(header, 157, 0, Math.min(linkBuf.length, 100));
        }

        Buffer.from('ustar\0', 'ascii').copy(header, 257);
        Buffer.from('00', 'ascii').copy(header, 263);

        let checksum = 0;
        for (let i = 0; i < 512; i += 1) checksum += header[i];
        const chkStr = checksum.toString(8).padStart(6, '0') + '\0 ';
        Buffer.from(chkStr, 'ascii').copy(header, 148);

        blocks.push(header);
        if (sizeVal > 0) {
            blocks.push(payload);
            const rem = payload.length % 512;
            if (rem !== 0) {
                blocks.push(Buffer.alloc(512 - rem, 0));
            }
        }
    }
    blocks.push(Buffer.alloc(1024, 0)); // two 512-byte EOF zero blocks
    return Buffer.concat(blocks);
}

function buildRawTarGz(entries) {
    return zlib.gzipSync(buildRawTar(entries));
}

function buildRawTarZst(entries) {
    return zlib.zstdCompressSync(buildRawTar(entries));
}

function makeBundleWithArchive(archiveBuf, overrides = {}) {
    const sha256 = crypto.createHash('sha256').update(archiveBuf).digest('hex');
    return {
        format: PROFILE_SYNC_FORMAT,
        exportedAt: new Date().toISOString(),
        profile: {
            id: 'camoufox-sec-test-1',
            name: 'Security Test Profile',
            notes: '',
            status: 'ready',
            tags: ['test'],
            persona_id: 'mac-m3-pro-14-18g',
            overrides: {},
            fp_seed: 123456,
            timezone: 'America/New_York',
            languages: ['en-US'],
            start_urls: [],
            blocklists: [],
            account_email: '',
            account_password: '',
            account_totp: '',
            network: null,
            serial_number: 1,
            created_at: '2026-01-01T00:00:00.000Z',
            updated_at: '2026-01-01T00:00:00.000Z',
            project_id: null,
            ...(overrides.profile || {})
        },
        project: overrides.project ?? null,
        proxy: overrides.proxy ?? null,
        dataArchiveBase64: archiveBuf.toString('base64'),
        dataArchiveSha256: overrides.dataArchiveSha256 ?? sha256,
        dataArchiveBytes: overrides.dataArchiveBytes ?? archiveBuf.length
    };
}

function createPopulatedProfileDir(rootDir) {
    fs.mkdirSync(rootDir, { recursive: true, mode: 0o700 });
    // Preserved real Firefox/Camoufox files
    fs.writeFileSync(path.join(rootDir, 'profile.json'), JSON.stringify({ id: 'camoufox-src-001', profileId: 'camoufox-src-001', os: 'macos' }));
    fs.writeFileSync(path.join(rootDir, 'cookies.sqlite'), 'SQLITE-COOKIES-PAYLOAD');
    fs.writeFileSync(path.join(rootDir, 'prefs.js'), 'user_pref("browser.startup.page", 3);\n');
    const storageDir = path.join(rootDir, 'storage', 'default', 'https+++accounts.google.com', 'ls');
    fs.mkdirSync(storageDir, { recursive: true });
    fs.writeFileSync(path.join(storageDir, 'data.sqlite'), 'LOCALSTORAGE-SESSION-TOKEN');
    const extDir = path.join(rootDir, 'extensions');
    fs.mkdirSync(extDir, { recursive: true });
    fs.writeFileSync(path.join(extDir, 'helper@camoufox.local.xpi'), 'XPI-BINARY');
    // Benign file whose name merely contains "lock" must NOT be excluded
    fs.writeFileSync(path.join(rootDir, 'blocklist.json'), '{"ok":true}');

    // Volatile caches & lock files that MUST be excluded (both top-level and nested)
    const excludedDirs = [
        'cache2/entries',
        'browser-data/cache2/doomed',
        'startupCache',
        'shader-cache',
        'jumpListCache',
        'thumbnails',
        'minidumps',
        'crashes',
        'Crash Reports/events'
    ];
    for (const relDir of excludedDirs) {
        const full = path.join(rootDir, relDir);
        fs.mkdirSync(full, { recursive: true });
        fs.writeFileSync(path.join(full, 'junk.bin'), 'VOLATILE-CACHE');
    }
    const excludedFiles = [
        'parent.lock',
        '.parentlock',
        'browser-data/parent.lock',
        '.DS_Store',
        'storage/.DS_Store',
        'session.tmp',
        'storage/temp-write.tmp'
    ];
    for (const relFile of excludedFiles) {
        const full = path.join(rootDir, relFile);
        fs.mkdirSync(path.dirname(full), { recursive: true });
        fs.writeFileSync(full, 'LOCK-OR-TMP');
    }
    // Real Linux Firefox uses a dangling symlink named `lock` pointing to `127.0.1.1:+<pid>`
    fs.symlinkSync('127.0.1.1:+99999', path.join(rootDir, 'lock'));
    fs.mkdirSync(path.join(rootDir, 'browser-data'), { recursive: true });
    fs.symlinkSync('127.0.1.1:+99999', path.join(rootDir, 'browser-data', 'lock'));
}

test('MAX_SYNC_BUNDLE_BYTES is 128 MB', () => {
    assert.equal(MAX_SYNC_BUNDLE_BYTES, 128 * 1024 * 1024);
});

test('full export + import round-trip preserves metadata, account secrets, proxy dedup, project creation, and profile files while skipping caches/locks', async () => {
    const tmp = makeTempDir();
    try {
        const srcProfilesRoot = path.join(tmp, 'src-profiles');
        const dstProfilesRoot = path.join(tmp, 'dst-profiles');
        const srcProfileDir = path.join(srcProfilesRoot, 'camoufox-src-001');
        createPopulatedProfileDir(srcProfileDir);

        const srcState = {
            projects: [{ id: 'proj-gmail-1', name: 'Gmail US Batch', origin: 'local' }],
            proxies: [{
                id: 'proxy-us-001',
                name: 'US Residential #1',
                kind: 'socks5',
                host: '203.0.113.45',
                port: 1080,
                username: 'alice',
                password: 'secret-proxy-password',
                last_country: 'US',
                last_ip: '203.0.113.45',
                last_timezone: 'America/New_York',
                last_lat: 40.7128,
                last_lon: -74.006,
                rotate_url: 'https://rotate.example.com/1',
                checker_url: null
            }],
            profiles: [{
                id: 'camoufox-src-001',
                name: 'Gmail Alice #7',
                notes: 'Primary warm account',
                status: 'active',
                tags: ['gmail', 'us', 'warm'],
                persona_id: 'mac-m3-pro-14-18g',
                overrides: { screen: { width: 1512, height: 982, device_pixel_ratio: 2 } },
                fp_seed: 987654321,
                timezone: 'America/New_York',
                languages: ['en-US', 'en'],
                start_urls: ['https://mail.google.com'],
                blocklists: ['ads'],
                account_email: 'alice.warm@gmail.com',
                account_password: 'SuperSecretPassword!23',
                account_totp: 'JBSWY3DPEHPK3PXP',
                network: { dns_disguise: 'xfrpc-private-dns', block_webrtc: true },
                serial_number: 7,
                created_at: '2026-05-01T10:00:00.000Z',
                updated_at: '2026-05-02T12:00:00.000Z',
                project_id: 'proj-gmail-1',
                proxy_id: 'proxy-us-001',
                // Ephemeral runtime fields that MUST NOT be exported
                running: true,
                pid: 42424,
                opened_at: '2026-05-02T12:05:00.000Z',
                active_stream: { token: 'ephemeral-stream-token' }
            }]
        };

        const bundle = await exportProfileSyncBundle({
            state: srcState,
            profileId: 'camoufox-src-001',
            resolveProfileDir: (p) => path.join(srcProfilesRoot, p.id),
            isProfileRunning: () => false
        });

        assert.equal(bundle.format, 'camoufox-profile-sync-v1');
        assert.ok(bundle.exportedAt);
        assert.equal(bundle.profile.id, 'camoufox-src-001');
        assert.equal(bundle.profile.account_email, 'alice.warm@gmail.com');
        assert.equal(bundle.profile.account_password, 'SuperSecretPassword!23');
        assert.equal(bundle.profile.account_totp, 'JBSWY3DPEHPK3PXP');
        assert.deepEqual(bundle.profile.network, { dns_disguise: 'xfrpc-private-dns', block_webrtc: true });
        assert.equal(bundle.profile.serial_number, 7);
        assert.equal('running' in bundle.profile, false);
        assert.equal('pid' in bundle.profile, false);
        assert.equal('opened_at' in bundle.profile, false);
        assert.equal('active_stream' in bundle.profile, false);
        assert.deepEqual(bundle.project, { id: 'proj-gmail-1', name: 'Gmail US Batch' });
        assert.equal(bundle.proxy.host, '203.0.113.45');
        assert.equal(bundle.proxy.password, 'secret-proxy-password');
        assert.ok(bundle.dataArchiveBase64 && bundle.dataArchiveBytes > 0);
        assert.match(bundle.dataArchiveSha256, /^[a-f0-9]{64}$/);

        // Simulate HTTP JSON transport before importing into a brand-new empty target state
        const wireBundle = JSON.parse(JSON.stringify(bundle));
        const dstState = { projects: [], proxies: [], profiles: [], trash: [] };
        let savedCount = 0;
        const importRes = await importProfileSyncBundle({
            state: dstState,
            saveState: () => { savedCount += 1; },
            bundle: wireBundle,
            resolveProfileDir: (p) => path.join(dstProfilesRoot, p.id),
            isProfileRunning: () => false,
            mode: 'upsert'
        });

        assert.equal(importRes.ok, true);
        assert.equal(importRes.action, 'created');
        assert.equal(importRes.profileId, 'camoufox-src-001');
        assert.equal(importRes.profileName, 'Gmail Alice #7');
        assert.equal(importRes.projectId, 'proj-gmail-1');
        assert.equal(importRes.proxyId, 'proxy-us-001');
        assert.equal(importRes.dataBytes, bundle.dataArchiveBytes);
        assert.equal(savedCount, 1);

        // Verify project & proxy created in target state
        assert.equal(dstState.projects.length, 1);
        assert.equal(dstState.projects[0].name, 'Gmail US Batch');
        assert.equal(dstState.proxies.length, 1);
        assert.equal(dstState.proxies[0].host, '203.0.113.45');

        // Verify metadata & account secrets preserved
        const imported = dstState.profiles.find((p) => p.id === 'camoufox-src-001');
        assert.ok(imported);
        assert.equal(imported.account_email, 'alice.warm@gmail.com');
        assert.equal(imported.account_password, 'SuperSecretPassword!23');
        assert.equal(imported.account_totp, 'JBSWY3DPEHPK3PXP');
        assert.equal(imported.fp_seed, 987654321);
        assert.deepEqual(imported.tags, ['gmail', 'us', 'warm']);
        assert.deepEqual(imported.network, { dns_disguise: 'xfrpc-private-dns', block_webrtc: true });

        // Verify on-disk files preserved & 0o700 permissions applied
        const dstDir = path.join(dstProfilesRoot, 'camoufox-src-001');
        assert.equal(fs.statSync(dstDir).mode & 0o777, 0o700);
        assert.equal(fs.readFileSync(path.join(dstDir, 'cookies.sqlite'), 'utf8'), 'SQLITE-COOKIES-PAYLOAD');
        assert.equal(
            fs.readFileSync(path.join(dstDir, 'storage', 'default', 'https+++accounts.google.com', 'ls', 'data.sqlite'), 'utf8'),
            'LOCALSTORAGE-SESSION-TOKEN'
        );
        assert.equal(fs.readFileSync(path.join(dstDir, 'extensions', 'helper@camoufox.local.xpi'), 'utf8'), 'XPI-BINARY');
        assert.equal(fs.readFileSync(path.join(dstDir, 'blocklist.json'), 'utf8'), '{"ok":true}');

        // Verify ALL volatile caches & lock files were excluded
        for (const excluded of [
            'cache2',
            'browser-data/cache2',
            'startupCache',
            'shader-cache',
            'jumpListCache',
            'thumbnails',
            'minidumps',
            'crashes',
            'Crash Reports',
            'parent.lock',
            '.parentlock',
            'lock',
            'browser-data/lock',
            'browser-data/parent.lock',
            '.DS_Store',
            'storage/.DS_Store',
            'session.tmp',
            'storage/temp-write.tmp'
        ]) {
            assert.equal(fs.existsSync(path.join(dstDir, excluded)), false, `Expected excluded path to be omitted: ${excluded}`);
        }
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('proxy deduplication reuses matching endpoint and generates fresh UUID on ID collision with different proxy', async () => {
    const tmp = makeTempDir();
    try {
        const dstProfilesRoot = path.join(tmp, 'dst-profiles');
        const archiveBuf = buildRawTarGz([{ name: 'cookies.sqlite', content: 'COOKIE-1' }]);

        // 1. Different proxy ID, identical (kind, host, port, username, password) -> reuses existing proxy
        const state1 = {
            projects: [{ id: 'existing-proj', name: 'Target Group' }],
            proxies: [{
                id: 'local-proxy-existing',
                name: 'Existing Local Proxy',
                kind: 'socks5',
                host: '198.51.100.9',
                port: 1080,
                username: 'u1',
                password: 'p1'
            }],
            profiles: [],
            trash: []
        };
        const bundle1 = makeBundleWithArchive(archiveBuf, {
            profile: { id: 'camoufox-dedup-1', project_id: 'other-proj' },
            project: { id: 'other-proj', name: 'Other Group' },
            proxy: {
                id: 'remote-proxy-different-id',
                name: 'Remote Proxy Copy',
                kind: 'socks5h', // normalizes to socks5
                host: '198.51.100.9',
                port: 1080,
                username: 'u1',
                password: 'p1'
            }
        });
        const res1 = await importProfileSyncBundle({
            state: state1,
            saveState: () => {},
            bundle: bundle1,
            resolveProfileDir: (p) => path.join(dstProfilesRoot, p.id),
            isProfileRunning: () => false,
            targetProjectId: 'existing-proj'
        });
        assert.equal(res1.proxyId, 'local-proxy-existing');
        assert.equal(state1.proxies.length, 1);
        assert.equal(res1.projectId, 'existing-proj');

        // 2. Same proxy ID, DIFFERENT endpoint -> must NOT overwrite existing proxy; inserts new proxy with fresh UUID
        // Also verify project reuse by name when project ID differs and targetProjectId is omitted
        const state2 = {
            projects: [{ id: 'local-proj-by-name', name: 'Batch Alpha', origin: 'local' }],
            proxies: [{
                id: 'shared-id-collision',
                name: 'Local Proxy A',
                kind: 'http',
                host: '198.51.100.10',
                port: 8080,
                username: 'a',
                password: 'b'
            }],
            profiles: [],
            trash: []
        };
        const bundle2 = makeBundleWithArchive(archiveBuf, {
            profile: { id: 'camoufox-dedup-2', project_id: 'remote-proj-id' },
            project: { id: 'remote-proj-id', name: 'batch alpha' },
            proxy: {
                id: 'shared-id-collision',
                name: 'Remote Proxy B',
                kind: 'socks5',
                host: '203.0.113.99',
                port: 9050,
                username: 'x',
                password: 'y'
            }
        });
        const res2 = await importProfileSyncBundle({
            state: state2,
            saveState: () => {},
            bundle: bundle2,
            resolveProfileDir: (p) => path.join(dstProfilesRoot, p.id),
            isProfileRunning: () => false
        });
        assert.equal(res2.projectId, 'local-proj-by-name');
        assert.equal(state2.projects.length, 1);
        assert.equal(state2.proxies.length, 2);
        assert.notEqual(res2.proxyId, 'shared-id-collision');
        const originalProxy = state2.proxies.find((p) => p.id === 'shared-id-collision');
        assert.equal(originalProxy.host, '198.51.100.10');
        const insertedProxy = state2.proxies.find((p) => p.id === res2.proxyId);
        assert.equal(insertedProxy.host, '203.0.113.99');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('upsert updates existing profile atomically and clone creates a coexisting copy with new camoufox-<short> ID', async () => {
    const tmp = makeTempDir();
    try {
        const profilesRoot = path.join(tmp, 'profiles');
        const origDir = path.join(profilesRoot, 'camoufox-orig-1');
        fs.mkdirSync(origDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(origDir, 'stale.txt'), 'OLD-STALE-FILE');
        fs.writeFileSync(path.join(origDir, 'cookies.sqlite'), 'OLD-COOKIES');

        const state = {
            projects: [{ id: 'p-1', name: 'Ops Team' }],
            proxies: [],
            profiles: [{
                id: 'camoufox-orig-1',
                name: 'Original Profile',
                serial_number: 5,
                notes: 'old notes',
                tags: ['old'],
                project_id: 'p-1',
                proxy_id: null
            }],
            trash: []
        };

        const updatedArchive = buildRawTarGz([
            { name: 'cookies.sqlite', content: 'FRESH-COOKIES-V2' },
            { name: 'profile.json', content: JSON.stringify({ id: 'camoufox-orig-1', profileId: 'camoufox-orig-1' }) }
        ]);
        const bundle = makeBundleWithArchive(updatedArchive, {
            profile: {
                id: 'camoufox-orig-1',
                name: 'Updated Profile',
                notes: 'synced notes',
                serial_number: 99,
                project_id: 'p-1'
            },
            project: { id: 'p-1', name: 'Ops Team' }
        });

        // 1. upsert overwrites existing profile and swaps directory atomically
        const upsertRes = await importProfileSyncBundle({
            state,
            saveState: () => {},
            bundle,
            resolveProfileDir: (p) => path.join(profilesRoot, p.id),
            isProfileRunning: () => false,
            mode: 'upsert'
        });
        assert.equal(upsertRes.action, 'updated');
        assert.equal(upsertRes.profileId, 'camoufox-orig-1');
        assert.equal(state.profiles.length, 1);
        assert.equal(state.profiles[0].notes, 'synced notes');
        assert.equal(state.profiles[0].serial_number, 5); // preserves existing serial number on upsert
        assert.equal(fs.readFileSync(path.join(origDir, 'cookies.sqlite'), 'utf8'), 'FRESH-COOKIES-V2');
        assert.equal(fs.existsSync(path.join(origDir, 'stale.txt')), false);

        // 2. clone creates a brand-new camoufox-<short> ID so both copies coexist
        const cloneRes = await importProfileSyncBundle({
            state,
            saveState: () => {},
            bundle,
            resolveProfileDir: (p) => path.join(profilesRoot, p.id),
            isProfileRunning: () => false,
            mode: 'clone'
        });
        assert.equal(cloneRes.action, 'cloned');
        assert.match(cloneRes.profileId, /^camoufox-[0-9a-f-]+$/);
        assert.notEqual(cloneRes.profileId, 'camoufox-orig-1');
        assert.equal(state.profiles.length, 2);

        const clonedProfile = state.profiles.find((p) => p.id === cloneRes.profileId);
        assert.ok(clonedProfile);
        assert.notEqual(clonedProfile.serial_number, 5);

        const clonedDir = path.join(profilesRoot, cloneRes.profileId);
        assert.equal(fs.readFileSync(path.join(clonedDir, 'cookies.sqlite'), 'utf8'), 'FRESH-COOKIES-V2');
        // Cloned profile.json has its ID rewritten to match the new cloned profile ID
        const clonedDiskMeta = JSON.parse(fs.readFileSync(path.join(clonedDir, 'profile.json'), 'utf8'));
        assert.equal(clonedDiskMeta.id, cloneRes.profileId);
        assert.equal(clonedDiskMeta.profileId, cloneRes.profileId);
        // Original profile directory still untouched
        assert.equal(fs.readFileSync(path.join(origDir, 'cookies.sqlite'), 'utf8'), 'FRESH-COOKIES-V2');
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('export handles missing profile dir cleanly and returns 404 / 409 for missing or running profiles', async () => {
    const tmp = makeTempDir();
    try {
        const state = {
            projects: [],
            proxies: [],
            profiles: [{ id: 'camoufox-empty-1', name: 'No Disk Yet' }]
        };

        // 404 when profile not found
        await assert.rejects(
            () => exportProfileSyncBundle({
                state,
                profileId: 'camoufox-does-not-exist',
                resolveProfileDir: (p) => path.join(tmp, p.id),
                isProfileRunning: () => false
            }),
            (err) => err instanceof ProfileSyncError && err.status === 404
        );

        // 409 when profile is running on export
        await assert.rejects(
            () => exportProfileSyncBundle({
                state,
                profileId: 'camoufox-empty-1',
                resolveProfileDir: (p) => path.join(tmp, p.id),
                isProfileRunning: (id) => id === 'camoufox-empty-1'
            }),
            (err) => err instanceof ProfileSyncError && err.status === 409 && err.message.includes('请先关闭该浏览器环境再同步')
        );

        // Export when directory does not exist on disk -> null archive & 0 bytes
        const bundle = await exportProfileSyncBundle({
            state,
            profileId: 'camoufox-empty-1',
            resolveProfileDir: (p) => path.join(tmp, 'nonexistent', p.id),
            isProfileRunning: () => false
        });
        assert.equal(bundle.dataArchiveBase64, null);
        assert.equal(bundle.dataArchiveSha256, null);
        assert.equal(bundle.dataArchiveBytes, 0);

        // 409 when target profile is running on import
        await assert.rejects(
            () => importProfileSyncBundle({
                state,
                saveState: () => {},
                bundle,
                resolveProfileDir: (p) => path.join(tmp, p.id),
                isProfileRunning: (id) => id === 'camoufox-empty-1',
                mode: 'upsert'
            }),
            (err) => err instanceof ProfileSyncError && err.status === 409
        );
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('security rejections block SHA-256 mismatch, oversized archives, path traversal, absolute paths, backslashes, symlinks, and hardlinks without touching live dir', async () => {
    const tmp = makeTempDir();
    try {
        const profilesRoot = path.join(tmp, 'profiles');
        const liveDir = path.join(profilesRoot, 'camoufox-sec-test-1');
        fs.mkdirSync(liveDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(liveDir, 'precious.txt'), 'DO-NOT-TOUCH');

        const makeFreshState = () => ({
            projects: [],
            proxies: [],
            profiles: [{ id: 'camoufox-sec-test-1', name: 'Live Profile', serial_number: 1 }],
            trash: []
        });

        const assertLiveUntouched = (state, saveCalls) => {
            assert.equal(saveCalls, 0);
            assert.equal(fs.readFileSync(path.join(liveDir, 'precious.txt'), 'utf8'), 'DO-NOT-TOUCH');
            assert.equal(state.profiles[0].name, 'Live Profile');
        };

        // 1. SHA-256 mismatch
        {
            const state = makeFreshState();
            let saves = 0;
            const goodTar = buildRawTarGz([{ name: 'cookies.sqlite', content: 'abc' }]);
            const badShaBundle = makeBundleWithArchive(goodTar, {
                dataArchiveSha256: '0'.repeat(64)
            });
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle: badShaBundle,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'archive_sha256_mismatch'
            );
            assertLiveUntouched(state, saves);
        }

        // 2. Exceeding MAX_SYNC_BUNDLE_BYTES (fast pre-decode guard)
        {
            const state = makeFreshState();
            let saves = 0;
            const oversizedB64 = 'A'.repeat(Math.ceil(((MAX_SYNC_BUNDLE_BYTES + 1024) * 4) / 3 / 4) * 4);
            const hugeBundle = {
                format: PROFILE_SYNC_FORMAT,
                exportedAt: new Date().toISOString(),
                profile: { id: 'camoufox-sec-test-1', name: 'Huge' },
                project: null,
                proxy: null,
                dataArchiveBase64: oversizedB64,
                dataArchiveSha256: 'a'.repeat(64),
                dataArchiveBytes: MAX_SYNC_BUNDLE_BYTES + 1024
            };
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle: hugeBundle,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 413 && err.code === 'bundle_too_large'
            );
            assertLiveUntouched(state, saves);
        }

        // 3. Path traversal (`../escape.txt` and `sub/../../escape.txt`)
        for (const badPath of ['../escape.txt', 'sub/../../escape.txt']) {
            const state = makeFreshState();
            let saves = 0;
            const traversalTar = buildRawTarGz([{ name: badPath, content: 'pwn' }]);
            const bundle = makeBundleWithArchive(traversalTar);
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'archive_path_traversal'
            );
            assertLiveUntouched(state, saves);
        }

        // 4. Absolute path (`/etc/evil.txt`)
        {
            const state = makeFreshState();
            let saves = 0;
            const absTar = buildRawTarGz([{ name: '/etc/evil.txt', content: 'pwn' }]);
            const bundle = makeBundleWithArchive(absTar);
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'archive_absolute_path'
            );
            assertLiveUntouched(state, saves);
        }

        // 5. Backslash path (`dir\\evil.txt`)
        {
            const state = makeFreshState();
            let saves = 0;
            const bsTar = buildRawTarGz([{ name: 'dir\\evil.txt', content: 'pwn' }]);
            const bundle = makeBundleWithArchive(bsTar);
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'archive_invalid_path'
            );
            assertLiveUntouched(state, saves);
        }

        // 6. Symlink (`tar -czf` real symlink + raw ustar symlink)
        {
            const state = makeFreshState();
            let saves = 0;
            const symSrc = path.join(tmp, 'sym-src');
            fs.mkdirSync(symSrc, { recursive: true });
            fs.symlinkSync('/etc/passwd', path.join(symSrc, 'leak-link'));
            const symTarPath = path.join(tmp, 'sym.tar.gz');
            execFileSync('tar', ['-czf', symTarPath, '-C', symSrc, '.'], { stdio: 'pipe' });
            const symBundle = makeBundleWithArchive(fs.readFileSync(symTarPath));
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle: symBundle,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'archive_symlink_rejected'
            );
            assertLiveUntouched(state, saves);
        }

        // 7. Hardlink (`tar -czf` real hardlink + raw ustar hardlink)
        {
            const state = makeFreshState();
            let saves = 0;
            const hlSrc = path.join(tmp, 'hl-src');
            fs.mkdirSync(hlSrc, { recursive: true });
            fs.writeFileSync(path.join(hlSrc, 'real.txt'), 'REAL-CONTENT');
            fs.linkSync(path.join(hlSrc, 'real.txt'), path.join(hlSrc, 'hard.txt'));
            const hlTarPath = path.join(tmp, 'hl.tar.gz');
            execFileSync('tar', ['-czf', hlTarPath, '-C', hlSrc, '.'], { stdio: 'pipe' });
            const hlBundle = makeBundleWithArchive(fs.readFileSync(hlTarPath));
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle: hlBundle,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'archive_hardlink_rejected'
            );
            assertLiveUntouched(state, saves);
        }

        // 8. Invalid bundle format and malicious profile.id traversal
        {
            const state = makeFreshState();
            let saves = 0;
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle: { format: 'unknown-v99', profile: { id: 'camoufox-sec-test-1' } },
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'invalid_bundle_format'
            );
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle: { format: PROFILE_SYNC_FORMAT, profile: { id: '../escape' } },
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false,
                    mode: 'upsert'
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'invalid_profile_id'
            );
            assertLiveUntouched(state, saves);
        }
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('import rolls back both directory swap and state mutations when saveState fails', async () => {
    const tmp = makeTempDir();
    try {
        const profilesRoot = path.join(tmp, 'profiles');
        const liveDir = path.join(profilesRoot, 'camoufox-rollback-1');
        fs.mkdirSync(liveDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(liveDir, 'cookies.sqlite'), 'BEFORE-ROLLBACK');

        const state = {
            projects: [],
            proxies: [],
            profiles: [{
                id: 'camoufox-rollback-1',
                name: 'Before Name',
                serial_number: 3,
                notes: 'before'
            }],
            trash: []
        };

        const archiveBuf = buildRawTarGz([{ name: 'cookies.sqlite', content: 'AFTER-MUTATION' }]);
        const bundle = makeBundleWithArchive(archiveBuf, {
            profile: { id: 'camoufox-rollback-1', name: 'After Name', notes: 'after' },
            project: { id: 'new-proj', name: 'Should Rollback Project' },
            proxy: { id: 'new-px', name: 'Should Rollback Proxy', kind: 'http', host: '198.51.100.77', port: 8080 }
        });

        await assert.rejects(
            () => importProfileSyncBundle({
                state,
                saveState: () => { throw new Error('Simulated disk full on saveState'); },
                bundle,
                resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                isProfileRunning: () => false,
                mode: 'upsert'
            }),
            /Simulated disk full/
        );

        // Both filesystem and state must be rolled back to exact pre-import values
        assert.equal(fs.readFileSync(path.join(liveDir, 'cookies.sqlite'), 'utf8'), 'BEFORE-ROLLBACK');
        assert.equal(state.profiles[0].name, 'Before Name');
        assert.equal(state.profiles[0].notes, 'before');
        assert.equal(state.projects.length, 0);
        assert.equal(state.proxies.length, 0);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('tar.zst default export/import round-trip skips extended regenerable caches, supports zero-base64 binary buffer, and preserves legacy tar.gz compatibility', async () => {
    const tmp = makeTempDir('cfx-zst-sync-');
    try {
        const srcRoot = path.join(tmp, 'src');
        const dstRoot = path.join(tmp, 'dst');
        const srcDir = path.join(srcRoot, 'camoufox-zst-001');
        createPopulatedProfileDir(srcDir);

        // Essential persistent files that MUST be preserved
        fs.writeFileSync(path.join(srcDir, 'places.sqlite'), 'SQLITE-PLACES-HISTORY');

        // Newly excluded regenerable browser cache / telemetry directories
        const newlyExcluded = [
            'safebrowsing/google4',
            'storage/temporary/https+++cdn.example.com',
            'storage/to-be-removed/old-origin',
            'datareporting/archived',
            'saved-telemetry-pings',
            'bookmarkbackups',
            'sessionstore-backups',
            'weave/logs'
        ];
        for (const rel of newlyExcluded) {
            const full = path.join(srcDir, rel);
            fs.mkdirSync(full, { recursive: true });
            fs.writeFileSync(path.join(full, 'regenerable.dat'), 'REGENERABLE-BLOAT'.repeat(200));
        }

        const srcState = {
            projects: [{ id: 'p-zst', name: 'Zstd Group' }],
            proxies: [],
            profiles: [{ id: 'camoufox-zst-001', name: 'Zstd Profile', project_id: 'p-zst' }]
        };

        // 1. Default export with returnBinaryBuffer: true (zero base64!)
        const zstBundle = await exportProfileSyncBundle({
            state: srcState,
            profileId: 'camoufox-zst-001',
            resolveProfileDir: (p) => path.join(srcRoot, p.id),
            isProfileRunning: () => false,
            returnBinaryBuffer: true
        });
        assert.equal(zstBundle.dataArchiveCodec, SYNC_ARCHIVE_CODEC_ZSTD);
        assert.equal(zstBundle.dataArchiveBase64, null);
        assert.ok(Buffer.isBuffer(zstBundle.archiveBuffer));
        assert.equal(detectArchiveCodecFromMagic(zstBundle.archiveBuffer), SYNC_ARCHIVE_CODEC_ZSTD);
        assert.equal(zstBundle.archiveBuffer[0], 0x28);
        assert.equal(zstBundle.archiveBuffer[1], 0xb5);
        assert.equal(zstBundle.archiveBuffer[2], 0x2f);
        assert.equal(zstBundle.archiveBuffer[3], 0xfd);
        assert.ok(zstBundle.dataArchiveRawBytes > 0);
        assert.equal(zstBundle.dataArchiveBytes, zstBundle.archiveBuffer.length);
        // archiveBuffer is non-enumerable so JSON.stringify never leaks raw bytes
        assert.equal('archiveBuffer' in JSON.parse(JSON.stringify(zstBundle)), false);

        // Import using archiveBuffer directly (zero base64 decode!)
        const dstState = { projects: [], proxies: [], profiles: [], trash: [] };
        const zstImport = await importProfileSyncBundle({
            state: dstState,
            saveState: () => {},
            bundle: JSON.parse(JSON.stringify(zstBundle)),
            archiveBuffer: zstBundle.archiveBuffer,
            resolveProfileDir: (p) => path.join(dstRoot, p.id),
            isProfileRunning: () => false
        });
        assert.equal(zstImport.ok, true);
        assert.equal(zstImport.codec, SYNC_ARCHIVE_CODEC_ZSTD);
        assert.equal(zstImport.rawBytes, zstBundle.dataArchiveRawBytes);
        assert.equal(zstImport.dataBytes, zstBundle.dataArchiveBytes);

        const dstDir = path.join(dstRoot, 'camoufox-zst-001');
        assert.equal(fs.readFileSync(path.join(dstDir, 'cookies.sqlite'), 'utf8'), 'SQLITE-COOKIES-PAYLOAD');
        assert.equal(fs.readFileSync(path.join(dstDir, 'places.sqlite'), 'utf8'), 'SQLITE-PLACES-HISTORY');
        assert.equal(
            fs.readFileSync(path.join(dstDir, 'storage', 'default', 'https+++accounts.google.com', 'ls', 'data.sqlite'), 'utf8'),
            'LOCALSTORAGE-SESSION-TOKEN'
        );
        for (const rel of [
            'safebrowsing',
            'storage/temporary',
            'storage/to-be-removed',
            'datareporting',
            'saved-telemetry-pings',
            'bookmarkbackups',
            'sessionstore-backups',
            'weave/logs',
            'cache2'
        ]) {
            assert.equal(fs.existsSync(path.join(dstDir, rel)), false, `Expected excluded path omitted: ${rel}`);
        }

        // 2. Legacy tar.gz override still exports & imports cleanly
        const gzBundle = await exportProfileSyncBundle({
            state: srcState,
            profileId: 'camoufox-zst-001',
            resolveProfileDir: (p) => path.join(srcRoot, p.id),
            isProfileRunning: () => false,
            archiveCodec: SYNC_ARCHIVE_CODEC_GZIP
        });
        assert.equal(gzBundle.dataArchiveCodec, SYNC_ARCHIVE_CODEC_GZIP);
        assert.ok(gzBundle.dataArchiveBase64);
        const gzBuf = Buffer.from(gzBundle.dataArchiveBase64, 'base64');
        assert.equal(detectArchiveCodecFromMagic(gzBuf), SYNC_ARCHIVE_CODEC_GZIP);

        const gzDstState = { projects: [], proxies: [], profiles: [], trash: [] };
        const gzImport = await importProfileSyncBundle({
            state: gzDstState,
            saveState: () => {},
            bundle: gzBundle,
            resolveProfileDir: (p) => path.join(tmp, 'dst-gz', p.id),
            isProfileRunning: () => false
        });
        assert.equal(gzImport.ok, true);
        assert.equal(gzImport.codec, SYNC_ARCHIVE_CODEC_GZIP);

        // 3. Unknown archive magic is rejected with 400 archive_corrupt
        const junkBuf = Buffer.from('NOT-A-VALID-ZSTD-OR-GZIP-ARCHIVE-0000');
        const junkBundle = makeBundleWithArchive(junkBuf);
        await assert.rejects(
            () => importProfileSyncBundle({
                state: { projects: [], proxies: [], profiles: [], trash: [] },
                saveState: () => {},
                bundle: junkBundle,
                resolveProfileDir: (p) => path.join(tmp, 'dst-junk', p.id),
                isProfileRunning: () => false
            }),
            (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === 'archive_corrupt'
        );
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('tar.zst security audit rejects symlinks, hardlinks, path traversal, absolute paths, and backslashes before touching live dir', async () => {
    const tmp = makeTempDir('cfx-zst-sec-');
    try {
        const profilesRoot = path.join(tmp, 'profiles');
        const liveDir = path.join(profilesRoot, 'camoufox-sec-test-1');
        fs.mkdirSync(liveDir, { recursive: true, mode: 0o700 });
        fs.writeFileSync(path.join(liveDir, 'precious.txt'), 'KEEP-SAFE');

        const cases = [
            { label: 'traversal', entries: [{ name: '../escape.txt', content: 'pwn' }], code: 'archive_path_traversal' },
            { label: 'nested-traversal', entries: [{ name: 'a/../../escape.txt', content: 'pwn' }], code: 'archive_path_traversal' },
            { label: 'absolute', entries: [{ name: '/etc/evil.txt', content: 'pwn' }], code: 'archive_absolute_path' },
            { label: 'backslash', entries: [{ name: 'dir\\evil.txt', content: 'pwn' }], code: 'archive_invalid_path' },
            { label: 'symlink', entries: [{ name: 'bad-link', typeFlag: '2', linkname: '/etc/passwd' }], code: 'archive_symlink_rejected' },
            { label: 'hardlink', entries: [{ name: 'a.txt', content: 'x' }, { name: 'b.txt', typeFlag: '1', linkname: 'a.txt' }], code: 'archive_hardlink_rejected' }
        ];

        for (const tc of cases) {
            const state = {
                projects: [],
                proxies: [],
                profiles: [{ id: 'camoufox-sec-test-1', name: 'Live', serial_number: 1 }],
                trash: []
            };
            let saves = 0;
            const zstBuf = buildRawTarZst(tc.entries);
            const bundle = makeBundleWithArchive(zstBuf, { dataArchiveCodec: SYNC_ARCHIVE_CODEC_ZSTD });
            bundle.dataArchiveBase64 = null;
            await assert.rejects(
                () => importProfileSyncBundle({
                    state,
                    saveState: () => { saves += 1; },
                    bundle,
                    archiveBuffer: zstBuf,
                    resolveProfileDir: (p) => path.join(profilesRoot, p.id),
                    isProfileRunning: () => false
                }),
                (err) => err instanceof ProfileSyncError && err.status === 400 && err.code === tc.code,
                `Expected ${tc.label} tar.zst to fail with ${tc.code}`
            );
            assert.equal(saves, 0);
            assert.equal(fs.readFileSync(path.join(liveDir, 'precious.txt'), 'utf8'), 'KEEP-SAFE');
        }
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('CFXS binary sync frame round-trip with xfrpc zstd-duplex-dict and realistic Firefox profile compression benchmark', async () => {
    const tmp = makeTempDir('cfx-zst-bench-');
    try {
        // Build a realistic Firefox/Camoufox profile fixture with SQLite pages, JSON prefs,
        // IndexedDB/localStorage, extensions, and regenerable caches.
        const profileDir = path.join(tmp, 'profile-realistic');
        fs.mkdirSync(profileDir, { recursive: true });

        // 1. Realistic SQLite-like files with repeated B-tree page headers, domains, & JSON payloads
        const sqlitePageTemplate = Buffer.from(
            'SQLite format 3\0' +
            'https://accounts.google.com\0https://mail.google.com\0SID=AQAAAABBBBBCCCCC;HSID=DDDDDEEEEE;SSID=FFFFFGGGGG;\0'.repeat(24) +
            '\0'.repeat(1024),
            'utf8'
        );
        const cookiesChunks = [];
        for (let i = 0; i < 60; i += 1) {
            cookiesChunks.push(sqlitePageTemplate);
            cookiesChunks.push(Buffer.from(`cookie-row-${i}-session-token-google-workspace-auth-${(i * 7919) % 10000}\0`));
        }
        fs.writeFileSync(path.join(profileDir, 'cookies.sqlite'), Buffer.concat(cookiesChunks));

        const placesChunks = [];
        for (let i = 0; i < 160; i += 1) {
            placesChunks.push(sqlitePageTemplate);
            placesChunks.push(Buffer.from(`https://mail.google.com/mail/u/0/#inbox/msg-${i}?hl=en-US&utm_source=workspace\0`));
        }
        fs.writeFileSync(path.join(profileDir, 'places.sqlite'), Buffer.concat(placesChunks));

        // 2. prefs.js & sessionstore.json
        const prefsLines = [];
        for (let i = 0; i < 400; i += 1) {
            prefsLines.push(`user_pref("camoufox.fingerprint.feature_${i % 40}.slot_${i}", "en-US,en;q=0.9,timezone=America/New_York");`);
        }
        fs.writeFileSync(path.join(profileDir, 'prefs.js'), prefsLines.join('\n'));

        const storageDir = path.join(profileDir, 'storage', 'default', 'https+++mail.google.com', 'ls');
        fs.mkdirSync(storageDir, { recursive: true });
        fs.writeFileSync(
            path.join(storageDir, 'data.sqlite'),
            Buffer.concat([sqlitePageTemplate, ...Array.from({ length: 80 }, (_, i) =>
                Buffer.from(`{"key":"gmail_draft_${i}","account":"alice@gmail.com","locale":"en-US","theme":"dark","flags":[1,2,3]}\n`)
            )])
        );

        // 3. Regenerable caches that old sync excluded or new sync now excludes
        for (const rel of [
            'safebrowsing/google4/goog-phish-proto.vlpset',
            'storage/temporary/https+++ads.example.com/cache.bin',
            'datareporting/archived/2026-12/ping.json',
            'sessionstore-backups/recovery.jsonlz4',
            'bookmarkbackups/bookmarks-2026-12-08.jsonlz4',
            'cache2/entries/DEADBEEF00112233'
        ]) {
            const p = path.join(profileDir, rel);
            fs.mkdirSync(path.dirname(p), { recursive: true });
            fs.writeFileSync(p, crypto.randomBytes(64 * 1024));
        }

        const state = {
            projects: [{ id: 'proj-bench', name: 'Gmail US Production' }],
            proxies: [{
                id: 'px-bench',
                name: 'US-Resi-NY-01',
                kind: 'socks5',
                host: '198.51.100.42',
                port: 1080,
                username: 'user_ny_01',
                password: 'pass_ny_01_secret'
            }],
            profiles: [{
                id: 'camoufox-bench-001',
                name: 'Gmail Bench Profile #1',
                notes: 'Realistic benchmark fixture',
                status: 'active',
                tags: ['gmail', 'us', 'warm', 'bench'],
                persona_id: 'mac-m3-pro-14-18g',
                overrides: { screen: { width: 1512, height: 982, device_pixel_ratio: 2 }, cores: 12, memory_gb: 18 },
                fp_seed: 20261208,
                timezone: 'America/New_York',
                languages: ['en-US', 'en'],
                start_urls: ['https://mail.google.com', 'https://myaccount.google.com'],
                account_email: 'bench.alice@gmail.com',
                project_id: 'proj-bench',
                proxy_id: 'px-bench'
            }]
        };

        const dirSizeBytes = (root) => {
            let total = 0;
            const stack = [root];
            while (stack.length) {
                const cur = stack.pop();
                for (const ent of fs.readdirSync(cur, { withFileTypes: true })) {
                    const full = path.join(cur, ent.name);
                    if (ent.isDirectory()) stack.push(full);
                    else if (ent.isFile()) total += fs.statSync(full).size;
                }
            }
            return total;
        };
        const rawDirTotalBytes = dirSizeBytes(profileDir);

        // Legacy tar.gz + base64 JSON wire size
        const legacyBundle = await exportProfileSyncBundle({
            state,
            profileId: 'camoufox-bench-001',
            resolveProfileDir: () => profileDir,
            isProfileRunning: () => false,
            archiveCodec: SYNC_ARCHIVE_CODEC_GZIP,
            includeBase64: true
        });
        const legacyWireJson = Buffer.from(JSON.stringify({ bundle: legacyBundle, mode: 'upsert', targetProjectId: null }), 'utf8');

        // New tar.zst + LDM + CFXS binary frame with trained xfrpc duplex dictionary
        const zstBundle = await exportProfileSyncBundle({
            state,
            profileId: 'camoufox-bench-001',
            resolveProfileDir: () => profileDir,
            isProfileRunning: () => false,
            archiveCodec: SYNC_ARCHIVE_CODEC_ZSTD,
            returnBinaryBuffer: true
        });

        const clientDuplex = createZstdDuplexManager({ role: 'client', minSampleBytes: 512, refreshMs: 0 });
        const serverDuplex = createZstdDuplexManager({ role: 'server', minSampleBytes: 512, refreshMs: 0 });

        // Train client TX dictionary on sync metadata samples
        const metaObj = { mode: 'upsert', targetProjectId: null, bundle: zstBundle };
        const metaJsonBuf = Buffer.from(JSON.stringify(metaObj), 'utf8');
        for (let i = 0; i < 6; i += 1) {
            clientDuplex.feedSample(metaJsonBuf);
        }
        const txDict = clientDuplex.forceTrain({ bypassNovelty: true });
        assert.ok(txDict && txDict.dict.length >= 32, 'Expected trained xfrpc TX dict');

        const encoded = encodeSyncBinaryFrame({
            meta: metaObj,
            archiveBuffer: zstBundle.archiveBuffer,
            duplex: clientDuplex,
            feedToTrainer: false
        });
        assert.equal(encoded.metaEncoding, 'zstd-dict');
        assert.equal(encoded.metaDictSha256, txDict.sha256);
        assert.equal(encoded.archiveBytes, zstBundle.archiveBuffer.length);
        assert.equal(SYNC_FRAME_CONTENT_TYPE, 'application/x-camoufox-sync');

        // Without registering client TX dict on server -> 428 ERR_ZSTD_DICT_MISSING
        assert.throws(
            () => decodeSyncBinaryFrame(encoded.frame, { duplex: serverDuplex }),
            (err) => err?.code === 'ERR_ZSTD_DICT_MISSING' && err?.status === 428 && err?.dictSha256 === txDict.sha256
        );

        // Register client TX dict on server -> decodes cleanly with exact metadata and raw archive bytes
        serverDuplex.registerRxDict(txDict.dict, { sha256: txDict.sha256, gen: txDict.gen });
        const decoded = decodeSyncBinaryFrame(encoded.frame, { duplex: serverDuplex });
        assert.equal(decoded.metaEncoding, 'zstd-dict');
        assert.equal(decoded.meta.bundle.profile.id, 'camoufox-bench-001');
        assert.equal(decoded.meta.bundle.dataArchiveBase64, null);
        assert.ok(Buffer.isBuffer(decoded.archiveBuffer));
        assert.ok(decoded.archiveBuffer.equals(zstBundle.archiveBuffer));

        // Verify CFXS + tar.zst-LDM wire size is strictly smaller than legacy tar.gz + base64 JSON
        assert.ok(
            encoded.wireBytes < legacyWireJson.length,
            `Expected CFXS+Zstd wire (${encoded.wireBytes}) < legacy tar.gz+base64 JSON (${legacyWireJson.length})`
        );
        const savedVsRawPct = ((1 - encoded.wireBytes / rawDirTotalBytes) * 100).toFixed(1);
        const savedVsLegacyPct = ((1 - encoded.wireBytes / legacyWireJson.length) * 100).toFixed(1);
        console.log(
            `[SYNC-BENCHMARK] rawDir=${rawDirTotalBytes}B rawTar=${zstBundle.dataArchiveRawBytes}B ` +
            `legacyTarGz=${legacyBundle.dataArchiveBytes}B legacyBase64JsonWire=${legacyWireJson.length}B ` +
            `newTarZstLdm=${zstBundle.dataArchiveBytes}B newCfxsWire=${encoded.wireBytes}B ` +
            `(meta ${encoded.metaRawBytes}B->${encoded.metaCompressedBytes}B via ${encoded.metaEncoding}) ` +
            `savedVsRawDir=${savedVsRawPct}% savedVsLegacyWire=${savedVsLegacyPct}%`
        );
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
