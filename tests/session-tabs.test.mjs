import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
    decompressMozLz4Buffer,
    extractSessionStoreTabUrls,
    readFirefoxSessionStoreTabs,
    readSavedSessionTabs,
    persistSessionTabs,
    createSessionTabTracker
} from '../fingerprint/desktop/server.mjs';
import {
    computeProfileDirContentDigestAsync,
    exportProfileSyncBundle,
    importProfileSyncBundle
} from '../fingerprint/desktop/profile-sync.mjs';

function encodeMozLz4LiteralOnly(jsonText) {
    const raw = Buffer.from(jsonText, 'utf8');
    const chunks = [];
    chunks.push(Buffer.from('mozLz40\0', 'ascii'));
    const lenBuf = Buffer.alloc(4);
    lenBuf.writeUInt32LE(raw.length, 0);
    chunks.push(lenBuf);

    const litLen = raw.length;
    if (litLen < 15) {
        chunks.push(Buffer.from([litLen << 4]));
    } else {
        chunks.push(Buffer.from([0xf0]));
        let rem = litLen - 15;
        while (rem >= 255) {
            chunks.push(Buffer.from([255]));
            rem -= 255;
        }
        chunks.push(Buffer.from([rem]));
    }
    chunks.push(raw);
    return Buffer.concat(chunks);
}

function encodeMozLz4WithRleMatch() {
    // Encodes "ABCDEABCDEABCDE" (15 bytes): 5 literal bytes "ABCDE", then match offset=5, matchLen=10 (token match nibble = 6).
    const header = Buffer.alloc(12);
    header.write('mozLz40\0', 0, 'ascii');
    header.writeUInt32LE(15, 8);
    const body = Buffer.from([
        (5 << 4) | 6, // 5 literals, matchLen = 6 + 4 = 10
        0x41, 0x42, 0x43, 0x44, 0x45, // "ABCDE"
        0x05, 0x00 // offset = 5 (overlapping RLE repeat!)
    ]);
    return Buffer.concat([header, body]);
}

function sleep(ms) {
    return new Promise((r) => setTimeout(r, ms));
}

test('decompressMozLz4Buffer decodes literals, overlapping RLE matches, and rejects malformed inputs', () => {
    const payload = JSON.stringify({ hello: 'world', url: 'https://claude.ai/chat/4964af69-c418-41ce-9044-28d51f85c1bc' });
    const lz4 = encodeMozLz4LiteralOnly(payload);
    const decoded = decompressMozLz4Buffer(lz4);
    assert.ok(Buffer.isBuffer(decoded));
    assert.equal(decoded.toString('utf8'), payload);

    const rleDecoded = decompressMozLz4Buffer(encodeMozLz4WithRleMatch());
    assert.equal(rleDecoded?.toString('utf8'), 'ABCDEABCDEABCDE');

    // Bad magic / truncated / oversized header must return null safely
    assert.equal(decompressMozLz4Buffer(Buffer.from('not-lz400000')), null);
    assert.equal(decompressMozLz4Buffer(lz4.subarray(0, 10)), null);
    const oversized = Buffer.alloc(16);
    oversized.write('mozLz40\0', 0, 'ascii');
    oversized.writeUInt32LE(100 * 1024 * 1024, 8);
    assert.equal(decompressMozLz4Buffer(oversized), null);
});

test('extractSessionStoreTabUrls & readFirefoxSessionStoreTabs recover open windows and macOS red-X _closedWindows[0]', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-ss-test-'));
    try {
        const browserDataDir = path.join(tmp, 'browser-data');
        fs.mkdirSync(browserDataDir, { recursive: true });

        // Exact macOS red-X window close layout observed on vpn1
        const macClosedSession = {
            version: ['sessionrestore', 1],
            windows: [],
            _closedWindows: [
                {
                    tabs: [
                        {
                            index: 1,
                            entries: [{ url: 'file:///Users/mumu/Library/Caches/CamoufoxCloudClient/profiles/camoufox-2623c901-e0d/start.html' }]
                        },
                        {
                            index: 2,
                            entries: [
                                { url: 'https://claude.ai/new' },
                                { url: 'https://claude.ai/chat/4964af69-c418-41ce-9044-28d51f85c1bc' }
                            ]
                        },
                        {
                            index: 1,
                            entries: [{ url: 'https://accounts.google.com/v3/signin/challenge/pwd' }]
                        }
                    ]
                }
            ]
        };
        fs.writeFileSync(
            path.join(browserDataDir, 'sessionstore.jsonlz4'),
            encodeMozLz4LiteralOnly(JSON.stringify(macClosedSession))
        );

        const extracted = readFirefoxSessionStoreTabs(browserDataDir);
        assert.deepEqual(extracted, ['https://claude.ai/chat/4964af69-c418-41ce-9044-28d51f85c1bc']);

        // Open windows take priority over _closedWindows
        const openWinUrls = extractSessionStoreTabUrls({
            windows: [
                {
                    tabs: [
                        { index: 1, entries: [{ url: 'https://mail.google.com/mail/u/0/#inbox' }] },
                        { index: 1, entries: [{ url: 'https://claude.ai/new' }] }
                    ]
                }
            ],
            _closedWindows: macClosedSession._closedWindows
        });
        assert.deepEqual(openWinUrls, [
            'https://mail.google.com/mail/u/0/#inbox',
            'https://claude.ai/new'
        ]);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('readSavedSessionTabs prefers synced browser-data sources over stale local profileRoot files', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-read-tabs-'));
    try {
        const profileRoot = path.join(tmp, 'profile-root');
        const browserDataDir = path.join(tmp, 'cache', 'browser-data');
        fs.mkdirSync(profileRoot, { recursive: true });
        fs.mkdirSync(browserDataDir, { recursive: true });

        // Local machine has a stale legacy profileRoot/session-tabs.json
        fs.writeFileSync(
            path.join(profileRoot, 'session-tabs.json'),
            JSON.stringify({ updatedAt: '2026-12-01T00:00:00Z', urls: ['https://stale-local.example/'] })
        );

        // Fallback 3: no browser-data files yet -> reads legacy profileRoot
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), ['https://stale-local.example/']);

        // Pull from older client brings browser-data/sessionstore.jsonlz4 -> overrides stale local legacy file!
        fs.writeFileSync(
            path.join(browserDataDir, 'sessionstore.jsonlz4'),
            encodeMozLz4LiteralOnly(JSON.stringify({
                windows: [],
                _closedWindows: [{ tabs: [{ index: 1, entries: [{ url: 'https://claude.ai/chat/remote-v1' }] }] }]
            }))
        );
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), ['https://claude.ai/chat/remote-v1']);

        // Authoritative synced browser-data/session-tabs.json (even when empty []) wins over everything
        persistSessionTabs(browserDataDir, []);
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), []);

        persistSessionTabs(browserDataDir, ['https://claude.ai/chat/synced-v2', 'https://proton.me/mail']);
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), [
            'https://claude.ai/chat/synced-v2',
            'https://proton.me/mail'
        ]);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('profile-sync exports and imports browser-data/session-tabs.json across devices and updates content digest', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-sync-tabs-'));
    try {
        const deviceADataDir = path.join(tmp, 'deviceA', 'browser-data');
        const deviceAProfileRoot = path.join(tmp, 'deviceA', 'profile-root');
        const deviceBDataDir = path.join(tmp, 'deviceB', 'browser-data');
        const deviceBProfileRoot = path.join(tmp, 'deviceB', 'profile-root');
        fs.mkdirSync(deviceADataDir, { recursive: true });
        fs.mkdirSync(deviceAProfileRoot, { recursive: true });
        fs.mkdirSync(deviceBDataDir, { recursive: true });
        fs.mkdirSync(deviceBProfileRoot, { recursive: true });

        fs.writeFileSync(path.join(deviceADataDir, 'cookies.sqlite'), 'sqlite-bytes-v1');
        // Device B has stale local-only legacy tabs
        fs.writeFileSync(
            path.join(deviceBProfileRoot, 'session-tabs.json'),
            JSON.stringify({ urls: ['https://old-device-b.example/'] })
        );

        const digestBefore = await computeProfileDirContentDigestAsync(deviceADataDir);
        persistSessionTabs(
            deviceADataDir,
            ['https://claude.ai/chat/4964af69-c418-41ce-9044-28d51f85c1bc', 'https://mail.proton.me/u/0/inbox'],
            deviceAProfileRoot
        );
        const digestAfter = await computeProfileDirContentDigestAsync(deviceADataDir);
        assert.notEqual(digestBefore, digestAfter, 'content digest must change when session-tabs.json changes');

        const stateA = {
            projects: [{ id: 'proj-1', name: '木木菲律宾' }],
            proxies: [],
            profiles: [{ id: 'camoufox-2623c901-e0d', name: 'mumu', serial_number: 9, project_id: 'proj-1' }]
        };
        const bundle = await exportProfileSyncBundle({
            state: stateA,
            profileId: 'camoufox-2623c901-e0d',
            resolveProfileDir: () => deviceADataDir,
            returnBinaryBuffer: true
        });

        const stateB = { projects: [], proxies: [], profiles: [] };
        await importProfileSyncBundle({
            state: stateB,
            saveState: () => {},
            bundle,
            archiveBuffer: bundle.archiveBuffer,
            resolveProfileDir: () => deviceBDataDir,
            mode: 'upsert'
        });

        // Device B immediately follows Device A's recorded tabs (ignoring stale local deviceBProfileRoot)
        assert.deepEqual(readSavedSessionTabs(deviceBDataDir, deviceBProfileRoot), [
            'https://claude.ai/chat/4964af69-c418-41ce-9044-28d51f85c1bc',
            'https://mail.proton.me/u/0/inbox'
        ]);

        // Device A explicitly closes all tabs -> pushes empty v2 list -> Device B follows the clear
        persistSessionTabs(deviceADataDir, [], deviceAProfileRoot);
        const bundleEmpty = await exportProfileSyncBundle({
            state: stateA,
            profileId: 'camoufox-2623c901-e0d',
            resolveProfileDir: () => deviceADataDir,
            returnBinaryBuffer: true
        });
        await importProfileSyncBundle({
            state: stateB,
            saveState: () => {},
            bundle: bundleEmpty,
            archiveBuffer: bundleEmpty.archiveBuffer,
            resolveProfileDir: () => deviceBDataDir,
            mode: 'upsert'
        });
        assert.deepEqual(readSavedSessionTabs(deviceBDataDir, deviceBProfileRoot), []);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('createSessionTabTracker preserves tabs on macOS red-X window close & Cmd+Q, while honoring explicit single-tab close', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cfx-tracker-'));
    try {
        const browserDataDir = path.join(tmp, 'browser-data');
        const profileRoot = path.join(tmp, 'profile-root');
        fs.mkdirSync(browserDataDir, { recursive: true });
        fs.mkdirSync(profileRoot, { recursive: true });

        const makePage = (u) => ({ _u: u, url() { return this._u; } });
        const startPage = makePage('file:///Users/mumu/Library/Caches/CamoufoxCloudClient/profiles/p1/start.html');
        const claudePage = makePage('https://claude.ai/chat/111');
        const gmailPage = makePage('https://mail.google.com/mail/u/0/#inbox');
        let livePages = [startPage, claudePage, gmailPage];
        let closing = false;

        const tracker = createSessionTabTracker({
            browserDataDir,
            profileRoot,
            initialSavedTabs: [],
            hasAuthoritativeSyncedFile: false,
            getPages: () => livePages,
            isClosing: () => closing,
            saveDebounceMs: 25,
            closeConfirmMs: 120
        });

        // 1. Navigating saves both tabs
        tracker.onPageNavigated(claudePage, claudePage.url());
        tracker.onPageNavigated(gmailPage, gmailPage.url());
        await sleep(60);
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), [
            'https://claude.ai/chat/111',
            'https://mail.google.com/mail/u/0/#inbox'
        ]);

        // 2. Simulate macOS red-X window close burst: tabs close 10ms apart, then fromCloseEvent flush
        livePages = [startPage, claudePage];
        tracker.onPageClosed(gmailPage);
        await sleep(15);
        livePages = [startPage];
        tracker.onPageClosed(claudePage);
        await sleep(15);
        livePages = [];
        tracker.onPageClosed(startPage);
        await sleep(40);
        tracker.flushNow({ fromCloseEvent: true });
        closing = true;
        await sleep(150);

        // BOTH tabs must still be preserved because user closed the window, NOT individual tabs!
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), [
            'https://claude.ai/chat/111',
            'https://mail.google.com/mail/u/0/#inbox'
        ]);

        // 3. Reopen: user actively clicks × on gmailPage while keeping window alive
        closing = false;
        const slowRestoredClaude = makePage('about:blank');
        const restoredGmail = makePage('https://mail.google.com/mail/u/0/#inbox');
        livePages = [startPage, slowRestoredClaude, restoredGmail];

        const tracker2 = createSessionTabTracker({
            browserDataDir,
            profileRoot,
            initialSavedTabs: readSavedSessionTabs(browserDataDir, profileRoot),
            hasAuthoritativeSyncedFile: true,
            getPages: () => livePages,
            isClosing: () => closing,
            saveDebounceMs: 25,
            closeConfirmMs: 120
        });
        tracker2.setPendingRestoreUrls([
            'https://claude.ai/chat/111',
            'https://mail.google.com/mail/u/0/#inbox'
        ]);
        // Slow tab opened at about:blank must still be preserved via fallback map!
        tracker2.markRestoreTabOpened('https://claude.ai/chat/111', slowRestoredClaude);
        tracker2.markRestoreTabOpened('https://mail.google.com/mail/u/0/#inbox', restoredGmail);
        assert.deepEqual(tracker2.collectPersistedTabUrls(livePages), [
            'https://claude.ai/chat/111',
            'https://mail.google.com/mail/u/0/#inbox'
        ]);

        // Actively click × on gmail tab while startPage + slowRestoredClaude remain open
        livePages = [startPage, slowRestoredClaude];
        tracker2.onPageClosed(restoredGmail);
        await sleep(170);
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), [
            'https://claude.ai/chat/111'
        ]);

        // Slow tab finishes loading and redirects to a new chat URL
        slowRestoredClaude._u = 'https://claude.ai/chat/222';
        tracker2.onPageNavigated(slowRestoredClaude, slowRestoredClaude._u);
        await sleep(60);
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), [
            'https://claude.ai/chat/222'
        ]);

        // Explicitly close the last web tab and keep start.html open -> writes []
        livePages = [startPage];
        tracker2.onPageClosed(slowRestoredClaude);
        await sleep(170);
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), []);

        // Open a new tab and click Studio explicit stop -> immediately flushed
        const protonPage = makePage('https://mail.proton.me/');
        livePages = [startPage, protonPage];
        tracker2.flushNow({ explicitStop: true });
        assert.deepEqual(readSavedSessionTabs(browserDataDir, profileRoot), ['https://mail.proton.me/']);
        tracker2.dispose();
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});
