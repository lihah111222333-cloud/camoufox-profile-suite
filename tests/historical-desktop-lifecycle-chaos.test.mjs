// SPDX-License-Identifier: AGPL-3.0-or-later
// Round 2 Historical Bugfix Chaos Suite — Desktop Lifecycle, SessionStore MozLz4,
// Cross-Platform Profile Locks, Purge Path-Traversal Guard, Strict netd.ini / ps EPERM,
// Dynamic ProtectedPorts / OAuth Loopback, HUD Translation Hardening & Cold-Start Health/Re-Check.
//
// Target Historical Commits:
//   - f55e5db ([v1.0.104] 6-platform full metrics contract & one-click recheck force cache bypass)
//   - dd6d20b ([v1.0.52] strict xfrpc-ios netd drops log_level INI key + ps refresh guards sync spawn EPERM)
//   - ce88338 ([v1.0.37] browser-data session tabs sync, window close guard & sessionstore.jsonlz4 fallback)
//   - 5185b95 ([v1.0.27] HUD page translation hardening: SOCKS5 relay, timeouts, iframes/Shadow DOM)
//   - 401bfbe ([v1.0.18] macOS Browser-N.app hidden .noindex wrapper dir & stale HUD/ghost cleanup)
//   - af1de12 ([v1.0.15] cross-platform Firefox active profile lock detection, fixing .parentlock deadlock)
//   - 3b5e7d0 / 8abab7e / b56c20f / 0ff91f5 (OAuth loopback callbacks, purge_profile '.'/'..' guard,
//     dynamic protectedPorts, cold-start HTTP bridge /api/health & /cloud-proxy jitter recovery)

import test from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

// ---------------------------------------------------------------------------
// 0. Strict Environment Snapshot & Isolated Workspace BEFORE Module Imports
// ---------------------------------------------------------------------------
const ENV_KEYS = [
    'NODE_ENV',
    'PING0_GATE',
    'PATH',
    'CAMOUFOX_EDITION',
    'CAMOUFOX_DISABLE_AUTO_RESTART',
    'CAMOUFOX_UI_HEALTH_NONCE',
    'GMAIL_CREATOR_STATE_DIR',
    'CAMOUFOX_PROFILES_DIR'
];
const savedEnv = Object.fromEntries(ENV_KEYS.map((k) => [k, process.env[k]]));

function restoreEnvSnapshot() {
    for (const key of ENV_KEYS) {
        if (savedEnv[key] === undefined) {
            delete process.env[key];
        } else {
            process.env[key] = savedEnv[key];
        }
    }
}

const tmpRoot = fs.realpathSync(
    fs.mkdtempSync(path.join(os.tmpdir(), 'camoufox-hist-desktop-chaos-'))
);
const isolatedStateDir = path.join(tmpRoot, 'state');
const isolatedProfilesDir = path.join(isolatedStateDir, 'profiles');
fs.mkdirSync(isolatedStateDir, { recursive: true, mode: 0o700 });
fs.mkdirSync(isolatedProfilesDir, { recursive: true, mode: 0o700 });

process.env.NODE_ENV = 'test';
process.env.PING0_GATE = 'off';
process.env.CAMOUFOX_DISABLE_AUTO_RESTART = '1';
process.env.GMAIL_CREATOR_STATE_DIR = isolatedStateDir;
process.env.CAMOUFOX_PROFILES_DIR = isolatedProfilesDir;

const {
    attachStandardStudioContextHooks,
    isRestorableSessionTabUrl,
    sanitizeSessionTabUrls,
    decompressMozLz4Buffer,
    extractSessionStoreTabUrls,
    readFirefoxSessionStoreTabs,
    readSavedSessionTabs,
    persistSessionTabs,
    createSessionTabTracker,
    __serverTestHooks: H
} = await import('../fingerprint/desktop/server.mjs');

const {
    hasFirefoxProfileLockAsync
} = await import('../fingerprint/desktop/local-cloud-sync.mjs');

const {
    detectNetdAvailability,
    parseDnsQuestionKey,
    buildSyntheticLocalhostDnsReply,
    startProfileNetworkEngine
} = await import('../fingerprint/desktop/netd-bridge.mjs');

const {
    evaluateRelayTargetPolicy,
    startLocalProxyRelay
} = await import('../fingerprint/desktop/proxy-relay.mjs');

const {
    getInternalAppWrapperRoot,
    getActiveDockStackDir,
    purgeStaleHudPayloads
} = await import('../fingerprint/desktop/browser-branding.mjs');

const {
    probeCloudHealth,
    proxyCloudHttpRequest
} = await import('../fingerprint/desktop/cloud-bridge.mjs');

const {
    IP_REPUTATION_SCHEMA_VERSION,
    checkIpReputation,
    clearIpReputationCache
} = await import('../fingerprint/desktop/ip-reputation.mjs');

const trackedChildren = new Set();

test.after(async () => {
    for (const child of trackedChildren) {
        try { child.kill('SIGKILL'); } catch {}
    }
    trackedChildren.clear();
    try {
        if (H.server?.listening) {
            H.server.closeAllConnections?.();
            await new Promise((r) => H.server.close(() => r()));
        }
    } catch {}
    try { clearIpReputationCache(); } catch {}
    try { H.flushPendingStateSync(); } catch {}
    restoreEnvSnapshot();
    try { fs.rmSync(tmpRoot, { recursive: true, force: true }); } catch {}
});

function createRng(seed = 0xDE5C7092) {
    let a = seed >>> 0;
    return () => {
        a |= 0;
        a = (a + 0x6D2B79F5) | 0;
        let t = Math.imul(a ^ (a >>> 15), 1 | a);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
}

function encodeMozLz4LiteralBlock(rawBuf) {
    const raw = Buffer.isBuffer(rawBuf) ? rawBuf : Buffer.from(String(rawBuf), 'utf8');
    const header = Buffer.alloc(12);
    header.write('mozLz40\0', 0, 'ascii');
    header.writeUInt32LE(raw.length, 8);
    const chunks = [header];
    if (raw.length < 15) {
        chunks.push(Buffer.from([raw.length << 4]));
    } else {
        chunks.push(Buffer.from([0xf0]));
        let rem = raw.length - 15;
        while (rem >= 255) {
            chunks.push(Buffer.from([255]));
            rem -= 255;
        }
        chunks.push(Buffer.from([rem]));
    }
    chunks.push(raw);
    return Buffer.concat(chunks);
}

function encodeMozLz4ExtendedRle(unitStr, repeatCount) {
    const unit = Buffer.from(unitStr, 'utf8');
    const totalLen = unit.length * repeatCount;
    const matchTotal = totalLen - unit.length;
    assert.ok(unit.length > 0 && unit.length < 15 && matchTotal >= 4);

    const header = Buffer.alloc(12);
    header.write('mozLz40\0', 0, 'ascii');
    header.writeUInt32LE(totalLen, 8);

    const matchNibble = matchTotal - 4 >= 15 ? 15 : (matchTotal - 4);
    const token = (unit.length << 4) | matchNibble;
    const offsetBuf = Buffer.alloc(2);
    offsetBuf.writeUInt16LE(unit.length, 0);

    const extBytes = [];
    if (matchNibble === 15) {
        let rem = matchTotal - 4 - 15;
        while (rem >= 255) {
            extBytes.push(255);
            rem -= 255;
        }
        extBytes.push(rem);
    }
    return Buffer.concat([header, Buffer.from([token]), unit, offsetBuf, Buffer.from(extBytes)]);
}

// ---------------------------------------------------------------------------
// 1. MozLz4 (sessionstore.jsonlz4) Binary Fuzzing, Large Tab-Tree Fallback & Close Guard (ce88338)
// ---------------------------------------------------------------------------
test('Chaos #1: mozLz40 decompression survives 350+ adversarial/truncated/bomb streams, cascades recovery.jsonlz4 fallback & protects window-close tabs', async () => {
    // 1a. Multi-extension overlapping RLE match (> 1KB repeated JSON fragment)
    const unit = '{"u":"https://x"}'; // 17 bytes? No, keep < 15 bytes: 'ABCDEFGHIJKL' (12 bytes) * 300 = 3600 bytes
    const rleStream = encodeMozLz4ExtendedRle('ABCDEFGHIJKL', 300);
    const rleOut = decompressMozLz4Buffer(rleStream);
    assert.ok(Buffer.isBuffer(rleOut));
    assert.equal(rleOut.toString('utf8'), 'ABCDEFGHIJKL'.repeat(300));

    // 1b. Deterministic malformed / adversarial binary vector matrix + 350 PRNG-fuzzed corrupt frames
    const validSample = encodeMozLz4LiteralBlock(JSON.stringify({ windows: [] }));
    const craftedBadBuffers = [
        null,
        undefined,
        'mozLz40\0xxxx',
        new Uint8Array(validSample), // non-Buffer Uint8Array must fail Buffer.isBuffer cleanly
        Buffer.alloc(0),
        Buffer.from('mozLz40\0'), // < 12 bytes
        Buffer.from('mozLz41\0\x05\x00\x00\x00\x50hello'), // wrong magic version
        (() => { // uncompressedLen === 0
            const b = Buffer.alloc(12);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(0, 8);
            return b;
        })(),
        (() => { // 128 MiB decompression bomb header (> MAX_MOZLZ4_UNCOMPRESSED_BYTES)
            const b = Buffer.alloc(16);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(128 * 1024 * 1024, 8);
            return b;
        })(),
        Buffer.concat([validSample.subarray(0, 12), Buffer.from([0xf0, 0xff])]), // truncated mid-literal length extension
        Buffer.concat([validSample.subarray(0, 12), Buffer.from([0x50, 0x41, 0x42])]), // truncated literal bytes
        (() => { // 1-byte truncated match offset
            const b = Buffer.alloc(12);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(10, 8);
            return Buffer.concat([b, Buffer.from([0x21, 0x41, 0x42, 0x01])]);
        })(),
        (() => { // illegal zero offset (offset = 0)
            const b = Buffer.alloc(12);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(10, 8);
            return Buffer.concat([b, Buffer.from([0x24, 0x41, 0x42, 0x00, 0x00])]);
        })(),
        (() => { // out-of-window back-reference (offset 99 > outPos 2)
            const b = Buffer.alloc(12);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(10, 8);
            return Buffer.concat([b, Buffer.from([0x24, 0x41, 0x42, 0x63, 0x00])]);
        })(),
        (() => { // truncated match-length extension (nibble=15, 0xff then EOF)
            const b = Buffer.alloc(12);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(400, 8);
            return Buffer.concat([b, Buffer.from([0x2f, 0x41, 0x42, 0x02, 0x00, 0xff])]);
        })(),
        (() => { // match overflows declared uncompressedLen
            const b = Buffer.alloc(12);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(5, 8);
            return Buffer.concat([b, Buffer.from([0x26, 0x41, 0x42, 0x02, 0x00])]); // 2 + 10 = 12 > 5
        })(),
        (() => { // underfilled output (ends at 2 bytes when header declared 8)
            const b = Buffer.alloc(12);
            b.write('mozLz40\0', 0, 'ascii');
            b.writeUInt32LE(8, 8);
            return Buffer.concat([b, Buffer.from([0x20, 0x41, 0x42])]);
        })()
    ];

    for (const bad of craftedBadBuffers) {
        assert.equal(decompressMozLz4Buffer(bad), null);
    }

    const rng = createRng(0x4D4F5A34);
    for (let i = 0; i < 350; i++) {
        const bodyLen = Math.floor(rng() * 96);
        const fuzzed = Buffer.alloc(12 + bodyLen);
        if (rng() > 0.15) {
            fuzzed.write('mozLz40\0', 0, 'ascii');
        } else {
            for (let k = 0; k < 8; k++) fuzzed[k] = Math.floor(rng() * 256);
        }
        const claimedLen = rng() > 0.2 ? Math.floor(rng() * 512) : 0x7fffffff;
        fuzzed.writeUInt32LE(claimedLen >>> 0, 8);
        for (let k = 12; k < fuzzed.length; k++) fuzzed[k] = Math.floor(rng() * 256);

        let out;
        assert.doesNotThrow(() => {
            out = decompressMozLz4Buffer(fuzzed);
        });
        if (out !== null) {
            assert.equal(out.length, claimedLen);
        }
    }

    // 1c. Large 80-tab session tree + corrupt primary sessionstore.jsonlz4 + corrupt sessionstore.json
    //     -> must fall back cleanly to sessionstore-backups/recovery.jsonlz4 & filter un-restorable URLs!
    const ssDir = fs.mkdtempSync(path.join(tmpRoot, 'ss-cascade-'));
    const browserDataDir = path.join(ssDir, 'browser-data');
    const backupsDir = path.join(browserDataDir, 'sessionstore-backups');
    const legacyRoot = path.join(ssDir, 'legacy-root');
    fs.mkdirSync(backupsDir, { recursive: true });
    fs.mkdirSync(legacyRoot, { recursive: true });

    // Stale legacy file must lose to synced recovery.jsonlz4
    fs.writeFileSync(path.join(legacyRoot, 'session-tabs.json'), JSON.stringify({ urls: ['https://stale-legacy.example/'] }));
    // Corrupt primary sessionstore.jsonlz4 (truncated mid-stream)
    fs.writeFileSync(path.join(browserDataDir, 'sessionstore.jsonlz4'), validSample.subarray(0, 9));
    // Corrupt plain sessionstore.json (truncated JSON)
    fs.writeFileSync(path.join(browserDataDir, 'sessionstore.json'), '{"windows":[{"tabs":[');

    const tabs80 = [];
    // Inject non-restorable noise tabs (start.html, about:blank, moz-extension, javascript:, Google pwd challenge)
    const noiseUrls = [
        'about:blank',
        'about:newtab',
        'moz-extension://1111-2222/popup.html',
        'file:///Users/test/profiles/p1/start.html',
        'javascript:alert(1)',
        'data:text/html,<h1>hi</h1>'
    ];
    for (const u of noiseUrls) {
        tabs80.push({ index: 1, entries: [{ url: u }] });
    }
    for (let i = 1; i <= 75; i++) {
        tabs80.push({
            index: 99, // out-of-range index must clamp to last entry!
            entries: [
                { url: `https://step1.example.org/${i}` },
                { url: `https://app.example.org/workspace/${i}` }
            ]
        });
    }
    // Duplicate of workspace/1 to verify deduplication
    tabs80.push({ index: 1, entries: [{ url: 'https://app.example.org/workspace/1' }] });

    const recoveryPayload = {
        version: ['sessionrestore', 1],
        windows: [],
        _closedWindows: [{ tabs: tabs80 }]
    };
    fs.writeFileSync(
        path.join(backupsDir, 'recovery.jsonlz4'),
        encodeMozLz4LiteralBlock(JSON.stringify(recoveryPayload))
    );

    const recovered = readSavedSessionTabs(browserDataDir, legacyRoot);
    assert.ok(recovered.length > 0 && recovered.length <= 25, `expected bounded restorable tabs, got ${recovered.length}`);
    assert.equal(recovered[0], 'https://app.example.org/workspace/1');
    assert.equal(recovered[1], 'https://app.example.org/workspace/2');
    assert.equal(new Set(recovered).size, recovered.length, 'recovered tabs must be deduplicated');
    assert.ok(recovered.every((u) => isRestorableSessionTabUrl(u)));
    assert.equal(sanitizeSessionTabUrls(noiseUrls).length, 0, 'all noise/internal URLs must be rejected');

    // 1d. createSessionTabTracker chaos: detached throwing page.url(), rapid red-X close burst vs confirmed single-tab close
    let fakeClock = 50_000;
    const persistedSnapshots = [];
    const throwingPage = { url() { throw new Error('Target page detached'); } };
    const startHtmlPage = { url: () => 'file:///tmp/profiles/p1/start.html' };
    const tabA = { _u: 'https://claude.ai/chat/aaa', url() { return this._u; } };
    const tabB = { _u: 'about:blank', url() { return this._u; } };
    const tabC = { _u: 'https://mail.proton.me/u/0', url() { return this._u; } };
    let livePages = [startHtmlPage, throwingPage, tabA, tabB, tabC];
    let closing = false;

    const tracker = createSessionTabTracker({
        browserDataDir,
        profileRoot: legacyRoot,
        initialSavedTabs: ['https://claude.ai/chat/aaa', 'https://slow-restore.example/doc', 'https://mail.proton.me/u/0'],
        hasAuthoritativeSyncedFile: true,
        getPages: () => livePages,
        isClosing: () => closing,
        nowFn: () => fakeClock,
        persistFn: (_bd, urls) => persistedSnapshots.push([...urls]),
        saveDebounceMs: 15,
        closeConfirmMs: 80
    });
    tracker.setPendingRestoreUrls(['https://slow-restore.example/doc', 'https://unopened-restore.example/x']);
    tracker.markRestoreTabOpened('https://slow-restore.example/doc', tabB); // tabB still at about:blank

    const collectedWhileRestoring = tracker.collectPersistedTabUrls(livePages);
    assert.deepEqual(collectedWhileRestoring, [
        'https://claude.ai/chat/aaa',
        'https://slow-restore.example/doc',
        'https://mail.proton.me/u/0',
        'https://unopened-restore.example/x'
    ]);

    // Window teardown storm: all tabs close within 5ms, flushNow({ fromCloseEvent: true }), then livePages = []
    tracker.markRestoreTabOpened('https://unopened-restore.example/x', null);
    livePages = [];
    tracker.onPageClosed(tabC);
    assert.equal(tracker.flushNow({ fromCloseEvent: true }), false, 'fromCloseEvent must never overwrite tabs during teardown');
    await new Promise((r) => setTimeout(r, 100));
    assert.equal(persistedSnapshots.length, 0, '0-page window teardown must never wipe saved tabs');
    tracker.dispose();
});

// ---------------------------------------------------------------------------
// 2. Cross-Platform Firefox Active Lock Detection & 40-Way Concurrent Race (af1de12)
// ---------------------------------------------------------------------------
test('Chaos #2: hasFirefoxProfileLockAsync prevents stale .parentlock deadlock, detects live kernel flock & Unix pid symlinks under 40-way concurrency', async () => {
    const lockDir = fs.mkdtempSync(path.join(tmpRoot, 'ff-lock-chaos-'));

    // 2a. Permanent 0-byte .parentlock & parent.lock left behind after clean exit -> MUST NOT deadlock!
    const parentLockPath = path.join(lockDir, '.parentlock');
    const winLockPath = path.join(lockDir, 'parent.lock');
    fs.writeFileSync(parentLockPath, '', { mode: 0o600 });
    fs.writeFileSync(winLockPath, '', { mode: 0o600 });

    assert.equal(
        await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' }),
        false,
        'unheld 0-byte .parentlock must NOT be reported as locked on Linux'
    );
    assert.equal(
        await hasFirefoxProfileLockAsync(lockDir, { platform: 'win32' }),
        false,
        'unheld 0-byte parent.lock must NOT be reported as locked on win32'
    );

    // 2b. Simulate Windows exclusive file-handle lock (EBUSY / EACCES) on parent.lock
    const origOpenSync = fs.openSync;
    fs.openSync = (targetPath, flags, ...rest) => {
        if (String(targetPath) === winLockPath) {
            const err = new Error('EBUSY: resource busy or locked');
            err.code = 'EBUSY';
            throw err;
        }
        return origOpenSync.call(fs, targetPath, flags, ...rest);
    };
    try {
        assert.equal(await hasFirefoxProfileLockAsync(lockDir, { platform: 'win32' }), true);
    } finally {
        fs.openSync = origOpenSync;
    }

    // 2c. Real kernel flock/fcntl lock held by a live child process on Linux (/proc/locks)
    if (process.platform === 'linux' && fs.existsSync('/proc/locks')) {
        const pyHolder = spawn('python3', [
            '-c',
            'import fcntl, sys, time\nf = open(sys.argv[1], "r+")\nfcntl.flock(f.fileno(), fcntl.LOCK_EX)\nsys.stdout.write("LOCKED\\n")\nsys.stdout.flush()\ntime.sleep(30)\n',
            parentLockPath
        ], { stdio: ['ignore', 'pipe', 'pipe'] });
        trackedChildren.add(pyHolder);

        await new Promise((resolve, reject) => {
            const t = setTimeout(() => reject(new Error('timed out waiting for python3 flock holder')), 4000);
            pyHolder.stdout.on('data', (chunk) => {
                if (String(chunk).includes('LOCKED')) {
                    clearTimeout(t);
                    resolve();
                }
            });
            pyHolder.once('exit', (code) => {
                clearTimeout(t);
                reject(new Error(`python3 flock exited prematurely (${code})`));
            });
        });

        assert.equal(
            await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' }),
            true,
            'live kernel flock in /proc/locks must be detected as actively locked'
        );

        // Abrupt SIGKILL crash leaves .parentlock file on disk, but kernel releases flock immediately
        const exitPromise = new Promise((r) => pyHolder.once('exit', () => r()));
        pyHolder.kill('SIGKILL');
        await exitPromise;
        trackedChildren.delete(pyHolder);

        assert.equal(fs.existsSync(parentLockPath), true, '.parentlock remains on disk after crash');
        assert.equal(
            await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' }),
            false,
            'dead process crash leaving .parentlock must immediately unlock'
        );
    }

    // 2d. Unix `lock` symlink (`<ip>:+<pid>`) matrix: live child PID, dead PID, PID 1, malformed target & 40-way race
    const unixSymlink = path.join(lockDir, 'lock');
    const sleeper = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });
    trackedChildren.add(sleeper);
    try {
        fs.symlinkSync(`127.0.0.1:+${sleeper.pid}`, unixSymlink);
        assert.equal(await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' }), true, 'live child PID symlink must lock');

        // Concurrent 40-way lock poll while symlink transitions from live PID -> dead crash PID -> unlinked
        const stormPromises = Array.from({ length: 40 }, async (_, idx) => {
            if (idx === 10) {
                try { fs.unlinkSync(unixSymlink); } catch {}
                try { fs.symlinkSync('127.0.0.1:+99999991', unixSymlink); } catch {} // stale dead PID
            }
            if (idx === 25) {
                try { fs.unlinkSync(unixSymlink); } catch {}
            }
            const locked = await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' });
            assert.equal(typeof locked, 'boolean');
            return locked;
        });
        await Promise.all(stormPromises);

        // Stale crash symlink with dead PID must report unlocked (false)
        try { fs.unlinkSync(unixSymlink); } catch {}
        fs.symlinkSync('127.0.0.1:+99999992', unixSymlink);
        assert.equal(await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' }), false, 'dead PID symlink must not deadlock');

        // PID 1 symlink (`:+1`) must not falsely lock
        fs.unlinkSync(unixSymlink);
        fs.symlinkSync('127.0.0.1:+1', unixSymlink);
        assert.equal(await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' }), false);

        // Unparseable non-PID symlink target fails closed (`true`)
        fs.unlinkSync(unixSymlink);
        fs.symlinkSync('opaque-lock-holder', unixSymlink);
        assert.equal(await hasFirefoxProfileLockAsync(lockDir, { platform: 'linux' }), true);
        fs.unlinkSync(unixSymlink);
    } finally {
        try { sleeper.kill('SIGKILL'); } catch {}
        trackedChildren.delete(sleeper);
    }
});

// ---------------------------------------------------------------------------
// 3. purge_profile / profile_usage Hostile Path-Traversal Canary Survival & Cache Eviction (8abab7e / b56c20f)
// ---------------------------------------------------------------------------
test('Chaos #3: purge_profile & profile_usage block 14 hostile path vectors ("." / ".." / "../" / NUL) with 100% canary survival while cleaning legit runtime artifacts', async () => {
    const state = H.loadState();

    // Plant critical canaries in parent, profiles root, and netd-runtime root
    const outsideCanary = path.join(tmpRoot, 'outside-canary.txt');
    const siblingProfileDir = path.join(isolatedProfilesDir, 'canary-keep-profile');
    const siblingProfileCanary = path.join(siblingProfileDir, 'cookies.sqlite');
    const netdRuntimeRoot = path.join(isolatedStateDir, 'netd-runtime');
    const siblingNetdDir = path.join(netdRuntimeRoot, 'canary-keep-profile');
    const siblingNetdCanary = path.join(siblingNetdDir, 'netd.ini');

    fs.mkdirSync(siblingProfileDir, { recursive: true });
    fs.mkdirSync(siblingNetdDir, { recursive: true });
    fs.writeFileSync(outsideCanary, 'OUTSIDE_MUST_SURVIVE');
    fs.writeFileSync(siblingProfileCanary, 'PROFILE_COOKIES_MUST_SURVIVE');
    fs.writeFileSync(siblingNetdCanary, 'NETD_RUNTIME_MUST_SURVIVE');

    // Legit profile to purge + unrelated profile in caches
    const legitPurgeId = 'prof-legit-purge-99';
    const legitProfileDir = path.join(isolatedProfilesDir, legitPurgeId);
    const legitNetdDir = path.join(netdRuntimeRoot, legitPurgeId);
    fs.mkdirSync(legitProfileDir, { recursive: true });
    fs.mkdirSync(legitNetdDir, { recursive: true });
    fs.writeFileSync(path.join(legitNetdDir, 'netd.ini'), '[common]\nserver_addr = none\n');

    const legitBundleKeyV14 = JSON.stringify(['v14', '/bin/camoufox', legitPurgeId, 'hash1']);
    const keepBundleKeyV14 = JSON.stringify(['v14', '/bin/camoufox', 'canary-keep-profile', 'hash2']);
    H.launchBundleCache.set(legitBundleKeyV14, { bundle: true });
    H.launchBundleCache.set(keepBundleKeyV14, { bundle: true });

    let relayClosedCount = 0;
    H.pinnedRelays.set(legitPurgeId, {
        async close() {
            relayClosedCount += 1;
            throw new Error('simulated relay close error must be swallowed');
        }
    });
    H.pinnedRelays.set('canary-keep-profile', {
        async close() { throw new Error('MUST NOT CLOSE UNRELATED RELAY'); }
    });

    const hostileIds = [
        '.',
        '..',
        '../outside-canary.txt',
        '../profiles',
        '../state',
        './canary-keep-profile',
        'canary-keep-profile/..',
        'canary-keep-profile/../canary-keep-profile',
        'sub/dir',
        'sub\\dir',
        '/',
        '   ',
        'bad\0id',
        '..\\outside-canary.txt'
    ];

    try {
        // 3a. profile_usage must reject path-traversal IDs with RpcError(400), and NUL-byte ID must never leak files
        for (const badId of hostileIds) {
            if (badId.includes('\0')) {
                let nulBlocked = false;
                try {
                    const usage = await H.handleRpc('profile_usage', { id: badId });
                    nulBlocked = usage.total === 0 && usage.files === 0;
                } catch (err) {
                    nulBlocked = err?.status === 400 || err?.code === 'ERR_INVALID_ARG_VALUE';
                }
                assert.equal(nulBlocked, true, 'NUL-byte profileId must return 0 files or reject');
                continue;
            }
            await assert.rejects(
                () => H.handleRpc('profile_usage', { id: badId }),
                (err) => err?.status === 400,
                `profile_usage must reject hostile id ${JSON.stringify(badId)}`
            );
        }

        // 3b. Inject hostile entries into trash and invoke purge_profile on all 14 vectors
        for (const badId of hostileIds) {
            state.trash.push({ id: badId, name: `Hostile ${badId}`, deleted_at: new Date().toISOString() });
            await H.handleRpc('purge_profile', { id: badId });
        }

        // Verify 100% of canaries and roots survived untouched!
        assert.equal(fs.readFileSync(outsideCanary, 'utf8'), 'OUTSIDE_MUST_SURVIVE');
        assert.equal(fs.readFileSync(siblingProfileCanary, 'utf8'), 'PROFILE_COOKIES_MUST_SURVIVE');
        assert.equal(fs.readFileSync(siblingNetdCanary, 'utf8'), 'NETD_RUNTIME_MUST_SURVIVE');
        assert.equal(fs.existsSync(netdRuntimeRoot), true, 'netd-runtime parent directory must never be wiped by "."');
        assert.equal(fs.existsSync(isolatedProfilesDir), true, 'profiles parent directory must never be wiped by "."');

        // 3c. Running profile in activeLocalProcesses must block delete_profile with 409
        const created = await H.handleRpc('save_profile', { profile: { name: 'Running Guard Profile', allow_no_proxy: true } });
        H.activeLocalProcesses.set(created.id, { pid: process.pid, closing: false });
        try {
            await assert.rejects(
                () => H.handleRpc('delete_profile', { id: created.id }),
                (err) => err?.status === 409
            );
        } finally {
            H.activeLocalProcesses.delete(created.id);
        }

        // 3d. Legitimate purge_profile cleans netd-runtime, v14 launchBundleCache & pinnedRelays while sparing siblings
        state.trash.push({ id: legitPurgeId, name: 'Legit Purge', deleted_at: new Date().toISOString() });
        const purgeRes = await H.handleRpc('purge_profile', { id: legitPurgeId });
        assert.equal(purgeRes.ok, true);
        assert.equal(relayClosedCount, 1);
        assert.equal(H.pinnedRelays.has(legitPurgeId), false);
        assert.equal(H.pinnedRelays.has('canary-keep-profile'), true);
        assert.equal(H.launchBundleCache.has(legitBundleKeyV14), false);
        assert.equal(H.launchBundleCache.has(keepBundleKeyV14), true);
        if (process.platform !== 'darwin') {
            assert.equal(fs.existsSync(legitNetdDir), false, 'legit profile netd-runtime dir must be purged');
        }
        assert.equal(fs.readFileSync(siblingNetdCanary, 'utf8'), 'NETD_RUNTIME_MUST_SURVIVE');
    } finally {
        H.launchBundleCache.delete(legitBundleKeyV14);
        H.launchBundleCache.delete(keepBundleKeyV14);
        H.pinnedRelays.delete(legitPurgeId);
        H.pinnedRelays.delete('canary-keep-profile');
    }
});

// ---------------------------------------------------------------------------
// 4. Strict xfrpc-ios netd.ini Schema (Zero log_level), ps spawn EACCES/EPERM Resilience & Branding Hygiene (dd6d20b / 401bfbe)
// ---------------------------------------------------------------------------
test('Chaos #4: startProfileNetworkEngine emits strict xfrpc-ios netd.ini without log_level, ps refresh survives EACCES storm & stale HUD payloads purge cleanly', async () => {
    // 4a. Live startProfileNetworkEngine xfrpc-netd INI schema enforcement (simulating darwin vendor availability)
    const dummyUpstream = net.createServer((s) => s.destroy());
    await new Promise((r) => dummyUpstream.listen(0, '127.0.0.1', r));
    const upPort = dummyUpstream.address().port;

    const netdStubDir = fs.mkdtempSync(path.join(tmpRoot, 'strict-netd-stub-'));
    const capturedIniReportPath = path.join(netdStubDir, 'ini-report.json');
    const strictNetdBin = path.join(netdStubDir, 'strict-xfrpc-netd.mjs');
    fs.writeFileSync(
        strictNetdBin,
        `#!${process.execPath}
import fs from 'node:fs';
import net from 'node:net';

const iniIdx = process.argv.indexOf('-c');
const iniPath = process.argv[iniIdx + 1];
const raw = fs.readFileSync(iniPath, 'utf8');

// Emulate strict xfrpc-ios C INI parser: reject ANY unknown key in [common] (especially log_level!)
let section = '';
const commonKeys = [];
const pluginNames = [];
for (const rawLine of raw.split(/\\r?\\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const secM = line.match(/^\\[([^\\]]+)\\]$/);
    if (secM) { section = secM[1]; continue; }
    const eq = line.indexOf('=');
    if (eq <= 0) process.exit(4);
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    if (section === 'common') {
        commonKeys.push(key);
        if (key !== 'server_addr') {
            process.stderr.write('unknown [common] key: ' + key + '\\n');
            process.exit(2);
        }
    } else if (section === 'plugins' && key === 'plugin') {
        pluginNames.push(val.split('|')[0]);
    }
}

fs.writeFileSync(${JSON.stringify(capturedIniReportPath)}, JSON.stringify({ raw, commonKeys, pluginNames }));
const m = /listen=127\\.0\\.0\\.1:(\\d+);mode=mixed/.exec(raw);
const srv = net.createServer((sock) => sock.destroy());
srv.listen(Number(m[1]), '127.0.0.1');
`,
        { mode: 0o755 }
    );

    const origExistsSync = fs.existsSync;
    let netdEng = null;
    try {
        // Make vendor/netd appear present even on remote Linux tp5 (where rsync excludes vendor/netd)
        fs.existsSync = (p) => {
            const s = String(p || '');
            if (s.includes(`${path.sep}vendor${path.sep}netd${path.sep}`)) return true;
            return origExistsSync.call(fs, p);
        };
        const avail = detectNetdAvailability({ platform: 'darwin' });
        assert.equal(avail.available, true);

        netdEng = await startProfileNetworkEngine(
            'prof-strict-ini-check',
            { kind: 'socks5', host: '127.0.0.1', port: upPort },
            { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy' },
            { platform: 'darwin', netdBin: strictNetdBin }
        );
        assert.equal(netdEng.engine, 'xfrpc-netd');
        const iniReport = JSON.parse(fs.readFileSync(capturedIniReportPath, 'utf8'));
        assert.deepEqual(iniReport.commonKeys, ['server_addr'], 'strict xfrpc-ios [common] must contain ONLY server_addr (no log_level)');
        assert.equal(iniReport.raw.includes('log_level'), false);
        assert.deepEqual(iniReport.pluginNames, ['tls', 'router', 'fwd_local']);
    } finally {
        fs.existsSync = origExistsSync;
        try { await netdEng?.close?.(); } catch {}
        await new Promise((r) => dummyUpstream.close(() => r()));
    }

    // 4b. Synchronous/asynchronous `ps` spawn EACCES storm + helper-process decoy filtering (dd6d20b)
    const fakeBinDir = fs.mkdtempSync(path.join(tmpRoot, 'fake-ps-bin-'));
    const fakePsPath = path.join(fakeBinDir, 'ps');
    const origPath = process.env.PATH;
    const savedLiveProf = await H.handleRpc('save_profile', { profile: { name: 'PS Live Match', allow_no_proxy: true } });
    const savedDecoyProf = await H.handleRpc('save_profile', { profile: { name: 'PS Helper Decoy', allow_no_proxy: true } });
    const savedForeignProf = await H.handleRpc('save_profile', { profile: { name: 'PS Foreign Edition', allow_no_proxy: true } });

    try {
        // Phase 1: Unexecutable `ps` (0o600 -> actual EACCES without PATH fallback) under 20-way concurrent stop/profiles refresh storm
        fs.writeFileSync(fakePsPath, `#!${process.execPath}\nprocess.exit(0);\n`, { mode: 0o600 });
        fs.chmodSync(fakePsPath, 0o600);
        process.env.PATH = fakeBinDir;

        const eaccesResults = await Promise.all(
            Array.from({ length: 20 }, (_, idx) =>
                idx % 2 === 0
                    ? H.handleRpc('stop', { profileId: `non-running-${idx}` })
                    : H.handleRpc('profiles', {})
            )
        );
        assert.equal(eaccesResults.length, 20, 'refreshRunningProfilePidsAsync must never reject on ps spawn EACCES');

        // Phase 2: Working `ps` (explicit chmod 0o755!) emitting 200+ noisy lines + helper-process decoys + foreign-edition decoy + 1 genuine Camoufox profile process
        const liveDataDir = path.join(isolatedProfilesDir, savedLiveProf.id, 'browser-data');
        const decoyDataDir = path.join(isolatedProfilesDir, savedDecoyProf.id, 'browser-data');
        const foreignDataDir = path.join('/tmp/foreign-edition-root/profiles', savedForeignProf.id, 'browser-data');
        const psLines = [
            `  41001 /opt/camoufox/plugin-container -profile ${decoyDataDir} -greomni omni.ja`,
            `  41002 /opt/camoufox/camoufox --type=gpu-process --user-data-dir=${decoyDataDir}`,
            `  41003 /opt/camoufox/crashhelper --profile ${decoyDataDir}`,
            `  41004 /opt/camoufox/camoufox -foreground -profile ${foreignDataDir}`,
            `  42424 /opt/camoufox/camoufox -foreground -profile ${liveDataDir}`
        ];
        for (let i = 0; i < 200; i++) {
            psLines.push(`  ${50000 + i} /usr/bin/some-daemon --worker=${i}`);
        }
        fs.writeFileSync(
            fakePsPath,
            `#!${process.execPath}\nprocess.stdout.write(${JSON.stringify(psLines.join('\n') + '\n')});\n`
        );
        fs.chmodSync(fakePsPath, 0o755);
        process.env.PATH = `${fakeBinDir}${path.delimiter}${origPath || ''}`;

        // Force fresh ps scan via `stop` on unrelated ID, then query `profiles`
        await H.handleRpc('stop', { profileId: 'force-ps-refresh-trigger' });
        const listed = await H.handleRpc('profiles', {});
        const liveEntry = listed.find((p) => p.id === savedLiveProf.id);
        const decoyEntry = listed.find((p) => p.id === savedDecoyProf.id);
        const foreignEntry = listed.find((p) => p.id === savedForeignProf.id);
        assert.equal(liveEntry.running, true, 'genuine main browser process must be marked running:true from ps output');
        assert.equal(decoyEntry.running, false, 'plugin-container / --type=gpu-process / crashhelper decoys must be ignored');
        assert.equal(foreignEntry.running, false, 'browser process under foreign edition profiles dir must be ignored');
    } finally {
        process.env.PATH = origPath;
    }

    // 4c. Branding `.noindex` wrapper contract & purgeStaleHudPayloads TTL + symlink guard sweep (401bfbe / 705bfe5)
    const hudDir = fs.mkdtempSync(path.join(tmpRoot, 'hud-payloads-'));
    const oldPayload = path.join(hudDir, '.hud-1001-old.json');
    const freshPayload = path.join(hudDir, '.hud-1002-fresh.json');
    const keepOther = path.join(hudDir, 'profile.json');
    const symlinkPayload = path.join(hudDir, '.hud-1003-symlink.json');
    fs.writeFileSync(oldPayload, '{"secret":"stale"}');
    fs.writeFileSync(freshPayload, '{"ok":true}');
    fs.writeFileSync(keepOther, '{"keep":true}');
    fs.symlinkSync(keepOther, symlinkPayload);

    const baseNow = Date.now();
    const staleDate = new Date(baseNow - 60_000);
    fs.utimesSync(oldPayload, staleDate, staleDate);

    const removedHudCount = purgeStaleHudPayloads(hudDir, { maxAgeMs: 15_000, nowMs: baseNow });
    assert.equal(removedHudCount, 1);
    assert.equal(fs.existsSync(oldPayload), false, 'expired .hud-*.json payload must be purged');
    assert.equal(fs.existsSync(freshPayload), true, 'fresh .hud-*.json payload must survive');
    assert.equal(fs.lstatSync(symlinkPayload).isSymbolicLink(), true, 'symlink .hud-*.json must be skipped');
    assert.equal(fs.existsSync(keepOther), true, 'non-HUD files must never be touched');

    const fallbackWrapper = path.join(tmpRoot, 'wrapper-fallback');
    const wrapperOut = getInternalAppWrapperRoot('../evil/Browser-9', fallbackWrapper);
    assert.equal(typeof wrapperOut, 'string');
    if (process.platform === 'darwin' && wrapperOut !== fallbackWrapper) {
        assert.match(wrapperOut, /\/Users\/Shared\/\.Camoufox(?:Studio|CloudClient)-\d+\.noindex\//);
        assert.equal(wrapperOut.includes('..'), false);
    } else {
        assert.equal(wrapperOut, fallbackWrapper);
    }
    assert.ok(fs.existsSync(getActiveDockStackDir()));
});

// ---------------------------------------------------------------------------
// 5. Dynamic protectedPorts, OAuth Loopback Allowlist, Port-Scan Breaker & Synthetic DNS (3b5e7d0 / 8abab7e / b56c20f)
// ---------------------------------------------------------------------------
test('Chaos #5: Dynamic protectedPorts block late-bound auxiliary ports, OAuth loopback allowlist trips port-scan sweeps & SOCKS5 relay routes valid OAuth locally', async () => {
    // 5a. Synthetic localhost / *.localhost DNS (A + AAAA) vs public domain null
    const buildDnsWireQuery = (domain, qtype) => {
        const labels = domain.split('.').map((l) => Buffer.concat([Buffer.from([l.length]), Buffer.from(l, 'ascii')]));
        const hdr = Buffer.alloc(12);
        hdr.writeUInt16BE(0xBEEF, 0);
        hdr.writeUInt16BE(0x0100, 2);
        hdr.writeUInt16BE(1, 4);
        const tail = Buffer.alloc(4);
        tail.writeUInt16BE(qtype, 0);
        tail.writeUInt16BE(1, 2);
        return Buffer.concat([hdr, ...labels, Buffer.from([0]), tail]);
    };

    for (const host of ['localhost', 'oauth.localhost', 'deep.sub.localhost']) {
        const q4 = buildDnsWireQuery(host, 1);
        const r4 = buildSyntheticLocalhostDnsReply(q4, parseDnsQuestionKey(q4));
        assert.ok(r4, `${host} A query must synthesize 127.0.0.1`);
        assert.deepEqual(r4.subarray(r4.length - 4), Buffer.from([127, 0, 0, 1]));

        const q6 = buildDnsWireQuery(host, 28);
        const r6 = buildSyntheticLocalhostDnsReply(q6, parseDnsQuestionKey(q6));
        assert.ok(r6, `${host} AAAA query must synthesize ::1`);
        assert.equal(r6[r6.length - 1], 1);
    }
    const qExt = buildDnsWireQuery('accounts.google.com', 1);
    assert.equal(buildSyntheticLocalhostDnsReply(qExt, parseDnsQuestionKey(qExt)), null);

    // 5b. Proxy prefs enforce localhost hijacking through transport firewall (`no_proxies_on: ''`, `allow_hijacking_localhost: true`)
    const prefs = H.buildProxyPrefsObject({ kind: 'socks5', host: '127.0.0.1', port: 1080 }, { ipv4Only: true });
    assert.equal(prefs['network.proxy.no_proxies_on'], '');
    assert.equal(prefs['network.proxy.allow_hijacking_localhost'], true);
    assert.equal(prefs['network.proxy.failover_direct'], false);

    // 5c. Dynamic getProtectedPorts() in attachStandardStudioContextHooks blocks late-added ports even on OAuth URLs
    const dynamicPorts = [43100];
    let routeHandler = null;
    await attachStandardStudioContextHooks(
        {
            pages: () => [],
            on: () => {},
            route: async (_pat, fn) => { routeHandler = fn; }
        },
        {
            profileId: 'prof-dyn-ports',
            protectedPorts: [17420],
            getProtectedPorts: () => dynamicPorts,
            allowInteractiveLoopbackNavigation: true,
            enableRouteInterception: true
        }
    );
    assert.equal(typeof routeHandler, 'function');

    // Dynamically add port 43222 AFTER context hooks attached
    dynamicPorts.push(43222);
    let abortedCode = null;
    await routeHandler({
        request: () => ({
            url: () => 'http://127.0.0.1:43222/oauth2/callback?code=auth123&state=xyz',
            method: () => 'GET',
            resourceType: () => 'document',
            isNavigationRequest: () => true,
            headers: () => ({ 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' }),
            frame: () => ({ url: () => 'https://accounts.google.com/', page: () => null, parentFrame: () => null })
        }),
        abort: async (reason) => { abortedCode = reason; },
        continue: async () => {}
    });
    assert.equal(abortedCode, 'connectionrefused', 'late-added dynamic protected port must be blocked');

    // 5d. isAllowedInteractiveLoopbackRequest security matrix + 4-port cross-site sweep circuit breaker
    const popupPage = { mainFrame: () => null };
    const mainFrameObj = {};
    const normalPage = { mainFrame: () => mainFrameObj };
    mainFrameObj.page = () => normalPage;
    const childFrameObj = { page: () => normalPage, parentFrame: () => mainFrameObj };

    const makeReq = ({
        method = 'GET',
        resourceType = 'document',
        isNav = true,
        headers = { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate' },
        frame = mainFrameObj,
        postData = ''
    } = {}) => ({
        method: () => method,
        resourceType: () => resourceType,
        isNavigationRequest: () => isNav,
        headers: () => headers,
        frame: () => frame,
        postData: () => postData
    });

    const protectedSet = new Set([17420, 43222]);
    const popupSet = new Set([popupPage]);
    const sweepState = { windowStartMs: Date.now(), ports: new Set() };

    // Valid OAuth callback on port 51001 -> allowed
    assert.equal(
        H.isAllowedInteractiveLoopbackRequest(
            makeReq(),
            'http://127.0.0.1:51001/oauth2/callback?code=c1&state=s1',
            { initiatorUrl: 'https://accounts.google.com/o/oauth2/auth', protectedPorts: protectedSet, portSweepState: sweepState }
        ),
        true
    );
    // Subresource fetch, iframe, critical debugger port 9222, protected port, JSON POST CSRF, and cross-site about:blank popup -> ALL BLOCKED
    assert.equal(
        H.isAllowedInteractiveLoopbackRequest(
            makeReq({ resourceType: 'fetch', isNav: false }),
            'http://127.0.0.1:51001/oauth2/callback?code=c1&state=s1',
            { initiatorUrl: 'https://evil.example/', protectedPorts: protectedSet }
        ),
        false
    );
    assert.equal(
        H.isAllowedInteractiveLoopbackRequest(
            makeReq({ frame: childFrameObj }),
            'http://127.0.0.1:51001/oauth2/callback?code=c1&state=s1',
            { initiatorUrl: 'https://evil.example/', protectedPorts: protectedSet }
        ),
        false
    );
    assert.equal(
        H.isAllowedInteractiveLoopbackRequest(
            makeReq(),
            'http://127.0.0.1:9222/oauth2/callback?code=c1&state=s1',
            { initiatorUrl: 'https://accounts.google.com/', protectedPorts: protectedSet }
        ),
        false,
        'critical debugger port 9222 must never be reachable via OAuth redirect'
    );
    assert.equal(
        H.isAllowedInteractiveLoopbackRequest(
            makeReq({ method: 'POST', headers: { 'sec-fetch-site': 'cross-site', 'sec-fetch-mode': 'navigate', 'content-type': 'application/json' }, postData: '{"cmd":"pwn"}' }),
            'http://127.0.0.1:51001/oauth2/callback?code=c1&state=s1',
            { initiatorUrl: 'https://evil.example/', protectedPorts: protectedSet }
        ),
        false,
        'JSON POST CSRF must be blocked'
    );
    const popupFrame = { page: () => popupPage, parentFrame: () => null };
    popupPage.mainFrame = () => popupFrame;
    assert.equal(
        H.isAllowedInteractiveLoopbackRequest(
            makeReq({ frame: popupFrame }),
            'http://127.0.0.1:51001/oauth2/callback?code=c1&state=s1',
            { initiatorUrl: 'about:blank', crossSitePopupPages: popupSet }
        ),
        false,
        'cross-site window.open about:blank port-scan popup must be blocked'
    );

    // Port-sweep breaker: ports #2, #3, #4 allowed (total 4), ports #5..#12 blocked!
    for (const p of [51002, 51003, 51004]) {
        assert.equal(
            H.isAllowedInteractiveLoopbackRequest(
                makeReq(),
                `http://127.0.0.1:${p}/oauth2/callback?code=c&state=s`,
                { initiatorUrl: 'https://evil.example/', portSweepState: sweepState }
            ),
            true
        );
    }
    for (let p = 51005; p <= 51012; p++) {
        assert.equal(
            H.isAllowedInteractiveLoopbackRequest(
                makeReq(),
                `http://127.0.0.1:${p}/oauth2/callback?code=c&state=s`,
                { initiatorUrl: 'https://evil.example/', portSweepState: sweepState }
            ),
            false,
            `port sweep breaker must block 5th+ distinct port ${p}`
        );
    }

    // 5e. End-to-end SOCKS5 local relay routes allowed OAuth loopback directly while blocking protected & RFC1918 targets
    let oauthHitUrl = null;
    const oauthSrv = http.createServer((req, res) => {
        oauthHitUrl = req.url;
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('LOCAL_OAUTH_DONE');
    });
    await new Promise((r) => oauthSrv.listen(0, '127.0.0.1', r));
    const oauthPort = oauthSrv.address().port;

    const remoteObservedBuffers = [];
    const deadRemote = net.createServer((s) => {
        s.on('data', (chunk) => {
            remoteObservedBuffers.push(Buffer.from(chunk));
            // Reply minimal SOCKS5 no-auth greeting if relay pre-warms handshake
            if (chunk[0] === 0x05) {
                try { s.write(Buffer.from([0x05, 0x00])); } catch {}
            }
        });
        s.on('error', () => {});
    });
    await new Promise((r) => deadRemote.listen(0, '127.0.0.1', r));

    const relay = await startLocalProxyRelay(
        { kind: 'socks5', host: '127.0.0.1', port: deadRemote.address().port },
        { blockPrivateTargets: true, allowLoopbackCallbacks: true, protectedPorts: [17420] }
    );

    try {
        assert.equal(
            evaluateRelayTargetPolicy('192.168.1.25', oauthPort, { protectedPorts: new Set([17420]), allowLoopbackCallbacks: true }).blocked,
            true
        );

        const socksHttpGet = (targetPort) => new Promise((resolve, reject) => {
            const c = net.createConnection({ host: '127.0.0.1', port: relay.port });
            let stage = 0;
            let buf = Buffer.alloc(0);
            c.once('connect', () => c.write(Buffer.from([0x05, 0x01, 0x00])));
            c.on('data', (chunk) => {
                buf = Buffer.concat([buf, chunk]);
                if (stage === 0 && buf.length >= 2) {
                    stage = 1;
                    buf = buf.subarray(2);
                    const hostBytes = Buffer.from('localhost', 'ascii');
                    const req = Buffer.alloc(7 + hostBytes.length);
                    req[0] = 0x05; req[1] = 0x01; req[2] = 0x00; req[3] = 0x03; req[4] = hostBytes.length;
                    hostBytes.copy(req, 5);
                    req.writeUInt16BE(targetPort, 5 + hostBytes.length);
                    c.write(req);
                }
                if (stage === 1 && buf.length >= 10) {
                    const rep = buf[1];
                    if (rep !== 0x00) {
                        c.destroy();
                        resolve({ rep, body: '' });
                        return;
                    }
                    stage = 2;
                    buf = buf.subarray(10);
                    c.write(`GET /oauth/cb?code=777 HTTP/1.1\r\nHost: localhost:${targetPort}\r\nConnection: close\r\n\r\n`);
                }
            });
            c.once('end', () => resolve({ rep: 0, body: buf.toString('utf8') }));
            c.once('error', reject);
        });

        const okCb = await socksHttpGet(oauthPort);
        assert.equal(okCb.rep, 0);
        assert.match(okCb.body, /LOCAL_OAUTH_DONE/);
        assert.equal(oauthHitUrl, '/oauth/cb?code=777');
        const remoteWireText = Buffer.concat(remoteObservedBuffers).toString('latin1');
        assert.equal(remoteWireText.includes('localhost'), false, 'loopback target host must never leak to remote upstream');
        assert.equal(remoteWireText.includes('/oauth/cb'), false, 'loopback OAuth HTTP request must never leak to remote upstream');

        const blockedProtected = await socksHttpGet(17420);
        assert.notEqual(blockedProtected.rep, 0, 'protected Studio port 17420 must be blocked at SOCKS5 relay');
    } finally {
        await relay.close();
        deadRemote.close();
        await new Promise((r) => oauthSrv.close(() => r()));
    }
});

// ---------------------------------------------------------------------------
// 6. HUD Page Translation Hardening: SOCKS5/Mixed Relay Fast-Fail, Stalled Tab Skip & Shadow DOM Restore (5185b95)
// ---------------------------------------------------------------------------
test('Chaos #6: openHttpsSocketViaLocalRelay fast-fails corrupt/dropped SOCKS5 & mixed relays, and translateProfileActivePage skips hung tabs & restores Shadow DOM/iframes', async () => {
    // 6a. openHttpsSocketViaLocalRelay fault injection matrix (all must fail fast < 2s without hanging!)
    const runRelayFaultScenario = async (handler, relayOpts) => {
        const srv = net.createServer(handler);
        await new Promise((r) => srv.listen(0, '127.0.0.1', r));
        const port = srv.address().port;
        const t0 = Date.now();
        try {
            let caught = null;
            try {
                const s = await H.openHttpsSocketViaLocalRelay(port, 'translate.googleapis.com', 443, 6000, relayOpts);
                s?.destroy?.();
            } catch (err) {
                caught = err;
            }
            assert.ok(caught, 'faulty relay must reject');
            const ms = Date.now() - t0;
            assert.ok(ms < 2500, `faulty relay must fail fast (<2500ms), took ${ms}ms`);
            return caught;
        } finally {
            await new Promise((r) => srv.close(() => r()));
        }
    };

    // Immediate socket drop on HTTP CONNECT
    await runRelayFaultScenario((sock) => sock.destroy(), { relayKind: 'http' });
    // SOCKS5 auth method rejection (0x05, 0xFF)
    const authErr = await runRelayFaultScenario(
        (sock) => sock.once('data', () => { sock.write(Buffer.from([0x05, 0xff])); sock.end(); }),
        { relayKind: 'socks5', relayEngine: 'node-relay' }
    );
    assert.match(String(authErr.message), /greeting rejected/i);

    // Mixed xfrpc-netd fallback: SOCKS5 greeting rejected -> automatically falls back to HTTP CONNECT (502) on same port!
    const seenProtos = [];
    const mixedErr = await runRelayFaultScenario(
        (sock) => {
            sock.once('data', (chunk) => {
                if (chunk[0] === 0x05) {
                    seenProtos.push('socks5');
                    sock.write(Buffer.from([0x05, 0xff]));
                    sock.end();
                } else {
                    seenProtos.push('http');
                    sock.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
                    sock.end();
                }
            });
        },
        { relayKind: 'socks5', relayEngine: 'xfrpc-netd' }
    );
    assert.deepEqual(seenProtos, ['socks5', 'http'], 'xfrpc-netd mixed mode must try socks5 then fall back to http CONNECT');
    assert.match(String(mixedErr.message), /502/);

    // 6b. translateProfileActivePage error guards, hung-tab timeout isolation, pure-CJK zero-network skip & Smart Toggle restore across main + iframe + Shadow DOM
    const state = H.loadState();
    await assert.rejects(
        () => H.translateProfileActivePage(state, { profileId: 'missing-window-id' }),
        (err) => err?.status === 409 && err?.code === 'window_not_open'
    );

    const directProfId = 'prof-translate-direct';
    H.activeLocalProcesses.set(directProfId, { pid: process.pid, closing: false, pwContext: null });
    try {
        await assert.rejects(
            () => H.translateProfileActivePage(state, { profileId: directProfId }),
            (err) => err?.status === 409 && err?.code === 'direct_launch_unsupported'
        );
    } finally {
        H.activeLocalProcesses.delete(directProfId);
    }

    // Build an in-memory DOM simulator that executes server.mjs's real domScanEval / restoreEval functions!
    function makeSimulatedFrame(url, { textNodes = [], inputs = [], shadowTextNodes = [], detached = false, throwOnEval = false } = {}) {
        const buildWalkerNodes = (list, shadowList = []) => {
            const out = [];
            if (shadowList.length > 0) {
                const shadowRoot = {
                    _nodes: shadowList,
                    querySelectorAll: () => []
                };
                out.push({ nodeType: 1, shadowRoot });
            }
            for (const item of list) out.push(item);
            return out;
        };

        const makeTextNode = (obj) => ({
            nodeType: 3,
            get nodeValue() { return obj.value; },
            set nodeValue(v) { obj.value = v; },
            parentElement: {
                nodeType: 1,
                tagName: obj.tag || 'DIV',
                closest: (sel) => Boolean(obj.notranslate && sel.includes('.notranslate')),
                checkVisibility: () => obj.visible !== false,
                getClientRects: () => (obj.visible === false ? [] : [{}])
            }
        });

        const wrappedMain = textNodes.map(makeTextNode);
        const wrappedShadow = shadowTextNodes.map(makeTextNode);
        const wrappedInputs = inputs.map((inp) => ({
            nodeType: 1,
            closest: () => false,
            checkVisibility: () => true,
            getClientRects: () => [{}],
            hasAttribute: (k) => k === inp.attr,
            getAttribute: (k) => (k === inp.attr ? inp.value : ''),
            setAttribute: (k, v) => { if (k === inp.attr) inp.value = v; }
        }));

        const bodyRoot = {
            _nodes: buildWalkerNodes(wrappedMain, wrappedShadow),
            querySelectorAll: () => wrappedInputs
        };

        return {
            url: () => url,
            isDetached: () => detached,
            async evaluate(fn, arg) {
                if (throwOnEval) throw new Error('Frame execution context destroyed');
                // Visibility probe check
                const fnSrc = Function.prototype.toString.call(fn);
                if (fnSrc.includes('visibilityState')) {
                    return { visible: true, focused: true };
                }
                const prevDoc = globalThis.document;
                const prevWin = globalThis.window;
                const prevNF = globalThis.NodeFilter;
                globalThis.NodeFilter = { SHOW_TEXT: 4, SHOW_ELEMENT: 1 };
                globalThis.window = { getComputedStyle: () => ({ display: 'block', visibility: 'visible' }) };
                globalThis.document = {
                    body: bodyRoot,
                    createTreeWalker(root) {
                        const list = root?._nodes || [];
                        let i = -1;
                        return {
                            nextNode() {
                                i += 1;
                                return i < list.length ? list[i] : null;
                            }
                        };
                    }
                };
                try {
                    return fn(arg);
                } finally {
                    globalThis.document = prevDoc;
                    globalThis.window = prevWin;
                    globalThis.NodeFilter = prevNF;
                }
            }
        };
    }

    const mainTexts = [
        { value: '  欢迎使用指纹工作台  ', tag: 'H1' }, // already translated Chinese
        { value: 'const secret = "Untouched JS";', tag: 'SCRIPT' }, // SKIP_TAGS must protect
        { value: 'Keep Locked Brand', tag: 'SPAN', notranslate: true } // .notranslate must protect
    ];
    const shadowTexts = [{ value: '账户安全设置', tag: 'SPAN' }];
    const inputAttrs = [{ attr: 'placeholder', value: '请输入邮箱地址' }];
    const iframeTexts = [{ value: '完成两步验证', tag: 'DIV' }];

    const mainFrame = makeSimulatedFrame('https://accounts.example.com/settings', {
        textNodes: mainTexts,
        shadowTextNodes: shadowTexts,
        inputs: inputAttrs
    });
    const childIframe = makeSimulatedFrame('https://accounts.example.com/embed/2fa', {
        textNodes: iframeTexts
    });
    const detachedIframe = makeSimulatedFrame('https://accounts.example.com/gone', { detached: true });
    const brokenCrossOriginFrame = makeSimulatedFrame('https://thirdparty.example.com/', { throwOnEval: true });

    // Stalled background tabs must time out independently of healthy ones.
    const stalledBgPage = {
        url: () => 'https://stalled.example.com/',
        evaluate: () => new Promise(() => {})
    };
    const ignoredInternalPage = { url: () => 'moz-extension://abcd/background.html' };

    const activePage = {
        url: () => 'https://accounts.example.com/settings',
        evaluate: (fn, arg) => mainFrame.evaluate(fn, arg),
        mainFrame: () => mainFrame,
        frames: () => [mainFrame, childIframe, detachedIframe, brokenCrossOriginFrame]
    };

    const transProfId = 'prof-translate-chaos';
    const translatedMap = new WeakMap();
    translatedMap.set(activePage, {
        url: 'https://accounts.example.com/settings',
        active: true,
        reversePairs: [
            ['欢迎使用指纹工作台', 'Welcome to Fingerprint Studio'],
            ['账户安全设置', 'Account Security Settings'],
            ['请输入邮箱地址', 'Enter your email address'],
            ['完成两步验证', 'Complete Two-Step Verification']
        ]
    });

    H.activeLocalProcesses.set(transProfId, {
        pid: process.pid,
        closing: false,
        translatedPages: translatedMap,
        pwContext: {
            pages: () => [ignoredInternalPage, stalledBgPage, activePage]
        }
    });

    try {
        // 1st click: active translated state -> Smart Toggle restores original English across main DOM, Shadow DOM, input placeholder & live iframe!
        const toggleRestore = await H.translateProfileActivePage(state, { profileId: transProfId });
        assert.equal(toggleRestore.ok, true);
        assert.equal(toggleRestore.mode, 'restored');
        assert.equal(toggleRestore.translatedCount, 4);
        assert.equal(toggleRestore.pageCount, 1);
        assert.equal(toggleRestore.failedPageCount, 1);
        assert.equal(toggleRestore.partial, true);
        assert.equal(mainTexts[0].value, '  Welcome to Fingerprint Studio  ', 'leading/trailing whitespace must be preserved on restore');
        assert.equal(mainTexts[1].value, 'const secret = "Untouched JS";', '<script> text must never be mutated');
        assert.equal(mainTexts[2].value, 'Keep Locked Brand', '.notranslate text must never be mutated');
        assert.equal(shadowTexts[0].value, 'Account Security Settings', 'Shadow DOM text must be restored');
        assert.equal(inputAttrs[0].value, 'Enter your email address', 'input placeholder must be restored');
        assert.equal(iframeTexts[0].value, 'Complete Two-Step Verification', 'child iframe text must be restored');

        // Pure CJK / email / numeric / currency page with active=false -> returns mode='already_zh' with zero external network calls!
        mainTexts[0].value = '纯中文内容无需联网翻译';
        shadowTexts[0].value = '安全中心已完成验证';
        inputAttrs[0].value = '2026-12-13 ¥9,999.00 (100%)';
        iframeTexts[0].value = 'user@example.com';

        const alreadyZh = await H.translateProfileActivePage(state, { profileId: transProfId });
        assert.equal(alreadyZh.ok, true);
        assert.equal(alreadyZh.mode, 'already_zh');
        assert.equal(alreadyZh.translatedCount, 0);
        assert.equal(alreadyZh.partial, true, 'a failed tab must not be reported as already Chinese');
    } finally {
        H.activeLocalProcesses.delete(transProfId);
    }
});

// ---------------------------------------------------------------------------
// 7. 6-Platform Full Metrics Contract, One-Click Recheck (force:true) Bypass & Cold-Start /api/health + /cloud-proxy Jitter (f55e5db / 0ff91f5)
// ---------------------------------------------------------------------------
test('Chaos #7: 6-platform full metrics contract & concurrent force:true recheck bypass cache cleanly while cold-start /api/health & /cloud-proxy survive 60-way jitter', async () => {
    // 7a. 6-platform full metrics data contract + concurrent force:true cache-bypass storm (f55e5db)
    clearIpReputationCache();
    let liveUpstreamFraud = 6;
    let upstreamHits = 0;
    const ip = '203.0.113.104';
    const proxy = { kind: 'socks5', host: '198.51.100.104', port: 1080 };

    const dynamicFetch = async (url) => {
        upstreamHits += 1;
        const curFraud = liveUpstreamFraud;
        if (url.includes('my.ippure.com')) {
            return { ok: true, status: 200, headers: '', ms: 8, body: JSON.stringify({ ip, fraudScore: curFraud, isResidential: curFraud < 50, isBroadcast: curFraud >= 50 }) };
        }
        if (url.includes('ping0.cc/ip/')) {
            const typeBadge = curFraud < 50 ? '家庭宽带 IP' : 'IDC机房 IP';
            return {
                ok: true, status: 200, headers: '', ms: 9,
                body: `<div class="riskbar"><div class="riskitem riskcurrent"><span class="value">${curFraud}%</span><span class="lab"> 纯净</span></div></div><span class="label">${typeBadge}</span><span class="label">原生 IP</span>`
            };
        }
        if (url.includes('scamalytics.com/ip/')) {
            return { ok: true, status: 200, headers: '', ms: 10, body: `<pre>"ip":"${ip}","score":"${curFraud}","risk":"low","is_blacklisted_external":false</pre>` };
        }
        if (url.includes('whoer.net/resolve')) {
            return { ok: true, status: 200, headers: '', ms: 7, body: ip };
        }
        if (url.includes('ip.skk.moe/cdn-cgi/trace')) {
            return { ok: true, status: 200, headers: '', ms: 7, body: `ip=${ip}\ncolo=NRT\nloc=JP\nwarp=off\n` };
        }
        if (url.includes('google.com/generate_204')) {
            return { ok: true, status: 204, headers: '', ms: 15, body: '' };
        }
        if (url.includes('api-ipv4.ip.sb')) {
            return { ok: true, status: 200, headers: '', ms: 6, body: ip };
        }
        if (url.includes('trustip.org/api/ip/check')) {
            return { ok: true, status: 200, headers: '', ms: 8, body: JSON.stringify({ success: true, data: { ip, evidence: { network: { status: 'checked', proxy: false, hosting: curFraud >= 50 }, reputation: { tor: { listed: false } } }, mailServices: { blacklistCount: { blacklisted: 0 } } } }) };
        }
        if (url.includes('browserleaks.com/ip/')) {
            return { ok: true, status: 200, headers: '', ms: 8, body: `<tr><td>ISP</td><td>NTT</td></tr><tr><td>Usage Type</td><td>${curFraud < 50 ? 'Fixed Line ISP' : 'Data Center'}</td></tr>` };
        }
        if (url.includes('ipqualityscore.com/')) {
            return { ok: true, status: 200, headers: '', ms: 9, body: JSON.stringify({ success: true, fraud_score: curFraud, vpn: false, proxy: false, tor: false }) };
        }
        return { ok: false, status: 404, headers: '', ms: 2, body: '', error: '404' };
    };

    const initialRep = await checkIpReputation({ ip, proxy, fetchFn: dynamicFetch, resolve4Fn: async () => [] });
    assert.equal(initialRep.schemaVersion, IP_REPUTATION_SCHEMA_VERSION);
    assert.equal(initialRep.sourcesAvailable, 9);
    assert.equal(initialRep.sourcesTotal, 9);
    assert.equal(initialRep.recommendation, 'adopt');
    for (const providerKey of ['ippure', 'ping0', 'scamalytics', 'ipqs', 'trustip', 'browserleaks', 'spamhaus', 'whoer', 'skk']) {
        const p = initialRep.providers[providerKey];
        assert.ok(p && typeof p === 'object', `missing provider ${providerKey} in 6-platform modal contract`);
        assert.equal(p.id, providerKey);
        assert.ok(typeof p.name === 'string' && p.name.length > 0);
        assert.ok(typeof p.url === 'string' && p.url.startsWith('https://'));
        assert.ok(typeof p.summaryZh === 'string' && p.summaryZh.length > 0);
        assert.ok(typeof p.summaryEn === 'string' && p.summaryEn.length > 0);
        assert.ok(Number.isFinite(p.score) && p.score >= 0 && p.score <= 100);
        assert.ok(Number.isFinite(p.riskScore) && p.riskScore >= 0 && p.riskScore <= 100);
        assert.ok(p.details && typeof p.details === 'object');
    }

    // Mutate upstream score to high risk (85); 20 concurrent cached calls (`force: false`) must hit cache (0 new upstream calls)
    const hitsBeforeCachedBurst = upstreamHits;
    liveUpstreamFraud = 85;
    const cachedBurst = await Promise.all(
        Array.from({ length: 20 }, () => checkIpReputation({ ip, proxy, force: false, fetchFn: dynamicFetch, resolve4Fn: async () => [] }))
    );
    assert.equal(upstreamHits, hitsBeforeCachedBurst, 'force:false burst must strictly serve cached report');
    assert.ok(cachedBurst.every((r) => r.recommendation === 'adopt'));

    // One-click recheck storm (`force: true` x 10 concurrent) MUST bypass cache, detect fraud=85 -> reject, and update cache!
    const recheckBurst = await Promise.all(
        Array.from({ length: 10 }, () => checkIpReputation({ ip, proxy, force: true, fetchFn: dynamicFetch, resolve4Fn: async () => [] }))
    );
    assert.ok(upstreamHits > hitsBeforeCachedBurst);
    assert.ok(recheckBurst.every((r) => r.recommendation === 'reject' && r.providers.ippure.riskScore === 85));

    // Subsequent `force: false` now reads the freshly updated recheck result
    const postRecheckCached = await checkIpReputation({ ip, proxy, force: false, fetchFn: dynamicFetch, resolve4Fn: async () => [] });
    assert.equal(postRecheckCached.recommendation, 'reject');

    // 7b. Cold-start HTTP bridge `/api/health` 60-way burst + `/cloud-proxy` jitter & header rewriting (0ff91f5)
    process.env.CAMOUFOX_UI_HEALTH_NONCE = 'chaos-health-nonce-99';
    let upstreamAttempt = 0;
    const mockCloudUpstream = http.createServer((req, res) => {
        if (req.url === '/api/health') {
            upstreamAttempt += 1;
            if (upstreamAttempt === 1) {
                req.socket.destroy(); // cold-start reset jitter
                return;
            }
            if (upstreamAttempt === 2) {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end('{"ok":true,"broken_json":'); // truncated body jitter
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ ok: true, version: '1.0.115' }));
            return;
        }
        if (req.url === '/console') {
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'X-Frame-Options': 'DENY',
                'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
                'Set-Cookie': 'cfx_cloud_token=tok999; Path=/; HttpOnly; SameSite=Strict; Secure'
            });
            res.end(`<script>fetch('/api/auth/me'); const ws = '/ws/vnc/prof-1';</script>`);
            return;
        }
        res.writeHead(502);
        res.end('bad gateway');
    });
    await new Promise((r) => mockCloudUpstream.listen(0, '127.0.0.1', r));
    const cloudUpUrl = `http://127.0.0.1:${mockCloudUpstream.address().port}`;

    const cloudProxyWrapper = http.createServer((req, res) => {
        proxyCloudHttpRequest(req, res, { serverUrl: cloudUpUrl, proxyPrefix: '/cloud-proxy' });
    });
    await new Promise((r) => cloudProxyWrapper.listen(0, '127.0.0.1', r));
    const cloudWrapperUrl = `http://127.0.0.1:${cloudProxyWrapper.address().port}`;

    const wasListening = H.server.listening;
    if (!wasListening) {
        await new Promise((r) => H.server.listen(0, '127.0.0.1', r));
    }
    const studioPort = H.server.address().port;
    const studioBase = `http://127.0.0.1:${studioPort}`;

    try {
        // 60 concurrent cold-start /api/health probes (using loopback Host header without port mismatch)
        const httpGetHealth = (extraHeaders = {}) => new Promise((resolve, reject) => {
            const req = http.get({
                host: '127.0.0.1',
                port: studioPort,
                path: '/api/health',
                headers: { Host: '127.0.0.1', Connection: 'close', ...extraHeaders }
            }, (res) => {
                let raw = '';
                res.setEncoding('utf8');
                res.on('data', (c) => { raw += c; });
                res.on('end', () => resolve({ status: res.statusCode, body: raw }));
            });
            req.on('error', reject);
        });

        const t0 = Date.now();
        const healthResponses = await Promise.all(
            Array.from({ length: 60 }, async () => {
                const res = await httpGetHealth();
                assert.equal(res.status, 200);
                return JSON.parse(res.body);
            })
        );
        const healthElapsed = Date.now() - t0;
        assert.ok(healthElapsed < 3000, `60 concurrent /api/health cold-start probes took too long: ${healthElapsed}ms`);
        for (const h of healthResponses) {
            assert.equal(h.ok, true);
            assert.equal(h.service, 'camoufox-studio-ui');
            assert.equal(h.nonce, 'chaos-health-nonce-99');
            assert.ok(h.hostEphemeralPortRange && typeof h.hostEphemeralPortRange === 'object');
        }

        // Verify DNS-rebinding & cross-site probes against /api/health are strictly rejected with 403
        const rebindRes = await httpGetHealth({ Host: 'evil-rebind.example.com' });
        assert.equal(rebindRes.status, 403);
        const crossSiteRes = await httpGetHealth({ 'Sec-Fetch-Site': 'cross-site' });
        assert.equal(crossSiteRes.status, 403);

        // Loopback reachability helper: live port vs closed unused port vs malformed URL
        assert.equal(await H.isLoopbackHttpEndpointReachable(`${studioBase}/api/health`, 400), true);
        assert.equal(await H.isLoopbackHttpEndpointReachable('http://127.0.0.1:1/dead', 150), false);
        assert.equal(await H.isLoopbackHttpEndpointReachable('not-a-valid-url', 150), false);

        // probeCloudHealth jitter recovery: 1st reset -> ok:false; 2nd truncated JSON -> ok:false; 3rd -> ok:true!
        const p1 = await probeCloudHealth(cloudUpUrl, { timeoutMs: 1000 });
        assert.equal(p1.ok, false);
        const p2 = await probeCloudHealth(cloudUpUrl, { timeoutMs: 1000 });
        assert.equal(p2.ok, false);
        const p3 = await probeCloudHealth(cloudUpUrl, { timeoutMs: 1000 });
        assert.equal(p3.ok, true);
        assert.equal(p3.health.version, '1.0.115');

        // Embedded /cloud-proxy HTML/CSP/Cookie rewrite verification
        const pxRes = await fetch(`${cloudWrapperUrl}/cloud-proxy/console`, { headers: { Connection: 'close' } });
        assert.equal(pxRes.status, 200);
        assert.equal(pxRes.headers.get('x-frame-options'), null);
        assert.match(pxRes.headers.get('content-security-policy') || '', /frame-ancestors 'self'/);
        const setCookie = pxRes.headers.get('set-cookie') || '';
        assert.equal(/;\s*Secure\b/i.test(setCookie), false);
        assert.match(setCookie, /Path=\/cloud-proxy/);
        const rewrittenHtml = await pxRes.text();
        assert.ok(rewrittenHtml.includes("'/cloud-proxy/api/auth/me'"));
        assert.ok(rewrittenHtml.includes("'/cloud-proxy/ws/vnc/prof-1'"));
    } finally {
        if (!wasListening && H.server.listening) {
            H.server.closeAllConnections?.();
            await new Promise((r) => H.server.close(() => r()));
        }
        cloudProxyWrapper.closeAllConnections?.();
        mockCloudUpstream.closeAllConnections?.();
        await new Promise((r) => cloudProxyWrapper.close(() => r()));
        await new Promise((r) => mockCloudUpstream.close(() => r()));
    }
});

test('Chaos 11 [Red-Team Round 3]: stripStaleFirefoxPrefsSource template/regex/BOM/hex-escape resilience & ensureProxyIpReputationBeforeLaunch expectedTimezone cache isolation', async () => {
    const staleRe = /privacy\.resistFingerprinting|network\.proxy\./;

    // 1. [P1-8] Template literal containing apostrophe `It's` in stale pref must NEVER swallow subsequent valid user_pref
    const tplSrc = [
        'user_pref("privacy.resistFingerprinting", `It\'s stale`);',
        'user_pref("custom.keep.after.template", 42);'
    ].join('\n');
    const tplCleaned = H.stripStaleFirefoxPrefsSource(tplSrc, staleRe);
    assert.equal(tplCleaned.includes('privacy.resistFingerprinting'), false);
    assert.ok(tplCleaned.includes('user_pref("custom.keep.after.template", 42);'), `Swallowed valid pref: ${tplCleaned}`);

    // 2. [P1-8] Regex literals containing '"' or ')' must NEVER desynchronize string/paren depth
    const regexSrc = [
        'const guard = /"/;',
        'user_pref("privacy.resistFingerprinting", /"/.test("x") || /)/.test("y"));',
        'user_pref("custom.keep.after.regex", "ok");'
    ].join('\n');
    const regexCleaned = H.stripStaleFirefoxPrefsSource(regexSrc, staleRe);
    assert.equal(regexCleaned.includes('privacy.resistFingerprinting'), false);
    assert.ok(regexCleaned.includes('user_pref("custom.keep.after.regex", "ok");'), `Regex literal corrupted output: ${regexCleaned}`);

    // 3. [P1-8] UTF-8 BOM (\uFEFF) + '#' Mozilla header comment with apostrophe & \x2e / \u002e key escapes
    const bomAndHexSrc = [
        '\uFEFF# User\'s custom Mozilla preferences\r',
        'user_pref("privacy.resistFingerprinting", true);\r',
        'user_pref("network\\x2eproxy\\x2etype", 1);\r',
        'user_pref("network\\u002eproxy\\u{2e}socks_remote_dns", false);\r',
        'user_pref("custom.keep.bom.survivor", true);\r'
    ].join('\n');
    const bomCleaned = H.stripStaleFirefoxPrefsSource(bomAndHexSrc, staleRe);
    assert.equal(bomCleaned.includes('privacy.resistFingerprinting'), false, `BOM + # comment bypassed strip: ${bomCleaned}`);
    assert.equal(bomCleaned.includes('network\\x2eproxy'), false, `\\x2e escape bypassed strip: ${bomCleaned}`);
    assert.equal(bomCleaned.includes('socks_remote_dns'), false, `\\u002e/\\u{2e} escape bypassed strip: ${bomCleaned}`);
    assert.ok(bomCleaned.includes('user_pref("custom.keep.bom.survivor", true);'));

    // 4. [P2-1] ensureProxyIpReputationBeforeLaunch isolates cache across distinct expectedTimezone values
    const sharedPx = {
        id: 'px-tz-cache',
        kind: 'socks5',
        host: '198.51.100.55',
        port: 1080,
        last_ip: '203.0.113.55',
        last_timezone: 'Asia/Tokyo',
        last_reputation: null
    };
    const seenExpectedTzs = [];
    const mockRepFn = async ({ expectedTimezone }) => {
        seenExpectedTzs.push(expectedTimezone);
        return {
            schemaVersion: 2,
            ip: '203.0.113.55',
            overallScore: expectedTimezone === 'Asia/Tokyo' ? 92 : 64,
            recommendation: expectedTimezone === 'Asia/Tokyo' ? 'adopt' : 'caution',
            checkedAt: new Date().toISOString()
        };
    };

    const repTokyo1 = await H.ensureProxyIpReputationBeforeLaunch(sharedPx, null, {
        expectedTimezone: 'Asia/Tokyo',
        reputationFn: mockRepFn
    });
    assert.equal(repTokyo1.recommendation, 'adopt');
    assert.equal(seenExpectedTzs.length, 1);

    // Same expectedTimezone hits cache
    const repTokyo2 = await H.ensureProxyIpReputationBeforeLaunch(sharedPx, null, {
        expectedTimezone: 'Asia/Tokyo',
        reputationFn: mockRepFn
    });
    assert.equal(repTokyo2.recommendation, 'adopt');
    assert.equal(seenExpectedTzs.length, 1);

    // Different expectedTimezone MUST NOT reuse Asia/Tokyo 'adopt' cache!
    const repNy = await H.ensureProxyIpReputationBeforeLaunch(sharedPx, null, {
        expectedTimezone: 'America/New_York',
        reputationFn: mockRepFn
    });
    assert.equal(seenExpectedTzs.length, 2);
    assert.equal(repNy.recommendation, 'caution');
});
