// SPDX-License-Identifier: AGPL-3.0-or-later
// Regression tests for legacy xfrpc-ios `netd` / `libnetd_tls.dylib` OTA compatibility:
//   - Existing macOS DMG installs carrying pre-037f379e `netd` (file SHA-256 pin) and
//     pre-ade573e7 `libnetd_tls.dylib` (no baseline_* config keys) receive OTA JS hot-patches.
//   - netd-bridge MUST detect legacy vs modern binary contracts proactively and also
//     self-heal via stderr contract adaptation on `[netd:plugin] sha256:` / `invalid_config:default.baseline_*`
//     without weakening fail-closed encrypted DNS protection.

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import {
    computeMachOCodeDirectorySha256Hex,
    computeNetdLocalPluginPinHex,
    detectNetdLocalPluginPinMode,
    detectNetdTlsBaselineSupport,
    classifyNetdContractMismatch,
    startProfileNetworkEngine
} from '../fingerprint/desktop/netd-bridge.mjs';

function makeTempDir(prefix) {
    return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function buildMinimalSignedMachO({ extraPayload = Buffer.alloc(0) } = {}) {
    const cd = Buffer.alloc(64);
    cd.writeUInt32BE(0xfade0c02, 0); // CSMAGIC_CODEDIRECTORY
    cd.writeUInt32BE(cd.length, 4);
    cd.writeUInt32BE(0x20400, 8);
    cd[36] = 32; // hashSize
    cd[37] = 2;  // CS_HASHTYPE_SHA256
    cd[39] = 12; // pageSize = 4096

    const sb = Buffer.alloc(12 + 8 + cd.length);
    sb.writeUInt32BE(0xfade0cc0, 0); // CSMAGIC_EMBEDDED_SIGNATURE
    sb.writeUInt32BE(sb.length, 4);
    sb.writeUInt32BE(1, 8);
    sb.writeUInt32BE(0, 12);         // CSSLOT_CODEDIRECTORY
    sb.writeUInt32BE(20, 16);
    cd.copy(sb, 20);

    const headerAndCmds = 32 + 16;
    const sigOff = headerAndCmds + extraPayload.length;
    const buf = Buffer.alloc(sigOff + sb.length);
    buf.writeUInt32LE(0xfeedfacf, 0); // MH_MAGIC_64
    buf.writeUInt32LE(0x0100000c, 4); // CPU_TYPE_ARM64
    buf.writeUInt32LE(1, 16);         // ncmds
    buf.writeUInt32LE(16, 20);        // sizeofcmds
    buf.writeUInt32LE(0x1d, 32);      // LC_CODE_SIGNATURE
    buf.writeUInt32LE(16, 36);        // cmdsize
    buf.writeUInt32LE(sigOff, 40);    // dataoff
    buf.writeUInt32LE(sb.length, 44); // datasize
    extraPayload.copy(buf, headerAndCmds);
    sb.copy(buf, sigOff);
    return buf;
}

test('computeNetdLocalPluginPinHex distinguishes cdhash vs whole-file sha256 on signed Mach-O', () => {
    const tmpDir = makeTempDir('netd-pin-mode-');
    try {
        const dylibPath = path.join(tmpDir, 'libnetd_tls.dylib');
        const macho = buildMinimalSignedMachO({ extraPayload: Buffer.from('legacy-vs-modern-pin-test') });
        fs.writeFileSync(dylibPath, macho);

        const expectedCdhash = computeMachOCodeDirectorySha256Hex(macho);
        const expectedFileSha = crypto.createHash('sha256').update(macho).digest('hex');

        assert.match(expectedCdhash, /^[0-9a-f]{64}$/);
        assert.match(expectedFileSha, /^[0-9a-f]{64}$/);
        assert.notEqual(expectedCdhash, expectedFileSha);

        assert.equal(computeNetdLocalPluginPinHex(dylibPath), expectedCdhash);
        assert.equal(computeNetdLocalPluginPinHex(dylibPath, { mode: 'cdhash' }), expectedCdhash);
        assert.equal(computeNetdLocalPluginPinHex(dylibPath, { mode: 'sha256' }), expectedFileSha);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('detectNetdLocalPluginPinMode & detectNetdTlsBaselineSupport classify legacy vs modern Mach-O binaries', () => {
    const tmpDir = makeTempDir('netd-cap-detect-');
    try {
        const modernNetd = path.join(tmpDir, 'netd-modern');
        const legacyNetd = path.join(tmpDir, 'netd-legacy');
        const mockScript = path.join(tmpDir, 'netd-mock.mjs');
        const modernTls = path.join(tmpDir, 'libnetd_tls_modern.dylib');
        const legacyTls = path.join(tmpDir, 'libnetd_tls_legacy.dylib');

        fs.writeFileSync(modernNetd, buildMinimalSignedMachO({
            extraPayload: Buffer.from('...[netd:plugin] local plugin cdhash pin mismatch...')
        }));
        fs.writeFileSync(legacyNetd, buildMinimalSignedMachO({
            extraPayload: Buffer.from('...[netd:plugin] sha256...')
        }));
        fs.writeFileSync(mockScript, '#!/usr/bin/env node\nconsole.log("mock");\n');
        fs.writeFileSync(modernTls, buildMinimalSignedMachO({
            extraPayload: Buffer.from('...baseline_path...baseline_seal_path...')
        }));
        fs.writeFileSync(legacyTls, buildMinimalSignedMachO({
            extraPayload: Buffer.from('...invalid_config...backend...')
        }));

        assert.equal(detectNetdLocalPluginPinMode(modernNetd, 'darwin'), 'cdhash');
        assert.equal(detectNetdLocalPluginPinMode(legacyNetd, 'darwin'), 'sha256');
        assert.equal(detectNetdLocalPluginPinMode(modernNetd, 'linux'), 'sha256');
        assert.equal(detectNetdLocalPluginPinMode(mockScript, 'darwin'), 'cdhash');

        assert.equal(detectNetdTlsBaselineSupport(modernTls), true);
        assert.equal(detectNetdTlsBaselineSupport(legacyTls), false);
        assert.equal(detectNetdTlsBaselineSupport(path.join(tmpDir, 'missing.dylib')), true);
    } finally {
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});

test('classifyNetdContractMismatch recognizes all legacy/modern pin and baseline stderr signals', () => {
    assert.deepEqual(
        classifyNetdContractMismatch('[netd:plugin] sha256: tls', { pinMode: 'cdhash', includeTlsBaseline: true }),
        { nextPinMode: 'sha256', nextIncludeTlsBaseline: true, reason: 'legacy-file-sha256-pin' }
    );
    assert.equal(
        classifyNetdContractMismatch('[netd:plugin] sha256: tls', { pinMode: 'sha256', includeTlsBaseline: true }),
        null
    );
    assert.deepEqual(
        classifyNetdContractMismatch('[netd:plugin] local plugin cdhash pin mismatch: tls', { pinMode: 'sha256', includeTlsBaseline: true }),
        { nextPinMode: 'cdhash', nextIncludeTlsBaseline: true, reason: 'modern-cdhash-pin' }
    );
    assert.deepEqual(
        classifyNetdContractMismatch('[netd:tls] invalid_config:default.baseline_path', { pinMode: 'sha256', includeTlsBaseline: true }),
        { nextPinMode: 'sha256', nextIncludeTlsBaseline: false, reason: 'legacy-tls-no-baseline' }
    );
    assert.deepEqual(
        classifyNetdContractMismatch('[netd:tls] baseline_path required', { pinMode: 'cdhash', includeTlsBaseline: false }),
        { nextPinMode: 'cdhash', nextIncludeTlsBaseline: true, reason: 'modern-tls-baseline-required' }
    );
});

test('startProfileNetworkEngine self-heals legacy netd ([netd:plugin] sha256 + legacy tls no-baseline) and preserves fail-closed on real failures', async () => {
    const tmpDir = makeTempDir('netd-legacy-e2e-');
    const pluginsDir = path.join(tmpDir, 'plugins');
    fs.mkdirSync(pluginsDir, { recursive: true });

    const pluginPins = {};
    for (const name of ['libnetd_tls.dylib', 'libnetd_dot.dylib', 'libnetd_router.dylib', 'libnetd_fwd_local.dylib']) {
        const p = path.join(pluginsDir, name);
        // Mark libnetd_tls with 'baseline_path' so static probe initially enables baseline_path,
        // exercising BOTH runtime stderr adaptation branches (sha256 pin + invalid_config:default.baseline_path).
        const payload = name === 'libnetd_tls.dylib'
            ? Buffer.from(`${name}:baseline_path:obfuscated-legacy`)
            : Buffer.from(name);
        const macho = buildMinimalSignedMachO({ extraPayload: payload });
        fs.writeFileSync(p, macho);
        pluginPins[name] = {
            fileSha256: crypto.createHash('sha256').update(macho).digest('hex'),
            cdhash: computeMachOCodeDirectorySha256Hex(macho)
        };
    }

    const attemptsLog = path.join(tmpDir, 'attempts.json');
    const mockLegacyNetd = path.join(tmpDir, 'mock-legacy-netd.mjs');
    fs.writeFileSync(
        mockLegacyNetd,
        `#!/usr/bin/env node
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';

const expectedPins = ${JSON.stringify(pluginPins)};
const attemptsFile = ${JSON.stringify(attemptsLog)};
const cIdx = process.argv.indexOf('-c');
const iniPath = cIdx >= 0 ? process.argv[cIdx + 1] : '';
const ini = fs.readFileSync(iniPath, 'utf8');

let attempts = [];
try { attempts = JSON.parse(fs.readFileSync(attemptsFile, 'utf8')); } catch {}

const pluginRows = ini.split(/\\r?\\n/).filter((l) => l.startsWith('plugin = '));
const parsed = pluginRows.map((row) => {
    const body = row.slice('plugin = '.length);
    const [name, filePath, pin, cfg] = body.split('|');
    return { name, fileName: path.basename(filePath || ''), pin, cfg: cfg || '' };
});
attempts.push({ parsed });
fs.writeFileSync(attemptsFile, JSON.stringify(attempts, null, 2));

for (const item of parsed) {
    const exp = expectedPins[item.fileName];
    if (exp && item.pin !== exp.fileSha256) {
        process.stderr.write(\`[netd:plugin] sha256: \${item.name}\\n\`);
        process.exit(1);
    }
    if (item.name === 'tls' && /baseline_path=/.test(item.cfg)) {
        process.stderr.write('[netd:tls] invalid_config:default.baseline_path\\n');
        process.exit(1);
    }
}

const fwd = parsed.find((p) => p.name === 'fwd_local');
const m = /listen=127\\.0\\.0\\.1:(\\d+)/.exec(fwd?.cfg || '');
const port = Number(m?.[1] || 0);
const srv = net.createServer((s) => s.end());
srv.listen(port, '127.0.0.1');
process.on('SIGTERM', () => { srv.close(() => process.exit(0)); });
process.on('SIGINT', () => { srv.close(() => process.exit(0)); });
`,
        { mode: 0o755 }
    );

    const mockBrokenNetd = path.join(tmpDir, 'mock-broken-netd.mjs');
    fs.writeFileSync(
        mockBrokenNetd,
        `#!/usr/bin/env node
process.stderr.write('[netd:fatal] unrelated boot crash\\n');
process.exit(1);
`,
        { mode: 0o755 }
    );

    const origExistsSync = fs.existsSync;
    let engine = null;
    try {
        fs.existsSync = (p) => {
            const s = String(p || '');
            if (s.includes(`${path.sep}vendor${path.sep}netd${path.sep}`)) return true;
            return origExistsSync.call(fs, p);
        };
        // Pretend platform=darwin so initial pinMode starts as 'cdhash' (non-Mach-O script defaults to cdhash),
        // forcing attempt 1 -> [netd:plugin] sha256: tls -> attempt 2 -> invalid_config:default.baseline_path -> attempt 3 OK!
        engine = await startProfileNetworkEngine(
            'legacy-pin-compat-prof',
            { kind: 'socks5', host: '127.0.0.1', port: 1 },
            { engine: 'xfrpc-netd', dns_disguise: 'remote-proxy', udp_mode: 'block-udp', tcp2udp_enable: false },
            {
                platform: 'darwin',
                netdBin: mockLegacyNetd,
                pluginsDir,
                netdBootTimeoutMs: 3000
            }
        );
        assert.equal(engine.engine, 'xfrpc-netd');
        const attempts = JSON.parse(fs.readFileSync(attemptsLog, 'utf8'));
        assert.equal(attempts.length, 3, `expected 3 attempts (cdhash->sha256->drop-baseline), got ${attempts.length}`);
        assert.equal(attempts[0].parsed[0].pin, pluginPins['libnetd_tls.dylib'].cdhash);
        assert.match(attempts[0].parsed[0].cfg, /baseline_path=/);
        assert.equal(attempts[1].parsed[0].pin, pluginPins['libnetd_tls.dylib'].fileSha256);
        assert.match(attempts[1].parsed[0].cfg, /baseline_path=/);
        assert.equal(attempts[2].parsed[0].pin, pluginPins['libnetd_tls.dylib'].fileSha256);
        assert.doesNotMatch(attempts[2].parsed[0].cfg, /baseline_path=/);
        await engine.close();
        engine = null;

        // Verify truly broken netd still fails closed under explicit encrypted DNS disguise
        await assert.rejects(
            () => startProfileNetworkEngine(
                'legacy-pin-failclosed-prof',
                { kind: 'socks5', host: '127.0.0.1', port: 1 },
                { engine: 'xfrpc-netd', dns_disguise: 'dot-private', dns_custom_servers: '127.0.0.1:853#localhost', udp_mode: 'block-udp', tcp2udp_enable: false },
                {
                    platform: 'darwin',
                    netdBin: mockBrokenNetd,
                    pluginsDir,
                    netdBootTimeoutMs: 1500
                }
            ),
            /Fail-closed:/
        );
    } finally {
        fs.existsSync = origExistsSync;
        if (engine) {
            try { await engine.close(); } catch { /* ignore */ }
        }
        fs.rmSync(tmpDir, { recursive: true, force: true });
    }
});
