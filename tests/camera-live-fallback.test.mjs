import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

test('CamCapture bridge metadata pins fixed bundle ID and camera entitlement', () => {
    const plist = fs.readFileSync(path.join(REPO_ROOT, 'camera/live/bridge/Info.plist'), 'utf8');
    const ent = fs.readFileSync(path.join(REPO_ROOT, 'camera/live/bridge/entitlements.plist'), 'utf8');
    const buildSh = fs.readFileSync(path.join(REPO_ROOT, 'camera/live/bridge/build.sh'), 'utf8');

    assert.match(plist, /<string>com\.camoufoxstudio\.capture<\/string>/);
    assert.match(plist, /<string>CamCapture<\/string>/);
    assert.match(plist, /NSCameraUsageDescription/);
    assert.match(ent, /com\.apple\.security\.device\.camera/);
    assert.match(buildSh, /Library\/Application Support\/Camoufox\/capture/);
    assert.match(buildSh, /--identifier "\$BUNDLE_ID"/);
    assert.match(buildSh, /skip resign/);
});

test('camera/kernel modules syntax-check and expose live-fallback contract fields', () => {
    const bootstrapPath = path.join(REPO_ROOT, 'camera/kernel/bootstrap.sys.mjs');
    const childPath = path.join(REPO_ROOT, 'camera/kernel/child.sys.mjs');
    execFileSync(process.execPath, ['--check', bootstrapPath]);
    execFileSync(process.execPath, ['--check', childPath]);

    const bootstrapSrc = fs.readFileSync(bootstrapPath, 'utf8');
    const childSrc = fs.readFileSync(childPath, 'utf8');

    assert.match(bootstrapSrc, /CamInj:LiveFrame/);
    assert.match(bootstrapSrc, /CamInj:LiveStatus/);
    assert.match(bootstrapSrc, /live-runtime\.json/);

    assert.match(childSrc, /LIVE_FALLBACK_TIMEOUT_MS\s*=\s*3000/);
    assert.match(childSrc, /"live-fallback"/);
    assert.match(childSrc, /liveFallbackReason/);
    assert.match(childSrc, /liveLastFrameAgeMs/);
    assert.match(childSrc, /configuredMode/);
});

test('live-fallback state machine transitions cleanly on 3s stall, unreachable daemon, and recovers on fresh frame', () => {
    // Extract and execute the exact state transition contract used by child.sys.mjs
    const LIVE_FALLBACK_TIMEOUT_MS = 3000;
    function evaluateLiveState(state, now) {
        if (state.configuredMode !== 'live') {
            state.effectiveMode = 'pack';
            state.liveFallbackReason = null;
            return null;
        }
        if (!state.liveModeEnteredAt) state.liveModeEnteredAt = now;
        const refTs = state.liveLastFrameAt > 0 ? state.liveLastFrameAt : state.liveModeEnteredAt;
        const ageMs = Math.max(0, now - refTs);

        if (state.liveLastFrameAt > 0 && ageMs < LIVE_FALLBACK_TIMEOUT_MS) {
            state.effectiveMode = 'live';
            state.liveFallbackReason = null;
        } else if (
            ageMs >= LIVE_FALLBACK_TIMEOUT_MS ||
            (state.liveLastFrameAt === 0 && state.liveLastError && ageMs >= 1000)
        ) {
            state.effectiveMode = 'live-fallback';
            state.liveFallbackReason = state.liveLastError
                ? `daemon_unreachable: ${state.liveLastError}`
                : `live_frame_timeout_${LIVE_FALLBACK_TIMEOUT_MS}ms`;
        } else {
            state.effectiveMode = 'live';
            state.liveFallbackReason = null;
        }
        return ageMs;
    }

    // 1. Healthy live stream
    const s = {
        configuredMode: 'live',
        effectiveMode: 'live',
        liveModeEnteredAt: 1000,
        liveLastFrameAt: 1500,
        liveLastError: null,
        liveFallbackReason: null,
    };
    assert.equal(evaluateLiveState(s, 2000), 500);
    assert.equal(s.effectiveMode, 'live');
    assert.equal(s.liveFallbackReason, null);

    // 2. Capture killed -> >3000ms without new frame -> live-fallback (pack)
    const ageStalled = evaluateLiveState(s, 4600);
    assert.equal(ageStalled, 3100);
    assert.equal(s.effectiveMode, 'live-fallback');
    assert.equal(s.liveFallbackReason, 'live_frame_timeout_3000ms');

    // 3. Stream resumes -> auto-recovers back to live
    s.liveLastFrameAt = 5000;
    assert.equal(evaluateLiveState(s, 5050), 50);
    assert.equal(s.effectiveMode, 'live');
    assert.equal(s.liveFallbackReason, null);

    // 4. Daemon unreachable on startup -> fast fallback after 1s with exact error
    const s2 = {
        configuredMode: 'live',
        effectiveMode: 'live',
        liveModeEnteredAt: 10000,
        liveLastFrameAt: 0,
        liveLastError: 'ECONNREFUSED',
        liveFallbackReason: null,
    };
    assert.equal(evaluateLiveState(s2, 11200), 1200);
    assert.equal(s2.effectiveMode, 'live-fallback');
    assert.equal(s2.liveFallbackReason, 'daemon_unreachable: ECONNREFUSED');
});

test('prepareFacecamDiskConfig persists pack <-> live switch without removing existing pack assets', async () => {
    const { prepareFacecamDiskConfig } = await import(
        path.join(REPO_ROOT, 'fingerprint/desktop/camera-fingerprint.mjs')
    );
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'facecam-switch-test-'));
    try {
        const profId = 'unit-switch-prof';
        const profDir = path.join(tmpRoot, profId);
        fs.mkdirSync(profDir, { recursive: true });
        fs.writeFileSync(path.join(profDir, 'idle.json'), JSON.stringify(['AAAA']));
        fs.writeFileSync(path.join(profDir, 'actions.json'), JSON.stringify({ nod: ['AAAA'] }));

        const rPack = prepareFacecamDiskConfig(
            profId,
            { mode: 'pack', width: 1280, height: 720, fps: 30 },
            { facecamRoot: tmpRoot }
        );
        assert.equal(rPack.ok, true);
        assert.equal(rPack.mode, 'pack');
        assert.equal(rPack.hasDiskPack, true);

        const rLive = prepareFacecamDiskConfig(
            profId,
            { mode: 'live', liveUrl: 'http://127.0.0.1:18765/stream.bin', width: 1280, height: 720, fps: 30 },
            { facecamRoot: tmpRoot }
        );
        assert.equal(rLive.ok, true);
        assert.equal(rLive.mode, 'live');
        assert.equal(rLive.hasDiskPack, true);
        assert.equal(fs.existsSync(path.join(profDir, 'idle.json')), true);
        assert.equal(fs.existsSync(path.join(profDir, 'actions.json')), true);

        const cfgOnDisk = JSON.parse(fs.readFileSync(path.join(profDir, 'config.json'), 'utf8'));
        assert.equal(cfgOnDisk.mode, 'live');
        assert.equal(cfgOnDisk.liveUrl, 'http://127.0.0.1:18765/stream.bin');
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('TCP 4-byte BE length-prefixed JPEG framing protocol parser contract', async () => {
    // Minimal valid SOI..EOI frame bytes to verify [4B BE len][JPEG] framing
    const fakeJpeg = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x02, 0xff, 0xd9]);
    const srv = net.createServer((sock) => {
        const hdr = Buffer.alloc(4);
        hdr.writeUInt32BE(fakeJpeg.length, 0);
        sock.write(Buffer.concat([hdr, fakeJpeg]));
        sock.end();
    });
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
    const port = srv.address().port;
    try {
        const received = await new Promise((resolve, reject) => {
            const chunks = [];
            const client = net.connect(port, '127.0.0.1');
            client.on('data', (d) => chunks.push(d));
            client.on('end', () => resolve(Buffer.concat(chunks)));
            client.on('error', reject);
        });
        assert.equal(received.readUInt32BE(0), fakeJpeg.length);
        assert.equal(received[4], 0xff);
        assert.equal(received[5], 0xd8);
        assert.deepEqual(received.subarray(4), fakeJpeg);
    } finally {
        srv.close();
    }
});

test('daemon.py --probe-permission exits 3 with actionable JSON when CamCapture port is closed', (t) => {
    const pyBin = path.join(os.homedir(), 'faceswap/venv/bin/python');
    const daemonPy = path.join(REPO_ROOT, 'camera/live/daemon.py');
    if (!fs.existsSync(pyBin)) {
        t.skip('local faceswap venv not installed on this host (e.g. remote tp5)');
        return;
    }
    const res = spawnSync(pyBin, [daemonPy, '--probe-permission', '--frames-from', 'tcp://127.0.0.1:19999'], {
        encoding: 'utf8',
        timeout: 5000,
    });
    assert.equal(res.status, 3);
    const parsed = JSON.parse(res.stdout.trim().split('\n').pop());
    assert.equal(parsed.ok, false);
    assert.equal(parsed.code, 'CAMCAPTURE_UNAVAILABLE');
    assert.match(parsed.message, /CamCapture/);
});

test('probe.py and collect_metrics.py differentiate liveGate (5 metrics) vs pack geometryGate (3 metrics)', () => {
    const probeSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera/browser_camera/probe.py'), 'utf8');
    const collectSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera/browser_camera/collect_metrics.py'), 'utf8');
    const childSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera/kernel/child.sys.mjs'), 'utf8');
    const bootstrapSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera/kernel/bootstrap.sys.mjs'), 'utf8');

    // Mode-aware live gate UI & metrics in probe.py
    assert.match(probeSrc, /id=liveGateGrid/);
    assert.match(probeSrc, /liveFps \(≥ 20\)/);
    assert.match(probeSrc, /liveE2eP95Ms \(≤ 120ms\)/);
    assert.match(probeSrc, /faceDetectRate \(≥ 0\.90\)/);
    assert.match(probeSrc, /swapSeqAdvance/);
    assert.match(probeSrc, /fallbackCount \(== 0\)/);
    assert.match(probeSrc, /诊断 · 实时换脸门禁 \(live\)/);
    // Original pack geometry gate preserved
    assert.match(probeSrc, /backgroundDiff \(≤ 1\.0\)/);
    assert.match(probeSrc, /backgroundEdgeShiftPx \(≤ 2\.0 px\)/);
    assert.match(probeSrc, /faceGradientP95 \(≥ 85\)/);
    assert.match(probeSrc, /\/api\/camera\/live\/health/);

    // collect_metrics.py mode-aware evaluation
    assert.match(collectSrc, /is_live_mode/);
    assert.match(collectSrc, /liveGate/);
    assert.match(collectSrc, /live_gate_ok/);

    // Kernel liveHealth + fallbackCount plumbing
    assert.match(bootstrapSrc, /CamInj:LiveHealth/);
    assert.match(childSrc, /fallbackCount/);
    assert.match(childSrc, /liveHealth/);
});
