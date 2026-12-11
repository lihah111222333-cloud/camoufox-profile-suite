import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

import { writeFacecamDiskPack } from '../fingerprint/desktop/camera-fingerprint.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

function loadVerifyHelpersFromServer() {
    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');
    const beginMark = '// --- BEGIN CAMERA_PACK_VERIFY_HELPERS ---';
    const endMark = '// --- END CAMERA_PACK_VERIFY_HELPERS ---';
    const startIdx = serverSrc.indexOf(beginMark);
    const endIdx = serverSrc.indexOf(endMark);
    assert.ok(startIdx >= 0 && endIdx > startIdx, 'server.mjs must contain CAMERA_PACK_VERIFY_HELPERS block');

    const normStart = serverSrc.indexOf('const normalizeCameraPack =');
    const normEnd = serverSrc.indexOf(beginMark);
    assert.ok(normStart >= 0 && normEnd > normStart, 'server.mjs must define normalizeCameraPack before helpers');

    const code = `
const CAMERA_CLUSTER_NODES = ['spark-f2a2', 'spark-f9b3', 'spark-05e6', 'spark-f0e0'];
const CAMERA_PACK_REQUIRED_ACTIONS = ['blink', 'down', 'left', 'mouth', 'nod', 'right', 'turn', 'up'];
const CAMERA_PACK_EXPECTED_IDLE = 16;
const CAMERA_PACK_EXPECTED_ACTION_FRAMES = 32;
${serverSrc.slice(normStart, endIdx)}
module.exports = {
    parseJpegDimensions,
    verifyCameraPackPayload,
    verifyFourNodeManifests,
    shouldRetrySshExit
};
`;
    const sandbox = { Buffer, crypto, module: { exports: {} } };
    vm.runInNewContext(code, sandbox);
    return sandbox.module.exports;
}

/** Build a minimal valid JPEG binary with exact width x height SOF0 header + EOI marker. */
function makeMinimalJpeg(width, height) {
    // SOI + APP0(JFIF) + SOF0(precision=8, H, W, 3 components) + SOS + EOI
    const sof = Buffer.alloc(19);
    sof[0] = 0xff; sof[1] = 0xc0; // SOF0
    sof.writeUInt16BE(17, 2);     // segment length
    sof[4] = 8;                   // 8-bit precision
    sof.writeUInt16BE(height, 5);
    sof.writeUInt16BE(width, 7);
    sof[9] = 3;                   // 3 components (YCbCr)
    // Component descriptors (3 * 3 bytes)
    sof.set([1, 0x11, 0, 2, 0x11, 1, 3, 0x11, 1], 10);
    return Buffer.concat([
        Buffer.from([0xff, 0xd8]), // SOI
        sof,
        Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0x00]), // SOS + data
        Buffer.from([0xff, 0xd9])  // EOI
    ]);
}

function buildValidPackBody(width = 1280, height = 720) {
    const b64 = makeMinimalJpeg(width, height).toString('base64');
    const actions = ['blink', 'down', 'left', 'mouth', 'nod', 'right', 'turn', 'up'];
    const payload = { idle: Array.from({ length: 16 }, () => b64) };
    for (const a of actions) {
        payload[a] = Array.from({ length: 32 }, () => b64);
    }
    const rawBuf = Buffer.from(JSON.stringify(payload), 'utf8');
    const sha256 = crypto.createHash('sha256').update(rawBuf).digest('hex');
    const framesHeader = ['idle:16', ...actions.map((a) => `${a}:32`)].join(',');
    return { payload, rawBuf, sha256, framesHeader };
}

test('verifyCameraPackPayload accepts valid 1280x720 pack with matching X-Pack-SHA256 and X-Pack-Frames', () => {
    const { verifyCameraPackPayload } = loadVerifyHelpersFromServer();
    const { rawBuf, sha256, framesHeader } = buildValidPackBody(1280, 720);
    const res = verifyCameraPackPayload(
        rawBuf,
        { 'X-Pack-SHA256': sha256, 'X-Pack-Frames': framesHeader },
        { width: 1280, height: 720 }
    );
    assert.equal(res.ok, true);
    assert.equal(res.sha256, sha256);
    assert.equal(res.idleCount, 16);
    assert.equal(res.actionNames.length, 8);
    assert.equal(res.dims.width, 1280);
    assert.equal(res.dims.height, 720);
});

test('verifyCameraPackPayload rejects 1-byte tampered pack as pack_verify_failed and preserves existing actions.json', () => {
    const { verifyCameraPackPayload } = loadVerifyHelpersFromServer();
    const { payload, rawBuf, sha256, framesHeader } = buildValidPackBody(1280, 720);

    // Prepare an existing known-good disk cache
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'pack-verify-test-'));
    try {
        const written = writeFacecamDiskPack('camoufox-verify-test', { width: 1280, height: 720, fps: 30 }, payload, {
            facecamRoot: tmpRoot
        });
        assert.equal(written.ok, true);
        const actionsPath = path.join(written.dir, 'actions.json');
        const beforeStat = fs.statSync(actionsPath);

        // Tamper a single byte inside the raw response buffer
        const tampered = Buffer.from(rawBuf);
        const flipIdx = Math.floor(tampered.length / 2);
        tampered[flipIdx] = tampered[flipIdx] === 0x41 ? 0x42 : 0x41;

        const ver = verifyCameraPackPayload(
            tampered,
            { 'X-Pack-SHA256': sha256, 'X-Pack-Frames': framesHeader },
            { width: 1280, height: 720 }
        );
        assert.equal(ver.ok, false);
        assert.equal(ver.code, 'pack_verify_failed');
        assert.equal(ver.reason, 'sha256_mismatch');
        assert.notEqual(ver.actualSha256, sha256);

        // Only write on ver.ok === true -> disk cache must remain untouched
        if (ver.ok) {
            writeFacecamDiskPack('camoufox-verify-test', { width: 1280, height: 720, fps: 30 }, ver.pack, { facecamRoot: tmpRoot });
        }
        const afterStat = fs.statSync(actionsPath);
        assert.equal(afterStat.mtimeMs, beforeStat.mtimeMs, 'actions.json mtime must not change on pack_verify_failed');
        assert.equal(afterStat.size, beforeStat.size, 'actions.json size must not change on pack_verify_failed');
    } finally {
        fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
});

test('verifyCameraPackPayload rejects wrong action counts, corrupt JPEG, and mismatched frame dimensions', () => {
    const { verifyCameraPackPayload } = loadVerifyHelpersFromServer();

    // 1. Short action frames (31 instead of 32)
    const { payload } = buildValidPackBody(1280, 720);
    payload.turn.pop();
    const shortBuf = Buffer.from(JSON.stringify(payload), 'utf8');
    const shortSha = crypto.createHash('sha256').update(shortBuf).digest('hex');
    const rShort = verifyCameraPackPayload(shortBuf, { 'X-Pack-SHA256': shortSha }, { width: 1280, height: 720 });
    assert.equal(rShort.ok, false);
    assert.equal(rShort.code, 'pack_verify_failed');
    assert.equal(rShort.reason, 'action_frame_count_mismatch');

    // 2. Dimension mismatch (960x720 when 1280x720 expected)
    const { rawBuf: buf960, sha256: sha960, framesHeader: fh960 } = buildValidPackBody(960, 720);
    const rDims = verifyCameraPackPayload(buf960, { 'X-Pack-SHA256': sha960, 'X-Pack-Frames': fh960 }, { width: 1280, height: 720 });
    assert.equal(rDims.ok, false);
    assert.equal(rDims.code, 'pack_verify_failed');
    assert.equal(rDims.reason, 'frame_dimension_mismatch');

    // 3. Corrupt JPEG frame
    const { payload: badJpegPayload } = buildValidPackBody(1280, 720);
    badJpegPayload.blink[3] = Buffer.from('not-a-valid-jpeg-binary-payload-at-all').toString('base64');
    const badBuf = Buffer.from(JSON.stringify(badJpegPayload), 'utf8');
    const badSha = crypto.createHash('sha256').update(badBuf).digest('hex');
    const rBad = verifyCameraPackPayload(badBuf, { 'X-Pack-SHA256': badSha }, { width: 1280, height: 720 });
    assert.equal(rBad.ok, false);
    assert.equal(rBad.code, 'pack_verify_failed');
    assert.equal(rBad.reason, 'jpeg_decode_failed');
});

test('verifyFourNodeManifests passes when all 4 nodes match and names exact divergent node on mismatch', () => {
    const { verifyFourNodeManifests } = loadVerifyHelpersFromServer();
    const baseManifest = {
        generatedAt: '2026-12-11T09:00:00Z',
        size: '1280x720',
        frames: { idle: 16, turn: 32 },
        files: {
            'idle/frame_00000.jpg': { sha256: 'aaaa1111', bytes: 12345 },
            'turn/frame_00000.jpg': { sha256: 'bbbb2222', bytes: 23456 }
        }
    };
    const allSame = {
        'spark-f2a2': structuredClone(baseManifest),
        'spark-f9b3': structuredClone(baseManifest),
        'spark-05e6': structuredClone(baseManifest),
        'spark-f0e0': structuredClone(baseManifest)
    };
    const okRes = verifyFourNodeManifests(allSame);
    assert.equal(okRes.ok, true);
    assert.equal(okRes.fileCount, 2);

    const drifted = structuredClone(allSame);
    drifted['spark-05e6'].files['turn/frame_00000.jpg'].sha256 = 'deadbeef';
    const failRes = verifyFourNodeManifests(drifted);
    assert.equal(failRes.ok, false);
    assert.equal(failRes.mismatches.length, 1);
    assert.equal(failRes.mismatches[0].node, 'spark-05e6');
    assert.equal(failRes.mismatches[0].file, 'turn/frame_00000.jpg');
    assert.ok(failRes.message.includes('spark-05e6'));
});

test('SSH retry policy, anti-disconnect options, nohup polling, and serve.py pack headers invariants hold', () => {
    const { shouldRetrySshExit } = loadVerifyHelpersFromServer();
    assert.equal(shouldRetrySshExit(255, 0, 3), true);
    assert.equal(shouldRetrySshExit(255, 2, 3), true);
    assert.equal(shouldRetrySshExit(255, 3, 3), false);
    assert.equal(shouldRetrySshExit(1, 0, 3), false);
    assert.equal(shouldRetrySshExit(0, 0, 3), false);

    const serverSrc = fs.readFileSync(path.join(REPO_ROOT, 'fingerprint', 'desktop', 'server.mjs'), 'utf8');
    for (const opt of ['ServerAliveInterval=15', 'ServerAliveCountMax=6', 'TCPKeepAlive=yes', 'ConnectTimeout=10']) {
        assert.ok(serverSrc.includes(opt), `server.mjs must include SSH option ${opt}`);
    }
    assert.ok(serverSrc.includes('nohup bash -lc'), 'server.mjs must launch remote generation via nohup');
    assert.ok(serverSrc.includes('gen-status.json'), 'server.mjs must poll remote gen-status.json');
    assert.ok(serverSrc.includes("'pack_verify_failed'"), 'server.mjs must surface pack_verify_failed state');

    const serveSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'scripts', 'serve.py'), 'utf8');
    assert.ok(serveSrc.includes('X-Pack-SHA256'), 'serve.py must emit X-Pack-SHA256');
    assert.ok(serveSrc.includes('X-Pack-Frames'), 'serve.py must emit X-Pack-Frames');

    const packOpsSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'live', 'pack_ops.py'), 'utf8');
    assert.ok(packOpsSrc.includes('manifest.json'), 'pack_ops.py must write manifest.json');
    assert.ok(packOpsSrc.includes('gen-status.json'), 'pack_ops.py must write gen-status.json');
    assert.ok(packOpsSrc.includes('def validate_gestures_dir('), 'pack_ops.py must expose validate_gestures_dir');
    assert.ok(packOpsSrc.includes('def atomic_swap('), 'pack_ops.py must expose atomic_swap');

    const diffSwapSrc = fs.readFileSync(path.join(REPO_ROOT, 'camera', 'live', 'diffusion_swap.py'), 'utf8');
    assert.ok(diffSwapSrc.includes('from camera.live.pack_ops import'), 'diffusion_swap.py must import from camera.live.pack_ops');
    assert.ok(diffSwapSrc.includes('write_gestures_manifest'), 'diffusion_swap.py must write manifest.json via pack_ops');
    assert.ok(diffSwapSrc.includes('write_gen_status'), 'diffusion_swap.py must write gen-status.json via pack_ops');
    assert.ok(diffSwapSrc.includes('atomic_swap'), 'diffusion_swap.py must perform atomic_swap via pack_ops');
    assert.ok(serverSrc.includes('diffusion_swap.py'), 'server.mjs must invoke diffusion_swap.py for identity generation');
});
