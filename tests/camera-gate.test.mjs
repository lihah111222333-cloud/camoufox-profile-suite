import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { spawnSync } from 'node:child_process';

import {
    REPO_ROOT,
    diffObjectKeys,
    evaluateColdStartHealth,
    evaluateEsmImportClosure,
    evaluatePackSourceSurvives,
    evaluateSourcesPreserved,
    extractModuleSpecifiers,
    formatGateTable,
    formatSelfTestTable,
    parseCliArgs,
    resolvePythonBin,
    runL1Gate,
    runL2Gate,
    runSelfTest
} from '../ops/scripts/artifact-quality-gate.mjs';

function makeSyntheticPack(rootDir, variant = 'clean') {
    const py = resolvePythonBin();
    const script = `
import json, sys
from pathlib import Path
import numpy as np
try:
    import cv2
except ImportError:
    cv2 = None

out_dir = Path(sys.argv[1])
variant = sys.argv[2]
ACTIONS = ["blink", "down", "left", "mouth", "nod", "right", "turn", "up"]

def save_png(p: Path, bgr: np.ndarray):
    p.parent.mkdir(parents=True, exist_ok=True)
    if cv2 is not None:
        cv2.imwrite(str(p), bgr)
    else:
        from PIL import Image
        Image.fromarray(bgr[:, :, ::-1]).save(str(p), format="PNG")

h, w = 360, 640
base = np.full((h, w, 3), 120, dtype=np.uint8)
y0, y1 = int(h * 0.22), int(h * 0.78)
x0, x1 = int(w * 0.32), int(w * 0.68)
yy, xx = np.indices((y1 - y0, x1 - x0))
pat = (((yy // 4) + (xx // 4)) % 2) * 180 + 35
base[y0:y1, x0:x1, 0] = pat.astype(np.uint8)
base[y0:y1, x0:x1, 1] = np.clip(pat + 10, 0, 255).astype(np.uint8)
base[y0:y1, x0:x1, 2] = np.clip(pat - 10, 0, 255).astype(np.uint8)

if variant == "blurry_face":
    # Uniform low-gradient ROI -> face_grad_p95 << 150
    base[y0:y1, x0:x1, :] = 128

action_frames = 32 if variant == "speed_2p36" else 75
dur_sec = 2.5173 if variant == "speed_2p36" else 2.5

# idle (16 frames)
for i in range(16):
    fr = base.copy()
    if variant == "idle_jump" and i % 2 == 1:
        fr[:, :, :] = np.clip(fr.astype(np.int32) + 8, 0, 255).astype(np.uint8)
    save_png(out_dir / "idle" / f"frame_{i:04d}.png", fr)

# actions
for act in ACTIONS:
    for i in range(action_frames):
        fr = base.copy()
        if variant == "bg_flicker" and act == "blink" and i == 1:
            # 30px patch inside top outer bg shifted by +14 -> bg_mae ~= 0.004, bg_f2f_max = 14
            fr[10:16, 10:15, :] = np.clip(fr[10:16, 10:15, :].astype(np.int32) + 14, 0, 255).astype(np.uint8)
        elif variant == "seam_fringe" and act == "turn" and i == 2:
            # Inject 12-gray hairline fringe right on the static head contour halo (top of ellipse)
            # Ellipse: cx=320, cy=162, rx_in=128, ry_in=108 -> top outer ring y in [48..54], x in [300..340]
            fr[48:54, 300:340, :] = np.clip(fr[48:54, 300:340, :].astype(np.int32) + 12, 0, 255).astype(np.uint8)
        elif variant == "identity_jump" and act == "left" and i == 3:
            # Replace central face ROI texture orientation abruptly (horizontal stripes -> vertical inverted bars)
            alt = (((xx // 2) % 2) * 200 + 20).astype(np.uint8)
            fr[y0:y1, x0:x1, 0] = alt
            fr[y0:y1, x0:x1, 1] = 255 - alt
            fr[y0:y1, x0:x1, 2] = alt
        save_png(out_dir / act / f"frame_{i:04d}.png", fr)

(out_dir / "manifest.json").write_text(json.dumps({
    "size": "640x360",
    "fps": 30,
    "sourceDurationSec": dur_sec,
    "packSource": "diffusion",
    "frames": {"idle": 16, **{a: action_frames for a in ACTIONS}},
}), encoding="utf-8")
`;
    const res = spawnSync(py, ['-c', script, rootDir, variant], {
        cwd: REPO_ROOT,
        encoding: 'utf8'
    });
    assert.equal(res.status, 0, `Synthetic pack generator failed (${variant}): ${res.stderr}`);
}

test('diffObjectKeys reports exact lost, mutated, added keys and before->after diffs', () => {
    const res = diffObjectKeys(
        { a: { mode: 'pack' }, b: { mode: 'live' }, c: 1 },
        { a: { mode: 'pack' }, b: { mode: 'pack' }, d: 2 }
    );
    assert.deepEqual(res.lost, ['c']);
    assert.deepEqual(res.mutated, ['b']);
    assert.deepEqual(res.added, ['d']);
    assert.equal(res.diffs.length, 3);
    assert.deepEqual(res.diffs.find((d) => d.key === 'b'), {
        key: 'b',
        change: 'mutated',
        before: { mode: 'live' },
        after: { mode: 'pack' }
    });
});

test('extractModuleSpecifiers captures static, export-from, dynamic import(), require() and ignores comments', () => {
    const src = `
        // import fake from './commented-out.mjs';
        /* await import('./block-commented.mjs'); */
        import fs from 'node:fs';
        import { a, b } from './alpha.mjs';
        export { c } from '../shared/beta.mjs';
        const mod = await import('../src/utils/tar-zst.mjs');
        const dyn = await import(\`./skip-\${name}.mjs\`);
        const req = require('./legacy.cjs');
        const opt = (() => { try { return require('sharp'); } catch { return null; } })();
    `;
    const entries = extractModuleSpecifiers(src);
    const specs = entries.map((e) => e.spec);
    assert.ok(specs.includes('node:fs'));
    assert.ok(specs.includes('./alpha.mjs'));
    assert.ok(specs.includes('../shared/beta.mjs'));
    assert.ok(specs.includes('../src/utils/tar-zst.mjs'));
    assert.ok(specs.includes('./legacy.cjs'));
    assert.ok(!specs.includes('./commented-out.mjs'));
    assert.ok(!specs.includes('./block-commented.mjs'));
    assert.equal(entries.find((e) => e.spec === '../src/utils/tar-zst.mjs')?.optional, false);
    assert.equal(entries.find((e) => e.spec === 'sharp')?.optional, true);
});

test('L2 helpers: evaluatePackSourceSurvives & evaluateSourcesPreserved pass on preservation and fail with diffs on loss', () => {
    const okPs = evaluatePackSourceSurvives(
        { packSource: 'diffusion', recordingBatch: 'user-real-01' },
        { packSource: 'diffusion', recordingBatch: 'user-real-01' },
        '/tmp/cfg.json'
    );
    assert.equal(okPs.passed, true);

    const badPs = evaluatePackSourceSurvives(
        { packSource: 'diffusion', recordingBatch: 'user-real-01' },
        { recordingBatch: 'user-real-01' },
        '/tmp/cfg.json'
    );
    assert.equal(badPs.passed, false);
    assert.equal(badPs.gateId, 'packsource_survives');
    assert.deepEqual(badPs.culprit.diffs, [{ key: 'packSource', before: 'diffusion', after: null }]);

    const okSrc = evaluateSourcesPreserved(
        { profiles: { p1: { mode: 'live' } } },
        { profiles: { p1: { mode: 'live' }, p2: { mode: 'pack' } } },
        '/tmp/sources.json'
    );
    assert.equal(okSrc.passed, true);

    const badSrc = evaluateSourcesPreserved(
        { profiles: { p1: { mode: 'live' }, p2: { mode: 'pack' } } },
        { profiles: { p1: { mode: 'pack' } } },
        '/tmp/sources.json'
    );
    assert.equal(badSrc.passed, false);
    assert.deepEqual(badSrc.culprit.lost, ['p2']);
    assert.deepEqual(badSrc.culprit.mutated, ['p1']);
});

test('L2 live integration runL2Gate exercises real writeFacecamDiskPack/prepareFacecamDiskConfig/syncCameraSourcesFile', () => {
    const res = runL2Gate();
    assert.equal(res.layer, 'L2');
    assert.equal(res.passed, true, JSON.stringify(res, null, 2));
    assert.equal(res.gates.length, 2);
    assert.equal(res.gates[0].gateId, 'packsource_survives');
    assert.equal(res.gates[0].culprit.rejectedRemoteOverwrite, true);
    assert.equal(res.gates[1].gateId, 'sources_preserved');
});

test('L3 esm_import_closure passes on closed suite and catches missing dynamic import with importer -> missing chain', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-l3-closure-'));
    try {
        fs.mkdirSync(path.join(tmp, 'desktop'), { recursive: true });
        fs.mkdirSync(path.join(tmp, 'src', 'utils'), { recursive: true });
        fs.writeFileSync(
            path.join(tmp, 'desktop', 'server.mjs'),
            `import { helper } from './helper.mjs';\nexport async function run() { return (await import('../src/utils/tar-zst.mjs')).extractTarZst(helper); }\n`
        );
        fs.writeFileSync(path.join(tmp, 'desktop', 'helper.mjs'), `export const helper = 1;\n`);
        fs.writeFileSync(path.join(tmp, 'src', 'utils', 'tar-zst.mjs'), `export function extractTarZst() {}\n`);

        const okRes = evaluateEsmImportClosure(tmp, { checkBarePackages: false });
        assert.equal(okRes.passed, true);
        assert.equal(okRes.actual, 0);
        assert.equal(okRes.culprit.scannedCount, 3);

        // Delete tar-zst.mjs -> must FAIL with exact importer -> missing chain
        fs.unlinkSync(path.join(tmp, 'src', 'utils', 'tar-zst.mjs'));
        const badRes = evaluateEsmImportClosure(tmp, { checkBarePackages: false });
        assert.equal(badRes.passed, false);
        assert.equal(badRes.gateId, 'esm_import_closure');
        assert.equal(badRes.actual, 1);
        assert.match(badRes.culprit.summary, /desktop\/server\.mjs -> \.\.\/src\/utils\/tar-zst\.mjs/);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('L3 cold_start_health passes on healthy isolated server and fails with stderr on crash', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-l3-health-'));
    try {
        fs.mkdirSync(path.join(tmp, 'desktop'), { recursive: true });
        fs.writeFileSync(
            path.join(tmp, 'desktop', 'server.mjs'),
            `import http from 'node:http';
const port = Number(process.env.CAMOUFOX_UI_PORT);
const nonce = process.env.CAMOUFOX_UI_HEALTH_NONCE || null;
const srv = http.createServer((req, res) => {
  if (req.url === '/api/health') {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ ok: true, pid: process.pid, port, nonce }));
    return;
  }
  res.writeHead(404); res.end();
});
srv.listen(port, '127.0.0.1');
`
        );
        const okRes = await evaluateColdStartHealth(tmp, { timeoutMs: 3000 });
        assert.equal(okRes.passed, true, JSON.stringify(okRes));
        assert.equal(okRes.gateId, 'cold_start_health');
        assert.equal(okRes.culprit.health.ok, true);

        // Broken server missing import crashes immediately
        fs.writeFileSync(
            path.join(tmp, 'desktop', 'server.mjs'),
            `import { nope } from '../src/utils/tar-zst.mjs';\nconsole.log(nope);\n`
        );
        const badRes = await evaluateColdStartHealth(tmp, { timeoutMs: 2500 });
        assert.equal(badRes.passed, false);
        assert.equal(badRes.gateId, 'cold_start_health');
        assert.match(String(badRes.culprit.stderrHead || ''), /ERR_MODULE_NOT_FOUND|tar-zst\.mjs/);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('L1 gate passes clean pack and catches all 6 visual/timing fault classes with culprit + heatmap', () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gate-l1-suite-'));
    const hmDir = path.join(tmp, 'heatmaps');
    try {
        // 1) Clean pack -> all 7 L1 gates PASS
        const cleanDir = path.join(tmp, 'clean');
        makeSyntheticPack(cleanDir, 'clean');
        const cleanRes = runL1Gate({ packDir: cleanDir, heatmapDir: hmDir, embedder: 'hog' });
        assert.equal(cleanRes.passed, true, JSON.stringify(cleanRes.gates, null, 2));
        assert.equal(cleanRes.gates.length, 7);

        // 2) bg_flicker -> bg_f2f_max FAIL (14 gray) while bg_mae ~= 0.004 + heatmap emitted
        const bgDir = path.join(tmp, 'bg_flicker');
        makeSyntheticPack(bgDir, 'bg_flicker');
        const bgRes = runL1Gate({ packDir: bgDir, heatmapDir: hmDir, embedder: 'hog' });
        assert.equal(bgRes.passed, false);
        const gBg = bgRes.gates.find((g) => g.gateId === 'bg_f2f_max');
        assert.equal(gBg.passed, false);
        assert.ok(gBg.actual >= 11 && gBg.actual <= 16, `expected 11..16, got ${gBg.actual}`);
        assert.ok(gBg.culprit.bgMaeVsFirst < 0.01, `expected bg_mae < 0.01, got ${gBg.culprit.bgMaeVsFirst}`);
        assert.match(gBg.culprit.summary, /blink\/frame_0000\.png -> blink\/frame_0001\.png/);
        assert.ok(gBg.culprit.heatmapPath && fs.existsSync(gBg.culprit.heatmapPath));

        // 3) seam_fringe -> seam_max FAIL + heatmap emitted
        const seamDir = path.join(tmp, 'seam_fringe');
        makeSyntheticPack(seamDir, 'seam_fringe');
        const seamRes = runL1Gate({ packDir: seamDir, heatmapDir: hmDir, embedder: 'hog' });
        const gSeam = seamRes.gates.find((g) => g.gateId === 'seam_max');
        assert.equal(gSeam.passed, false);
        assert.ok(gSeam.actual > 3.0);
        assert.ok(gSeam.culprit.heatmapPath && fs.existsSync(gSeam.culprit.heatmapPath));

        // 4) idle_jump -> idle_f2f_mean FAIL
        const idleDir = path.join(tmp, 'idle_jump');
        makeSyntheticPack(idleDir, 'idle_jump');
        const idleRes = runL1Gate({ packDir: idleDir, heatmapDir: hmDir, embedder: 'hog' });
        const gIdle = idleRes.gates.find((g) => g.gateId === 'idle_f2f_mean');
        assert.equal(gIdle.passed, false);
        assert.ok(gIdle.actual > 1.5);

        // 5) speed_2p36 -> speed_ratio FAIL (~2.36)
        const speedDir = path.join(tmp, 'speed_2p36');
        makeSyntheticPack(speedDir, 'speed_2p36');
        const speedRes = runL1Gate({ packDir: speedDir, heatmapDir: hmDir, embedder: 'hog' });
        const gSpeed = speedRes.gates.find((g) => g.gateId === 'speed_ratio');
        assert.equal(gSpeed.passed, false);
        assert.ok(gSpeed.actual >= 2.30 && gSpeed.actual <= 2.42, `expected ~2.36, got ${gSpeed.actual}`);

        // 6) blurry_face -> face_grad_p95 FAIL (< 150)
        const blurDir = path.join(tmp, 'blurry_face');
        makeSyntheticPack(blurDir, 'blurry_face');
        const blurRes = runL1Gate({ packDir: blurDir, heatmapDir: hmDir, embedder: 'hog' });
        const gBlur = blurRes.gates.find((g) => g.gateId === 'face_grad_p95');
        assert.equal(gBlur.passed, false);
        assert.ok(gBlur.actual < 150);

        // 7) identity_jump -> adj_cos_min FAIL (< 0.95)
        const idDir = path.join(tmp, 'identity_jump');
        makeSyntheticPack(idDir, 'identity_jump');
        const idRes = runL1Gate({ packDir: idDir, heatmapDir: hmDir, embedder: 'hog' });
        const gId = idRes.gates.find((g) => g.gateId === 'adj_cos_min');
        assert.equal(gId.passed, false);
        assert.ok(gId.actual < 0.95, `expected < 0.95, got ${gId.actual}`);
    } finally {
        fs.rmSync(tmp, { recursive: true, force: true });
    }
});

test('runSelfTest catches all 5/5 mandatory bad-sample mutations with exact gateIds', async () => {
    const res = await runSelfTest();
    assert.equal(res.passed, true, JSON.stringify(res, null, 2));
    assert.equal(res.detectedCount, 5);
    assert.equal(res.totalCount, 5);
    const expectedIds = [
        'bg_f2f_max',
        'speed_ratio',
        'esm_import_closure',
        'sources_preserved',
        'packsource_survives'
    ];
    assert.deepEqual(res.cases.map((c) => c.expectedGateId), expectedIds);
    for (const c of res.cases) {
        assert.equal(c.detected, true, `Self-test case ${c.id} (${c.name}) did not hit ${c.expectedGateId}`);
        assert.equal(c.gatePassed, false);
    }
    const table = formatSelfTestTable(res);
    assert.match(table, /5\/5 bad samples caught/);
});

test('parseCliArgs and formatGateTable handle layer, pack, json, and self-test flags', () => {
    const opts = parseCliArgs(['--layer', 'l1', '--pack', '/tmp/p', '--json', '--self-test', '--local']);
    assert.equal(opts.layer, 'l1');
    assert.equal(opts.packDir, '/tmp/p');
    assert.equal(opts.json, true);
    assert.equal(opts.selfTest, true);
    assert.equal(opts.local, true);

    const rendered = formatGateTable({
        generatedAt: '2026-12-11T00:00:00.000Z',
        passed: false,
        passedCount: 1,
        totalCount: 2,
        gates: [
            { layer: 'L1', gateId: 'bg_f2f_max', passed: false, actual: 14, threshold: '<= 2', culprit: { summary: 'blink/frame_0000.jpg -> blink/frame_0001.jpg', heatmapPath: '/tmp/h.png' } },
            { layer: 'L2', gateId: 'sources_preserved', passed: true, actual: { lostCount: 0 }, threshold: 'lost=[] & mutated=[]', culprit: { summary: 'ok' } }
        ]
    });
    assert.match(rendered, /bg_f2f_max/);
    assert.match(rendered, /heatmap: \/tmp\/h\.png/);
});
