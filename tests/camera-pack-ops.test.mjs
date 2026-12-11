import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

function resolvePythonBin() {
    const venvPy = path.join(os.homedir(), 'faceswap', 'venv', 'bin', 'python');
    if (fs.existsSync(venvPy)) return venvPy;
    return 'python3';
}

function runPythonJson(script) {
    const py = resolvePythonBin();
    const res = spawnSync(py, ['-c', script], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 30000
    });
    assert.equal(
        res.status,
        0,
        `Python exited ${res.status}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`
    );
    const lines = res.stdout.trim().split(/\r?\n/).filter(Boolean);
    return JSON.parse(lines[lines.length - 1]);
}

const HELPER_IMG_WRITER = `
import os, json, sys, tempfile, shutil
import numpy as np
sys.path.insert(0, ${JSON.stringify(REPO_ROOT)})
from camera.live import pack_ops, diffusion_swap

try:
    import cv2
    def save_jpg(fp, bgr):
        cv2.imwrite(fp, bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
except ImportError:
    from PIL import Image
    def save_jpg(fp, bgr):
        Image.fromarray(bgr[:, :, ::-1]).save(fp, format="JPEG", quality=95)

def make_frame(w=160, h=120, bg_val=140, vline_x=28, shift_bg=0, face_tex=True):
    img = np.full((h, w, 3), bg_val, dtype=np.uint8)
    # Strong static vertical doorframe edge in left background band
    x = max(18, min(w - 20, vline_x))
    img[:, :x, :] = max(0, min(255, bg_val - 70 + shift_bg))
    img[:, x:x+4, :] = max(0, min(255, bg_val + 80 + shift_bg))
    if shift_bg:
        img[:int(h * 0.25), :, :] = np.clip(img[:int(h * 0.25), :, :].astype(np.int32) + shift_bg, 0, 255).astype(np.uint8)
    # Sharp checkerboard texture inside central face ROI so faceGradientP95 >= 85
    if face_tex:
        y0, y1 = int(h * 0.22), int(h * 0.78)
        x0, x1 = int(w * 0.36), int(w * 0.64)
        yy, xx = np.indices((y1 - y0, x1 - x0))
        pat = (((yy // 2) + (xx // 2)) % 2) * 180 + 35
        img[y0:y1, x0:x1, :] = pat[:, :, None].astype(np.uint8)
    return img

def populate_pack(root, *, idle_n=16, action_n=32, drift=False):
    os.makedirs(root, exist_ok=True)
    for act in pack_ops.ALL_PACK_DIRS:
        sub = os.path.join(root, act)
        os.makedirs(sub, exist_ok=True)
        n = idle_n if act == "idle" else action_n
        for i in range(n):
            shift_bg = (40 if (drift and act == "turn" and i >= n // 2) else 0)
            vx = (28 + (8 if (drift and act == "turn" and i >= n // 2) else 0))
            save_jpg(os.path.join(sub, f"frame_{i:05d}.jpg"), make_frame(vline_x=vx, shift_bg=shift_bg))
`;

test('pack_ops validate_gestures_dir and write_gestures_manifest enforce 16 + 8x32 schema and per-file sha256', () => {
    const out = runPythonJson(`${HELPER_IMG_WRITER}
tmp = tempfile.mkdtemp(prefix="pack-ops-val-")
try:
    gdir = os.path.join(tmp, "gestures_face")
    populate_pack(gdir)
    ok_good, info_good = pack_ops.validate_gestures_dir(gdir)
    manifest = pack_ops.write_gestures_manifest(gdir, "160x120", pack_source="diffusion", extra={"recordingBatch": "rec-01"})
    manifest_disk = json.load(open(os.path.join(gdir, "manifest.json"), encoding="utf-8"))

    # Corrupt 1 frame in turn/ -> must fail validation
    bad_fp = os.path.join(gdir, "turn", "frame_00000.jpg")
    with open(bad_fp, "wb") as fh:
        fh.write(b"not-a-jpeg")
    ok_bad, info_bad = pack_ops.validate_gestures_dir(gdir)

    print(json.dumps({
        "okGood": ok_good,
        "goodCounts": info_good["counts"],
        "manifestFiles": len(manifest["files"]),
        "manifestPackSource": manifest_disk.get("packSource"),
        "manifestBatch": manifest_disk.get("recordingBatch"),
        "sampleShaLen": len(next(iter(manifest_disk["files"].values()))["sha256"]),
        "okBad": ok_bad,
        "badUnreadable": info_bad["unreadable"],
        "badInsufficient": info_bad["insufficient"]
    }))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
`);
    assert.equal(out.okGood, true);
    assert.equal(out.goodCounts.idle, 16);
    assert.equal(out.goodCounts.turn, 32);
    assert.equal(out.manifestFiles, 272);
    assert.equal(out.manifestPackSource, 'diffusion');
    assert.equal(out.manifestBatch, 'rec-01');
    assert.equal(out.sampleShaLen, 64);
    assert.equal(out.okBad, false);
    assert.equal(out.badUnreadable.length, 1);
    assert.equal(out.badInsufficient.turn, 31);
});

test('pack_ops atomic_swap and diffusion_swap.finalize_full_pack promote cleanly and preserve live dir on failure', () => {
    const out = runPythonJson(`${HELPER_IMG_WRITER}
tmp = tempfile.mkdtemp(prefix="pack-ops-swap-")
try:
    live_dir = os.path.join(tmp, "gestures_face")
    staging_ok = live_dir + ".new"
    status_fp = os.path.join(tmp, "gen-status.json")

    # Seed existing live_dir with marker v1
    os.makedirs(live_dir, exist_ok=True)
    with open(os.path.join(live_dir, "version.txt"), "w", encoding="utf-8") as fh:
        fh.write("v1")

    # 1. Valid staging -> finalize_full_pack promotes atomically and writes manifest + gen-status
    populate_pack(staging_ok)
    with open(os.path.join(staging_ok, "version.txt"), "w", encoding="utf-8") as fh:
        fh.write("v2")
    res = diffusion_swap.finalize_full_pack(
        staging_ok,
        live_dir,
        profile="unit-prof",
        size_str="160x120",
        status_file=status_fp,
        tier="fast",
        recording_batch="batch-01",
    )
    ver_after_ok = open(os.path.join(live_dir, "version.txt"), encoding="utf-8").read()
    status_after_ok = json.load(open(status_fp, encoding="utf-8"))
    old_leftover = os.path.exists(live_dir + ".old")
    new_leftover = os.path.exists(staging_ok)

    # 2. Broken staging (missing actions) -> finalize_full_pack fails, cleans staging, preserves v2 live_dir
    staging_bad = live_dir + ".new"
    populate_pack(staging_bad, idle_n=4, action_n=4)
    failed_exc = None
    try:
        diffusion_swap.finalize_full_pack(
            staging_bad,
            live_dir,
            profile="unit-prof",
            size_str="160x120",
            status_file=status_fp,
            tier="fast",
        )
    except Exception as exc:
        failed_exc = str(exc)
    ver_after_fail = open(os.path.join(live_dir, "version.txt"), encoding="utf-8").read()
    status_after_fail = json.load(open(status_fp, encoding="utf-8"))
    bad_staging_cleaned = not os.path.exists(staging_bad)

    print(json.dumps({
        "resOk": res["ok"],
        "resPackSource": res["packSource"],
        "verAfterOk": ver_after_ok,
        "statusOkPhase": status_after_ok["phase"],
        "statusOkState": status_after_ok["state"],
        "oldLeftover": old_leftover,
        "newLeftover": new_leftover,
        "failedExc": failed_exc,
        "verAfterFail": ver_after_fail,
        "statusFailState": status_after_fail["state"],
        "badStagingCleaned": bad_staging_cleaned
    }))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
`);
    assert.equal(out.resOk, true);
    assert.equal(out.resPackSource, 'diffusion');
    assert.equal(out.verAfterOk, 'v2');
    assert.equal(out.statusOkPhase, 'done');
    assert.equal(out.statusOkState, 'done');
    assert.equal(out.oldLeftover, false);
    assert.equal(out.newLeftover, false);
    assert.ok(out.failedExc && out.failedExc.includes('校验失败'));
    assert.equal(out.verAfterFail, 'v2', 'previous live pack must be preserved on validation failure');
    assert.equal(out.statusFailState, 'failed');
    assert.equal(out.badStagingCleaned, true);
});

test('pack_ops evaluate_generation_gates passes static sharp pack and rejects drifted background/edge pack', () => {
    const out = runPythonJson(`${HELPER_IMG_WRITER}
tmp = tempfile.mkdtemp(prefix="pack-ops-gates-")
try:
    good_dir = os.path.join(tmp, "good")
    bad_dir = os.path.join(tmp, "bad")
    populate_pack(good_dir, drift=False)
    populate_pack(bad_dir, drift=True)
    g_good = pack_ops.evaluate_generation_gates(good_dir)
    g_bad = pack_ops.evaluate_generation_gates(bad_dir)
    print(json.dumps({
        "goodPassed": g_good["passed"],
        "goodBgDiff": g_good["backgroundDiff"],
        "goodEdgeShift": g_good["edgeShiftPx"],
        "goodFaceP95": g_good["faceGradientP95"],
        "badPassed": g_bad["passed"],
        "badBgDiff": g_bad["backgroundDiff"],
        "badEdgeShift": g_bad["edgeShiftPx"],
        "badReasons": g_bad["reasons"]
    }))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
`);
    assert.equal(out.goodPassed, true);
    assert.ok(out.goodBgDiff <= 0.5, `expected goodBgDiff <= 0.5, got ${out.goodBgDiff}`);
    assert.ok(out.goodEdgeShift <= 2.0, `expected goodEdgeShift <= 2.0, got ${out.goodEdgeShift}`);
    assert.ok(out.goodFaceP95 >= 85.0, `expected goodFaceP95 >= 85, got ${out.goodFaceP95}`);

    assert.equal(out.badPassed, false);
    assert.ok(out.badBgDiff > 0.5, `expected badBgDiff > 0.5, got ${out.badBgDiff}`);
    assert.ok(out.badEdgeShift > 2.0, `expected badEdgeShift > 2.0, got ${out.badEdgeShift}`);
    assert.ok(out.badReasons.length >= 2, `expected >= 2 gate failure reasons, got ${JSON.stringify(out.badReasons)}`);
});

test('inter-frame background flicker gate rejects shimmering wall (bgMax>2 / bgMean>0.3) and accepts static bg + 64-frame actions', () => {
    const out = runPythonJson(`${HELPER_IMG_WRITER}
from camera.live import diffusion_metrics

tmp = tempfile.mkdtemp(prefix="pack-ops-interframe-")
try:
    # 1. Shimmering wall pack (adjacent frames differ by 14 in background)
    shimmer_dir = os.path.join(tmp, "shimmer")
    populate_pack(shimmer_dir, idle_n=16, action_n=32, drift=False)
    for i in range(16):
        f = make_frame(bg_val=140 + (14 if i % 2 == 1 else 0))
        save_jpg(os.path.join(shimmer_dir, "idle", f"frame_{i:05d}.jpg"), f)
    g_shimmer = pack_ops.evaluate_generation_gates(shimmer_dir)

    # 2. Clean 64-frame interpolated pack with locked static background
    clean64_dir = os.path.join(tmp, "clean64")
    populate_pack(clean64_dir, idle_n=16, action_n=64, drift=False)
    ok64, val64 = pack_ops.validate_gestures_dir(clean64_dir, min_action=64)
    g_clean64 = pack_ops.evaluate_generation_gates(clean64_dir)

    # 3. Direct compute_interframe_metrics check on synthetic frames
    f_static = [make_frame(bg_val=160) for _ in range(6)]
    f_flicker = [make_frame(bg_val=160 + (12 if i % 2 == 1 else 0)) for i in range(6)]
    m_static = diffusion_metrics.compute_interframe_metrics(f_static)
    m_flicker = diffusion_metrics.compute_interframe_metrics(f_flicker)

    print(json.dumps({
        "shimmerPassed": g_shimmer["passed"],
        "shimmerIfBgMax": g_shimmer["interFrameBgMax"],
        "shimmerIfBgMean": g_shimmer["interFrameBgMean"],
        "ok64": ok64,
        "turnCount64": val64["counts"]["turn"],
        "clean64Passed": g_clean64["passed"],
        "clean64IfBgMax": g_clean64["interFrameBgMax"],
        "clean64IfBgMean": g_clean64["interFrameBgMean"],
        "staticPassed": m_static["passed"],
        "staticBgMax": m_static["interFrameBgMax"],
        "flickerPassed": m_flicker["passed"],
        "flickerBgMax": m_flicker["interFrameBgMax"]
    }))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
`);
    assert.equal(out.shimmerPassed, false, 'shimmering wall must fail evaluate_generation_gates');
    assert.ok(out.shimmerIfBgMax > 2.0, `expected shimmerIfBgMax > 2.0, got ${out.shimmerIfBgMax}`);
    assert.ok(out.shimmerIfBgMean > 0.3, `expected shimmerIfBgMean > 0.3, got ${out.shimmerIfBgMean}`);
    assert.equal(out.ok64, true, 'validate_gestures_dir must accept 64-frame actions');
    assert.equal(out.turnCount64, 64);
    assert.equal(out.clean64Passed, true, 'locked static background 64-frame pack must pass');
    assert.ok(out.clean64IfBgMax <= 2.0, `expected clean64IfBgMax <= 2.0, got ${out.clean64IfBgMax}`);
    assert.ok(out.clean64IfBgMean <= 0.3, `expected clean64IfBgMean <= 0.3, got ${out.clean64IfBgMean}`);
    assert.equal(out.staticPassed, true);
    assert.equal(out.staticBgMax, 0);
    assert.equal(out.flickerPassed, false);
    assert.ok(out.flickerBgMax >= 10);
});

test('record_actions quality gate detects low-cosine pair and idle jump, passes smooth segment', () => {
    const out = runPythonJson(`${HELPER_IMG_WRITER}
from camera.live import diffusion_metrics

# Build synthetic deterministic normalized embeddings to test cosine continuity without requiring GPU
e_base = np.zeros(512, dtype=np.float32); e_base[0] = 1.0
e_close = np.zeros(512, dtype=np.float32); e_close[0] = 0.99; e_close[1] = np.sqrt(1.0 - 0.99**2)
e_jump = np.zeros(512, dtype=np.float32); e_jump[0] = 0.85; e_jump[1] = np.sqrt(1.0 - 0.85**2)

frames_dummy = [make_frame(bg_val=150) for _ in range(5)]
seq_bad = [e_base, e_close, e_base, e_jump, e_jump]  # jump at pair 2->3 (cos=0.85 < 0.95)
idx_bad = iter(seq_bad)
res_bad = diffusion_metrics.compute_segment_embedding_continuity(
    frames_dummy, min_adj_cos=0.95, embedder=lambda _f: next(idx_bad)
)

seq_good = [e_base, e_close, e_base, e_close, e_base]  # all >= 0.99
idx_good = iter(seq_good)
res_good = diffusion_metrics.compute_segment_embedding_continuity(
    frames_dummy, min_adj_cos=0.95, embedder=lambda _f: next(idx_good)
)

print(json.dumps({
    "badPassed": res_bad["passed"],
    "badMinCos": res_bad["minAdjCos"],
    "badWorstPair": res_bad["worstPair"],
    "badFailingPairs": res_bad["failingPairs"],
    "goodPassed": res_good["passed"],
    "goodMinCos": res_good["minAdjCos"]
}))
`);
    assert.equal(out.badPassed, false, 'segment with cos=0.85 jump must fail quality gate');
    assert.deepEqual(out.badWorstPair, [2, 3], 'must pinpoint exact failing pair [2, 3]');
    assert.ok(out.badMinCos < 0.90, `expected badMinCos < 0.90, got ${out.badMinCos}`);
    assert.equal(out.badFailingPairs.length, 1);
    assert.equal(out.goodPassed, true, 'smooth segment with cos>=0.99 must pass quality gate');
    assert.ok(out.goodMinCos >= 0.95);
});
