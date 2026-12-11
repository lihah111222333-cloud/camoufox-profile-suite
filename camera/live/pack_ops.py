#!/usr/bin/env python3
"""Shared pack validation, manifest generation, quality gates, atomic swap, status & SSH distribution.

Extracted from the retired LivePortrait pipeline so the diffusion offline pack pipeline
(`camera/live/diffusion_swap.py`) and cluster pack tooling share a single canonical
implementation of the pack disk contract:
  gestures_face/
    idle/   >= 16 valid JPEGs
    blink/, down/, left/, mouth/, nod/, right/, turn/, up/   >= 32 valid JPEGs each
    manifest.json   per-file sha256 + byte size + frame counts
"""
from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import time
from typing import Any

try:
    import cv2  # type: ignore
except ImportError:  # pragma: no cover - fallback to PIL + numpy on minimal CI hosts
    cv2 = None  # type: ignore

import numpy as np


def _imread_bgr(path: str) -> np.ndarray | None:
    if cv2 is not None:
        return cv2.imread(path, cv2.IMREAD_COLOR)
    try:
        from PIL import Image

        with Image.open(path) as im:
            rgb = np.asarray(im.convert("RGB"), dtype=np.uint8)
        if rgb.ndim != 3 or rgb.shape[2] != 3 or rgb.size == 0:
            return None
        return np.ascontiguousarray(rgb[:, :, ::-1])
    except Exception:
        return None


def _bgr_to_gray(bgr: np.ndarray) -> np.ndarray:
    if cv2 is not None:
        return cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
    return (
        0.114 * bgr[:, :, 0].astype(np.float32)
        + 0.587 * bgr[:, :, 1].astype(np.float32)
        + 0.299 * bgr[:, :, 2].astype(np.float32)
    )


def _sobel_3x3(gray: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    if cv2 is not None:
        gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
        gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
        return gx, gy
    p = np.pad(gray.astype(np.float32), 1, mode="edge")
    gx = (
        -p[:-2, :-2] + p[:-2, 2:]
        - 2.0 * p[1:-1, :-2] + 2.0 * p[1:-1, 2:]
        - p[2:, :-2] + p[2:, 2:]
    )
    gy = (
        -p[:-2, :-2] - 2.0 * p[:-2, 1:-1] - p[:-2, 2:]
        + p[2:, :-2] + 2.0 * p[2:, 1:-1] + p[2:, 2:]
    )
    return gx.astype(np.float32), gy.astype(np.float32)

NODES = ["spark-f2a2", "spark-f0e0", "spark-05e6", "spark-f9b3"]
SSH_CONTROL_OPTS = [
    "-o", "BatchMode=yes",
    "-o", "ControlMaster=auto",
    "-o", "ControlPersist=10m",
    "-o", "ControlPath=~/.ssh/cm-%r@%h:%p",
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=6",
    "-o", "TCPKeepAlive=yes",
    "-o", "ConnectTimeout=15",
]
SSH_BASE = ["ssh", *SSH_CONTROL_OPTS]
SCP_BASE = ["scp", *SSH_CONTROL_OPTS]
SSH = SSH_BASE
REMOTE = "~/facecam"

REQUIRED_ACTIONS = ("blink", "down", "left", "mouth", "nod", "right", "turn", "up")
ALL_PACK_DIRS = ("idle", *REQUIRED_ACTIONS)
MIN_IDLE_FRAMES = 16
MIN_ACTION_FRAMES = 32

GATE_BG_DIFF_MAX = 0.5
GATE_EDGE_SHIFT_MAX_PX = 2.0
GATE_FACE_GRAD_MIN_P95 = 85.0

_IMG_EXTS = (".jpg", ".jpeg", ".png")


def utc_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with trailing Z."""
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sanitize_profile_name(profile: str) -> str:
    """Normalize a profile identifier to a safe single path segment."""
    return re.sub(r"[^A-Za-z0-9._@-]+", "_", str(profile or "default")).strip("_") or "default"


def atomic_write_json(path: str | Path, data: dict[str, Any]) -> None:
    """Atomically write a JSON object using a PID-scoped temp file and os.replace."""
    target = os.path.expanduser(str(path))
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{target}.{os.getpid()}.{time.time_ns()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        os.replace(tmp, target)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def gen_status_path(profile: str, status_file: str | Path | None = None) -> str:
    """Resolve the gen-status.json path for a profile (default /tmp/facecam/<profile>/gen-status.json)."""
    if status_file:
        return os.path.expanduser(str(status_file))
    safe = sanitize_profile_name(profile)
    return f"/tmp/facecam/{safe}/gen-status.json"


def write_gen_status(
    profile: str,
    payload: dict[str, Any],
    *,
    status_file: str | Path | None = None,
) -> str:
    """Atomically write gen-status.json for `profile` (or explicit `status_file`) and return its path."""
    target = gen_status_path(profile, status_file=status_file)
    doc = dict(payload)
    doc["updatedAt"] = utc_iso()
    atomic_write_json(target, doc)
    return target


def validate_gestures_dir(
    gdir: str | Path,
    min_idle: int = MIN_IDLE_FRAMES,
    min_action: int = MIN_ACTION_FRAMES,
    *,
    expected_size: tuple[int, int] | None = None,
) -> tuple[bool, dict[str, Any]]:
    """Validate pack directory completeness: idle>=min_idle (16), 8 required actions>=min_action (32), all JPEGs readable."""
    gdir_str = os.path.expanduser(str(gdir))
    required = {"idle": int(min_idle), **{a: int(min_action) for a in REQUIRED_ACTIONS}}
    counts: dict[str, int] = {}
    missing: list[str] = []
    insufficient: dict[str, int] = {}
    unreadable: list[str] = []
    dim_mismatches: list[str] = []

    if not os.path.isdir(gdir_str):
        return False, {
            "counts": counts,
            "missing": sorted(required.keys()),
            "insufficient": insufficient,
            "unreadable": unreadable,
            "dimMismatches": dim_mismatches,
            "error": f"目录不存在: {gdir_str}",
        }

    for name, min_req in required.items():
        sub = os.path.join(gdir_str, name)
        if not os.path.isdir(sub):
            missing.append(name)
            counts[name] = 0
            continue
        jpgs = sorted(
            os.path.join(sub, f)
            for f in os.listdir(sub)
            if f.lower().endswith((".jpg", ".jpeg"))
        )
        valid = 0
        for fp in jpgs:
            try:
                if os.path.getsize(fp) <= 0:
                    unreadable.append(os.path.relpath(fp, gdir_str))
                    continue
                im = _imread_bgr(fp)
                if im is None or im.size == 0:
                    unreadable.append(os.path.relpath(fp, gdir_str))
                    continue
                if expected_size is not None:
                    ew, eh = int(expected_size[0]), int(expected_size[1])
                    if im.shape[1] != ew or im.shape[0] != eh:
                        dim_mismatches.append(
                            f"{os.path.relpath(fp, gdir_str)}({im.shape[1]}x{im.shape[0]}!={ew}x{eh})"
                        )
                        continue
                valid += 1
            except Exception:
                unreadable.append(os.path.relpath(fp, gdir_str))
        counts[name] = valid
        if valid == 0:
            missing.append(name)
        elif valid < min_req:
            insufficient[name] = valid

    ok = not missing and not insufficient and not unreadable and not dim_mismatches
    return ok, {
        "counts": counts,
        "missing": missing,
        "insufficient": insufficient,
        "unreadable": unreadable[:20],
        "dimMismatches": dim_mismatches[:20],
    }


def write_gestures_manifest(
    gdir: str | Path,
    size_str: str = "1280x720",
    *,
    pack_source: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Generate gestures_face/manifest.json with per-action frame counts and per-file SHA-256 + byte length."""
    gdir_str = os.path.expanduser(str(gdir))
    frames_counts: dict[str, int] = {}
    files_map: dict[str, dict[str, Any]] = {}

    for action in ALL_PACK_DIRS:
        sub = os.path.join(gdir_str, action)
        if not os.path.isdir(sub):
            frames_counts[action] = 0
            continue
        imgs = sorted(f for f in os.listdir(sub) if f.lower().endswith(_IMG_EXTS))
        frames_counts[action] = len(imgs)
        for fname in imgs:
            full = os.path.join(sub, fname)
            h = hashlib.sha256()
            nbytes = 0
            with open(full, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
                    nbytes += len(chunk)
            rel = f"{action}/{fname}"
            files_map[rel] = {"sha256": h.hexdigest(), "bytes": nbytes}

    manifest: dict[str, Any] = {
        "generatedAt": utc_iso(),
        "size": size_str,
        "frames": frames_counts,
        "files": files_map,
    }
    if pack_source:
        manifest["packSource"] = str(pack_source)
    if extra:
        for k, v in extra.items():
            if k not in manifest:
                manifest[k] = v

    atomic_write_json(os.path.join(gdir_str, "manifest.json"), manifest)
    return manifest


def _subpixel_peak(profile: np.ndarray, idx: int) -> float:
    if 0 < idx < len(profile) - 1:
        denom = float(profile[idx - 1] - 2.0 * profile[idx] + profile[idx + 1])
        if abs(denom) > 1e-6:
            delta = 0.5 * float(profile[idx - 1] - profile[idx + 1]) / denom
            if abs(delta) <= 1.0:
                return float(idx) + delta
    return float(idx)


def _count_double_edges(bgr: np.ndarray, face_bbox: list[int] | None = None) -> int:
    """Count horizontal double-edge peak pairs (gap 4-30px) in left/right face contour bands."""
    gray = _bgr_to_gray(bgr)
    h, w = gray.shape
    gx_raw, _ = _sobel_3x3(gray)
    gx = np.abs(gx_raw)
    thr = float(gx.mean() + 2.2 * gx.std())
    if face_bbox and len(face_bbox) == 4:
        fx0, fy0, fx1, fy1 = [int(v) for v in face_bbox]
        fw = max(1, fx1 - fx0)
        lb = (max(0, int(fx0 - 0.21 * fw)), min(w, int(fx0 + 0.13 * fw)))
        rb = (max(0, int(fx1 - 0.13 * fw)), min(w, int(fx1 + 0.27 * fw)))
        y0 = max(0, int(fy0 - 0.12 * max(1, fy1 - fy0)))
        y1 = min(h, int(fy1 - 0.06 * max(1, fy1 - fy0)))
    else:
        lb = (int(w * 0.34), int(w * 0.42))
        rb = (int(w * 0.58), int(w * 0.67))
        y0, y1 = int(h * 0.25), int(h * 0.86)
    cnt = 0
    for y in range(y0, y1, 8):
        for bx0, bx1 in (lb, rb):
            row = gx[y, bx0:bx1]
            if row.size < 8:
                continue
            strong = np.where((row > thr) & (row >= np.roll(row, 1)) & (row >= np.roll(row, -1)))[0]
            if len(strong) < 2:
                continue
            peaks = [int(strong[0])]
            for p in strong[1:]:
                if p - peaks[-1] <= 3:
                    if row[p] > row[peaks[-1]]:
                        peaks[-1] = int(p)
                else:
                    peaks.append(int(p))
            for a, b in zip(peaks, peaks[1:]):
                if 4 <= (b - a) <= 30:
                    cnt += 1
    return int(cnt)


def evaluate_generation_gates(
    gdir: str | Path,
    face_bbox: list[int] | None = None,
    warnings: list[str] | None = None,
    *,
    bg_diff_max: float = GATE_BG_DIFF_MAX,
    edge_shift_max_px: float = GATE_EDGE_SHIFT_MAX_PX,
    face_grad_min_p95: float = GATE_FACE_GRAD_MIN_P95,
) -> dict[str, Any]:
    """Evaluate pack generation gates: background stillness (hard), vertical edge shift (hard), face gradient p95 (soft).

    Gate 2 (hard):
      1) backgroundDiff on top 20% U left 25% > bg_diff_max (default 0.5) -> passed=False
      2) background vertical edge Sobel column peak drift edgeShiftPx > edge_shift_max_px (default 2.0px) -> passed=False
    Gate 3 (soft warning):
      face ROI Sobel gradient p95 < face_grad_min_p95 (default 85.0) -> records warning without blocking.
    """
    gdir_str = os.path.expanduser(str(gdir))
    all_actions = list(REQUIRED_ACTIONS) + ["idle"]
    per_action_bg: dict[str, dict[str, Any]] = {}
    max_bg_diff = 0.0
    max_bg_action = None
    max_edge_shift = 0.0
    max_edge_action = None
    face_grad_samples: list[float] = []
    double_edge_stats: dict[str, list[int]] = {}

    for act in all_actions:
        sub = os.path.join(gdir_str, act)
        if not os.path.isdir(sub):
            continue
        jpgs = sorted(
            os.path.join(sub, f)
            for f in os.listdir(sub)
            if f.lower().endswith((".jpg", ".jpeg"))
        )
        if len(jpgs) < 2:
            continue

        if act in ("turn", "idle") or len(jpgs) <= 8:
            sample_paths = jpgs
        else:
            idxs = sorted({int(round(i * (len(jpgs) - 1) / 7.0)) for i in range(8)})
            sample_paths = [jpgs[i] for i in idxs]

        frames = []
        for fp in sample_paths:
            im = _imread_bgr(fp)
            if im is not None:
                frames.append(im)
        if len(frames) < 2:
            continue

        h, w = frames[0].shape[:2]
        bg_mask = np.zeros((h, w), dtype=bool)
        bg_mask[: max(1, int(h * 0.20)), :] = True
        bg_mask[:, : max(1, int(w * 0.25))] = True

        f0 = frames[0].astype(np.float32)
        diffs = [float(np.abs(f.astype(np.float32) - f0)[bg_mask].mean()) for f in frames]
        act_bg_mean = float(np.mean(diffs))
        act_bg_max = float(np.max(diffs))

        y_lo, y_hi = int(h * 0.15), int(h * 0.85)
        edge_pad = 16
        if face_bbox and len(face_bbox) == 4:
            fx0, fy0, fx1, fy1 = [int(v) for v in face_bbox]
            left_end = max(int(w * 0.25), min(int(w * 0.45), fx0 - 65))
            right_start = min(int(w * 0.75), max(int(w * 0.55), fx1 + 65))
        else:
            fx0, fy0, fx1, fy1 = int(w * 0.35), int(h * 0.20), int(w * 0.65), int(h * 0.80)
            left_end = int(w * 0.28)
            right_start = int(w * 0.72)

        g_ref = _bgr_to_gray(frames[-1])
        gx_ref_raw, _ = _sobel_3x3(g_ref)
        gx_ref = np.abs(gx_ref_raw)
        strips: list[tuple[int, int, int]] = []
        for s_lo, s_hi in ((edge_pad, left_end), (right_start, w - edge_pad)):
            if s_hi - s_lo < 20:
                continue
            prof_ref = gx_ref[y_lo:y_hi, s_lo:s_hi].mean(axis=0)
            pk_rel = int(np.argmax(prof_ref))
            if float(prof_ref[pk_rel]) > 5.0:
                pk_x = s_lo + pk_rel
                w_lo = max(s_lo, pk_x - 16)
                w_hi = min(s_hi, pk_x + 17)
                strips.append((w_lo, w_hi, pk_x))

        act_edge_shift = 0.0
        for w_lo, w_hi, _ in strips:
            xs = []
            for f in frames:
                gf = _bgr_to_gray(f)
                gxf_raw, _ = _sobel_3x3(gf)
                gxf = np.abs(gxf_raw)
                prof = gxf[y_lo:y_hi, w_lo:w_hi].mean(axis=0)
                idx = int(np.argmax(prof))
                xs.append(float(w_lo) + _subpixel_peak(prof, idx))
            if xs:
                act_edge_shift = max(act_edge_shift, float(max(xs) - min(xs)))

        per_action_bg[act] = {
            "mean": round(act_bg_mean, 4),
            "max": round(act_bg_max, 4),
            "edgeShiftPx": round(act_edge_shift, 3),
            "sampled": len(frames),
        }
        if act_bg_max > max_bg_diff:
            max_bg_diff = act_bg_max
            max_bg_action = act
        if act_edge_shift > max_edge_shift:
            max_edge_shift = act_edge_shift
            max_edge_action = act

        if act in ("idle", "left", "right", "turn"):
            de_picks = [frames[i] for i in (0, min(1, len(frames) - 1), min(2, len(frames) - 1))]
            double_edge_stats[act] = [_count_double_edges(pf, face_bbox=face_bbox) for pf in de_picks]
        if act in ("turn", "idle"):
            rx0, ry0 = max(0, fx0), max(0, fy0)
            rx1, ry1 = min(w, fx1), min(h, fy1)
            if rx1 > rx0 + 16 and ry1 > ry0 + 16:
                picks = [frames[0], frames[len(frames) // 2], frames[-1]]
                for pf in picks:
                    gp = _bgr_to_gray(pf)
                    roi = gp[ry0:ry1, rx0:rx1]
                    sgx, sgy = _sobel_3x3(roi)
                    face_grad_samples.append(float(np.percentile(np.hypot(sgx, sgy), 95)))

    face_grad_p95 = round(float(np.mean(face_grad_samples)), 2) if face_grad_samples else 0.0
    reasons: list[str] = []
    if max_bg_diff > bg_diff_max:
        reasons.append(
            f"背景漂移 {max_bg_diff:.2f}（阈值 {bg_diff_max}）：请检查背景贴回或构图是否发生位移"
        )
    if max_edge_shift > edge_shift_max_px:
        reasons.append(
            f"背景竖边位移 {max_edge_shift:.2f}px（阈值 {edge_shift_max_px}px）：请检查背景贴回或构图是否发生位移"
        )

    passed = len(reasons) == 0
    if face_grad_samples and face_grad_p95 < face_grad_min_p95:
        warn_msg = (
            f"人脸清晰度梯度 p95={face_grad_p95:.2f} 低于推荐下限 {face_grad_min_p95:.0f}（不阻断切换，建议检查源图清晰度）"
        )
        print(f"[warn] {warn_msg}", flush=True)
        if warnings is not None and warn_msg not in warnings:
            warnings.append(warn_msg)

    turn_bg = per_action_bg.get("turn", {})
    idle_bg = per_action_bg.get("idle", {})
    de_summary: dict[str, Any] = {}
    if double_edge_stats:
        means = {k: round(float(np.mean(v)), 1) for k, v in double_edge_stats.items() if v}
        l_m = means.get("left")
        r_m = means.get("right")
        asym_pct = (
            round(abs(l_m - r_m) / max(1.0, max(l_m, r_m)) * 100.0, 2)
            if (l_m is not None and r_m is not None)
            else None
        )
        de_summary = {
            "samples": double_edge_stats,
            "means": means,
            "leftRightAsymPct": asym_pct,
        }

    return {
        "backgroundDiff": round(max_bg_diff, 4),
        "backgroundDiffAction": max_bg_action,
        "turnBackgroundDiffMean": turn_bg.get("mean"),
        "turnBackgroundDiffMax": turn_bg.get("max"),
        "idleBackgroundDiffMean": idle_bg.get("mean"),
        "idleBackgroundDiffMax": idle_bg.get("max"),
        "edgeShiftPx": round(max_edge_shift, 3),
        "edgeShiftAction": max_edge_action,
        "faceGradientP95": face_grad_p95,
        "doubleEdge": de_summary,
        "thresholds": {
            "backgroundDiffMax": bg_diff_max,
            "edgeShiftMaxPx": edge_shift_max_px,
            "faceGradientMinP95": face_grad_min_p95,
        },
        "passed": passed,
        "reasons": reasons,
        "perAction": per_action_bg,
    }


def build_idle_npy(gdir: str | Path, out_npy: str | Path) -> int:
    """Stack all JPEGs under `gdir/idle/` into `out_npy` for serve.py frame store compatibility."""
    gdir_str = os.path.expanduser(str(gdir))
    idle_dir = os.path.join(gdir_str, "idle")
    if not os.path.isdir(idle_dir):
        raise FileNotFoundError(f"idle directory not found: {idle_dir}")
    files = sorted(
        os.path.join(idle_dir, f)
        for f in os.listdir(idle_dir)
        if f.lower().endswith((".jpg", ".jpeg", ".png"))
    )
    frames = []
    for fp in files:
        im = _imread_bgr(fp)
        if im is not None and im.size > 0:
            frames.append(im)
    if len(frames) < MIN_IDLE_FRAMES:
        raise RuntimeError(f"idle 循环帧数不足（{len(frames)} < {MIN_IDLE_FRAMES}）")
    out_path = os.path.expanduser(str(out_npy))
    parent = os.path.dirname(out_path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(out_path, "wb") as npy_fh:
        np.save(npy_fh, np.stack(frames, axis=0))
    return len(frames)


def atomic_swap(
    staging_dir: str | Path,
    live_dir: str | Path,
    *,
    staging_npy: str | Path | None = None,
    live_npy: str | Path | None = None,
    keep_old: bool = False,
) -> dict[str, Any]:
    """Atomically swap `staging_dir` into `live_dir` via `.old` backup, rolling back if promotion fails."""
    staging = os.path.expanduser(str(staging_dir)).rstrip("/")
    live = os.path.expanduser(str(live_dir)).rstrip("/")
    old = live + ".old"

    if not os.path.isdir(staging):
        raise FileNotFoundError(f"staging directory does not exist: {staging}")

    parent = os.path.dirname(live)
    if parent:
        os.makedirs(parent, exist_ok=True)

    if os.path.isdir(old):
        shutil.rmtree(old, ignore_errors=True)
    elif os.path.exists(old):
        os.remove(old)

    had_previous = os.path.exists(live)
    if had_previous:
        os.rename(live, old)

    try:
        os.rename(staging, live)
        if staging_npy and live_npy:
            s_npy = os.path.expanduser(str(staging_npy))
            l_npy = os.path.expanduser(str(live_npy))
            if os.path.isfile(s_npy):
                os.replace(s_npy, l_npy)
    except Exception:
        # Roll back previous live directory if promotion failed
        if had_previous and os.path.exists(old) and not os.path.exists(live):
            try:
                os.rename(old, live)
            except OSError:
                pass
        raise

    if not keep_old and os.path.exists(old):
        if os.path.isdir(old):
            shutil.rmtree(old, ignore_errors=True)
        else:
            try:
                os.remove(old)
            except OSError:
                pass

    return {
        "ok": True,
        "liveDir": live,
        "oldDir": old if (keep_old and had_previous) else None,
        "hadPrevious": had_previous,
    }


def run_ssh_retry(
    cmd: list[str],
    *,
    max_retries: int = 3,
    backoffs: tuple[int, ...] = (1, 3, 9),
    **kw: Any,
) -> subprocess.CompletedProcess:
    """Run an SSH/SCP subprocess and retry exit code 255 with exponential backoff (1s/3s/9s)."""
    last: subprocess.CompletedProcess | None = None
    for attempt in range(max_retries + 1):
        last = subprocess.run(cmd, **kw)
        if last.returncode != 255 or attempt >= max_retries:
            return last
        wait_s = backoffs[min(attempt, len(backoffs) - 1)]
        print(f"  ! ssh exit=255, retrying in {wait_s}s ({attempt + 1}/{max_retries})", flush=True)
        time.sleep(wait_s)
    assert last is not None
    return last


def distribute_pack_to_nodes(
    live_dir: str | Path,
    *,
    nodes: list[str] | None = None,
    primary_host: str = "spark-f9b3",
    remote_root: str = REMOTE,
    idle_npy: str | Path | None = None,
    min_idle: int = MIN_IDLE_FRAMES,
    min_action: int = MIN_ACTION_FRAMES,
    restart_services: bool = True,
) -> dict[str, str]:
    """Atomically distribute a validated pack directory to all cluster nodes via tar-over-SSH and restart facecam."""
    target_nodes = list(nodes or NODES)
    live = os.path.expanduser(str(live_dir))
    local_host = socket.gethostname()
    local_npy = os.path.expanduser(str(idle_npy)) if idle_npy else os.path.join(os.path.dirname(live), "idle_face.npy")
    has_local_npy = os.path.isfile(local_npy)

    remote_swap_cmd = (
        f"set -e; "
        f"rm -rf {remote_root}/gestures_face.new {remote_root}/idle_face.npy.new; "
        f"mkdir -p {remote_root}/gestures_face.new; "
        f"tar -C {remote_root}/gestures_face.new -xf -; "
        f"if [ -f {remote_root}/gestures_face.new/idle_face.npy ]; then "
        f"  mv -f {remote_root}/gestures_face.new/idle_face.npy {remote_root}/idle_face.npy.new; "
        f"fi; "
        f"for d in {' '.join(REQUIRED_ACTIONS)}; do "
        f"  c=$(find {remote_root}/gestures_face.new/$d -maxdepth 1 -name '*.jpg' -size +0c 2>/dev/null | wc -l); "
        f"  [ \"$c\" -ge {int(min_action)} ] || {{ rm -rf {remote_root}/gestures_face.new {remote_root}/idle_face.npy.new; echo \"missing_or_short:$d=$c\" >&2; exit 1; }}; "
        f"done; "
        f"ic=$(find {remote_root}/gestures_face.new/idle -maxdepth 1 -name '*.jpg' -size +0c 2>/dev/null | wc -l); "
        f"[ \"$ic\" -ge {int(min_idle)} ] || {{ rm -rf {remote_root}/gestures_face.new {remote_root}/idle_face.npy.new; echo \"missing_or_short:idle=$ic\" >&2; exit 1; }}; "
        f"rm -rf {remote_root}/gestures_face.old; "
        f"if [ -d {remote_root}/gestures_face ]; then mv {remote_root}/gestures_face {remote_root}/gestures_face.old; fi; "
        f"mv {remote_root}/gestures_face.new {remote_root}/gestures_face; "
        f"if [ -f {remote_root}/idle_face.npy.new ]; then mv -f {remote_root}/idle_face.npy.new {remote_root}/idle_face.npy; fi"
    )

    results: dict[str, str] = {}
    for node in target_nodes:
        if node == local_host and os.path.abspath(live) == os.path.abspath(os.path.expanduser(f"{remote_root}/gestures_face")):
            results[node] = "ok (local)"
            continue
        tar_cmd = ["tar", "-C", live, "-cf", "-", "."]
        if has_local_npy:
            tar_cmd.extend(["-C", os.path.dirname(local_npy), os.path.basename(local_npy)])
        tar = subprocess.Popen(tar_cmd, stdout=subprocess.PIPE)
        untar = subprocess.Popen(
            SSH_BASE + [node, remote_swap_cmd],
            stdin=tar.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert tar.stdout is not None
        tar.stdout.close()
        _, err = untar.communicate()
        tar.wait()
        results[node] = "ok" if untar.returncode == 0 else f"fail ({err.strip()[:160]})"

    if restart_services:
        for node in target_nodes:
            if node == local_host:
                subprocess.run(
                    ["bash", "-lc", "systemctl --user restart facecam 2>/dev/null; systemctl --user restart lbsvc 2>/dev/null; true"],
                    check=False,
                )
            else:
                run_ssh_retry(
                    SSH_BASE + [node, "systemctl --user restart facecam 2>/dev/null; systemctl --user restart lbsvc 2>/dev/null; true"],
                    capture_output=True,
                    text=True,
                )
            if node != local_host:
                run_ssh_retry(SSH_BASE + [node, f"rm -rf {remote_root}/gestures_face.old"], capture_output=True, text=True)

    return results
