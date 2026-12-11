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
INTERPOLATED_ACTION_FRAMES = 75

GATE_BG_DIFF_MAX = 0.5
GATE_EDGE_SHIFT_MAX_PX = 2.0
GATE_FACE_GRAD_MIN_P95 = 85.0
GATE_INTERFRAME_BG_MAX = 2.0
GATE_INTERFRAME_BG_MEAN = 0.3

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
    respect_manifest: bool = True,
) -> tuple[bool, dict[str, Any]]:
    """Validate pack directory completeness: idle>=min_idle (16), 8 required actions>=expected (manifest frames or min_action), all JPEGs readable."""
    gdir_str = os.path.expanduser(str(gdir))
    required = {"idle": int(min_idle), **{a: int(min_action) for a in REQUIRED_ACTIONS}}
    if respect_manifest:
        mpath = os.path.join(gdir_str, "manifest.json")
        if os.path.isfile(mpath):
            try:
                mdoc = json.load(open(mpath, encoding="utf-8"))
                mframes = mdoc.get("frames") if isinstance(mdoc, dict) else None
                if isinstance(mframes, dict):
                    for k in list(required.keys()):
                        mv = int(mframes.get(k) or 0)
                        if mv >= required[k]:
                            required[k] = mv
            except Exception:
                pass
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
    interframe_bg_max: float = GATE_INTERFRAME_BG_MAX,
    interframe_bg_mean: float = GATE_INTERFRAME_BG_MEAN,
) -> dict[str, Any]:
    """Evaluate pack generation gates: background stillness (hard), inter-frame bg flicker (hard),
    vertical edge shift (hard), face gradient p95 (soft).

    Gate 2 (hard):
      1) backgroundDiff on top 20% U left 25% > bg_diff_max (default 0.5) -> passed=False
      2) interFrameBgMax on outer background (top 20% U left 15% U right 15%) > interframe_bg_max (default 2.0) -> passed=False
      3) interFrameBgMean on outer background > interframe_bg_mean (default 0.3) -> passed=False
      4) background vertical edge Sobel column peak drift edgeShiftPx > edge_shift_max_px (default 2.0px) -> passed=False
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
    max_if_bg_max = 0.0
    max_if_bg_max_action = None
    max_if_bg_mean = 0.0
    max_if_bg_mean_action = None
    if_face_means: list[float] = []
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

        all_frames = []
        for fp in jpgs:
            im = _imread_bgr(fp)
            if im is not None:
                all_frames.append(im)
        if len(all_frames) < 2:
            continue

        if act in ("turn", "idle") or len(all_frames) <= 8:
            frames = all_frames
        else:
            idxs = sorted({int(round(i * (len(all_frames) - 1) / 7.0)) for i in range(8)})
            frames = [all_frames[i] for i in idxs]

        h, w = all_frames[0].shape[:2]
        bg_mask = np.zeros((h, w), dtype=bool)
        bg_mask[: max(1, int(h * 0.20)), :] = True
        bg_mask[:, : max(1, int(w * 0.25))] = True

        outer_bg_mask = np.zeros((h, w), dtype=bool)
        outer_bg_mask[: max(1, int(round(h * 0.20))), :] = True
        outer_bg_mask[:, : max(1, int(round(w * 0.15)))] = True
        outer_bg_mask[:, max(0, w - int(round(w * 0.15))) :] = True

        face_roi_mask = np.zeros((h, w), dtype=bool)
        face_roi_mask[int(h * 0.20) : min(h, int(h * 0.80)), int(w * 0.30) : min(w, int(w * 0.70))] = True

        # Adjacent inter-frame metrics over ALL consecutive pairs of the segment
        pair_bg_maxes: list[float] = []
        pair_bg_means: list[float] = []
        pair_face_means: list[float] = []
        pair_full_means: list[float] = []
        for idx_f in range(len(all_frames) - 1):
            ad = np.abs(all_frames[idx_f].astype(np.float32) - all_frames[idx_f + 1].astype(np.float32))
            pair_bg_maxes.append(float(ad[outer_bg_mask].max()))
            pair_bg_means.append(float(ad[outer_bg_mask].mean()))
            pair_face_means.append(float(ad[face_roi_mask].mean()))
            pair_full_means.append(float(ad.mean()))
        act_if_bg_max = float(max(pair_bg_maxes))
        act_if_bg_mean = float(np.mean(pair_bg_means))
        act_if_face_mean = float(np.mean(pair_face_means))
        act_if_full_mean = float(np.mean(pair_full_means))
        act_if_full_max = float(max(pair_full_means))
        act_loop_seam_mean = float(np.abs(all_frames[-1].astype(np.float32) - all_frames[0].astype(np.float32)).mean())
        if_face_means.append(act_if_face_mean)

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
            "interFrameBgMax": round(act_if_bg_max, 3),
            "interFrameBgMean": round(act_if_bg_mean, 4),
            "interFrameFaceMean": round(act_if_face_mean, 3),
            "interFrameFullMean": round(act_if_full_mean, 4),
            "interFrameFullMax": round(act_if_full_max, 4),
            "loopSeamFullMean": round(act_loop_seam_mean, 4),
            "sampled": len(frames),
            "totalFrames": len(all_frames),
        }
        if act_bg_max > max_bg_diff:
            max_bg_diff = act_bg_max
            max_bg_action = act
        if act_edge_shift > max_edge_shift:
            max_edge_shift = act_edge_shift
            max_edge_action = act
        if act_if_bg_max > max_if_bg_max:
            max_if_bg_max = act_if_bg_max
            max_if_bg_max_action = act
        if act_if_bg_mean > max_if_bg_mean:
            max_if_bg_mean = act_if_bg_mean
            max_if_bg_mean_action = act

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
    if max_if_bg_max > interframe_bg_max:
        reasons.append(
            f"相邻帧背景最大差 interFrameBgMax={max_if_bg_max:.2f}（{max_if_bg_max_action}，阈值 {interframe_bg_max}）：背景存在逐帧闪烁"
        )
    if max_if_bg_mean > interframe_bg_mean:
        reasons.append(
            f"相邻帧背景平均差 interFrameBgMean={max_if_bg_mean:.4f}（{max_if_bg_mean_action}，阈值 {interframe_bg_mean}）：背景存在逐帧闪烁"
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
        "interFrameBgMax": round(max_if_bg_max, 3),
        "interFrameBgMaxAction": max_if_bg_max_action,
        "interFrameBgMean": round(max_if_bg_mean, 4),
        "interFrameBgMeanAction": max_if_bg_mean_action,
        "interFrameFaceMean": round(float(np.mean(if_face_means)), 3) if if_face_means else 0.0,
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
            "interFrameBgMax": interframe_bg_max,
            "interFrameBgMean": interframe_bg_mean,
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


# ---------------------------------------------------------------------------
# L1 Artifact Quality Gate (reuses camera.live.diffusion_metrics formulas)
# ---------------------------------------------------------------------------

ARTIFACT_L1_DEFAULTS: dict[str, float] = {
    "bg_f2f_max": 2.0,
    "bg_f2f_mean": 0.3,
    "seam_max": 3.0,
    "idle_f2f_mean": 1.5,
    "speed_ratio_min": 0.90,
    "speed_ratio_max": 1.10,
    "face_grad_p95": 150.0,
    "adj_cos_min": 0.95,
}
DEFAULT_ACTION_DURATION_SEC = 2.5
DEFAULT_PLAYBACK_FPS = 30.0


def _binary_dilate_2d(mask: np.ndarray, radius: int) -> np.ndarray:
    """Dilate a boolean 2D mask by `radius` pixels (cv2 ellipse if available, else pure NumPy)."""
    r = max(1, int(radius))
    m_u8 = (mask.astype(np.uint8) > 0).astype(np.uint8)
    if cv2 is not None:
        k = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (2 * r + 1, 2 * r + 1))
        return cv2.dilate(m_u8, k) > 0
    # Separable 1D max filter in pure NumPy (fast on headless Linux / TP5 without cv2)
    h, w = m_u8.shape
    padded_x = np.pad(m_u8, ((0, 0), (r, r)), mode="constant", constant_values=0)
    horiz = np.zeros_like(m_u8)
    for dx in range(2 * r + 1):
        horiz |= padded_x[:, dx : dx + w]
    padded_y = np.pad(horiz, ((r, r), (0, 0)), mode="constant", constant_values=0)
    out = np.zeros_like(m_u8)
    for dy in range(2 * r + 1):
        out |= padded_y[dy : dy + h, :]
    return out > 0


def _binary_erode_2d(mask: np.ndarray, radius: int) -> np.ndarray:
    """Erode a boolean 2D mask by `radius` pixels (dual of dilation)."""
    return ~_binary_dilate_2d(~mask.astype(bool), radius)


def _fill_interior_holes_2d(mask: np.ndarray) -> np.ndarray:
    """Fill all interior holes not connected to the top/left/right image border."""
    m = mask.astype(bool)
    if not np.any(m):
        return m
    if cv2 is not None:
        inv = (~m).astype(np.uint8)
        _num, labels = cv2.connectedComponents(inv, connectivity=4)
        border_labels = set(np.unique(np.concatenate([labels[0, :], labels[:, 0], labels[:, -1]]))) - {0}
        if not border_labels:
            return np.ones_like(m, dtype=bool)
        bg_conn = np.isin(labels, list(border_labels))
        return ~bg_conn
    # Pure-NumPy border flood-fill (4x downsampled if large for millisecond speed on TP5)
    from collections import deque

    h, w = m.shape
    step = 4 if (h >= 240 and w >= 240) else 1
    sm = m[::step, ::step]
    sh, sw = sm.shape
    bg = np.zeros((sh, sw), dtype=bool)
    q: deque[tuple[int, int]] = deque()
    for x in range(sw):
        if not sm[0, x] and not bg[0, x]:
            bg[0, x] = True
            q.append((0, x))
    for y in range(sh):
        for x in (0, sw - 1):
            if not sm[y, x] and not bg[y, x]:
                bg[y, x] = True
                q.append((y, x))
    while q:
        cy, cx = q.popleft()
        if cy > 0 and not sm[cy - 1, cx] and not bg[cy - 1, cx]:
            bg[cy - 1, cx] = True
            q.append((cy - 1, cx))
        if cy + 1 < sh and not sm[cy + 1, cx] and not bg[cy + 1, cx]:
            bg[cy + 1, cx] = True
            q.append((cy + 1, cx))
        if cx > 0 and not sm[cy, cx - 1] and not bg[cy, cx - 1]:
            bg[cy, cx - 1] = True
            q.append((cy, cx - 1))
        if cx + 1 < sw and not sm[cy, cx + 1] and not bg[cy, cx + 1]:
            bg[cy, cx + 1] = True
            q.append((cy, cx + 1))
    filled_small = ~bg
    if step == 1:
        return filled_small | m
    up = np.repeat(np.repeat(filled_small, step, axis=0), step, axis=1)
    return up[:h, :w] | m


def _load_mask_grayscale(mask_path: Path, h: int, w: int) -> np.ndarray | None:
    if not mask_path.is_file():
        return None
    im = _imread_bgr(str(mask_path))
    if im is None or im.size == 0:
        return None
    g = _bgr_to_gray(im)
    if g.shape[0] != h or g.shape[1] != w:
        if cv2 is not None:
            g = cv2.resize(g, (w, h), interpolation=cv2.INTER_NEAREST)
        else:
            from PIL import Image
            pil_m = Image.fromarray(np.clip(g, 0, 255).astype(np.uint8)).resize((w, h), Image.NEAREST)
            g = np.asarray(pil_m, dtype=np.float32)
    return g > 127.0


def _derive_seam_mask(
    frames_bgr: list[np.ndarray],
    outer_bg_mask: np.ndarray,
    *,
    seg_dir: Path | None = None,
    pack_dir: Path | None = None,
    seam_px: int = 8,
) -> tuple[np.ndarray, str]:
    """Derive the 8px mask boundary band around head/person silhouette for `seam_max`.

    Priority:
      1) Explicit `seam_mask.png` in segment or pack directory
      2) Explicit `person_mask.png` dilated by `seam_px` minus interior
      3) Solid hole-filled temporal foreground silhouette (`max_t(f_t) - min_t(f_t) > 2` inside ~outer_bg,
         with morphological opening to reject thin hairline fringe artifacts and border flood-fill to close
         interior face holes) dilated by `seam_px` minus interior
      4) Fallback elliptical hairline/head contour halo ring when frames are completely static
    """
    h, w = frames_bgr[0].shape[:2]
    search_dirs = [d for d in (seg_dir, pack_dir) if d is not None]
    for d in search_dirs:
        sm = _load_mask_grayscale(d / "seam_mask.png", h, w)
        if sm is not None and np.any(sm):
            return sm, "explicit_seam_mask"
        pm = _load_mask_grayscale(d / "person_mask.png", h, w)
        if pm is not None and np.any(pm):
            band = _binary_dilate_2d(pm, seam_px) & (~pm)
            if np.any(band):
                return band, "explicit_person_mask"

    if len(frames_bgr) >= 2:
        arr_min = frames_bgr[0].copy()
        arr_max = frames_bgr[0].copy()
        for im in frames_bgr[1:]:
            np.minimum(arr_min, im, out=arr_min)
            np.maximum(arr_max, im, out=arr_max)
        trange = (arr_max.astype(np.int16) - arr_min.astype(np.int16)).max(axis=2)
        raw_fg = (trange > 2) & (~outer_bg_mask)
        if int(raw_fg.sum()) >= 256:
            # Close tiny interior breaks then fill all interior face holes from outer border
            solid_fg = _fill_interior_holes_2d(_binary_dilate_2d(raw_fg, 3))
            band = _binary_dilate_2d(solid_fg, seam_px) & (~solid_fg)
            if np.any(band):
                return band, "motion_silhouette_band"

    # Static fallback: 8px elliptical halo around standard central head/hairline contour
    yy, xx = np.indices((h, w), dtype=np.float32)
    cx, cy = 0.50 * w, 0.45 * h
    rx_in, ry_in = max(8.0, 0.20 * w), max(8.0, 0.30 * h)
    rx_out, ry_out = rx_in + float(seam_px), ry_in + float(seam_px)
    r_in = ((xx - cx) / rx_in) ** 2 + ((yy - cy) / ry_in) ** 2
    r_out = ((xx - cx) / rx_out) ** 2 + ((yy - cy) / ry_out) ** 2
    band = (r_out <= 1.0) & (r_in >= 1.0)
    return band, "head_contour_fallback"


def _write_diff_heatmap(
    frame_a: np.ndarray,
    frame_b: np.ndarray,
    out_path: Path,
    *,
    highlight_mask: np.ndarray | None = None,
    gain: float = 12.0,
) -> str:
    """Save a false-color pixel difference heatmap PNG between two BGR frames."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    diff = np.abs(frame_a.astype(np.float32) - frame_b.astype(np.float32)).max(axis=2)
    scaled = np.clip(diff * float(gain), 0.0, 255.0).astype(np.uint8)

    if cv2 is not None:
        heat_bgr = cv2.applyColorMap(scaled, cv2.COLORMAP_JET)
    else:
        # Pure-NumPy JET-like false color (BGR)
        t = scaled.astype(np.float32) / 255.0
        r = np.clip(1.5 - np.abs(4.0 * t - 3.0), 0.0, 1.0)
        g = np.clip(1.5 - np.abs(4.0 * t - 2.0), 0.0, 1.0)
        b = np.clip(1.5 - np.abs(4.0 * t - 1.0), 0.0, 1.0)
        heat_bgr = np.stack([b, g, r], axis=2)
        heat_bgr = (heat_bgr * 255.0).astype(np.uint8)
        # Keep zero-diff areas dark so anomalies stand out clearly
        zero_px = scaled == 0
        heat_bgr[zero_px] = (16, 16, 16)

    if highlight_mask is not None and highlight_mask.shape == diff.shape:
        hm = highlight_mask.astype(bool)
        edge = _binary_dilate_2d(hm, 1) & (~hm)
        heat_bgr[edge] = (255, 255, 255)

    if cv2 is not None:
        cv2.imwrite(str(out_path), heat_bgr)
    else:
        from PIL import Image
        Image.fromarray(heat_bgr[:, :, ::-1]).save(str(out_path), format="PNG")
    return str(out_path)


def build_face_roi_descriptor_embedder(grid: int = 8, bins: int = 8):
    """Pure-NumPy 512-D L2-normalized face-ROI spatial-gradient (HOG) embedder fallback.

    Used only when ArcFace ONNX models / onnxruntime are unavailable on headless hosts (e.g. TP5).
    """
    def _embed(bgr: np.ndarray) -> np.ndarray | None:
        h, w = bgr.shape[:2]
        y0, y1 = int(h * 0.20), min(h, int(h * 0.80))
        x0, x1 = int(w * 0.30), min(w, int(w * 0.70))
        roi = bgr[y0:y1, x0:x1]
        if roi.size == 0 or roi.shape[0] < grid or roi.shape[1] < grid:
            return None
        if roi.shape[0] >= 256 and roi.shape[1] >= 256:
            roi = roi[::2, ::2]
        gray = _bgr_to_gray(roi)
        gx, gy = _sobel_3x3(gray)
        mag = np.hypot(gx, gy) + 1e-6
        ang = (np.arctan2(gy, gx) + np.pi) * (bins / (2.0 * np.pi))
        bin_idx = np.clip(np.floor(ang).astype(np.int32), 0, bins - 1)
        gh, gw = gray.shape
        ys = np.linspace(0, gh, grid + 1, dtype=np.int32)
        xs = np.linspace(0, gw, grid + 1, dtype=np.int32)
        feat = np.empty(grid * grid * bins, dtype=np.float32)
        pos = 0
        for gy_i in range(grid):
            r0, r1 = ys[gy_i], ys[gy_i + 1]
            for gx_i in range(grid):
                c0, c1 = xs[gx_i], xs[gx_i + 1]
                sub_b = bin_idx[r0:r1, c0:c1].ravel()
                sub_m = mag[r0:r1, c0:c1].ravel()
                hist = np.bincount(sub_b, weights=sub_m, minlength=bins)[:bins]
                # Blend slight mean-intensity bias so pure uniform frames still carry valid unit norm
                cell_mean = float(gray[r0:r1, c0:c1].mean()) * 1e-3 + 1e-4
                feat[pos : pos + bins] = hist.astype(np.float32) + cell_mean
                pos += bins
        norm = float(np.linalg.norm(feat))
        return (feat / norm) if norm > 1e-8 else None

    return _embed


def _load_json_if_exists(path: Path) -> dict[str, Any] | None:
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:
        return None


def _resolve_playback_fps(pack_dir: Path, manifest: dict[str, Any] | None) -> tuple[float, str]:
    if manifest:
        for key in ("playbackFps", "fps"):
            val = manifest.get(key)
            if isinstance(val, (int, float)) and val > 0:
                return float(val), f"manifest.{key}"
    for cand in (pack_dir / "config.json", pack_dir.parent / "config.json", pack_dir.parent.parent / "config.json"):
        cfg = _load_json_if_exists(cand)
        if cfg and isinstance(cfg.get("fps"), (int, float)) and float(cfg["fps"]) > 0:
            return float(cfg["fps"]), f"config:{cand}"
    return DEFAULT_PLAYBACK_FPS, "default_30fps"


def _resolve_recording_meta(
    pack_dir: Path,
    manifest: dict[str, Any] | None,
    recording_meta_path: str | Path | None = None,
) -> tuple[dict[str, Any] | None, str | None]:
    candidates: list[Path] = []
    if recording_meta_path:
        candidates.append(Path(os.path.expanduser(str(recording_meta_path))))
    candidates.append(pack_dir / "recording_meta.json")
    batch = manifest.get("recordingBatch") if manifest else None
    if isinstance(batch, str) and batch.strip():
        candidates.append(Path(os.path.expanduser(f"~/faceswap/recordings/{batch.strip()}/meta.json")))
    for cand in candidates:
        doc = _load_json_if_exists(cand)
        if doc is not None:
            return doc, str(cand)
    return None, None


def evaluate_artifact_l1_gates(
    gdir: str | Path,
    *,
    heatmap_dir: str | Path | None = None,
    recording_meta_path: str | Path | None = None,
    models_dir: str | Path | None = None,
    embedder_mode: str = "auto",
    thresholds: dict[str, float] | None = None,
    always_heatmap: bool = False,
) -> dict[str, Any]:
    """Evaluate all 7 L1 visual & timing artifact gates on a real disk pack directory.

    Reuses `camera.live.diffusion_metrics` for inter-frame flicker, seam band, face gradient p95,
    background MAE, and adjacent-frame identity cosine continuity.
    """
    from camera.live.diffusion_metrics import (
        build_local_arcface_embedder,
        build_outer_bg_mask,
        compute_background_mae,
        compute_face_gradient_p95,
        compute_interframe_metrics,
        compute_segment_embedding_continuity,
    )

    thr = dict(ARTIFACT_L1_DEFAULTS)
    if thresholds:
        for k, v in thresholds.items():
            if k in thr and v is not None:
                thr[k] = float(v)

    pack_dir = Path(os.path.expanduser(str(gdir))).resolve()
    if not pack_dir.is_dir():
        raise FileNotFoundError(f"Pack directory not found: {pack_dir}")

    hm_dir = Path(os.path.expanduser(str(heatmap_dir))).resolve() if heatmap_dir else None
    manifest = _load_json_if_exists(pack_dir / "manifest.json")
    playback_fps, fps_source = _resolve_playback_fps(pack_dir, manifest)
    rec_meta, rec_meta_src = _resolve_recording_meta(pack_dir, manifest, recording_meta_path)

    # Select identity embedder: real ArcFace when available unless embedder_mode == "hog"
    embedder = None
    embedder_backend = "arcface-w600k_r50"
    embedder_note = None
    if embedder_mode != "hog":
        try:
            embedder = build_local_arcface_embedder(models_dir=models_dir)
        except Exception as exc:
            embedder = None
            embedder_note = f"ArcFace unavailable ({exc}); fell back to face-ROI 512-D gradient descriptor"
    if embedder is None:
        embedder = build_face_roi_descriptor_embedder()
        embedder_backend = "face-roi-hog-fallback"

    # Track global worst metrics across segments
    worst_bg_max = -1.0
    worst_bg_max_info: dict[str, Any] | None = None
    worst_bg_mean = -1.0
    worst_bg_mean_info: dict[str, Any] | None = None
    worst_seam_max = -1.0
    worst_seam_info: dict[str, Any] | None = None
    idle_f2f_mean: float | None = None
    idle_info: dict[str, Any] | None = None
    grad_samples: list[float] = []
    worst_grad_val = float("inf")
    worst_grad_info: dict[str, Any] | None = None
    worst_cos_val = 2.0
    worst_cos_info: dict[str, Any] | None = None

    per_segment: dict[str, dict[str, Any]] = {}
    segment_frame_cache: dict[str, tuple[list[Path], list[np.ndarray], np.ndarray, np.ndarray]] = {}

    for seg in ALL_PACK_DIRS:
        sub = pack_dir / seg
        if not sub.is_dir():
            per_segment[seg] = {"present": False, "frames": 0}
            continue
        jpg_paths = sorted(
            p for p in sub.iterdir()
            if p.is_file() and not p.name.startswith(".") and p.suffix.lower() in (".jpg", ".jpeg", ".png")
        )
        frames: list[np.ndarray] = []
        valid_paths: list[Path] = []
        for fp in jpg_paths:
            im = _imread_bgr(str(fp))
            if im is not None and im.size > 0:
                frames.append(im)
                valid_paths.append(fp)

        if len(frames) < 2:
            per_segment[seg] = {"present": True, "frames": len(frames), "error": "insufficient_frames"}
            continue

        h, w = frames[0].shape[:2]
        outer_bg = build_outer_bg_mask(h, w)
        seam_mask, seam_src = _derive_seam_mask(frames, outer_bg, seg_dir=sub, pack_dir=pack_dir, seam_px=8)
        if_res = compute_interframe_metrics(
            frames,
            bg_mask=outer_bg,
            seam_mask=seam_mask,
            bg_max_limit=thr["bg_f2f_max"],
            bg_mean_limit=thr["bg_f2f_mean"],
        )
        per_pair = if_res.get("perPair", [])

        # Locate exact worst pairs for bgMax, bgMean, seamMax, fullMean
        bg_pair = if_res.get("worstBgPair") or [0, 1]
        bg_mean_row = max(per_pair, key=lambda r: float(r.get("bgMean", 0.0))) if per_pair else {"pair": [0, 1], "bgMean": 0.0}
        seam_row = max(per_pair, key=lambda r: float(r.get("seamMax", 0.0))) if per_pair else {"pair": [0, 1], "seamMax": 0.0}
        full_pair = if_res.get("worstFullPair") or [0, 1]

        bg_mae_vs_first = round(compute_background_mae(frames[bg_pair[1]], frames[0]), 6)

        if float(if_res["interFrameBgMax"]) > worst_bg_max:
            worst_bg_max = float(if_res["interFrameBgMax"])
            worst_bg_max_info = {
                "action": seg,
                "pair": bg_pair,
                "frameA": f"{seg}/{valid_paths[bg_pair[0]].name}",
                "frameB": f"{seg}/{valid_paths[bg_pair[1]].name}",
                "pathA": str(valid_paths[bg_pair[0]]),
                "pathB": str(valid_paths[bg_pair[1]]),
                "bgMaeVsFirst": bg_mae_vs_first,
            }

        if float(if_res["interFrameBgMean"]) > worst_bg_mean:
            worst_bg_mean = float(if_res["interFrameBgMean"])
            bm_pair = bg_mean_row["pair"]
            worst_bg_mean_info = {
                "action": seg,
                "pair": bm_pair,
                "frameA": f"{seg}/{valid_paths[bm_pair[0]].name}",
                "frameB": f"{seg}/{valid_paths[bm_pair[1]].name}",
                "pathA": str(valid_paths[bm_pair[0]]),
                "pathB": str(valid_paths[bm_pair[1]]),
                "pairBgMean": bg_mean_row["bgMean"],
                "segmentBgMean": if_res["interFrameBgMean"],
            }

        seg_seam_max = float(if_res["interFrameSeamMax"]) if if_res.get("interFrameSeamMax") is not None else 0.0
        if seg_seam_max > worst_seam_max:
            worst_seam_max = seg_seam_max
            sp_pair = seam_row["pair"]
            worst_seam_info = {
                "action": seg,
                "pair": sp_pair,
                "frameA": f"{seg}/{valid_paths[sp_pair[0]].name}",
                "frameB": f"{seg}/{valid_paths[sp_pair[1]].name}",
                "pathA": str(valid_paths[sp_pair[0]]),
                "pathB": str(valid_paths[sp_pair[1]]),
                "seamMaskSource": seam_src,
            }

        if seg == "idle":
            idle_f2f_mean = float(if_res["interFrameFullMean"])
            idle_info = {
                "action": "idle",
                "pair": full_pair,
                "frameA": f"idle/{valid_paths[full_pair[0]].name}",
                "frameB": f"idle/{valid_paths[full_pair[1]].name}",
                "pathA": str(valid_paths[full_pair[0]]),
                "pathB": str(valid_paths[full_pair[1]]),
                "interFrameFullMax": if_res["interFrameFullMax"],
            }

        # Face ROI gradient p95 (sample up to 8 evenly spaced frames per segment)
        sample_idxs = sorted({int(round(i * (len(frames) - 1) / max(1, min(7, len(frames) - 1)))) for i in range(min(8, len(frames)))})
        seg_grads: list[float] = []
        for s_idx in sample_idxs:
            gv = compute_face_gradient_p95(frames[s_idx])
            if np.isfinite(gv):
                seg_grads.append(float(gv))
                grad_samples.append(float(gv))
                if float(gv) < worst_grad_val:
                    worst_grad_val = float(gv)
                    worst_grad_info = {
                        "action": seg,
                        "frameIndex": s_idx,
                        "frame": f"{seg}/{valid_paths[s_idx].name}",
                        "path": str(valid_paths[s_idx]),
                        "frameGradP95": round(float(gv), 2),
                    }

        # Adjacent-frame identity cosine continuity
        emb_res = compute_segment_embedding_continuity(
            frames,
            min_adj_cos=thr["adj_cos_min"],
            embedder=embedder,
        )
        # If ArcFace detected zero faces on synthetic test frames and mode == "auto", retry with HOG fallback
        seg_emb_backend = embedder_backend
        if embedder_mode == "auto" and embedder_backend == "arcface-w600k_r50" and emb_res.get("validEmbeddings", 0) == 0:
            hog_emb = build_face_roi_descriptor_embedder()
            emb_res = compute_segment_embedding_continuity(
                frames,
                min_adj_cos=thr["adj_cos_min"],
                embedder=hog_emb,
            )
            seg_emb_backend = "face-roi-hog-fallback(no_face_in_synthetic)"

        seg_min_cos = emb_res.get("minAdjCos")
        if seg_min_cos is None:
            worst_cos_val = -1.0
            fp0 = emb_res.get("failingPairs", [{"pair": [0, 1]}])[0]["pair"]
            worst_cos_info = {
                "action": seg,
                "pair": fp0,
                "frameA": f"{seg}/{valid_paths[fp0[0]].name}",
                "frameB": f"{seg}/{valid_paths[fp0[1]].name}",
                "pathA": str(valid_paths[fp0[0]]),
                "pathB": str(valid_paths[fp0[1]]),
                "backend": seg_emb_backend,
                "reason": "no_face_detected",
            }
        elif float(seg_min_cos) < worst_cos_val:
            worst_cos_val = float(seg_min_cos)
            cp = emb_res.get("worstPair") or [0, 1]
            worst_cos_info = {
                "action": seg,
                "pair": cp,
                "frameA": f"{seg}/{valid_paths[cp[0]].name}",
                "frameB": f"{seg}/{valid_paths[cp[1]].name}",
                "pathA": str(valid_paths[cp[0]]),
                "pathB": str(valid_paths[cp[1]]),
                "backend": seg_emb_backend,
                "failingPairsCount": len(emb_res.get("failingPairs", [])),
            }

        per_segment[seg] = {
            "present": True,
            "frames": len(frames),
            "bgF2fMax": if_res["interFrameBgMax"],
            "bgF2fMean": if_res["interFrameBgMean"],
            "bgMaeVsFirst": bg_mae_vs_first,
            "seamMax": seg_seam_max,
            "seamMaskSource": seam_src,
            "fullF2fMean": if_res["interFrameFullMean"],
            "faceGradP95Mean": round(float(np.mean(seg_grads)), 2) if seg_grads else None,
            "adjCosMin": seg_min_cos,
            "embedderBackend": seg_emb_backend,
            "worstBgPair": bg_pair,
            "worstSeamPair": seam_row["pair"],
            "worstCosPair": emb_res.get("worstPair"),
        }
        segment_frame_cache[seg] = (valid_paths, frames, outer_bg, seam_mask)

    # Speed ratio across required action segments
    manifest_durations = {}
    if manifest:
        for k in ("durations", "segmentDurations", "actionDurations"):
            if isinstance(manifest.get(k), dict):
                manifest_durations = manifest[k]
                break
    manifest_global_dur = manifest.get("sourceDurationSec") if manifest and isinstance(manifest.get("sourceDurationSec"), (int, float)) else None
    rec_segments = rec_meta.get("segments") if isinstance(rec_meta, dict) and isinstance(rec_meta.get("segments"), dict) else {}

    speed_per_action: dict[str, dict[str, Any]] = {}
    worst_speed_ratio: float | None = None
    worst_speed_dev = -1.0
    worst_speed_info: dict[str, Any] | None = None
    speed_all_pass = True

    for act in REQUIRED_ACTIONS:
        act_frames = int(per_segment.get(act, {}).get("frames", 0))
        if isinstance(manifest_durations.get(act), (int, float)) and float(manifest_durations[act]) > 0:
            dur_sec = float(manifest_durations[act])
            dur_src = "manifest.durations"
        elif manifest_global_dur is not None and float(manifest_global_dur) > 0:
            dur_sec = float(manifest_global_dur)
            dur_src = "manifest.sourceDurationSec"
        elif isinstance(rec_segments.get(act), dict) and isinstance(rec_segments[act].get("durationSec"), (int, float)) and float(rec_segments[act]["durationSec"]) > 0:
            dur_sec = float(rec_segments[act]["durationSec"])
            dur_src = f"recording_meta:{rec_meta_src}"
        else:
            dur_sec = DEFAULT_ACTION_DURATION_SEC
            dur_src = "default_2.5s"

        ratio = round((dur_sec * playback_fps) / float(act_frames), 4) if act_frames > 0 else float("inf")
        act_ok = (act_frames > 0) and (thr["speed_ratio_min"] <= ratio <= thr["speed_ratio_max"])
        if not act_ok:
            speed_all_pass = False
        dev = abs(ratio - 1.0) if np.isfinite(ratio) else float("inf")
        manifest_frames_val = (manifest.get("frames", {}) or {}).get(act) if manifest else None
        entry = {
            "action": act,
            "path": str(pack_dir / act),
            "frameCount": act_frames,
            "manifestFrames": manifest_frames_val,
            "sourceDurationSec": round(dur_sec, 4),
            "playbackFps": playback_fps,
            "speedRatio": ratio if np.isfinite(ratio) else None,
            "durationSource": dur_src,
            "fpsSource": fps_source,
            "expectedFramesAtFps": round(dur_sec * playback_fps, 1),
            "passed": act_ok,
        }
        speed_per_action[act] = entry
        if dev > worst_speed_dev:
            worst_speed_dev = dev
            worst_speed_ratio = ratio if np.isfinite(ratio) else None
            worst_speed_info = entry

    # Helper to emit diff heatmap when a visual gate fails (or always_heatmap=True)
    def _maybe_heatmap(gate_id: str, passed: bool, info: dict[str, Any] | None, *, use_mask: str | None = None) -> None:
        if info is None or hm_dir is None:
            return
        if passed and not always_heatmap:
            return
        act = info.get("action")
        pair = info.get("pair")
        if not act or not pair or act not in segment_frame_cache:
            return
        _, frames_list, obg, smask = segment_frame_cache[act]
        i0, i1 = int(pair[0]), int(pair[1])
        if i0 < 0 or i1 >= len(frames_list):
            return
        hmask = obg if use_mask == "bg" else (smask if use_mask == "seam" else None)
        out_png = hm_dir / f"l1_{gate_id}_{act}_{i0:04d}_to_{i1:04d}.png"
        info["heatmapPath"] = _write_diff_heatmap(frames_list[i0], frames_list[i1], out_png, highlight_mask=hmask)

    # Assemble all 7 L1 gate records
    bg_max_actual = round(worst_bg_max, 3) if worst_bg_max >= 0 else None
    bg_max_pass = bg_max_actual is not None and bg_max_actual <= thr["bg_f2f_max"]
    _maybe_heatmap("bg_f2f_max", bg_max_pass, worst_bg_max_info, use_mask="bg")

    bg_mean_actual = round(worst_bg_mean, 4) if worst_bg_mean >= 0 else None
    bg_mean_pass = bg_mean_actual is not None and bg_mean_actual <= thr["bg_f2f_mean"]
    _maybe_heatmap("bg_f2f_mean", bg_mean_pass, worst_bg_mean_info, use_mask="bg")

    seam_actual = round(worst_seam_max, 3) if worst_seam_max >= 0 else None
    seam_pass = seam_actual is not None and seam_actual <= thr["seam_max"]
    _maybe_heatmap("seam_max", seam_pass, worst_seam_info, use_mask="seam")

    idle_actual = round(idle_f2f_mean, 4) if idle_f2f_mean is not None else None
    idle_pass = idle_actual is not None and idle_actual <= thr["idle_f2f_mean"]
    _maybe_heatmap("idle_f2f_mean", idle_pass, idle_info)

    face_grad_actual = round(float(np.mean(grad_samples)), 2) if grad_samples else None
    face_grad_pass = face_grad_actual is not None and face_grad_actual >= thr["face_grad_p95"]

    adj_cos_actual = round(worst_cos_val, 5) if worst_cos_val <= 1.0 and worst_cos_val >= -1.0 else None
    adj_cos_pass = adj_cos_actual is not None and adj_cos_actual >= thr["adj_cos_min"]
    _maybe_heatmap("adj_cos_min", adj_cos_pass, worst_cos_info)

    def _pair_label(info: dict[str, Any] | None) -> str | None:
        if not info:
            return None
        if "frameA" in info and "frameB" in info:
            return f"{info['frameA']} -> {info['frameB']}"
        if "frame" in info:
            return str(info["frame"])
        if "action" in info and "frameCount" in info:
            return f"{info['action']} ({info['frameCount']} frames for {info['sourceDurationSec']}s@{info['playbackFps']}fps)"
        return None

    gates = [
        {
            "layer": "L1",
            "gateId": "bg_f2f_max",
            "passed": bg_max_pass,
            "actual": bg_max_actual,
            "threshold": f"<= {thr['bg_f2f_max']}",
            "culprit": {**(worst_bg_max_info or {"error": "no_frames"}), "summary": _pair_label(worst_bg_max_info)},
        },
        {
            "layer": "L1",
            "gateId": "bg_f2f_mean",
            "passed": bg_mean_pass,
            "actual": bg_mean_actual,
            "threshold": f"<= {thr['bg_f2f_mean']}",
            "culprit": {**(worst_bg_mean_info or {"error": "no_frames"}), "summary": _pair_label(worst_bg_mean_info)},
        },
        {
            "layer": "L1",
            "gateId": "seam_max",
            "passed": seam_pass,
            "actual": seam_actual,
            "threshold": f"<= {thr['seam_max']}",
            "culprit": {**(worst_seam_info or {"error": "no_frames"}), "summary": _pair_label(worst_seam_info)},
        },
        {
            "layer": "L1",
            "gateId": "idle_f2f_mean",
            "passed": idle_pass,
            "actual": idle_actual,
            "threshold": f"<= {thr['idle_f2f_mean']}",
            "culprit": {**(idle_info or {"error": "missing_idle_segment"}), "summary": _pair_label(idle_info)},
        },
        {
            "layer": "L1",
            "gateId": "speed_ratio",
            "passed": speed_all_pass,
            "actual": worst_speed_ratio,
            "threshold": f"{thr['speed_ratio_min']:.2f}..{thr['speed_ratio_max']:.2f}",
            "culprit": {**(worst_speed_info or {"error": "missing_actions"}), "summary": _pair_label(worst_speed_info)},
        },
        {
            "layer": "L1",
            "gateId": "face_grad_p95",
            "passed": face_grad_pass,
            "actual": face_grad_actual,
            "threshold": f">= {thr['face_grad_p95']}",
            "culprit": {**(worst_grad_info or {"error": "no_frames"}), "summary": _pair_label(worst_grad_info)},
        },
        {
            "layer": "L1",
            "gateId": "adj_cos_min",
            "passed": adj_cos_pass,
            "actual": adj_cos_actual,
            "threshold": f">= {thr['adj_cos_min']}",
            "culprit": {**(worst_cos_info or {"error": "no_frames"}), "summary": _pair_label(worst_cos_info)},
        },
    ]

    return {
        "layer": "L1",
        "passed": all(g["passed"] for g in gates),
        "packDir": str(pack_dir),
        "playbackFps": playback_fps,
        "fpsSource": fps_source,
        "recordingMetaSource": rec_meta_src,
        "embedderBackend": embedder_backend,
        "embedderNote": embedder_note,
        "gates": gates,
        "perSegment": per_segment,
        "speedPerAction": speed_per_action,
    }


def _cli_main(argv: list[str] | None = None) -> int:
    import argparse

    ap = argparse.ArgumentParser(description="pack_ops CLI")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_l1 = sub.add_parser("evaluate-l1", help="Evaluate L1 visual & timing artifact quality gates")
    p_l1.add_argument("--pack", required=True, help="Path to disk pack directory (idle + 8 actions)")
    p_l1.add_argument("--heatmap-dir", default=None, help="Directory to write diff heatmap PNGs on failure")
    p_l1.add_argument("--recording-meta", default=None, help="Optional recording meta.json path for durationSec")
    p_l1.add_argument("--models-dir", default=None, help="Optional ArcFace models dir (det_10g.onnx & w600k_r50.onnx)")
    p_l1.add_argument("--embedder", choices=("auto", "arcface", "hog"), default="auto")
    p_l1.add_argument("--always-heatmap", action="store_true")

    args = ap.parse_args(argv)
    if args.cmd == "evaluate-l1":
        res = evaluate_artifact_l1_gates(
            args.pack,
            heatmap_dir=args.heatmap_dir,
            recording_meta_path=args.recording_meta,
            models_dir=args.models_dir,
            embedder_mode=args.embedder,
            always_heatmap=bool(args.always_heatmap),
        )
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["passed"] else 2
    return 1


if __name__ == "__main__":
    import sys

    sys.exit(_cli_main())
