#!/usr/bin/env python3
"""Unified Stage B/C quality, background-fidelity, and temporal-stability metrics.

Matches the exact formulas of camera/live/eval_quality.py:
  - identity_cos      : ArcFace (w600k_r50) cosine similarity vs target identity
  - faceGradientP95   : 3x3 Sobel 95th percentile on central 40%x60% ROI
  - beta_face256      : Radial 2D FFT power-spectrum log-log slope on native 256x256 face ROI
  - bg_mae            : Mean absolute pixel error on background mask (top 20% U left 15% U right 15%)
  - temporal_sigma    : Standard deviation of adjacent-frame identity cosine & target cosine drift
"""
from __future__ import annotations

import math
import os
from pathlib import Path
from typing import Any, Callable, Optional

try:
    import cv2  # type: ignore
except ImportError:  # pragma: no cover - fallback on minimal CI hosts
    cv2 = None  # type: ignore

import numpy as np

try:
    from scipy import stats as sp_stats
except ImportError:  # pragma: no cover - fallback on minimal CI hosts
    sp_stats = None  # type: ignore

INTERFRAME_BG_MAX_LIMIT = 2.0
INTERFRAME_BG_MEAN_LIMIT = 0.3
SEAM_BAND_MAX_LIMIT = 3.0
IDLE_MIN_ADJ_COS = 0.95
IDLE_MAX_FRAME_DIFF = 1.5
ACTION_MIN_ADJ_COS = 0.97


def compute_face_gradient_p95(bgr: np.ndarray) -> float:
    h, w = bgr.shape[:2]
    x = int(w * 0.30)
    y = int(h * 0.20)
    fw = max(16, int(w * 0.40))
    fh = max(16, int(h * 0.60))
    roi = bgr[y : y + fh, x : x + fw]
    gray = (
        0.114 * roi[:, :, 0].astype(np.float32)
        + 0.587 * roi[:, :, 1].astype(np.float32)
        + 0.299 * roi[:, :, 2].astype(np.float32)
    )
    gx = (
        -gray[:-2, :-2]
        + gray[:-2, 2:]
        - 2.0 * gray[1:-1, :-2]
        + 2.0 * gray[1:-1, 2:]
        - gray[2:, :-2]
        + gray[2:, 2:]
    )
    gy = (
        -gray[:-2, :-2]
        - 2.0 * gray[:-2, 1:-1]
        - gray[:-2, 2:]
        + gray[2:, :-2]
        + 2.0 * gray[2:, 1:-1]
        + gray[2:, 2:]
    )
    mags = np.hypot(gx, gy).ravel()
    if mags.size == 0:
        return float("nan")
    mags.sort()
    idx = min(mags.size - 1, int(0.95 * (mags.size - 1)))
    return float(mags[idx])


def extract_native_face_roi(bgr: np.ndarray, box_xyxy: np.ndarray, roi_size: int = 256) -> np.ndarray:
    h, w = bgr.shape[:2]
    side = min(roi_size, h, w)
    cx = 0.5 * (float(box_xyxy[0]) + float(box_xyxy[2]))
    cy = 0.5 * (float(box_xyxy[1]) + float(box_xyxy[3]))
    x0 = int(round(max(0.0, min(w - side, cx - 0.5 * side))))
    y0 = int(round(max(0.0, min(h - side, cy - 0.5 * side))))
    return bgr[y0 : y0 + side, x0 : x0 + side]


def compute_radial_spectrum_beta(bgr: np.ndarray, r_min: int = 8, r_max: int = 120) -> dict[str, float]:
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float64)
    h, w = gray.shape
    side = min(h, w)
    if h != w:
        y0 = (h - side) // 2
        x0 = (w - side) // 2
        gray = gray[y0 : y0 + side, x0 : x0 + side]

    gray = gray - float(np.mean(gray))
    hann = np.hanning(side)
    f2 = np.fft.fftshift(np.fft.fft2(gray * np.outer(hann, hann)))
    psd = np.abs(f2) ** 2

    cy = side // 2
    cx = side // 2
    yy, xx = np.indices((side, side))
    r_int = np.rint(np.sqrt((xx - cx) ** 2 + (yy - cy) ** 2)).astype(np.int32)

    max_r = min(r_max, side // 2 - 2)
    mask = (r_int >= r_min) & (r_int <= max_r)
    r_bins = r_int[mask]
    p_vals = psd[mask]

    counts = np.bincount(r_bins)
    sums = np.bincount(r_bins, weights=p_vals)
    radii = np.arange(r_min, max_r + 1, dtype=np.float64)
    radial_mean = np.array(
        [
            sums[int(r)] / counts[int(r)]
            if int(r) < len(counts) and counts[int(r)] > 0
            else np.nan
            for r in radii
        ],
        dtype=np.float64,
    )
    ok = np.isfinite(radial_mean) & (radial_mean > 0.0)
    log_r = np.log10(radii[ok])
    log_p = np.log10(radial_mean[ok])
    if log_r.size < 4:
        return {"beta": float("nan"), "r2": float("nan"), "hf_ratio": float("nan")}

    slope, _intercept, r_val, _p_val, _se = sp_stats.linregress(log_r, log_p)
    mid_r = 0.5 * (r_min + max_r)
    total_power = float(np.sum(radial_mean[ok]))
    hf_power = float(np.sum(radial_mean[ok & (radii >= mid_r)]))
    hf_ratio = hf_power / total_power if total_power > 0.0 else float("nan")
    return {"beta": float(slope), "r2": float(r_val * r_val), "hf_ratio": float(hf_ratio)}


def compute_background_mae(gen_bgr: np.ndarray, orig_bgr: np.ndarray) -> float:
    """Mean absolute pixel error on background region: top 20% U left 15% U right 15%."""
    if gen_bgr.shape != orig_bgr.shape:
        gen_bgr = cv2.resize(gen_bgr, (orig_bgr.shape[1], orig_bgr.shape[0]), interpolation=cv2.INTER_AREA)
    h, w = orig_bgr.shape[:2]
    mask = np.zeros((h, w), dtype=bool)
    top_h = int(round(h * 0.20))
    side_w = int(round(w * 0.15))
    mask[:top_h, :] = True
    mask[:, :side_w] = True
    mask[:, w - side_w :] = True
    diff = np.abs(gen_bgr[mask].astype(np.float32) - orig_bgr[mask].astype(np.float32))
    return float(np.mean(diff))


def summarize_temporal_stability(embeddings: list[Optional[np.ndarray]], target_emb: np.ndarray) -> dict[str, Any]:
    valid_embs = [e for e in embeddings if e is not None]
    if len(valid_embs) < 2:
        return {
            "validFrames": len(valid_embs),
            "adjCosMean": None,
            "adjCosStd": None,
            "targetCosMean": None,
            "targetCosStd": None,
            "adjTargetDeltaStd": None,
        }
    adj_cos = [float(np.dot(valid_embs[i], valid_embs[i + 1])) for i in range(len(valid_embs) - 1)]
    tgt_cos = [float(np.dot(e, target_emb)) for e in valid_embs]
    tgt_deltas = [tgt_cos[i + 1] - tgt_cos[i] for i in range(len(tgt_cos) - 1)]
    return {
        "validFrames": len(valid_embs),
        "adjCosValues": [round(x, 5) for x in adj_cos],
        "adjCosMean": round(float(np.mean(adj_cos)), 5),
        "adjCosStd": round(float(np.std(adj_cos)), 5),
        "targetCosValues": [round(x, 5) for x in tgt_cos],
        "targetCosMean": round(float(np.mean(tgt_cos)), 5),
        "targetCosStd": round(float(np.std(tgt_cos)), 5),
        "adjTargetDeltaStd": round(float(np.std(tgt_deltas)), 5),
    }


def safe_mean(vals: list[Optional[float]]) -> Optional[float]:
    clean = [float(v) for v in vals if v is not None and math.isfinite(float(v))]
    return round(float(np.mean(clean)), 4) if clean else None


def build_outer_bg_mask(h: int, w: int) -> np.ndarray:
    """Default outer background mask: top 20% U left 15% U right 15%."""
    mask = np.zeros((h, w), dtype=bool)
    mask[: max(1, int(round(h * 0.20))), :] = True
    mask[:, : max(1, int(round(w * 0.15)))] = True
    mask[:, max(0, w - int(round(w * 0.15))) :] = True
    return mask


def build_face_roi_mask(h: int, w: int) -> np.ndarray:
    """Central face ROI matching compute_face_gradient_p95 (x: 30%..70%, y: 20%..80%)."""
    mask = np.zeros((h, w), dtype=bool)
    y0, y1 = int(h * 0.20), min(h, int(h * 0.80))
    x0, x1 = int(w * 0.30), min(w, int(w * 0.70))
    mask[y0:y1, x0:x1] = True
    return mask


def compute_interframe_metrics(
    frames_bgr: list[np.ndarray],
    *,
    bg_mask: Optional[np.ndarray] = None,
    seam_mask: Optional[np.ndarray] = None,
    bg_max_limit: float = INTERFRAME_BG_MAX_LIMIT,
    bg_mean_limit: float = INTERFRAME_BG_MEAN_LIMIT,
) -> dict[str, Any]:
    """Measure adjacent-frame temporal flicker (background max/mean, face mean/max, full mean/max, seam).

    Unlike orig-vs-generated `bg_mae`, this directly detects frame-to-frame flicker
    (e.g. shimmering flat wall behind head/shoulders or posture jump in idle).
    """
    if len(frames_bgr) < 2:
        return {
            "frames": len(frames_bgr),
            "pairs": 0,
            "interFrameBgMax": 0.0,
            "interFrameBgMean": 0.0,
            "interFrameFaceMean": 0.0,
            "interFrameFaceMax": 0.0,
            "interFrameFullMean": 0.0,
            "interFrameFullMax": 0.0,
            "interFrameSeamMax": 0.0 if seam_mask is not None else None,
            "interFrameSeamMean": 0.0 if seam_mask is not None else None,
            "loopSeamFullMean": 0.0,
            "loopSeamBgMax": 0.0,
            "loopSeamLeqMean": True,
            "worstFullPair": None,
            "worstBgPair": None,
            "passed": True,
            "reasons": [],
            "perPair": [],
        }

    h, w = frames_bgr[0].shape[:2]
    bm = bg_mask.astype(bool) if bg_mask is not None else build_outer_bg_mask(h, w)
    fm = build_face_roi_mask(h, w)
    sm = seam_mask.astype(bool) if seam_mask is not None and np.any(seam_mask) else None

    per_pair: list[dict[str, Any]] = []
    bg_maxes: list[float] = []
    bg_means: list[float] = []
    face_means: list[float] = []
    face_maxes: list[float] = []
    full_means: list[float] = []
    full_maxes: list[float] = []
    seam_maxes: list[float] = []
    seam_means: list[float] = []

    worst_bg_val = -1.0
    worst_bg_pair: list[int] | None = None
    worst_full_val = -1.0
    worst_full_pair: list[int] | None = None

    for i in range(len(frames_bgr) - 1):
        diff = np.abs(frames_bgr[i].astype(np.float32) - frames_bgr[i + 1].astype(np.float32))
        b_slice = diff[bm]
        f_slice = diff[fm]
        b_max = float(b_slice.max()) if b_slice.size else 0.0
        b_mean = float(b_slice.mean()) if b_slice.size else 0.0
        f_mean = float(f_slice.mean()) if f_slice.size else 0.0
        f_max = float(f_slice.max()) if f_slice.size else 0.0
        full_mean = float(diff.mean())
        full_max = float(diff.max())

        bg_maxes.append(b_max)
        bg_means.append(b_mean)
        face_means.append(f_mean)
        face_maxes.append(f_max)
        full_means.append(full_mean)
        full_maxes.append(full_max)

        row: dict[str, Any] = {
            "pair": [i, i + 1],
            "bgMax": round(b_max, 3),
            "bgMean": round(b_mean, 4),
            "faceMean": round(f_mean, 3),
            "faceMax": round(f_max, 3),
            "fullMean": round(full_mean, 4),
        }
        if sm is not None:
            s_slice = diff[sm]
            s_max = float(s_slice.max()) if s_slice.size else 0.0
            s_mean = float(s_slice.mean()) if s_slice.size else 0.0
            seam_maxes.append(s_max)
            seam_means.append(s_mean)
            row["seamMax"] = round(s_max, 3)
            row["seamMean"] = round(s_mean, 4)

        per_pair.append(row)
        if b_max > worst_bg_val:
            worst_bg_val = b_max
            worst_bg_pair = [i, i + 1]
        if full_mean > worst_full_val:
            worst_full_val = full_mean
            worst_full_pair = [i, i + 1]

    # Loop seam diff: last frame -> first frame
    seam_diff = np.abs(frames_bgr[-1].astype(np.float32) - frames_bgr[0].astype(np.float32))
    loop_seam_full_mean = float(seam_diff.mean())
    loop_seam_bg_max = float(seam_diff[bm].max()) if np.any(bm) else 0.0

    inter_bg_max = float(max(bg_maxes))
    inter_bg_mean = float(np.mean(bg_means))
    inter_full_mean = float(np.mean(full_means))
    inter_full_max = float(max(full_means))
    reasons: list[str] = []
    if inter_bg_max > bg_max_limit:
        reasons.append(f"interFrameBgMax={inter_bg_max:.2f} > {bg_max_limit} (pair {worst_bg_pair})")
    if inter_bg_mean > bg_mean_limit:
        reasons.append(f"interFrameBgMean={inter_bg_mean:.4f} > {bg_mean_limit}")

    return {
        "frames": len(frames_bgr),
        "pairs": len(per_pair),
        "interFrameBgMax": round(inter_bg_max, 3),
        "interFrameBgMean": round(inter_bg_mean, 4),
        "interFrameFaceMean": round(float(np.mean(face_means)), 3),
        "interFrameFaceMax": round(float(max(face_maxes)), 3),
        "interFrameFullMean": round(inter_full_mean, 4),
        "interFrameFullMax": round(inter_full_max, 4),
        "interFramePixelMax": round(float(max(full_maxes)), 3),
        "interFrameSeamMax": round(float(max(seam_maxes)), 3) if seam_maxes else None,
        "interFrameSeamMean": round(float(np.mean(seam_means)), 4) if seam_means else None,
        "loopSeamFullMean": round(loop_seam_full_mean, 4),
        "loopSeamBgMax": round(loop_seam_bg_max, 3),
        "loopSeamLeqMean": bool(loop_seam_full_mean <= inter_full_mean + 1e-6),
        "worstFullPair": worst_full_pair,
        "worstBgPair": worst_bg_pair,
        "passed": len(reasons) == 0,
        "reasons": reasons,
        "perPair": per_pair,
    }


def build_local_arcface_embedder(models_dir: Optional[str | Path] = None) -> Callable[[np.ndarray], Optional[np.ndarray]]:
    """Build a local SCRFD (det_10g) + ArcFace (w600k_r50) normalized 512-D embedder."""
    from camera.live.models import ArcFaceEncoder, SCRFDDetector

    mdir = Path(os.path.expanduser(str(models_dir or "~/faceswap/models")))
    det_path = mdir / "det_10g.onnx"
    rec_path = mdir / "w600k_r50.onnx"
    if not det_path.is_file() or not rec_path.is_file():
        raise FileNotFoundError(f"ArcFace models missing under {mdir} (need det_10g.onnx & w600k_r50.onnx)")
    detector = SCRFDDetector(str(det_path), provider="cpu", input_size=(640, 640))
    arcface = ArcFaceEncoder(str(rec_path), provider="cpu")

    def _embed(bgr: np.ndarray) -> Optional[np.ndarray]:
        face = detector.detect_largest(bgr)
        if face is None:
            return None
        emb = arcface.embed(bgr, face.kps)
        if emb is None:
            return None
        vec = np.asarray(emb, dtype=np.float32).ravel()
        norm = float(np.linalg.norm(vec))
        return (vec / norm) if norm > 1e-8 else None

    return _embed


def compute_segment_embedding_continuity(
    frames_bgr: list[np.ndarray],
    *,
    min_adj_cos: float = IDLE_MIN_ADJ_COS,
    embedder: Optional[Callable[[np.ndarray], Optional[np.ndarray]]] = None,
    models_dir: Optional[str | Path] = None,
) -> dict[str, Any]:
    """Compute adjacent-frame face embedding cosine continuity and pinpoint failing frame pairs."""
    if embedder is None:
        embedder = build_local_arcface_embedder(models_dir=models_dir)

    embs: list[Optional[np.ndarray]] = [embedder(f) for f in frames_bgr]
    missing_frames = [i for i, e in enumerate(embs) if e is None]
    adj_cos: list[float] = []
    failing_pairs: list[dict[str, Any]] = []
    worst_cos = 2.0
    worst_pair: list[int] | None = None

    for i in range(len(embs) - 1):
        a, b = embs[i], embs[i + 1]
        if a is None or b is None:
            failing_pairs.append({"pair": [i, i + 1], "cos": None, "reason": "no_face_detected"})
            continue
        c = float(np.dot(a, b))
        adj_cos.append(c)
        if c < worst_cos:
            worst_cos = c
            worst_pair = [i, i + 1]
        if c < min_adj_cos:
            failing_pairs.append({"pair": [i, i + 1], "cos": round(c, 5), "reason": f"cos<{min_adj_cos}"})

    if not adj_cos:
        return {
            "frames": len(frames_bgr),
            "validEmbeddings": len(frames_bgr) - len(missing_frames),
            "missingFrames": missing_frames,
            "minAdjCos": None,
            "p50AdjCos": None,
            "meanAdjCos": None,
            "stdAdjCos": None,
            "worstPair": worst_pair,
            "threshold": min_adj_cos,
            "failingPairs": failing_pairs,
            "passed": False,
        }

    arr = np.asarray(adj_cos, dtype=np.float64)
    min_val = float(arr.min())
    return {
        "frames": len(frames_bgr),
        "validEmbeddings": len(frames_bgr) - len(missing_frames),
        "missingFrames": missing_frames,
        "minAdjCos": round(min_val, 5),
        "p50AdjCos": round(float(np.median(arr)), 5),
        "meanAdjCos": round(float(arr.mean()), 5),
        "stdAdjCos": round(float(arr.std()), 5),
        "worstPair": worst_pair,
        "threshold": min_adj_cos,
        "failingPairs": failing_pairs,
        "passed": len(failing_pairs) == 0 and min_val >= min_adj_cos,
    }
