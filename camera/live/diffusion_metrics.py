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
from typing import Any, Optional

import cv2
import numpy as np
from scipy import stats as sp_stats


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
