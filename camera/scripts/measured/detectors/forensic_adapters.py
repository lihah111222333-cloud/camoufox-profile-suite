# -*- coding: utf-8 -*-
"""No-reference perceptual quality (BRISQUE) and pure FFT statistical forensic adapters."""
from __future__ import annotations

from typing import Any, Optional

import cv2
import numpy as np
from scipy import stats as sp_stats
import torch

from .base import BaseDetector, DetectorSpec, WeightSpec
from .face_preproc import extract_center_square, extract_native_face_roi, get_face_box
from .registry import register_detector


def compute_radial_spectrum_stats(
    bgr: np.ndarray,
    r_min: int = 8,
    r_max: Optional[int] = None,
) -> dict[str, float]:
    """Compute 2D Hann-windowed azimuthal radial power-spectrum slope beta and high-frequency energy ratio."""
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

    max_r = (side // 2 - 2) if r_max is None else min(r_max, side // 2 - 2)
    mask = (r_int >= r_min) & (r_int <= max_r)
    r_bins = r_int[mask]
    p_vals = psd[mask]

    counts = np.bincount(r_bins)
    sums = np.bincount(r_bins, weights=p_vals)
    radii = np.arange(r_min, max_r + 1, dtype=np.float64)
    radial_mean = np.array(
        [sums[int(r)] / counts[int(r)] if int(r) < len(counts) and counts[int(r)] > 0 else np.nan for r in radii],
        dtype=np.float64,
    )
    ok = np.isfinite(radial_mean) & (radial_mean > 0.0)
    log_r = np.log10(radii[ok])
    log_p = np.log10(radial_mean[ok])
    if log_r.size < 4:
        return {
            "spectral_slope_beta": float("nan"),
            "spectral_slope_r2": float("nan"),
            "high_freq_energy_ratio": float("nan"),
        }

    slope, _intercept, r_val, _p_val, _se = sp_stats.linregress(log_r, log_p)

    # High-frequency energy ratio: sum of radial power in upper half of [r_min, max_r] vs total band
    mid_r = 0.5 * (r_min + max_r)
    total_power = float(np.sum(radial_mean[ok]))
    hf_power = float(np.sum(radial_mean[ok & (radii >= mid_r)]))
    hf_ratio = hf_power / total_power if total_power > 0.0 else float("nan")

    return {
        "spectral_slope_beta": float(slope),
        "spectral_slope_r2": float(r_val * r_val),
        "high_freq_energy_ratio": float(hf_ratio),
    }


def compute_blockiness_strength(bgr: np.ndarray, block: int = 8) -> float:
    """Wang-Bovik 8x8 block boundary gradient jump ratio (>1.0 indicates visible 8x8 block boundaries)."""
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float64)
    h, w = gray.shape
    if h < block * 3 or w < block * 3:
        return float("nan")

    # Horizontal pixel differences: diff[:, x] = |I[:, x+1] - I[:, x]|
    dh = np.abs(np.diff(gray, axis=1))
    cols = np.arange(dh.shape[1])
    h_boundary = (cols % block) == (block - 1)
    h_inner = ~h_boundary
    bh = float(np.mean(dh[:, h_boundary]))
    ih = float(np.mean(dh[:, h_inner]))

    dv = np.abs(np.diff(gray, axis=0))
    rows = np.arange(dv.shape[0])
    v_boundary = (rows % block) == (block - 1)
    v_inner = ~v_boundary
    bv = float(np.mean(dv[v_boundary, :]))
    iv = float(np.mean(dv[v_inner, :]))

    eps = 1e-8
    return float(0.5 * (bh / (ih + eps) + bv / (iv + eps)))


def compute_jpeg_grid_strength(bgr: np.ndarray, block: int = 8) -> float:
    """Periodic 8x8 JPEG DCT grid peak strength via 1D FFT of mean absolute second differences.

    Returns the mean peak-to-background ratio at spatial period = 8 px across horizontal
    and vertical axes (values near 1.0 = no periodic grid; higher = stronger 8x8 JPEG grid).
    """
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float64)
    h, w = gray.shape
    # Truncate to multiples of 8 so harmonic k = N/8 lands on an exact FFT bin
    h8 = (h // block) * block
    w8 = (w // block) * block
    if h8 < 32 or w8 < 32:
        return float("nan")
    g = gray[:h8, :w8]

    def axis_grid_peak(sig: np.ndarray) -> float:
        n = sig.size
        s = sig - float(np.mean(sig))
        mag = np.abs(np.fft.rfft(s))
        k_grid = n // block
        if k_grid < 3 or k_grid >= mag.size - 2:
            return float("nan")
        # Compare harmonic peak at k_grid against local background excluding harmonic bins
        lo = max(2, k_grid - 8)
        hi = min(mag.size, k_grid + 9)
        neighbors = [mag[i] for i in range(lo, hi) if abs(i - k_grid) > 1]
        bg = float(np.median(neighbors)) if neighbors else float(np.median(mag[2:]))
        return float(mag[k_grid] / (bg + 1e-8))

    # Second differences emphasize 8x8 block discontinuities
    d2_x = np.mean(np.abs(np.diff(g, n=2, axis=1)), axis=0)
    d2_y = np.mean(np.abs(np.diff(g, n=2, axis=0)), axis=1)
    # Pad back to multiple of 8 for exact bin alignment
    p_x = axis_grid_peak(d2_x[: ((d2_x.size // block) * block)])
    p_y = axis_grid_peak(d2_y[: ((d2_y.size // block) * block)])
    return float(0.5 * (p_x + p_y))


@register_detector
class BRISQUEAdapter(BaseDetector):
    spec = DetectorSpec(
        name="brisque",
        category="quality",
        description="No-reference perceptual image quality BRISQUE (pyiqa, lower is more natural)",
        score_name="brisque",
        higher_is_real=False,
        weights=(
            WeightSpec(
                key="brisque_svm_weights",
                rel_path="brisque/brisque_svm_weights.pth",
                source_url="https://hf-mirror.com/chaofengc/IQA-PyTorch-Weights/resolve/main/brisque_svm_weights.pth",
            ),
        ),
    )

    def load(self) -> None:
        import pyiqa

        w_path = self.weights_root / self.spec.weights[0].rel_path
        if not w_path.is_file():
            raise FileNotFoundError(f"BRISQUE SVM weights missing: {w_path}")
        self._metric = pyiqa.create_metric("brisque", device=torch.device("cpu"))

    @torch.no_grad()
    def _score_bgr(self, bgr: np.ndarray) -> float:
        rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
        t = torch.from_numpy(rgb.transpose(2, 0, 1)).float().div(255.0).unsqueeze(0)
        return float(self._metric(t).item())

    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        face_roi = extract_native_face_roi(img, box, roi_size=256)
        b_face = self._score_bgr(face_roi)
        b_full = self._score_bgr(img)
        return {
            "score": b_face,
            "label": "quality_metric",
            "meta": {"brisque_face": b_face, "brisque_full": b_full},
        }


@register_detector
class FFTForensicBaselineAdapter(BaseDetector):
    spec = DetectorSpec(
        name="fft_forensic",
        category="forensic",
        description="Pure FFT statistical forensic baseline (radial slope beta, HF energy ratio, blockiness, JPEG grid)",
        score_name="spectral_slope_beta",
        higher_is_real=None,
        weights=(),
    )

    def load(self) -> None:
        # Pure mathematical baseline; no external weights required
        return None

    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        box = get_face_box(img, context, self.shared)
        face_roi = extract_native_face_roi(img, box, roi_size=256)
        spec_face = compute_radial_spectrum_stats(face_roi, r_min=8, r_max=120)
        spec_full = compute_radial_spectrum_stats(extract_center_square(img), r_min=12, r_max=340)
        blockiness = compute_blockiness_strength(face_roi, block=8)
        jpeg_grid = compute_jpeg_grid_strength(face_roi, block=8)
        beta = spec_face["spectral_slope_beta"]
        return {
            "score": beta,
            "label": "forensic_metric",
            "meta": {
                "spectral_slope_beta": beta,
                "spectral_slope_r2": spec_face["spectral_slope_r2"],
                "high_freq_energy_ratio": spec_face["high_freq_energy_ratio"],
                "blockiness_strength": blockiness,
                "jpeg_grid_strength": jpeg_grid,
                "spectral_slope_beta_full": spec_full["spectral_slope_beta"],
                "high_freq_energy_ratio_full": spec_full["high_freq_energy_ratio"],
            },
        }
