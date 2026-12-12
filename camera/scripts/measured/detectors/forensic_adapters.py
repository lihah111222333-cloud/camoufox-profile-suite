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


from .forensic_pure import (  # re-exported for backward compatibility
    compute_blockiness_strength,
    compute_jpeg_grid_strength,
    compute_radial_spectrum_stats,
)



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
