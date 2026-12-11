#!/usr/bin/env python3
"""Stage B quality evaluation: ArcFace cosine similarity, faceGradientP95, radial FFT slope beta.

Uses the exact formulas from camera/browser_camera/probe.py (faceGradientP95) and
camera/scripts/measured/detectors/forensic_adapters.py (compute_radial_spectrum_stats).
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import cv2
import numpy as np
from scipy import stats as sp_stats

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from camera.live.blend import blend_swapped_face
from camera.live.models import ArcFaceEncoder, INSwapper, SCRFDDetector, estimate_norm


def compute_face_gradient_p95(bgr: np.ndarray) -> float:
    """Exact replica of computeFaceGradientP95 + faceGradRect in camera/browser_camera/probe.py."""
    h, w = bgr.shape[:2]
    x = int(w * 0.30)
    y = int(h * 0.20)
    fw = max(16, int(w * 0.40))
    fh = max(16, int(h * 0.60))
    roi = bgr[y : y + fh, x : x + fw]
    # RGB luminance matching probe.py: 0.299*R + 0.587*G + 0.114*B
    gray = (
        0.114 * roi[:, :, 0].astype(np.float32)
        + 0.587 * roi[:, :, 1].astype(np.float32)
        + 0.299 * roi[:, :, 2].astype(np.float32)
    )
    # Exact 3x3 Sobel on interior 1..fh-2, 1..fw-2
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
    """Exact replica of extract_native_face_roi in face_preproc.py (zero resampling)."""
    h, w = bgr.shape[:2]
    side = min(roi_size, h, w)
    cx = 0.5 * (float(box_xyxy[0]) + float(box_xyxy[2]))
    cy = 0.5 * (float(box_xyxy[1]) + float(box_xyxy[3]))
    x0 = int(round(max(0.0, min(w - side, cx - 0.5 * side))))
    y0 = int(round(max(0.0, min(h - side, cy - 0.5 * side))))
    return bgr[y0 : y0 + side, x0 : x0 + side]


def compute_radial_spectrum_beta(bgr: np.ndarray, r_min: int = 8, r_max: int = 120) -> dict[str, float]:
    """Exact replica of compute_radial_spectrum_stats in forensic_adapters.py."""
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


def eval_image(
    name: str,
    bgr: np.ndarray,
    detector: SCRFDDetector,
    arcface: ArcFaceEncoder,
    target_emb: np.ndarray,
) -> dict:
    face = detector.detect_largest(bgr)
    grad_p95 = compute_face_gradient_p95(bgr)
    if face is None:
        return {
            "name": name,
            "shape": list(bgr.shape),
            "face_detected": False,
            "identity_cos": None,
            "faceGradientP95": round(grad_p95, 2),
            "beta_face256": None,
            "beta_full": None,
        }
    emb = arcface.embed(bgr, face.kps)
    cos = float(np.dot(emb, target_emb))
    roi256 = extract_native_face_roi(bgr, face.bbox, roi_size=256)
    spec_face = compute_radial_spectrum_beta(roi256, r_min=8, r_max=120)
    spec_full = compute_radial_spectrum_beta(bgr, r_min=12, r_max=340)
    return {
        "name": name,
        "shape": list(bgr.shape),
        "face_detected": True,
        "det_score": round(face.score, 4),
        "identity_cos": round(cos, 4),
        "faceGradientP95": round(grad_p95, 2),
        "beta_face256": round(spec_face["beta"], 4),
        "beta_face256_r2": round(spec_face["r2"], 4),
        "hf_ratio_face256": round(spec_face["hf_ratio"], 6),
        "beta_full": round(spec_full["beta"], 4),
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-face", default="/Users/mima0000/Downloads/face.jpg")
    ap.add_argument("--orig-frame", required=True)
    ap.add_argument("--liveportrait-frame", default=None)
    ap.add_argument("--models-dir", default=os.path.expanduser("~/faceswap/models"))
    ap.add_argument("--out-dir", default="/tmp/faceswap_quality")
    ap.add_argument("--hf-weights", default="0.0,0.35,0.65,0.85,1.0")
    ap.add_argument("--hf-sigma", type=float, default=2.0)
    ap.add_argument("--unsharp", type=float, default=0.35)
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    models_dir = Path(args.models_dir)

    detector = SCRFDDetector(str(models_dir / "det_10g.onnx"), provider="cpu", input_size=(640, 640))
    arcface = ArcFaceEncoder(str(models_dir / "w600k_r50.onnx"), provider="cpu")
    swapper = INSwapper(str(models_dir / "inswapper_128_fp16.onnx"), provider="cpu")

    src_img = cv2.imread(args.source_face)
    src_face = detector.detect_largest(src_img)
    if src_face is None:
        sys.exit(f"No face in source image: {args.source_face}")
    target_emb = arcface.embed(src_img, src_face.kps)
    latent = swapper.prepare_latent(target_emb)

    orig = cv2.imread(args.orig_frame)
    if orig is None:
        sys.exit(f"Cannot read orig frame: {args.orig_frame}")
    orig_face = detector.detect_largest(orig)
    if orig_face is None:
        sys.exit(f"No face in orig frame: {args.orig_frame}")

    M = estimate_norm(orig_face.kps, 128)
    aligned = cv2.warpAffine(orig, M, (128, 128), borderValue=0.0)
    swapped_128 = swapper.swap_aligned(aligned, latent)

    rows = []
    rows.append(eval_image("orig_webcam", orig, detector, arcface, target_emb))
    cv2.imwrite(str(out_dir / "orig_webcam.png"), orig)

    for hw_s in args.hf_weights.split(","):
        hw = float(hw_s.strip())
        blended = blend_swapped_face(
            orig,
            swapped_128,
            M,
            color_match=True,
            hf_weight=hw,
            hf_sigma=args.hf_sigma,
            unsharp_amount=args.unsharp,
            in_place=False,
        )
        tag = f"swap_hf{hw:.2f}_us{args.unsharp:.2f}"
        cv2.imwrite(str(out_dir / f"{tag}.png"), blended)
        rows.append(eval_image(tag, blended, detector, arcface, target_emb))

    if args.liveportrait_frame and os.path.isfile(args.liveportrait_frame):
        lp = cv2.imread(args.liveportrait_frame)
        if lp is not None:
            cv2.imwrite(str(out_dir / "liveportrait_ref.png"), lp)
            rows.append(eval_image("liveportrait_ref", lp, detector, arcface, target_emb))

    print(json.dumps(rows, indent=2, ensure_ascii=False))
    (out_dir / "quality_report.json").write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")


if __name__ == "__main__":
    main()
