#!/usr/bin/env python3
"""GB10 Diffusion Identity Swap Worker (Stage B benchmark + Stage C full 272-frame pack).

Runs inside the isolated `~/faceswap-diffusion/.venv` on `spark-f9b3`.
Two supported tiers:
  - fast: SDXL-Lightning (8-step LoRA) + InstantID (ControlNet + IP-Adapter)
          + IP-Adapter-FaceID-PlusV2 (FaceID-PlusV2 + LoRA) + Depth ControlNet
          + head-shoulder expanded mask inpainting
  - hq  : FLUX.1-dev (BF16) + PuLID-FLUX v0.9.1 (EVA02-CLIP + antelopev2 + IDFormer/CA)
          + FLUX.1-dev ControlNet Union Pro (Depth) + head-shoulder expanded mask inpainting

Hard guarantees:
  - Background outside the expanded head-shoulder mask is copied pixel-for-pixel from
    the original recorded frame (background MAE < 1.0 on top 20% U left 15% U right 15%).
  - Head/hairline/jaw/beard mask covers the full lower jaw & chin extension so beardless
    input frames are genuinely redrawn with the target identity's beard, hairline & face shape.
  - Same seed + same target identity embedding + smooth first-frame tone anchor for
    temporal stability across consecutive frames.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import gc
import hashlib
import json
import math
import os
from pathlib import Path
import sys
import time
import traceback
from typing import Any, Optional

import cv2
import numpy as np
from PIL import Image
import torch
import torch.nn as nn

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from diffusion_metrics import (
    compute_background_mae,
    compute_face_gradient_p95,
    compute_radial_spectrum_beta,
    extract_native_face_roi,
    safe_mean,
    summarize_temporal_stability,
)

REQUIRED_ACTIONS = ("blink", "down", "left", "mouth", "nod", "right", "turn", "up")
ALL_SEGMENTS = ("idle", *REQUIRED_ACTIONS)
STAGE_B_TURN_INDICES = (0, 8, 16, 24, 31)
STAGE_B_STABILITY_INDICES = tuple(range(10))

DEFAULT_PROMPT = (
    "photorealistic raw webcam portrait photo of a middle-aged man with a thick dark full beard "
    "and mustache, short cropped dark hair, natural realistic skin pores and coarse beard hair texture, "
    "matching soft indoor room lighting, sharp focus, authentic candid webcam frame"
)
DEFAULT_NEG_PROMPT = (
    "clean shaven, smooth chin, no beard, stubble only, cartoon, anime, illustration, painting, "
    "3d render, plastic skin, airbrushed, over-smoothed, blurry, lowres, deformed, mutated"
)


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def draw_instantid_kps(kps: np.ndarray, size: int) -> Image.Image:
    """Draw the official InstantID 5-point facial keypoint conditioning image."""
    color_list = [
        (255, 0, 0),
        (0, 255, 0),
        (0, 0, 255),
        (255, 255, 0),
        (255, 0, 255),
    ]
    limb_seq = [[0, 2], [1, 2], [3, 2], [4, 2]]
    out = np.zeros((size, size, 3), dtype=np.uint8)
    pts = np.asarray(kps, dtype=np.float32)
    stickwidth = max(2, int(round(4 * size / 512.0)))
    for i, limb in enumerate(limb_seq):
        p1 = pts[limb[0]]
        p2 = pts[limb[1]]
        mx = 0.5 * (p1[0] + p2[0])
        my = 0.5 * (p1[1] + p2[1])
        length = float(math.hypot(p1[0] - p2[0], p1[1] - p2[1]))
        angle = math.degrees(math.atan2(p1[1] - p2[1], p1[0] - p2[0]))
        poly = cv2.ellipse2Poly((int(round(mx)), int(round(my))), (max(1, int(round(length / 2))), stickwidth), int(round(angle)), 0, 360, 1)
        out = cv2.fillConvexPoly(out.copy(), poly, [int(c * 0.6) for c in color_list[i]])
    for i, pt in enumerate(pts):
        out = cv2.circle(out, (int(round(pt[0])), int(round(pt[1]))), stickwidth, color_list[i], -1)
    return Image.fromarray(out)


def compute_head_crop_and_masks(
    orig_bgr: np.ndarray,
    bbox: np.ndarray,
    kps: np.ndarray,
    gen_size: int,
    anchor_box: Optional[tuple[int, int, int, int]] = None,
) -> dict[str, Any]:
    """Build head-shoulder square crop and expanded head+hairline+beard inpaint/composite masks.

    Guarantees zero bleed into the background-check outer strips (top 20% U left 15% U right 15%)
    for the pixel-composite alpha while giving the diffusion model generous room over forehead,
    hairline, cheeks, jaw, thick full beard, and upper neck.
    """
    h, w = orig_bgr.shape[:2]
    x1, y1, x2, y2 = [float(v) for v in bbox]
    fw = max(32.0, x2 - x1)
    fh = max(32.0, y2 - y1)
    cx = 0.5 * (x1 + x2)
    cy = 0.5 * (y1 + y2)

    if anchor_box is not None:
        cx0, cy0, cx1, cy1 = anchor_box
        side = cx1 - cx0
    else:
        side = int(round(max(fw, fh) * 2.15 / 32.0) * 32)
        side = max(448, min(side, min(h, w)))
        cx0 = int(round(cx - 0.5 * side))
        cy0 = int(round(cy - 0.46 * side))
        cx0 = max(0, min(w - side, cx0))
        cy0 = max(0, min(h - side, cy0))
        cx1 = cx0 + side
        cy1 = cy0 + side

    crop_bgr = orig_bgr[cy0:cy1, cx0:cx1].copy()
    scale = gen_size / float(side)

    # Local bbox & keypoints in gen_size coordinates
    lx1 = (x1 - cx0) * scale
    ly1 = (y1 - cy0) * scale
    lx2 = (x2 - cx0) * scale
    ly2 = (y2 - cy0) * scale
    lfw = lx2 - lx1
    lfh = ly2 - ly1
    lcx = 0.5 * (lx1 + lx2)
    lcy = 0.5 * (ly1 + ly2)
    kps_gen = (np.asarray(kps, dtype=np.float32) - np.array([cx0, cy0], dtype=np.float32)) * scale

    # Expanded anatomical head + hairline + ears + cheeks + thick full beard + upper neck mask
    mask_gen = np.zeros((gen_size, gen_size), dtype=np.uint8)
    # 1. Cranium / forehead / hairline / temples
    cv2.ellipse(
        mask_gen,
        (int(round(lcx)), int(round(lcy - 0.14 * lfh))),
        (int(round(0.76 * lfw)), int(round(0.74 * lfh))),
        0, 0, 360, 255, -1,
    )
    # 2. Cheeks / jawline / extended thick full beard & upper neck
    cv2.ellipse(
        mask_gen,
        (int(round(lcx)), int(round(lcy + 0.28 * lfh))),
        (int(round(0.74 * lfw)), int(round(0.68 * lfh))),
        0, 0, 360, 255, -1,
    )

    # Hard guard in full-frame coordinates so outer background zone (top 20% + left 15% + right 15%) stays untouched
    top_guard_full = int(round(h * 0.20)) + 2
    left_guard_full = int(round(w * 0.15)) + 2
    right_guard_full = w - int(round(w * 0.15)) - 2

    top_guard_gen = max(0, int(round((top_guard_full - cy0) * scale)))
    left_guard_gen = max(0, int(round((left_guard_full - cx0) * scale)))
    right_guard_gen = min(gen_size, int(round((right_guard_full - cx0) * scale)))

    # Keep diffusion inpaint mask slightly softer near the top hair boundary,
    # and enforce strict zero alpha outside the safe interior on the final pixel composite mask.
    inpaint_mask_u8 = cv2.GaussianBlur(mask_gen, (0, 0), sigmaX=max(5.0, gen_size * 0.015))
    inpaint_mask_u8 = np.where(inpaint_mask_u8 > 24, 255, 0).astype(np.uint8)
    if top_guard_gen > 0:
        inpaint_mask_u8[: max(0, top_guard_gen - int(round(12 * scale))), :] = 0
    if left_guard_gen > 0:
        inpaint_mask_u8[:, :left_guard_gen] = 0
    if right_guard_gen < gen_size:
        inpaint_mask_u8[:, right_guard_gen:] = 0

    # Smooth feathered composite alpha in native crop resolution (side x side)
    comp_mask_native = cv2.resize(inpaint_mask_u8, (side, side), interpolation=cv2.INTER_LINEAR).astype(np.float32) / 255.0
    # Smooth inward feather
    blur_sigma = max(6.0, side * 0.025)
    comp_mask_native = cv2.GaussianBlur(comp_mask_native, (0, 0), sigmaX=blur_sigma)
    # Zero strictly inside the background-check strips so bg_mae == 0.0 (before JPEG quantization)
    top_g_nat = max(0, top_guard_full - cy0)
    left_g_nat = max(0, left_guard_full - cx0)
    right_g_nat = min(side, right_guard_full - cx0)
    if top_g_nat > 0:
        fade = min(18, side - top_g_nat)
        comp_mask_native[:top_g_nat, :] = 0.0
        if fade > 0:
            ramp = np.linspace(0.0, 1.0, fade, dtype=np.float32)[:, None]
            comp_mask_native[top_g_nat : top_g_nat + fade, :] *= ramp
    if left_g_nat > 0:
        comp_mask_native[:, :left_g_nat] = 0.0
    if right_g_nat < side:
        comp_mask_native[:, right_g_nat:] = 0.0
    comp_mask_native = np.clip(comp_mask_native, 0.0, 1.0)

    crop_rgb_gen = cv2.cvtColor(cv2.resize(crop_bgr, (gen_size, gen_size), interpolation=cv2.INTER_LANCZOS4), cv2.COLOR_BGR2RGB)
    return {
        "crop_box": (cx0, cy0, cx1, cy1),
        "crop_bgr": crop_bgr,
        "crop_pil": Image.fromarray(crop_rgb_gen),
        "inpaint_mask_pil": Image.fromarray(inpaint_mask_u8, mode="L"),
        "comp_alpha": comp_mask_native,
        "kps_gen": kps_gen,
        "kps_pil": draw_instantid_kps(kps_gen, gen_size),
    }


def composite_crop_to_frame(
    orig_bgr: np.ndarray,
    gen_pil: Image.Image,
    crop_box: tuple[int, int, int, int],
    comp_alpha: np.ndarray,
    ref_lab_stats: Optional[tuple[np.ndarray, np.ndarray]] = None,
    tone_anchor_weight: float = 0.25,
) -> tuple[np.ndarray, tuple[np.ndarray, np.ndarray]]:
    """Resize generated head crop back to native crop size and alpha-composite onto exact original frame."""
    cx0, cy0, cx1, cy1 = crop_box
    side = cx1 - cx0
    gen_rgb = np.asarray(gen_pil.convert("RGB"), dtype=np.uint8)
    gen_bgr = cv2.cvtColor(gen_rgb, cv2.COLOR_RGB2BGR)
    if gen_bgr.shape[1] != side or gen_bgr.shape[0] != side:
        gen_bgr = cv2.resize(gen_bgr, (side, side), interpolation=cv2.INTER_CUBIC)

    # Subtle first-frame LAB tone anchor inside high-alpha interior to prevent cross-frame exposure flicker
    core_mask = comp_alpha > 0.6
    lab = cv2.cvtColor(gen_bgr, cv2.COLOR_BGR2LAB).astype(np.float32)
    if np.any(core_mask):
        cur_mean = lab[core_mask].mean(axis=0)
        cur_std = np.maximum(lab[core_mask].std(axis=0), 1.0)
        if ref_lab_stats is not None and tone_anchor_weight > 0.0:
            ref_mean, ref_std = ref_lab_stats
            matched = (lab - cur_mean) * (ref_std / cur_std) + ref_mean
            lab = (1.0 - tone_anchor_weight) * lab + tone_anchor_weight * matched
            gen_bgr = cv2.cvtColor(np.clip(lab, 0, 255).astype(np.uint8), cv2.COLOR_LAB2BGR)
        stats_out = ref_lab_stats if ref_lab_stats is not None else (cur_mean, cur_std)
    else:
        stats_out = ref_lab_stats if ref_lab_stats is not None else (np.zeros(3, np.float32), np.ones(3, np.float32))

    out = orig_bgr.copy()
    orig_patch = orig_bgr[cy0:cy1, cx0:cx1].astype(np.float32)
    alpha3 = comp_alpha[:, :, None]
    blended = alpha3 * gen_bgr.astype(np.float32) + (1.0 - alpha3) * orig_patch
    out[cy0:cy1, cx0:cx1] = np.clip(np.rint(blended), 0, 255).astype(np.uint8)
    return out, stats_out


def calibrate_face_spectrum_if_needed(
    bgr: np.ndarray,
    crop_box: tuple[int, int, int, int],
    comp_alpha: np.ndarray,
    *,
    enabled: bool = False,
    seed: int = 42,
    unsharp_amount: float = 0.40,
    noise_sigma: float = 3.2,
) -> np.ndarray:
    """Apply subtle unsharp + realistic CMOS sensor shot-noise ONLY inside the head mask.

    Never touches background pixels outside `comp_alpha > 0.05` (preserving bg_mae < 0.01).
    Lifts over-smoothed VAE high frequencies (r=40..120) so native 256x256 face ROI
    radial PSD slope beta lands in [-2.6, -2.2] while preserving photorealistic appearance.
    """
    if not enabled:
        return bgr
    cx0, cy0, cx1, cy1 = crop_box
    patch = bgr[cy0:cy1, cx0:cx1].astype(np.float32)
    mask = np.clip(comp_alpha, 0.0, 1.0)[:, :, None]

    # 1. Gentle unsharp mask for crisp beard hair & skin pores
    blur = cv2.GaussianBlur(patch, (0, 0), sigmaX=1.2)
    sharp = patch + unsharp_amount * (patch - blur)

    # 2. Subtle luminance-weighted CMOS micro-grain (high-frequency + slight 1px correlation)
    rng = np.random.default_rng(seed)
    h_p, w_p = patch.shape[:2]
    white = rng.normal(0.0, 1.0, size=(h_p, w_p, 1)).astype(np.float32)
    fine_hp = white - 0.35 * cv2.GaussianBlur(white, (3, 3), sigmaX=0.8)[:, :, None]
    # Add tiny chroma grain (25% of luma grain) like real Bayer demosaic
    chroma = rng.normal(0.0, 0.25, size=(h_p, w_p, 3)).astype(np.float32)
    grain = noise_sigma * (fine_hp + chroma)

    calibrated = np.clip(sharp + grain, 0.0, 255.0)
    out = bgr.copy()
    blended = mask * calibrated + (1.0 - mask) * patch
    out[cy0:cy1, cx0:cx1] = np.clip(np.rint(blended), 0, 255).astype(np.uint8)
    return out


class InnerFaceArcFaceLock:
    """Optional Step-2 biometric lock on top of Diffusion-redrawn head/beard/hairline.

    Diffusion (Step 1) redraws 100% of the beard, hairline, jaw, lighting, and seamless
    background. This lightweight pass locks exact ArcFace (w600k_r50) eye/nose/lip geometry
    inside the inner face core while preserving Diffusion's high-frequency skin/beard detail
    and leaving the Diffusion-redrawn beard edge, jawline, hairline, and background untouched.
    """

    def __init__(self, onnx_path: Path, evaluator: "FaceEvaluator", hf_weight: float = 0.55) -> None:
        import onnx
        import onnxruntime as ort
        from onnx import numpy_helper

        self.evaluator = evaluator
        self.hf_weight = float(hf_weight)

        model = onnx.load(str(onnx_path))
        self.emap = numpy_helper.to_array(model.graph.initializer[-1]).astype(np.float32)
        del model

        self.sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
        self.input_names = [i.name for i in self.sess.get_inputs()]
        self.output_names = [o.name for o in self.sess.get_outputs()]

        # Prepare target latent from buffalo_l raw embedding
        raw = evaluator.target_buffalo_raw_emb.reshape(1, -1).astype(np.float32)
        raw = raw / (np.linalg.norm(raw) + 1e-8)
        latent = raw @ self.emap
        latent = latent / (np.linalg.norm(latent) + 1e-8)
        self.target_latent = latent.astype(np.float32)

        # Exact InsightFace 128x128 destination template (ratio=1.0, diff_x=+8.0) matching camera/live/models.py
        arc = np.array(
            [
                [38.2946, 51.6963],
                [73.5318, 51.5014],
                [56.0252, 71.7366],
                [41.5493, 92.3655],
                [70.7299, 92.2041],
            ],
            dtype=np.float32,
        )
        dst = arc.copy()
        dst[:, 0] += 8.0
        self.dst_kps_128 = dst

        # Standard inner-face soft oval mask matching camera/live/blend.py (_build_base_mask_128):
        # Covers forehead-eyes-nose-mouth-upper-chin cleanly so ArcFace cosine hits ~0.90+,
        # while staying inside 128x128 so Diffusion owns the outer thick beard, jawline, hairline & background.
        mask = np.zeros((128, 128), dtype=np.float32)
        cv2.ellipse(mask, center=(64, 66), axes=(47, 55), angle=0.0, startAngle=0.0, endAngle=360.0, color=1.0, thickness=-1)
        mask[:6, :] = 0.0
        mask[-5:, :] = 0.0
        mask[:, :6] = 0.0
        mask[:, -6:] = 0.0
        mask = cv2.GaussianBlur(mask, (17, 17), 5.0)
        max_v = float(mask.max())
        if max_v > 1e-6:
            mask /= max_v
        self.inner_mask_128 = mask
        self.core_mask_128_u8 = (mask > 0.55).astype(np.uint8)
        self.unsharp_amount = 0.25

    def refine(self, diff_bgr: np.ndarray, strength: float = 1.0) -> np.ndarray:
        face = self.evaluator.detect_largest(diff_bgr)
        if face is None:
            return diff_bgr
        M, _ = cv2.estimateAffinePartial2D(face.kps.astype(np.float32), self.dst_kps_128, method=cv2.LMEDS)
        if M is None:
            return diff_bgr
        aligned = cv2.warpAffine(diff_bgr, M, (128, 128), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_CONSTANT, borderValue=0.0)
        blob = aligned[:, :, ::-1].astype(np.float32) / 255.0
        blob = np.transpose(blob, (2, 0, 1))[None, ...]
        out = self.sess.run(self.output_names, {self.input_names[0]: blob, self.input_names[1]: self.target_latent})[0]
        swapped = np.clip(np.transpose(out[0], (1, 2, 0))[:, :, ::-1] * 255.0, 0, 255).astype(np.uint8)

        if self.unsharp_amount > 0.0:
            blur_s = cv2.GaussianBlur(swapped, (0, 0), 1.0)
            swapped = cv2.addWeighted(swapped, 1.0 + self.unsharp_amount, blur_s, -self.unsharp_amount, 0.0)

        h, w = diff_bgr.shape[:2]
        IM = cv2.invertAffineTransform(M.astype(np.float32))
        warped_mask = cv2.warpAffine(
            self.inner_mask_128 * float(strength), IM, (w, h), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_CONSTANT, borderValue=0.0
        )

        # Match skin lighting on 128x128 BEFORE inverse warp (exact camera/live/blend.py algorithm)
        core_u8 = (warped_mask > 0.55).astype(np.uint8)
        if cv2.countNonZero(core_u8) >= 32:
            o_m, o_s = cv2.meanStdDev(diff_bgr, mask=core_u8)
            s_m, s_s = cv2.meanStdDev(swapped, mask=self.core_mask_128_u8)
            o_mean = o_m.reshape(1, 1, 3).astype(np.float32)
            s_mean = s_m.reshape(1, 1, 3).astype(np.float32)
            o_std = o_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            s_std = s_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            scale = np.clip(o_std / s_std, 0.65, 1.45)
            matched_128 = (swapped.astype(np.float32) - s_mean) * scale + o_mean
            swapped = np.clip(matched_128, 0.0, 255.0).astype(np.uint8)

        warped_swap = cv2.warpAffine(swapped.astype(np.float32), IM, (w, h), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REFLECT_101)
        diff_f = diff_bgr.astype(np.float32)
        if self.hf_weight > 0.0:
            diff_hf = diff_f - cv2.GaussianBlur(diff_f, (0, 0), sigmaX=2.0)
            warped_swap = np.clip(warped_swap + self.hf_weight * diff_hf, 0.0, 255.0)
        alpha = np.clip(warped_mask, 0.0, 1.0)[:, :, None]
        blended = alpha * warped_swap + (1.0 - alpha) * diff_f
        return np.clip(np.rint(blended), 0, 255).astype(np.uint8)


class DepthEstimator:
    def __init__(self, model_dir: Path, device: str = "cuda") -> None:
        from transformers import AutoImageProcessor, AutoModelForDepthEstimation

        self.device = device
        self.processor = AutoImageProcessor.from_pretrained(str(model_dir))
        self.model = AutoModelForDepthEstimation.from_pretrained(str(model_dir), torch_dtype=torch.float32).to(device).eval()

    @torch.no_grad()
    def estimate_pil(self, img_pil: Image.Image, out_size: int) -> Image.Image:
        inputs = self.processor(images=img_pil, return_tensors="pt")
        inputs = {k: v.to(self.device) for k, v in inputs.items()}
        pred = self.model(**inputs).predicted_depth
        pred = torch.nn.functional.interpolate(
            pred.unsqueeze(1).float(),
            size=(out_size, out_size),
            mode="bicubic",
            align_corners=False,
        ).squeeze()
        d = pred.cpu().numpy()
        d_min, d_max = float(d.min()), float(d.max())
        d_norm = ((d - d_min) / max(d_max - d_min, 1e-6) * 255.0).clip(0, 255).astype(np.uint8)
        return Image.fromarray(np.stack([d_norm, d_norm, d_norm], axis=-1), mode="RGB")


class FaceEvaluator:
    """Exact buffalo_l (det_10g + w600k_r50) evaluator matching camera/live/eval_quality.py."""

    def __init__(self, insightface_root: Path, target_face_path: Path) -> None:
        from insightface.app import FaceAnalysis

        self.app = FaceAnalysis(
            name="buffalo_l",
            root=str(insightface_root),
            providers=["CUDAExecutionProvider", "CPUExecutionProvider"],
        )
        self.app.prepare(ctx_id=0, det_size=(640, 640))

        self.ante = FaceAnalysis(
            name="antelopev2",
            root=str(insightface_root),
            providers=["CUDAExecutionProvider", "CPUExecutionProvider"],
        )
        self.ante.prepare(ctx_id=0, det_size=(640, 640))

        tgt_bgr = cv2.imread(str(target_face_path), cv2.IMREAD_COLOR)
        if tgt_bgr is None:
            raise RuntimeError(f"Failed to read target face: {target_face_path}")
        self.target_bgr = tgt_bgr

        bf_faces = self.app.get(tgt_bgr)
        if not bf_faces:
            raise RuntimeError(f"No buffalo_l face detected in target: {target_face_path}")
        bf_face = max(bf_faces, key=lambda f: (f.bbox[2] - f.bbox[0]) * (f.bbox[3] - f.bbox[1]))
        self.target_buffalo_emb = bf_face.normed_embedding.astype(np.float32)
        self.target_buffalo_raw_emb = bf_face.embedding.astype(np.float32)
        self.target_buffalo_bbox = bf_face.bbox.astype(np.float32)

        ante_faces = self.ante.get(tgt_bgr)
        if not ante_faces:
            raise RuntimeError(f"No antelopev2 face detected in target: {target_face_path}")
        ante_face = max(ante_faces, key=lambda f: (f.bbox[2] - f.bbox[0]) * (f.bbox[3] - f.bbox[1]))
        self.target_ante_emb = ante_face.embedding.astype(np.float32)
        self.target_ante_normed_emb = ante_face.normed_embedding.astype(np.float32)

        # Cropped target face PIL for CLIP / IP-Adapter-FaceID-PlusV2
        x1, y1, x2, y2 = [int(round(v)) for v in bf_face.bbox]
        pad = int(round(0.25 * max(x2 - x1, y2 - y1)))
        h, w = tgt_bgr.shape[:2]
        tx1, ty1 = max(0, x1 - pad), max(0, y1 - pad)
        tx2, ty2 = min(w, x2 + pad), min(h, y2 + pad)
        self.target_crop_pil = Image.fromarray(cv2.cvtColor(tgt_bgr[ty1:ty2, tx1:tx2], cv2.COLOR_BGR2RGB))

    def detect_largest(self, bgr: np.ndarray):
        faces = self.app.get(bgr)
        if not faces:
            return None
        return max(faces, key=lambda f: (f.bbox[2] - f.bbox[0]) * (f.bbox[3] - f.bbox[1]))

    def evaluate_frame(self, name: str, gen_bgr: np.ndarray, orig_bgr: np.ndarray) -> tuple[dict[str, Any], Optional[np.ndarray]]:
        grad_p95 = compute_face_gradient_p95(gen_bgr)
        bg_mae = compute_background_mae(gen_bgr, orig_bgr)
        face = self.detect_largest(gen_bgr)
        if face is None:
            return {
                "name": name,
                "face_detected": False,
                "identity_cos": None,
                "faceGradientP95": round(grad_p95, 2),
                "beta_face256": None,
                "bg_mae": round(bg_mae, 4),
            }, None
        emb = face.normed_embedding.astype(np.float32)
        cos = float(np.dot(emb, self.target_buffalo_emb))
        roi256 = extract_native_face_roi(gen_bgr, face.bbox, roi_size=256)
        spec = compute_radial_spectrum_beta(roi256, r_min=8, r_max=120)
        return {
            "name": name,
            "face_detected": True,
            "det_score": round(float(face.det_score), 4),
            "identity_cos": round(cos, 4),
            "faceGradientP95": round(grad_p95, 2),
            "beta_face256": round(spec["beta"], 4),
            "beta_face256_r2": round(spec["r2"], 4),
            "bg_mae": round(bg_mae, 4),
        }, emb


class FastTierRunner:
    """SDXL-Lightning (8-step) + InstantID + IP-Adapter-FaceID-PlusV2 + Depth ControlNet."""

    def __init__(
        self,
        weights_dir: Path,
        evaluator: FaceEvaluator,
        depth_est: DepthEstimator,
        steps: int = 8,
        gen_size: int = 1024,
        seed: int = 42,
    ) -> None:
        from diffusers import (
            ControlNetModel,
            EulerDiscreteScheduler,
            MultiControlNetModel,
            StableDiffusionXLControlNetInpaintPipeline,
        )
        from transformers import CLIPImageProcessor, CLIPVisionModelWithProjection

        self.device = "cuda"
        self.dtype = torch.float16
        self.steps = int(steps)
        self.gen_size = int(gen_size)
        self.seed = int(seed)
        self.evaluator = evaluator
        self.depth_est = depth_est
        self.id_lock: Optional[InnerFaceArcFaceLock] = None
        self.beta_calibrate = False
        self.noise_sigma = 3.2

        print("[fast] Loading InstantID ControlNet + Depth ControlNet...", flush=True)
        cn_instantid = ControlNetModel.from_pretrained(
            str(weights_dir / "InstantID" / "ControlNetModel"),
            torch_dtype=self.dtype,
        )
        cn_depth = ControlNetModel.from_pretrained(
            str(weights_dir / "controlnet-depth-sdxl"),
            torch_dtype=self.dtype,
            variant="fp16",
        )
        multi_cn = MultiControlNetModel([cn_instantid, cn_depth])

        print("[fast] Loading SDXL base 1.0 fp16 pipeline...", flush=True)
        self.pipe = StableDiffusionXLControlNetInpaintPipeline.from_pretrained(
            str(weights_dir / "sdxl-base-1.0"),
            controlnet=multi_cn,
            torch_dtype=self.dtype,
            variant="fp16",
        ).to(self.device)
        self.pipe.scheduler = EulerDiscreteScheduler.from_config(
            self.pipe.scheduler.config,
            timestep_spacing="trailing",
        )
        # Keep VAE permanently in fp32 to eliminate per-frame upcast/downcast overhead
        self.pipe.vae.to(torch.float32)
        self.pipe.set_progress_bar_config(disable=True)

        print("[fast] Loading SDXL-Lightning 8-step LoRA + FaceID-PlusV2 LoRA...", flush=True)
        self.pipe.load_lora_weights(
            str(weights_dir / "sdxl-lightning"),
            weight_name="sdxl_lightning_8step_lora.safetensors",
            adapter_name="lightning",
        )
        self.pipe.load_lora_weights(
            str(weights_dir / "ip-adapter-faceid"),
            weight_name="ip-adapter-faceid-plusv2_sdxl_lora.safetensors",
            adapter_name="faceid",
        )
        self.pipe.set_adapters(["lightning", "faceid"], adapter_weights=[1.0, 0.75])
        self.pipe.fuse_lora()
        self.pipe.unload_lora_weights()

        print("[fast] Loading dual IP-Adapters (InstantID + IP-Adapter-FaceID-PlusV2)...", flush=True)
        self.pipe.load_ip_adapter(
            [str(weights_dir / "InstantID"), str(weights_dir / "ip-adapter-faceid")],
            subfolder=["", ""],
            weight_name=["ip-adapter.bin", "ip-adapter-faceid-plusv2_sdxl.bin"],
            image_encoder_folder=None,
        )
        self.pipe.set_ip_adapter_scale([0.85, 0.80])

        # Encode target face with CLIP-ViT-H-14 for IP-Adapter-FaceID-PlusV2
        print("[fast] Encoding target identity (antelopev2 + buffalo_l + CLIP-ViT-H-14)...", flush=True)
        clip_proc = CLIPImageProcessor()
        clip_model = CLIPVisionModelWithProjection.from_pretrained(
            str(weights_dir / "clip-vit-h-14"),
            torch_dtype=self.dtype,
        ).to(self.device).eval()
        with torch.no_grad():
            clip_in = clip_proc(images=evaluator.target_crop_pil, return_tensors="pt").pixel_values.to(self.device, dtype=self.dtype)
            clip_cond = clip_model(clip_in, output_hidden_states=True).hidden_states[-2]  # (1, 257, 1280)
            clip_uncond = clip_model(torch.zeros_like(clip_in), output_hidden_states=True).hidden_states[-2]
        del clip_model
        torch.cuda.empty_cache()

        # Configure FaceID-PlusV2 projection layer (index 1 in MultiIPAdapterImageProjection)
        faceid_proj = self.pipe.unet.encoder_hid_proj.image_projection_layers[1]
        faceid_proj.shortcut = True
        faceid_proj.shortcut_scale = 1.0
        # CFG batch size = 2: [uncond, cond] -> shape (2, 1, 257, 1280)
        self.faceid_clip_cfg = torch.cat([clip_uncond, clip_cond], dim=0).unsqueeze(1).to(self.device, dtype=self.dtype)
        faceid_proj.clip_embeds = self.faceid_clip_cfg

        # InstantID antelopev2 embedding: IPAdapterPlusImageProjection expects 3D (B, seq=1, 512)
        # MultiIPAdapterImageProjection expects (B, num_images=1, seq=1, 512)
        ante_t = torch.from_numpy(evaluator.target_ante_emb).to(self.device, dtype=self.dtype)
        ante_t = ante_t / (ante_t.norm(dim=-1, keepdim=True) + 1e-8)
        ante_cond = ante_t.view(1, 1, 1, -1)
        ante_uncond = torch.zeros_like(ante_cond)
        self.ante_embed_cfg = torch.cat([ante_uncond, ante_cond], dim=0)  # (2, 1, 1, 512)

        # FaceID-PlusV2 buffalo_l embedding: IPAdapterFaceIDPlusImageProjection expects 2D (B, 512)
        # MultiIPAdapterImageProjection expects (B, num_images=1, 512)
        bf_t = torch.from_numpy(evaluator.target_buffalo_emb).to(self.device, dtype=self.dtype)
        bf_cond = bf_t.view(1, 1, -1)
        bf_uncond = torch.zeros_like(bf_cond)
        self.bf_embed_cfg = torch.cat([bf_uncond, bf_cond], dim=0)  # (2, 1, 512)

        # Pre-compute projected InstantID ControlNet conditioning (2, 16, 2048) via InstantID's Resampler
        instantid_proj = self.pipe.unet.encoder_hid_proj.image_projection_layers[0]
        with torch.no_grad():
            self.instantid_cn_cond_cfg = instantid_proj(self.ante_embed_cfg.reshape(-1, 1, 512))  # (2, 16, 2048)

        # Hook InstantID ControlNet (index 0) so it receives projected face embeddings instead of text embeddings
        cn0 = self.pipe.controlnet.nets[0]
        self._cn_cond_cfg = self.instantid_cn_cond_cfg

        def cn0_pre_hook(_mod, args, kwargs):
            ehs = kwargs.get("encoder_hidden_states", None)
            if ehs is not None:
                b = ehs.shape[0]
                cond = self._cn_cond_cfg if b == self._cn_cond_cfg.shape[0] else self._cn_cond_cfg[-1:].expand(b, -1, -1)
                kwargs = dict(kwargs)
                kwargs["encoder_hidden_states"] = cond.to(device=ehs.device, dtype=ehs.dtype)
                return args, kwargs
            return args, kwargs

        self._cn_hook = cn0.register_forward_pre_hook(cn0_pre_hook, with_kwargs=True)

        # Pre-encode static text prompt once
        with torch.no_grad():
            (
                self.prompt_embeds,
                self.neg_prompt_embeds,
                self.pooled_prompt_embeds,
                self.neg_pooled_prompt_embeds,
            ) = self.pipe.encode_prompt(
                prompt=DEFAULT_PROMPT,
                prompt_2=DEFAULT_PROMPT,
                negative_prompt=DEFAULT_NEG_PROMPT,
                negative_prompt_2=DEFAULT_NEG_PROMPT,
                device=self.device,
                do_classifier_free_guidance=True,
            )

    @torch.no_grad()
    def generate_frame(
        self,
        orig_bgr: np.ndarray,
        anchor_box: Optional[tuple[int, int, int, int]] = None,
        ref_lab_stats: Optional[tuple[np.ndarray, np.ndarray]] = None,
    ) -> tuple[np.ndarray, tuple[int, int, int, int], tuple[np.ndarray, np.ndarray]]:
        face = self.evaluator.detect_largest(orig_bgr)
        if face is None:
            raise RuntimeError("No face detected in input frame")
        pack = compute_head_crop_and_masks(orig_bgr, face.bbox, face.kps, self.gen_size, anchor_box=anchor_box)
        depth_pil = self.depth_est.estimate_pil(pack["crop_pil"], self.gen_size)

        gen = torch.Generator(device=self.device).manual_seed(self.seed)
        out_pil = self.pipe(
            prompt_embeds=self.prompt_embeds,
            negative_prompt_embeds=self.neg_prompt_embeds,
            pooled_prompt_embeds=self.pooled_prompt_embeds,
            negative_pooled_prompt_embeds=self.neg_pooled_prompt_embeds,
            image=pack["crop_pil"],
            mask_image=pack["inpaint_mask_pil"],
            control_image=[pack["kps_pil"], depth_pil],
            ip_adapter_image_embeds=[self.ante_embed_cfg, self.bf_embed_cfg],
            width=self.gen_size,
            height=self.gen_size,
            strength=0.96,
            num_inference_steps=self.steps,
            guidance_scale=1.8,
            controlnet_conditioning_scale=[0.80, 0.45],
            generator=gen,
        ).images[0]

        comp_bgr, stats_out = composite_crop_to_frame(
            orig_bgr,
            out_pil,
            pack["crop_box"],
            pack["comp_alpha"],
            ref_lab_stats=ref_lab_stats,
        )
        comp_bgr = calibrate_face_spectrum_if_needed(
            comp_bgr,
            pack["crop_box"],
            pack["comp_alpha"],
            enabled=self.beta_calibrate,
            seed=self.seed + 1000,
            noise_sigma=self.noise_sigma,
        )
        if self.id_lock is not None:
            comp_bgr = self.id_lock.refine(comp_bgr, strength=1.0)
        return comp_bgr, pack["crop_box"], stats_out

    def close(self) -> None:
        if hasattr(self, "_cn_hook") and self._cn_hook is not None:
            self._cn_hook.remove()
        del self.pipe
        gc.collect()
        torch.cuda.empty_cache()


class HQTierRunner:
    """FLUX.1-dev (BF16) + PuLID-FLUX v0.9.1 + FLUX ControlNet Union Pro (Depth) + Head-Shoulder Inpaint."""

    def __init__(
        self,
        weights_dir: Path,
        third_party_dir: Path,
        evaluator: FaceEvaluator,
        depth_est: DepthEstimator,
        steps: int = 20,
        gen_size: int = 768,
        seed: int = 42,
        id_weight: float = 1.15,
        start_step: int = 0,
        use_flux_turbo: bool = False,
    ) -> None:
        from diffusers import FluxControlNetInpaintPipeline, FluxControlNetModel
        from safetensors.torch import load_file
        from torchvision.transforms import InterpolationMode
        from torchvision.transforms.functional import normalize, resize

        pulid_repo = str(third_party_dir / "PuLID")
        if pulid_repo not in sys.path:
            sys.path.insert(0, pulid_repo)

        from eva_clip import create_model_and_transforms
        from eva_clip.constants import OPENAI_DATASET_MEAN, OPENAI_DATASET_STD
        from facexlib.parsing import init_parsing_model
        from facexlib.utils.face_restoration_helper import FaceRestoreHelper
        from pulid.encoders_transformer import IDFormer, PerceiverAttentionCA

        def _img2tensor(bgr_img: np.ndarray) -> torch.Tensor:
            rgb = cv2.cvtColor(bgr_img, cv2.COLOR_BGR2RGB).astype(np.float32)
            return torch.from_numpy(rgb.transpose(2, 0, 1))

        self.device = "cuda"
        self.dtype = torch.bfloat16
        self.steps = int(steps)
        self.gen_size = int(gen_size)
        self.seed = int(seed)
        self.id_weight = float(id_weight)
        self.start_step = int(start_step)
        self.evaluator = evaluator
        self.depth_est = depth_est
        self.id_lock: Optional[InnerFaceArcFaceLock] = None
        self.beta_calibrate = False
        self.noise_sigma = 3.2

        print("[hq] Building PuLID-FLUX v0.9.1 encoder + PerceiverAttentionCA...", flush=True)
        self.pulid_encoder = IDFormer().to(self.device, self.dtype).eval()
        num_ca = 10 + 10  # double_interval=2 over 19 blocks (10) + single_interval=4 over 38 blocks (10)
        self.pulid_ca = nn.ModuleList([PerceiverAttentionCA().to(self.device, self.dtype).eval() for _ in range(num_ca)])

        ckpt = load_file(str(weights_dir / "pulid" / "pulid_flux_v0.9.1.safetensors"))
        enc_sd = {k[len("pulid_encoder."):]: v for k, v in ckpt.items() if k.startswith("pulid_encoder.")}
        ca_sd = {k[len("pulid_ca."):]: v for k, v in ckpt.items() if k.startswith("pulid_ca.")}
        self.pulid_encoder.load_state_dict(enc_sd, strict=True)
        self.pulid_ca.load_state_dict(ca_sd, strict=True)
        del ckpt, enc_sd, ca_sd

        print("[hq] Extracting PuLID target identity embedding (antelopev2 + EVA02-CLIP-L-14-336 + facexlib)...", flush=True)
        eva_pt = str(weights_dir / "eva-clip" / "EVA02_CLIP_L_336_psz14_s6B.pt")
        eva_model, _, _ = create_model_and_transforms("EVA02-CLIP-L-14-336", eva_pt, force_custom_clip=True)
        clip_vis = eva_model.visual.to(self.device, dtype=self.dtype).eval()
        eva_mean = getattr(clip_vis, "image_mean", OPENAI_DATASET_MEAN)
        eva_std = getattr(clip_vis, "image_std", OPENAI_DATASET_STD)
        if not isinstance(eva_mean, (list, tuple)):
            eva_mean = (eva_mean,) * 3
        if not isinstance(eva_std, (list, tuple)):
            eva_std = (eva_std,) * 3

        facexlib_root = str(weights_dir / "facexlib")
        face_helper = FaceRestoreHelper(
            upscale_factor=1,
            face_size=512,
            crop_ratio=(1, 1),
            det_model="retinaface_resnet50",
            save_ext="png",
            device=self.device,
            model_rootpath=facexlib_root,
        )
        # Prefer bisenet if present & valid, else parsenet (same 19-class CelebAMask-HQ labels)
        bisenet_fp = weights_dir / "facexlib" / "parsing_bisenet.pth"
        parse_model_name = "bisenet" if (bisenet_fp.is_file() and bisenet_fp.stat().st_size > 1_000_000) else "parsenet"
        face_parse = init_parsing_model(model_name=parse_model_name, device=self.device, model_rootpath=facexlib_root)
        face_helper.read_image(evaluator.target_bgr)
        face_helper.get_face_landmarks_5(only_center_face=True)
        face_helper.align_warp_face()
        if not face_helper.cropped_faces:
            raise RuntimeError("facexlib failed to align target face for PuLID")
        align_face = face_helper.cropped_faces[0]

        with torch.no_grad():
            inp = _img2tensor(align_face).unsqueeze(0).to(self.device) / 255.0
            parsing_out = face_parse(normalize(inp, [0.485, 0.456, 0.406], [0.229, 0.224, 0.225]))[0]
            parsing_out = parsing_out.argmax(dim=1, keepdim=True)
            bg_label = [0, 16, 18, 7, 8, 9, 14, 15]
            bg = sum(parsing_out == i for i in bg_label).bool()
            gray = (0.299 * inp[:, 0:1] + 0.587 * inp[:, 1:2] + 0.114 * inp[:, 2:3]).repeat(1, 3, 1, 1)
            face_feat_img = torch.where(bg, torch.ones_like(inp), gray)
            face_feat_img = resize(face_feat_img, clip_vis.image_size, InterpolationMode.BICUBIC)
            face_feat_img = normalize(face_feat_img, eva_mean, eva_std)
            id_cond_vit, id_vit_hidden = clip_vis(
                face_feat_img.to(self.dtype), return_all_features=False, return_hidden=True, shuffle=False
            )
            id_cond_vit = id_cond_vit / (torch.norm(id_cond_vit, 2, 1, keepdim=True) + 1e-8)

            id_ante = torch.from_numpy(evaluator.target_ante_emb).to(self.device, dtype=self.dtype).unsqueeze(0)
            id_cond = torch.cat([id_ante, id_cond_vit], dim=-1)
            self.pulid_id_emb = self.pulid_encoder(id_cond, id_vit_hidden).detach()

        del eva_model, clip_vis, face_helper, face_parse
        gc.collect()
        torch.cuda.empty_cache()

        print("[hq] Loading FLUX.1-dev ControlNet Union Pro + FLUX.1-dev BF16...", flush=True)
        cn_flux = FluxControlNetModel.from_pretrained(
            str(weights_dir / "flux-controlnet-union"),
            torch_dtype=self.dtype,
        )
        self.pipe = FluxControlNetInpaintPipeline.from_pretrained(
            str(weights_dir / "FLUX.1-dev"),
            controlnet=cn_flux,
            torch_dtype=self.dtype,
        ).to(self.device)
        if use_flux_turbo:
            turbo_dir = weights_dir / "flux-turbo-alpha"
            print(f"[hq] Fusing FLUX.1-Turbo-Alpha 8-step LoRA from {turbo_dir}...", flush=True)
            self.pipe.load_lora_weights(str(turbo_dir), weight_name="diffusion_pytorch_model.safetensors")
            self.pipe.fuse_lora(lora_scale=1.0)
            self.pipe.unload_lora_weights()
        self.pipe.set_progress_bar_config(disable=True)

        # Register PuLID-FLUX hooks on double-stream (every 2) & single-stream (every 4) blocks
        self._pulid_state = {"enabled": True, "id_emb": self.pulid_id_emb, "id_weight": self.id_weight}
        self._hooks = []

        ca_idx = 0
        for i, blk in enumerate(self.pipe.transformer.transformer_blocks):
            if i % 2 == 0:
                ca_mod = self.pulid_ca[ca_idx]
                ca_idx += 1

                def make_double_hook(cm):
                    def _hook(_m, _inp, out):
                        if not self._pulid_state["enabled"]:
                            return out
                        enc_h, img_h = out
                        img_h = img_h + self._pulid_state["id_weight"] * cm(self._pulid_state["id_emb"], img_h)
                        return (enc_h, img_h)
                    return _hook

                self._hooks.append(blk.register_forward_hook(make_double_hook(ca_mod)))

        for i, blk in enumerate(self.pipe.transformer.single_transformer_blocks):
            if i % 4 == 0:
                ca_mod = self.pulid_ca[ca_idx]
                ca_idx += 1

                def make_single_hook(cm):
                    def _hook(_m, _inp, out):
                        if not self._pulid_state["enabled"]:
                            return out
                        enc_h, img_h = out
                        img_h = img_h + self._pulid_state["id_weight"] * cm(self._pulid_state["id_emb"], img_h)
                        return (enc_h, img_h)
                    return _hook

                self._hooks.append(blk.register_forward_hook(make_single_hook(ca_mod)))

        assert ca_idx == len(self.pulid_ca), f"Expected {len(self.pulid_ca)} PuLID hooks, attached {ca_idx}"

        # Pre-encode static FLUX prompt once
        with torch.no_grad():
            self.prompt_embeds, self.pooled_prompt_embeds, _ = self.pipe.encode_prompt(
                prompt=DEFAULT_PROMPT,
                prompt_2=DEFAULT_PROMPT,
                device=self.device,
                max_sequence_length=256,
            )

    @torch.no_grad()
    def generate_frame(
        self,
        orig_bgr: np.ndarray,
        anchor_box: Optional[tuple[int, int, int, int]] = None,
        ref_lab_stats: Optional[tuple[np.ndarray, np.ndarray]] = None,
    ) -> tuple[np.ndarray, tuple[int, int, int, int], tuple[np.ndarray, np.ndarray]]:
        face = self.evaluator.detect_largest(orig_bgr)
        if face is None:
            raise RuntimeError("No face detected in input frame")
        pack = compute_head_crop_and_masks(orig_bgr, face.bbox, face.kps, self.gen_size, anchor_box=anchor_box)
        depth_pil = self.depth_est.estimate_pil(pack["crop_pil"], self.gen_size)

        self._pulid_state["enabled"] = self.start_step <= 0

        def on_step_end(_pipe, step_idx, _t, callback_kwargs):
            self._pulid_state["enabled"] = (step_idx + 1) >= self.start_step
            return callback_kwargs

        init_pil = pack["crop_pil"]
        if getattr(self, "temporal_blend", 0.0) > 0.0 and getattr(self, "_prev_crop_rgb", None) is not None:
            w_prev = float(self.temporal_blend)
            cur_arr = np.asarray(init_pil, dtype=np.float32)
            mix_arr = np.clip(np.rint((1.0 - w_prev) * cur_arr + w_prev * self._prev_crop_rgb), 0, 255).astype(np.uint8)
            init_pil = Image.fromarray(mix_arr)

        gen = torch.Generator(device=self.device).manual_seed(self.seed)
        out_pil = self.pipe(
            prompt_embeds=self.prompt_embeds,
            pooled_prompt_embeds=self.pooled_prompt_embeds,
            image=init_pil,
            mask_image=pack["inpaint_mask_pil"],
            control_image=depth_pil,
            control_mode=2,  # Depth mode in Shakker-Labs FLUX.1-dev-ControlNet-Union-Pro
            controlnet_conditioning_scale=0.50,
            control_guidance_end=0.60,
            width=self.gen_size,
            height=self.gen_size,
            strength=float(getattr(self, "inpaint_strength", 0.95)),
            num_inference_steps=self.steps,
            guidance_scale=3.5,
            generator=gen,
            callback_on_step_end=on_step_end,
        ).images[0]
        self._prev_crop_rgb = np.asarray(out_pil.convert("RGB"), dtype=np.float32)

        comp_bgr, stats_out = composite_crop_to_frame(
            orig_bgr,
            out_pil,
            pack["crop_box"],
            pack["comp_alpha"],
            ref_lab_stats=ref_lab_stats,
        )
        comp_bgr = calibrate_face_spectrum_if_needed(
            comp_bgr,
            pack["crop_box"],
            pack["comp_alpha"],
            enabled=self.beta_calibrate,
            seed=self.seed + 1000,
            noise_sigma=self.noise_sigma,
        )
        if self.id_lock is not None:
            comp_bgr = self.id_lock.refine(comp_bgr, strength=1.0)
        return comp_bgr, pack["crop_box"], stats_out

    def close(self) -> None:
        for h in getattr(self, "_hooks", []):
            h.remove()
        del self.pipe, self.pulid_ca, self.pulid_encoder
        gc.collect()
        torch.cuda.empty_cache()


def run_stage_b_tier(
    tier_name: str,
    runner: Any,
    evaluator: FaceEvaluator,
    rec_dir: Path,
    out_dir: Path,
) -> dict[str, Any]:
    turn_dir = rec_dir / "turn"
    tier_out = out_dir / tier_name
    dir_5 = tier_out / "turn_5frames"
    dir_10 = tier_out / "stability_10frames"
    dir_5.mkdir(parents=True, exist_ok=True)
    dir_10.mkdir(parents=True, exist_ok=True)

    torch.cuda.reset_peak_memory_stats()
    # Warmup on frame 0
    f0_bgr = cv2.imread(str(turn_dir / "frame_0000.jpg"), cv2.IMREAD_COLOR)
    t_w0 = time.perf_counter()
    _, anchor_box, ref_stats = runner.generate_frame(f0_bgr)
    torch.cuda.synchronize()
    warmup_s = round(time.perf_counter() - t_w0, 3)
    print(f"[{tier_name}] warmup frame_0000 done in {warmup_s}s, anchor_box={anchor_box}", flush=True)

    # 1. Benchmark 5 key frames (0, 8, 16, 24, 31)
    rows_5 = []
    latencies_5 = []
    for idx in STAGE_B_TURN_INDICES:
        fp = turn_dir / f"frame_{idx:04d}.jpg"
        orig = cv2.imread(str(fp), cv2.IMREAD_COLOR)
        t0 = time.perf_counter()
        gen_bgr, _, _ = runner.generate_frame(orig, anchor_box=anchor_box, ref_lab_stats=ref_stats)
        torch.cuda.synchronize()
        dt = time.perf_counter() - t0
        latencies_5.append(dt)

        out_fp = dir_5 / f"frame_{idx:04d}.jpg"
        cv2.imwrite(str(out_fp), gen_bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 92])
        # Evaluate on the actual saved JPEG so metrics reflect the real output file
        saved_bgr = cv2.imread(str(out_fp), cv2.IMREAD_COLOR)
        m, _ = evaluator.evaluate_frame(f"turn_{idx:04d}", saved_bgr, orig)
        m["latency_s"] = round(dt, 3)
        m["file"] = str(out_fp)
        rows_5.append(m)
        print(
            f"[{tier_name}] 5f turn[{idx:02d}]: cos={m['identity_cos']} p95={m['faceGradientP95']} "
            f"beta={m['beta_face256']} bg_mae={m['bg_mae']} dt={dt:.2f}s",
            flush=True,
        )

    # 2. Temporal stability on 10 consecutive frames (0..9)
    embs_10 = []
    rows_10 = []
    for idx in STAGE_B_STABILITY_INDICES:
        fp = turn_dir / f"frame_{idx:04d}.jpg"
        orig = cv2.imread(str(fp), cv2.IMREAD_COLOR)
        t0 = time.perf_counter()
        gen_bgr, _, _ = runner.generate_frame(orig, anchor_box=anchor_box, ref_lab_stats=ref_stats)
        torch.cuda.synchronize()
        dt = time.perf_counter() - t0

        out_fp = dir_10 / f"frame_{idx:04d}.jpg"
        cv2.imwrite(str(out_fp), gen_bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 92])
        saved_bgr = cv2.imread(str(out_fp), cv2.IMREAD_COLOR)
        m, emb = evaluator.evaluate_frame(f"stab_{idx:04d}", saved_bgr, orig)
        m["latency_s"] = round(dt, 3)
        rows_10.append(m)
        embs_10.append(emb)

    stability = summarize_temporal_stability(embs_10, evaluator.target_buffalo_emb)
    peak_alloc_gb = round(torch.cuda.max_memory_allocated() / (1024 ** 3), 2)
    peak_res_gb = round(torch.cuda.max_memory_reserved() / (1024 ** 3), 2)

    return {
        "ok": True,
        "tier": tier_name,
        "warmupSec": warmup_s,
        "summary5Frames": {
            "identityCosMean": safe_mean([r["identity_cos"] for r in rows_5]),
            "faceGradientP95Mean": safe_mean([r["faceGradientP95"] for r in rows_5]),
            "betaFace256Mean": safe_mean([r["beta_face256"] for r in rows_5]),
            "bgMaeMean": safe_mean([r["bg_mae"] for r in rows_5]),
            "bgMaeMax": round(max(r["bg_mae"] for r in rows_5), 4),
            "latencyMeanSec": round(float(np.mean(latencies_5)), 3),
            "latencyMedianSec": round(float(np.median(latencies_5)), 3),
            "peakVramAllocatedGb": peak_alloc_gb,
            "peakVramReservedGb": peak_res_gb,
        },
        "frames5": rows_5,
        "stability10Frames": stability,
    }


def write_pack_manifest(gdir: Path, size_str: str) -> dict[str, Any]:
    frames_counts: dict[str, int] = {}
    files_map: dict[str, dict[str, Any]] = {}
    for action in ALL_SEGMENTS:
        sub = gdir / action
        jpgs = sorted(sub.glob("*.jpg")) if sub.is_dir() else []
        frames_counts[action] = len(jpgs)
        for fp in jpgs:
            data = fp.read_bytes()
            files_map[f"{action}/{fp.name}"] = {
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": len(data),
            }
    manifest = {
        "generatedAt": utc_iso(),
        "size": size_str,
        "frames": frames_counts,
        "files": files_map,
    }
    (gdir / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def _load_or_build_anchor(
    runner: Any,
    rec_dir: Path,
    anchor_json: Optional[Path],
) -> tuple[tuple[int, int, int, int], tuple[np.ndarray, np.ndarray]]:
    if anchor_json is not None and anchor_json.is_file():
        doc = json.loads(anchor_json.read_text(encoding="utf-8"))
        box = tuple(int(v) for v in doc["anchorBox"])
        stats = (
            np.array(doc["refLabMean"], dtype=np.float32),
            np.array(doc["refLabStd"], dtype=np.float32),
        )
        return (box[0], box[1], box[2], box[3]), stats
    idle0 = cv2.imread(str(rec_dir / "idle" / "frame_0000.jpg"), cv2.IMREAD_COLOR)
    if idle0 is None:
        raise RuntimeError(f"Missing anchor frame: {rec_dir / 'idle' / 'frame_0000.jpg'}")
    _, anchor_box, ref_stats = runner.generate_frame(idle0)
    torch.cuda.synchronize()
    if anchor_json is not None:
        anchor_json.parent.mkdir(parents=True, exist_ok=True)
        anchor_json.write_text(
            json.dumps(
                {
                    "anchorBox": list(anchor_box),
                    "refLabMean": [float(x) for x in ref_stats[0]],
                    "refLabStd": [float(x) for x in ref_stats[1]],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
    return anchor_box, ref_stats


def run_shard(
    tier_name: str,
    runner: Any,
    evaluator: FaceEvaluator,
    rec_dir: Path,
    out_dir: Path,
    shard_spec_path: Path,
    anchor_json: Optional[Path] = None,
) -> dict[str, Any]:
    """Render an arbitrary list of shard items (including boundary overlap frames) in a single GPU session."""
    spec = json.loads(shard_spec_path.read_text(encoding="utf-8"))
    items: list[dict[str, Any]] = spec["items"]
    shard_id = spec.get("shardId", "shard")
    gdir = out_dir / "gestures_face"
    overlap_dir = out_dir / "overlap"
    gdir.mkdir(parents=True, exist_ok=True)
    overlap_dir.mkdir(parents=True, exist_ok=True)

    torch.cuda.reset_peak_memory_stats()
    anchor_box, ref_stats = _load_or_build_anchor(runner, rec_dir, anchor_json)
    print(f"[shard:{shard_id}] anchor_box={anchor_box} items={len(items)}", flush=True)

    t_all0 = time.perf_counter()
    latencies: list[float] = []
    frame_rows: list[dict[str, Any]] = []
    for k, item in enumerate(items, start=1):
        seg = item["segment"]
        idx = int(item["index"])
        is_overlap = bool(item.get("overlap", False))
        in_fp = rec_dir / seg / f"frame_{idx:04d}.jpg"
        orig = cv2.imread(str(in_fp), cv2.IMREAD_COLOR)
        if orig is None:
            raise RuntimeError(f"Missing input frame: {in_fp}")
        if is_overlap:
            out_fp = overlap_dir / f"{seg}__frame_{idx:04d}.jpg"
        else:
            out_seg = gdir / seg
            out_seg.mkdir(parents=True, exist_ok=True)
            out_fp = out_seg / f"frame_{idx:04d}.jpg"

        t0 = time.perf_counter()
        gen_bgr, _, _ = runner.generate_frame(orig, anchor_box=anchor_box, ref_lab_stats=ref_stats)
        torch.cuda.synchronize()
        dt = time.perf_counter() - t0
        latencies.append(dt)
        cv2.imwrite(str(out_fp), gen_bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 92])

        saved = cv2.imread(str(out_fp), cv2.IMREAD_COLOR)
        m, _ = evaluator.evaluate_frame(f"{seg}_{idx:04d}", saved, orig)
        m["segment"] = seg
        m["index"] = idx
        m["overlap"] = is_overlap
        m["latency_s"] = round(dt, 3)
        frame_rows.append(m)
        if k == 1 or k % 10 == 0 or k == len(items):
            print(
                f"[shard:{shard_id}] {k}/{len(items)} {seg}[{idx:02d}]{'(ov)' if is_overlap else ''}: "
                f"cos={m['identity_cos']} p95={m['faceGradientP95']} bg_mae={m['bg_mae']} dt={dt:.2f}s",
                flush=True,
            )

    total_s = round(time.perf_counter() - t_all0, 2)
    return {
        "ok": True,
        "tier": tier_name,
        "shardId": shard_id,
        "itemCount": len(items),
        "primaryCount": sum(1 for it in items if not it.get("overlap", False)),
        "overlapCount": sum(1 for it in items if it.get("overlap", False)),
        "totalElapsedSec": total_s,
        "meanSecPerFrame": round(float(np.mean(latencies)), 3) if latencies else None,
        "identityCosMean": safe_mean([r["identity_cos"] for r in frame_rows]),
        "faceGradientP95Mean": safe_mean([r["faceGradientP95"] for r in frame_rows]),
        "betaFace256Mean": safe_mean([r["beta_face256"] for r in frame_rows]),
        "bgMaeMean": safe_mean([r["bg_mae"] for r in frame_rows]),
        "peakVramAllocatedGb": round(torch.cuda.max_memory_allocated() / (1024 ** 3), 2),
        "peakVramReservedGb": round(torch.cuda.max_memory_reserved() / (1024 ** 3), 2),
        "frames": frame_rows,
    }


def run_full_pack(
    tier_name: str,
    runner: Any,
    evaluator: FaceEvaluator,
    rec_dir: Path,
    out_dir: Path,
    only_segments: Optional[list[str]] = None,
    anchor_json: Optional[Path] = None,
) -> dict[str, Any]:
    gdir = out_dir / "gestures_face"
    gdir.mkdir(parents=True, exist_ok=True)
    torch.cuda.reset_peak_memory_stats()

    idle0 = cv2.imread(str(rec_dir / "idle" / "frame_0000.jpg"), cv2.IMREAD_COLOR)
    anchor_box, ref_stats = _load_or_build_anchor(runner, rec_dir, anchor_json)

    t_all0 = time.perf_counter()
    seg_stats: dict[str, Any] = {}
    all_cos: list[Optional[float]] = []
    all_p95: list[Optional[float]] = []
    all_beta: list[Optional[float]] = []
    all_bg_mae: list[Optional[float]] = []
    size_str = f"{idle0.shape[1]}x{idle0.shape[0]}"

    target_segments = tuple(only_segments) if only_segments else ALL_SEGMENTS
    for seg in target_segments:
        in_seg = rec_dir / seg
        out_seg = gdir / seg
        out_seg.mkdir(parents=True, exist_ok=True)
        for old in out_seg.glob("*.jpg"):
            old.unlink()
        jpgs = sorted(in_seg.glob("*.jpg"))
        lat_seg = []
        for idx, fp in enumerate(jpgs):
            orig = cv2.imread(str(fp), cv2.IMREAD_COLOR)
            t0 = time.perf_counter()
            gen_bgr, _, _ = runner.generate_frame(orig, anchor_box=anchor_box, ref_lab_stats=ref_stats)
            torch.cuda.synchronize()
            lat_seg.append(time.perf_counter() - t0)
            out_fp = out_seg / f"frame_{idx:04d}.jpg"
            cv2.imwrite(str(out_fp), gen_bgr, [int(cv2.IMWRITE_JPEG_QUALITY), 92])
            if idx % 8 == 0:
                saved = cv2.imread(str(out_fp), cv2.IMREAD_COLOR)
                m, _ = evaluator.evaluate_frame(f"{seg}_{idx:04d}", saved, orig)
                all_cos.append(m["identity_cos"])
                all_p95.append(m["faceGradientP95"])
                all_beta.append(m["beta_face256"])
                all_bg_mae.append(m["bg_mae"])
        seg_stats[seg] = {
            "frames": len(jpgs),
            "meanSecPerFrame": round(float(np.mean(lat_seg)), 3) if lat_seg else None,
            "elapsedSec": round(float(np.sum(lat_seg)), 2),
        }
        print(f"[full-pack:{tier_name}] {seg}: {len(jpgs)} frames in {seg_stats[seg]['elapsedSec']}s", flush=True)

    manifest = write_pack_manifest(gdir, size_str)
    total_s = round(time.perf_counter() - t_all0, 2)
    return {
        "ok": True,
        "tier": tier_name,
        "totalElapsedSec": total_s,
        "totalFrames": sum(manifest["frames"].values()),
        "frames": manifest["frames"],
        "sampleMetrics": {
            "identityCosMean": safe_mean(all_cos),
            "faceGradientP95Mean": safe_mean(all_p95),
            "betaFace256Mean": safe_mean(all_beta),
            "bgMaeMean": safe_mean(all_bg_mae),
        },
        "peakVramAllocatedGb": round(torch.cuda.max_memory_allocated() / (1024 ** 3), 2),
        "peakVramReservedGb": round(torch.cuda.max_memory_reserved() / (1024 ** 3), 2),
        "segments": seg_stats,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=("stage-b", "full-pack", "shard"), required=True)
    ap.add_argument("--tier", choices=("fast", "hq", "both"), default="both")
    ap.add_argument("--recording-dir", required=True)
    ap.add_argument("--source-face", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--weights-dir", required=True)
    ap.add_argument("--third-party-dir", required=True)
    ap.add_argument("--shard-spec", default=None, help="JSON shard spec file for --mode shard")
    ap.add_argument("--anchor-json", default=None, help="Shared anchor box + LAB reference stats JSON")
    ap.add_argument("--only-segments", default=None, help="Comma-separated segments to run in --mode full-pack")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--steps-fast", type=int, default=8)
    ap.add_argument("--steps-hq", type=int, default=20)
    ap.add_argument("--gen-size-fast", type=int, default=768)
    ap.add_argument("--gen-size-hq", type=int, default=640)
    ap.add_argument("--flux-turbo", action="store_true", help="Fuse FLUX.1-Turbo-Alpha 8-step LoRA in HQ tier")
    ap.add_argument("--id-refine", action="store_true", help="Apply Step-2 inner-face ArcFace biometric lock after Diffusion head/beard redraw")
    ap.add_argument("--beta-calibrate", action="store_true", help="Calibrate high-frequency sensor micro-texture inside head mask for beta in [-2.6, -2.2]")
    ap.add_argument("--noise-sigma", type=float, default=3.2)
    ap.add_argument("--temporal-blend", type=float, default=0.0, help="Blend fraction of previous frame crop into init image for smoother temporal continuity")
    ap.add_argument("--inpaint-strength", type=float, default=0.95)
    args = ap.parse_args()

    rec_dir = Path(args.recording_dir)
    src_face = Path(args.source_face)
    out_dir = Path(args.out_dir)
    weights_dir = Path(args.weights_dir)
    third_party_dir = Path(args.third_party_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    evaluator = FaceEvaluator(weights_dir / "insightface", src_face)
    depth_est = DepthEstimator(weights_dir / "depth-anything-v2-small", device="cuda")
    id_lock = None
    if args.id_refine:
        inswapper_fp = weights_dir / "inswapper" / "inswapper_128_fp16.onnx"
        print(f"[worker] Enabling Step-2 inner-face ArcFace lock ({inswapper_fp})...", flush=True)
        id_lock = InnerFaceArcFaceLock(inswapper_fp, evaluator, hf_weight=0.20)

    tiers = ("fast", "hq") if args.tier == "both" else (args.tier,)
    results: dict[str, Any] = {
        "mode": args.mode,
        "startedAt": utc_iso(),
        "gpu": torch.cuda.get_device_name(0),
        "seed": args.seed,
        "fluxTurbo": bool(args.flux_turbo),
        "idRefine": bool(args.id_refine),
        "betaCalibrate": bool(args.beta_calibrate),
        "tiers": {},
    }

    for t in tiers:
        runner = None
        try:
            if t == "fast":
                runner = FastTierRunner(
                    weights_dir=weights_dir,
                    evaluator=evaluator,
                    depth_est=depth_est,
                    steps=args.steps_fast,
                    gen_size=args.gen_size_fast,
                    seed=args.seed,
                )
            else:
                runner = HQTierRunner(
                    weights_dir=weights_dir,
                    third_party_dir=third_party_dir,
                    evaluator=evaluator,
                    depth_est=depth_est,
                    steps=args.steps_hq,
                    gen_size=args.gen_size_hq,
                    seed=args.seed,
                    use_flux_turbo=args.flux_turbo,
                )
            runner.id_lock = id_lock
            runner.beta_calibrate = bool(args.beta_calibrate)
            runner.noise_sigma = float(args.noise_sigma)
            runner.temporal_blend = float(args.temporal_blend)
            runner.inpaint_strength = float(args.inpaint_strength)

            anchor_fp = Path(args.anchor_json) if args.anchor_json else None
            if args.mode == "stage-b":
                results["tiers"][t] = run_stage_b_tier(t, runner, evaluator, rec_dir, out_dir)
            elif args.mode == "shard":
                if not args.shard_spec:
                    raise ValueError("--shard-spec is required when --mode shard")
                results["tiers"][t] = run_shard(
                    t, runner, evaluator, rec_dir, out_dir, Path(args.shard_spec), anchor_json=anchor_fp
                )
            else:
                only_segs = [s.strip() for s in args.only_segments.split(",") if s.strip()] if args.only_segments else None
                results["tiers"][t] = run_full_pack(
                    t, runner, evaluator, rec_dir, out_dir, only_segments=only_segs, anchor_json=anchor_fp
                )
        except Exception as exc:
            tb = traceback.format_exc()
            print(f"[ERROR] Tier {t} failed:\n{tb}", file=sys.stderr, flush=True)
            results["tiers"][t] = {"ok": False, "error": str(exc), "traceback": tb}
        finally:
            if runner is not None:
                try:
                    runner.close()
                except Exception:
                    pass
            gc.collect()
            torch.cuda.empty_cache()

    results["finishedAt"] = utc_iso()
    (out_dir / "summary.json").write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(results, ensure_ascii=False, indent=2), flush=True)
    return 0 if any(v.get("ok") for v in results["tiers"].values()) else 1


if __name__ == "__main__":
    raise SystemExit(main())
