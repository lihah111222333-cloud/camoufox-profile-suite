#!/usr/bin/env python3
"""Generic identity feature restoration module (ParseNet 19-class + 106-pt TPS + Lab/HF/Laplacian).

Restores identity-defining features beyond inner-face inswapper_128:
  - Structure features : hair (hairline/hair), shape (jaw/forehead contour), glasses
  - Texture features   : beard (lower-face dark high-frequency hair), brow (eyebrows)
  - Color features     : skin (CIE Lab histogram/CDF matching)

Mouth/lips and eyes are strictly excluded from feature overlays to preserve crisp expressions
and blinking. Temporal smoothing combines adaptive landmark EMA with 3-frame median alpha
filtering in canonical head space.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import os
from pathlib import Path
import sys
import time
from typing import Iterable, Optional

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import cv2
import numpy as np
import onnx
from onnx import shape_inference
import onnxruntime as ort
from scipy.interpolate import RBFInterpolator

from camera.live.blend import blend_swapped_face
from camera.live.models import (
    ARCFACE_DST_112,
    DetectedFace,
    INSwapper,
    build_ort_session,
    estimate_norm,
)

# CelebAMask-HQ / yakhyo face-parsing 19-class indices
PARSE_BG = 0
PARSE_SKIN = 1
PARSE_L_BROW = 2
PARSE_R_BROW = 3
PARSE_L_EYE = 4
PARSE_R_EYE = 5
PARSE_GLASSES = 6
PARSE_L_EAR = 7
PARSE_R_EAR = 8
PARSE_EAR_R = 9
PARSE_NOSE = 10
PARSE_MOUTH = 11
PARSE_U_LIP = 12
PARSE_L_LIP = 13
PARSE_NECK = 14
PARSE_NECK_L = 15
PARSE_CLOTH = 16
PARSE_HAIR = 17
PARSE_HAT = 18

ALL_FEATURES: tuple[str, ...] = ("hair", "beard", "brow", "glasses", "shape", "skin")
DEFAULT_CANONICAL_SIZE = 512
DEFAULT_WORK_SIZE = 256
_MESHGRID_CACHE: dict[int, tuple[np.ndarray, np.ndarray]] = {}
_TPS_QUERY_CACHE: dict[tuple[int, int], np.ndarray] = {}


def _get_meshgrid(size: int) -> tuple[np.ndarray, np.ndarray]:
    cached = _MESHGRID_CACHE.get(size)
    if cached is None:
        gx, gy = np.meshgrid(
            np.arange(size, dtype=np.float32),
            np.arange(size, dtype=np.float32),
        )
        cached = (np.ascontiguousarray(gx), np.ascontiguousarray(gy))
        _MESHGRID_CACHE[size] = cached
    return cached

# Verified InsightFace 2d106det index groups
LMK106_JAW = list(range(0, 33))
LMK106_L_EYE = list(range(33, 43))
LMK106_L_BROW = list(range(43, 52))
LMK106_MOUTH = list(range(52, 72))
LMK106_NOSE = list(range(72, 87))
LMK106_R_EYE = list(range(87, 97))
LMK106_R_BROW = list(range(97, 106))

# Subset of 106 landmarks for fast, well-conditioned TPS warping (42 points + extrapolated anchors)
_TPS_LMK_INDICES = np.array(
    [
        0, 2, 4, 6, 8, 10, 12, 14, 16, 18, 20, 22, 24, 26, 28, 30, 32,
        43, 45, 47, 49, 51, 97, 99, 101, 103, 105,
        33, 35, 38, 40, 87, 89, 92, 94,
        72, 77, 80, 83, 86,
        52, 55, 58, 61, 64, 68,
    ],
    dtype=np.int32,
)

_IMAGENET_MEAN = np.array([0.485, 0.456, 0.406], dtype=np.float32).reshape(1, 3, 1, 1)
_IMAGENET_STD = np.array([0.229, 0.224, 0.225], dtype=np.float32).reshape(1, 3, 1, 1)


def parse_feature_flags(spec: Optional[str | Iterable[str]]) -> set[str]:
    """Parse CLI feature spec like 'hair,beard,brow,glasses,shape,skin' into validated set."""
    if spec is None:
        return set(ALL_FEATURES)
    if isinstance(spec, str):
        raw = spec.strip().lower()
        if not raw or raw in ("none", "off", "0"):
            return set()
        if raw == "all":
            return set(ALL_FEATURES)
        tokens = [t.strip() for t in raw.split(",") if t.strip()]
    else:
        tokens = [str(t).strip().lower() for t in spec if str(t).strip()]
    invalid = [t for t in tokens if t not in ALL_FEATURES]
    if invalid:
        raise ValueError(f"Unknown feature flag(s): {invalid}; valid={list(ALL_FEATURES)}")
    return set(tokens)


def get_head_dst(image_size: int = DEFAULT_CANONICAL_SIZE) -> np.ndarray:
    """Canonical 5-point template centered in a 512x512 full head-and-hair canvas."""
    scale = (float(image_size) / 512.0) * 2.50
    eye_center_112 = 0.5 * (ARCFACE_DST_112[0] + ARCFACE_DST_112[1])
    dst = (ARCFACE_DST_112 - eye_center_112) * scale
    dst[:, 0] += float(image_size) * 0.50
    dst[:, 1] += float(image_size) * 0.54
    return dst.astype(np.float32)


def estimate_head_transform(kps5: np.ndarray, image_size: int = DEFAULT_CANONICAL_SIZE) -> np.ndarray:
    """Estimate 2x3 similarity transform from 5 facial keypoints to canonical head canvas."""
    assert kps5.shape == (5, 2), f"expected (5, 2) kps5, got {kps5.shape}"
    dst = get_head_dst(image_size)
    M, _ = cv2.estimateAffinePartial2D(kps5.astype(np.float32), dst, method=cv2.LMEDS)
    if M is None:
        M, _ = cv2.estimateAffinePartial2D(kps5.astype(np.float32), dst)
    if M is None:
        raise RuntimeError("Failed to estimate head canonical transform")
    return M.astype(np.float32)


def transform_points(pts: np.ndarray, M: np.ndarray) -> np.ndarray:
    """Apply 2x3 affine matrix M to (N, 2) points."""
    ones = np.ones((pts.shape[0], 1), dtype=np.float32)
    return (np.hstack([pts.astype(np.float32), ones]) @ M.astype(np.float32).T).astype(np.float32)


def ensure_static_bisenet(model_path: str, static_path: Optional[str] = None) -> str:
    """Bake static [1, 3, 512, 512] shape into BiSeNet ONNX so CoreML NeuralNetwork runs in ~7ms."""
    src = Path(model_path)
    dst = Path(static_path) if static_path else src.with_name(f"{src.stem}_static.onnx")
    if dst.is_file() and dst.stat().st_size > 1_000_000:
        return str(dst)
    m = onnx.load(str(src))
    m.graph.input[0].type.tensor_type.shape.dim[0].dim_value = 1
    m.graph.input[0].type.tensor_type.shape.dim[0].ClearField("dim_param")
    while len(m.graph.output) > 1:
        m.graph.output.pop()
    for d, v in zip(m.graph.output[0].type.tensor_type.shape.dim, [1, 19, 512, 512]):
        d.dim_value = v
        d.ClearField("dim_param")
    m = shape_inference.infer_shapes(m)
    dst.parent.mkdir(parents=True, exist_ok=True)
    onnx.save(m, str(dst))
    return str(dst)


class FaceParser:
    """19-class BiSeNet face parser running on CoreML NeuralNetwork (~7ms) or CPU fallback."""

    def __init__(
        self,
        model_path: str,
        provider: str = "coreml_nn",
        cpu_threads: int = 4,
        cache_dir: Optional[str] = None,
    ) -> None:
        resolved_path = model_path
        if provider.startswith("coreml") and not model_path.endswith("_static.onnx"):
            candidate = str(Path(model_path).with_name(f"{Path(model_path).stem}_static.onnx"))
            if os.path.isfile(candidate):
                resolved_path = candidate
            elif os.path.isfile(model_path):
                resolved_path = ensure_static_bisenet(model_path, candidate)

        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.intra_op_num_threads = cpu_threads
        opts.inter_op_num_threads = 1
        opts.log_severity_level = 3

        available = ort.get_available_providers()
        providers: list = []
        if provider.startswith("coreml") and "CoreMLExecutionProvider" in available:
            # MLProgram + ALL runs BiSeNet-512 in ~6.5ms on Apple Silicon ANE+GPU (2.2x faster than
            # legacy NeuralNetwork format and avoids contending with CodeFormer GPU-only queues).
            cm_opts = {
                "ModelFormat": "MLProgram",
                "MLComputeUnits": "ALL",
                "RequireStaticInputShapes": "1",
            }
            if cache_dir:
                os.makedirs(cache_dir, exist_ok=True)
                cm_opts["ModelCacheDirectory"] = cache_dir
            providers.append(("CoreMLExecutionProvider", cm_opts))
            providers.append("CPUExecutionProvider")
        else:
            providers.append("CPUExecutionProvider")

        self.model_path = resolved_path
        self.sess = ort.InferenceSession(resolved_path, sess_options=opts, providers=providers)
        self.active_providers = self.sess.get_providers()
        self.input_name = self.sess.get_inputs()[0].name
        self.output_name = self.sess.get_outputs()[0].name
        self._last_p_eye_brow: Optional[np.ndarray] = None

    def _run_logits(self, canonical_bgr: np.ndarray) -> np.ndarray:
        """Run BiSeNet forward pass and return raw (19, 512, 512) float32 logits."""
        blob = cv2.dnn.blobFromImage(
            canonical_bgr,
            1.0 / 255.0,
            (512, 512),
            (0.0, 0.0, 0.0),
            swapRB=True,
            crop=False,
        )
        blob[0, 0] = (blob[0, 0] - 0.485) * (1.0 / 0.229)
        blob[0, 1] = (blob[0, 1] - 0.456) * (1.0 / 0.224)
        blob[0, 2] = (blob[0, 2] - 0.406) * (1.0 / 0.225)
        return self.sess.run([self.output_name], {self.input_name: blob})[0][0]

    def parse(self, canonical_bgr: np.ndarray) -> np.ndarray:
        """Return (H, W) uint8 class map in [0..18] matching canonical_bgr size."""
        h, w = canonical_bgr.shape[:2]
        logits = self._run_logits(canonical_bgr)
        if h == 256 and w == 256:
            return np.argmax(np.ascontiguousarray(logits[:, ::2, ::2]), axis=0).astype(np.uint8)
        cls_map = np.argmax(logits, axis=0).astype(np.uint8)
        if h != 512 or w != 512:
            cls_map = cv2.resize(cls_map, (w, h), interpolation=cv2.INTER_NEAREST)
        return cls_map

    def parse_with_probs(
        self, canonical_bgr: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
        """Return (cls_map_u8, p_hair_f32, p_skin_f32) at canonical_bgr resolution via exact SIMD softmax."""
        h, w = canonical_bgr.shape[:2]
        logits = self._run_logits(canonical_bgr)
        if h == 512 and w == 512:
            logits_w = np.ascontiguousarray(logits, dtype=np.float32)
        else:
            logits_w = np.ascontiguousarray(logits[:, ::2, ::2], dtype=np.float32)

        cls_map = np.argmax(logits_w, axis=0).astype(np.uint8)
        l_max = np.max(logits_w, axis=0)
        shifted = logits_w - l_max[None, :, :]
        cv2.exp(shifted.reshape(shifted.shape[0], -1), dst=shifted.reshape(shifted.shape[0], -1))
        inv_denom = 1.0 / (np.sum(shifted, axis=0) + 1e-7)
        p_hair = (shifted[PARSE_HAIR] * inv_denom).astype(np.float32)
        p_skin = (shifted[PARSE_SKIN] * inv_denom).astype(np.float32)
        p_eye_brow = (
            (shifted[PARSE_L_EYE] + shifted[PARSE_R_EYE] + shifted[PARSE_L_BROW] + shifted[PARSE_R_BROW])
            * inv_denom
        ).astype(np.float32)

        if cls_map.shape != (h, w):
            cls_map = cv2.resize(cls_map, (w, h), interpolation=cv2.INTER_NEAREST)
            p_hair = cv2.resize(p_hair, (w, h), interpolation=cv2.INTER_LINEAR)
            p_skin = cv2.resize(p_skin, (w, h), interpolation=cv2.INTER_LINEAR)
            p_eye_brow = cv2.resize(p_eye_brow, (w, h), interpolation=cv2.INTER_LINEAR)
        self._last_p_eye_brow = np.ascontiguousarray(p_eye_brow)
        return cls_map, np.ascontiguousarray(p_hair), np.ascontiguousarray(p_skin)


class Landmark106Detector:
    """InsightFace 2d106det ONNX wrapper (~1.7ms/frame on CPU)."""

    def __init__(
        self,
        model_path: str,
        provider: str = "cpu",
        cpu_threads: int = 4,
    ) -> None:
        self.sess, self.active_providers = build_ort_session(
            model_path, provider=provider, cpu_threads=cpu_threads
        )
        self.input_name = self.sess.get_inputs()[0].name
        self.output_name = self.sess.get_outputs()[0].name

    def detect(self, img_bgr: np.ndarray, bbox: np.ndarray) -> np.ndarray:
        """Predict (106, 2) float32 landmarks in img_bgr pixel coordinates."""
        x1, y1, x2, y2 = [float(v) for v in bbox]
        bw = max(1.0, x2 - x1)
        bh = max(1.0, y2 - y1)
        cx = 0.5 * (x1 + x2)
        cy = 0.5 * (y1 + y2)
        scale = 192.0 / (max(bw, bh) * 1.5)
        M = np.array(
            [
                [scale, 0.0, 96.0 - cx * scale],
                [0.0, scale, 96.0 - cy * scale],
            ],
            dtype=np.float32,
        )
        crop = cv2.warpAffine(img_bgr, M, (192, 192), borderValue=0.0)
        blob = cv2.dnn.blobFromImage(crop, 1.0, (192, 192), (0.0, 0.0, 0.0), swapRB=True)
        pred = self.sess.run([self.output_name], {self.input_name: blob})[0][0].reshape(-1, 2)
        pts192 = (pred.astype(np.float32) + 1.0) * 96.0
        IM = cv2.invertAffineTransform(M)
        return transform_points(pts192, IM)


def _feather_mask(mask_f32: np.ndarray, radius_px: int = 8) -> np.ndarray:
    """Fast Gaussian feather of a [0, 1] float32 mask."""
    if radius_px <= 0:
        return np.clip(mask_f32, 0.0, 1.0).astype(np.float32)
    sigma = max(1.0, float(radius_px) * 0.45)
    k = max(3, int(radius_px) * 2 + 1)
    h, w = mask_f32.shape[:2]
    if h >= 256 and w >= 256 and radius_px >= 6:
        small = cv2.resize(mask_f32.astype(np.float32), (w // 2, h // 2), interpolation=cv2.INTER_AREA)
        ks = max(3, (k // 2) | 1)
        small = cv2.GaussianBlur(small, (ks, ks), sigma * 0.5)
        out = cv2.resize(small, (w, h), interpolation=cv2.INTER_LINEAR)
    else:
        out = cv2.GaussianBlur(mask_f32.astype(np.float32), (k, k), sigma)
    return np.clip(out, 0.0, 1.0).astype(np.float32)


def _poly_mask(shape: tuple[int, int], pts: np.ndarray) -> np.ndarray:
    m = np.zeros(shape, dtype=np.uint8)
    if pts.shape[0] >= 3:
        hull = cv2.convexHull(np.round(pts).astype(np.int32))
        cv2.fillConvexPoly(m, hull, 255)
    return (m > 0).astype(np.float32)


def _build_exclude_mask(parse_map: np.ndarray, lmk106: Optional[np.ndarray]) -> np.ndarray:
    """Build strict eye + mouth/lip exclusion mask (1.0 = protected, never overwritten)."""
    h, w = parse_map.shape[:2]
    sc = float(w) / 256.0
    eyes = ((parse_map == PARSE_L_EYE) | (parse_map == PARSE_R_EYE)).astype(np.uint8)
    mouth = (
        (parse_map == PARSE_MOUTH)
        | (parse_map == PARSE_U_LIP)
        | (parse_map == PARSE_L_LIP)
    ).astype(np.uint8)

    if lmk106 is not None and lmk106.shape == (106, 2):
        eyes = np.maximum(eyes, (_poly_mask((h, w), lmk106[LMK106_L_EYE]) > 0.5).astype(np.uint8))
        eyes = np.maximum(eyes, (_poly_mask((h, w), lmk106[LMK106_R_EYE]) > 0.5).astype(np.uint8))
        mouth = np.maximum(mouth, (_poly_mask((h, w), lmk106[LMK106_MOUTH]) > 0.5).astype(np.uint8))

    ke = max(5, int(round(7.0 * sc)) | 1)
    km = max(5, int(round(9.0 * sc)) | 1)
    k_eye = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (ke, ke))
    k_mouth = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (km, km))
    eyes_d = cv2.dilate(eyes, k_eye, iterations=1).astype(np.float32)
    mouth_d = cv2.dilate(mouth, k_mouth, iterations=1).astype(np.float32)
    excl = np.clip(np.maximum(eyes_d, mouth_d), 0.0, 1.0)
    return _feather_mask(excl, radius_px=max(2, int(round(3.0 * sc))))


def _build_periorbital_mask(
    shape: tuple[int, int],
    parse_map: Optional[np.ndarray],
    lmk106: Optional[np.ndarray],
    p_eye_brow: Optional[np.ndarray] = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Build hard + C1-feathered periorbital (eyes + upper eyelids + lower eye-bags + eye corners + brows) zone.

    Returns:
      hard_bool : (H, W) bool where displacement and stale RGB overwrites MUST be strictly 0
      soft_f32  : (H, W) float32 smooth exclusion in [0, 1], strictly 1.0 everywhere on hard_bool
    """
    h, w = int(shape[0]), int(shape[1])
    sc = float(w) / 256.0
    mask_u8 = np.zeros((h, w), dtype=np.uint8)

    if parse_map is not None:
        eb_cls = (
            (parse_map == PARSE_L_EYE)
            | (parse_map == PARSE_R_EYE)
            | (parse_map == PARSE_L_BROW)
            | (parse_map == PARSE_R_BROW)
        )
        mask_u8[eb_cls] = 255
    if p_eye_brow is not None and p_eye_brow.shape == (h, w):
        mask_u8[p_eye_brow > 0.08] = 255

    if lmk106 is not None and lmk106.shape == (106, 2):
        for eye_idx, brow_idx in ((LMK106_L_EYE, LMK106_L_BROW), (LMK106_R_EYE, LMK106_R_BROW)):
            eye_pts = lmk106[eye_idx].astype(np.float32)
            brow_pts = lmk106[brow_idx].astype(np.float32)
            # Convex hull of (eye U brow) covers eyeballs, upper eyelids, and full eyebrows seamlessly
            union_pts = np.vstack([eye_pts, brow_pts])
            hull = cv2.convexHull(np.round(union_pts).astype(np.int32))
            cv2.fillConvexPoly(mask_u8, hull, 255)
            # Explicit under-eye bag + inner/outer eye-corner padding around each eye
            ex0, ex1 = float(eye_pts[:, 0].min()), float(eye_pts[:, 0].max())
            ey0, ey1 = float(eye_pts[:, 1].min()), float(eye_pts[:, 1].max())
            by0 = float(brow_pts[:, 1].min())
            ew = max(4.0 * sc, ex1 - ex0)
            eh = max(3.0 * sc, ey1 - ey0)
            cx = int(round(0.5 * (ex0 + ex1)))
            cy_top = max(0.0, by0 - max(1.5 * sc, 0.15 * eh))
            cy_bot = min(float(h - 1), ey1 + max(4.0 * sc, 0.90 * eh))
            cy = int(round(0.5 * (cy_top + cy_bot)))
            ax_x = max(4, int(round(0.5 * ew + max(3.0 * sc, 0.38 * ew))))
            ax_y = max(4, int(round(0.5 * (cy_bot - cy_top))))
            cv2.ellipse(mask_u8, (cx, cy), (ax_x, ax_y), 0.0, 0.0, 360.0, 255, -1)

    kd = max(3, int(round(5.0 * sc)) | 1)
    k_dil = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (kd, kd))
    hard_u8 = cv2.dilate(mask_u8, k_dil, iterations=1)
    hard_bool = hard_u8 > 0
    soft_f32 = _feather_mask(hard_bool.astype(np.float32), radius_px=max(3, int(round(5.0 * sc))))
    soft_f32[hard_bool] = 1.0
    return hard_bool, soft_f32


def _hist_median_u8(ch_u8: np.ndarray, mask_u8: np.ndarray, default: float = 128.0) -> float:
    """Fast 256-bin histogram median on masked uint8 channel (~0.02ms vs ~1.5ms np.median)."""
    hist = cv2.calcHist([ch_u8], [0], mask_u8, [256], [0, 256]).ravel()
    total = float(hist.sum())
    if total < 16.0:
        return default
    cdf = np.cumsum(hist)
    return float(np.searchsorted(cdf, 0.5 * total))


def _detect_beard_mask(
    canonical_bgr: np.ndarray,
    parse_map: np.ndarray,
    lmk106: Optional[np.ndarray],
    exclude_mask: np.ndarray,
) -> np.ndarray:
    """Generic facial-hair detector: lower-face dark high-frequency pixels vs upper-face skin."""
    h, w = canonical_bgr.shape[:2]
    lab = cv2.cvtColor(canonical_bgr, cv2.COLOR_BGR2LAB).astype(np.float32)
    L = lab[:, :, 0]
    a = lab[:, :, 1]
    b = lab[:, :, 2]

    skin = (parse_map == PARSE_SKIN).astype(np.uint8)
    if lmk106 is not None and lmk106.shape == (106, 2):
        eye_y = float(0.5 * (lmk106[LMK106_L_EYE, 1].mean() + lmk106[LMK106_R_EYE, 1].mean()))
        nose_tip_y = float(lmk106[LMK106_NOSE, 1].max())
        chin_y = float(lmk106[LMK106_JAW, 1].max())
        jaw_poly = _poly_mask((h, w), lmk106[LMK106_JAW])
    else:
        eye_y = h * 0.54
        nose_tip_y = h * 0.65
        chin_y = h * 0.84
        jaw_poly = skin.astype(np.float32)

    yy, xx = np.indices((h, w), dtype=np.float32)
    upper_skin = (
        (parse_map == PARSE_SKIN)
        & (yy >= eye_y - 0.14 * h)
        & (yy <= nose_tip_y - 0.015 * h)
        & (exclude_mask < 0.1)
    )
    if int(upper_skin.sum()) < 160:
        upper_skin = (parse_map == PARSE_SKIN) & (yy <= nose_tip_y) & (exclude_mask < 0.1)
    if int(upper_skin.sum()) < 50:
        return np.zeros((h, w), dtype=np.float32)

    L_ref = float(np.percentile(L[upper_skin], 55))
    L_iqr = max(6.0, float(np.percentile(L[upper_skin], 75) - np.percentile(L[upper_skin], 25)))
    a_ref = float(np.median(a[upper_skin]))
    b_ref = float(np.median(b[upper_skin]))

    k_jaw = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (19, 19))
    jaw_dil = cv2.dilate((jaw_poly > 0.5).astype(np.uint8), k_jaw, iterations=1)
    face_support = (
        (parse_map == PARSE_SKIN)
        | ((parse_map == PARSE_HAIR) & (jaw_dil > 0) & (yy > eye_y + 0.03 * h))
        | ((parse_map == PARSE_NECK) & (jaw_dil > 0) & (yy <= chin_y + 0.035 * h))
    )

    face_cx = float(w) * 0.50 if lmk106 is None else float(lmk106[LMK106_NOSE, 0].mean())
    face_half_w = float(w) * 0.15 if lmk106 is None else max(35.0, 0.5 * float(lmk106[LMK106_JAW, 0].max() - lmk106[LMK106_JAW, 0].min()))
    dx_norm = np.clip(np.abs(xx - face_cx) / max(1.0, face_half_w), 0.0, 1.2)
    upper_cut_y = (nose_tip_y - 0.012 * h) - (dx_norm ** 2) * (0.08 * h)
    nose_dil = cv2.dilate((parse_map == PARSE_NOSE).astype(np.uint8), cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (7, 7)))

    candidate = (
        face_support
        & (jaw_dil > 0)
        & (yy >= upper_cut_y)
        & (yy <= chin_y + 0.04 * h)
        & (nose_dil == 0)
        & (exclude_mask < 0.25)
    )
    if int(candidate.sum()) < 80:
        return np.zeros((h, w), dtype=np.float32)

    gray = cv2.cvtColor(canonical_bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    grad_mag = cv2.GaussianBlur(np.hypot(gx, gy), (9, 9), 2.5)
    grad_ref = float(np.percentile(grad_mag[upper_skin], 75)) + 6.0

    dark_delta = L_ref - L
    chroma_dist = np.hypot(a - a_ref, b - b_ref)
    dark_thresh = max(24.0, 1.8 * L_iqr)
    stubble_thresh = max(16.0, 1.2 * L_iqr)

    strong_beard = (dark_delta > dark_thresh) & (L < L_ref - 20.0)
    textured_beard = (dark_delta > stubble_thresh) & (
        (grad_mag > grad_ref * 1.25) | (chroma_dist > 10.0)
    )
    raw = (candidate & (strong_beard | textured_beard)).astype(np.uint8)

    k_open = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))
    k_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (11, 11))
    clean = cv2.morphologyEx(raw, cv2.MORPH_OPEN, k_open)
    clean = cv2.morphologyEx(clean, cv2.MORPH_CLOSE, k_close)
    clean = (clean > 0) & candidate

    num_lbl, labels, stats, _ = cv2.connectedComponentsWithStats(clean.astype(np.uint8), connectivity=8)
    min_blob = max(140, int(0.006 * float(candidate.sum())))
    kept = np.zeros((h, w), dtype=np.uint8)
    for lbl in range(1, num_lbl):
        if int(stats[lbl, cv2.CC_STAT_AREA]) >= min_blob:
            kept[labels == lbl] = 1

    if int(kept.sum()) < 260 or float(kept.sum()) / max(1.0, float(candidate.sum())) < 0.03:
        return np.zeros((h, w), dtype=np.float32)

    soft = _feather_mask(kept.astype(np.float32), radius_px=4)
    soft *= (1.0 - exclude_mask)
    return np.clip(soft, 0.0, 1.0).astype(np.float32)


def compute_lab_skin_stats(canonical_bgr: np.ndarray, skin_mask: np.ndarray) -> dict:
    """Compute CIE Lab mean, std, and 256-bin normalized CDF per channel on clean skin."""
    lab = cv2.cvtColor(canonical_bgr, cv2.COLOR_BGR2LAB)
    sel = skin_mask > 0.5
    if int(sel.sum()) < 64:
        sel = np.ones(skin_mask.shape, dtype=bool)
    vals = lab[sel].astype(np.float32)
    means = vals.mean(axis=0).tolist()
    stds = (vals.std(axis=0) + 1e-4).tolist()
    cdfs = []
    for ch in range(3):
        hist = np.bincount(lab[:, :, ch][sel], minlength=256).astype(np.float64)
        cdf = np.cumsum(hist)
        cdf /= max(1.0, float(cdf[-1]))
        cdfs.append(cdf.astype(np.float32).tolist())
    return {
        "lab_mean": [round(float(x), 4) for x in means],
        "lab_std": [round(float(x), 4) for x in stds],
        "lab_cdf": cdfs,
        "pixel_count": int(sel.sum()),
    }


def _match_lab_histogram_channel(
    src_ch: np.ndarray,
    src_sel: np.ndarray,
    target_cdf: np.ndarray,
    strength: float,
    max_shift: float = 38.0,
) -> np.ndarray:
    """Match uint8 Lab channel histogram of src_ch[src_sel] to target_cdf with bounded shift."""
    if strength <= 0.0 or int(src_sel.sum()) < 32:
        return src_ch.astype(np.float32)
    hist = np.bincount(src_ch[src_sel], minlength=256).astype(np.float64)
    cdf = np.cumsum(hist)
    cdf /= max(1.0, float(cdf[-1]))
    lut = np.searchsorted(target_cdf, cdf).astype(np.float32)
    lut = np.clip(lut, 0.0, 255.0)
    idx = np.arange(256, dtype=np.float32)
    delta = np.clip(lut - idx, -max_shift, max_shift)
    blended_lut = np.clip(idx + strength * delta, 0.0, 255.0)
    return blended_lut[src_ch]


def _match_lab_stats_bgr(
    bgr: np.ndarray,
    mask_u8: np.ndarray,
    target_skin_stats: dict,
    *,
    l_strength: float = 0.72,
    ab_strength: float = 0.92,
    precomputed_lab: Optional[np.ndarray] = None,
) -> np.ndarray:
    """Match BGR image's Lab histogram on masked region toward target_skin_stats via fast 256-entry LUT."""
    sel = mask_u8 > 0
    if int(sel.sum()) < 32:
        return bgr
    lab = precomputed_lab if precomputed_lab is not None else cv2.cvtColor(bgr, cv2.COLOR_BGR2LAB)
    cdfs = [np.asarray(c, dtype=np.float32) for c in target_skin_stats["lab_cdf"]]
    idx = np.arange(256, dtype=np.float32)
    lut = np.empty((1, 256, 3), dtype=np.uint8)
    for ch, (st, ms) in enumerate(((l_strength, 42.0), (ab_strength, 28.0), (ab_strength, 28.0))):
        if st <= 0.0:
            lut[0, :, ch] = idx.astype(np.uint8)
            continue
        hist = np.bincount(lab[:, :, ch][sel], minlength=256).astype(np.float64)
        cdf = np.cumsum(hist)
        cdf /= max(1.0, float(cdf[-1]))
        mapped = np.clip(np.searchsorted(cdfs[ch], cdf).astype(np.float32), 0.0, 255.0)
        delta = np.clip(mapped - idx, -ms, ms)
        lut[0, :, ch] = np.clip(np.rint(idx + st * delta), 0.0, 255.0).astype(np.uint8)
    out_lab = cv2.LUT(lab, lut)
    return cv2.cvtColor(out_lab, cv2.COLOR_LAB2BGR)


def _inward_silhouette_alpha(sil_bool: np.ndarray, edge_px: float = 5.0) -> np.ndarray:
    """Compute inward-only soft alpha ramp [0, 1] strictly inside sil_bool (0.0 everywhere outside).

    Guarantees outer pixels have weight == 0.0 and transition width <= edge_px (<= 6px).
    """
    edge = max(1.0, min(6.0, float(edge_px)))
    u8 = sil_bool.astype(np.uint8)
    if cv2.countNonZero(u8) == 0:
        return np.zeros(sil_bool.shape, dtype=np.float32)
    dist = cv2.distanceTransform(u8, cv2.DIST_L2, 5)
    alpha = np.clip(dist / edge, 0.0, 1.0).astype(np.float32)
    alpha[~sil_bool] = 0.0
    return alpha


def _inward_mask_alpha(
    mask_f32: np.ndarray,
    sil_bool: np.ndarray,
    edge_px: float = 4.0,
    thresh: float = 0.35,
) -> np.ndarray:
    """Pure distance-transform inward ramp strictly inside (mask_f32 > thresh) & sil_bool.

    Zero outward Gaussian expansion; transition width is bounded to [1, 6] px inward.
    """
    edge = max(1.0, min(6.0, float(edge_px)))
    clipped = np.clip(mask_f32, 0.0, 1.0).astype(np.float32)
    support = (clipped > float(thresh)) & sil_bool
    u8 = support.astype(np.uint8)
    if cv2.countNonZero(u8) == 0:
        return np.zeros(sil_bool.shape, dtype=np.float32)
    dist = cv2.distanceTransform(u8, cv2.DIST_L2, 5)
    ramp = np.clip(dist / edge, 0.0, 1.0).astype(np.float32)
    alpha = np.minimum(ramp, clipped)
    alpha[~support] = 0.0
    return alpha


def _soft_mask_inside(mask_f32: np.ndarray, sil_alpha: np.ndarray, edge_px: int = 4) -> np.ndarray:
    """Create tight inward-only soft edge (<= 6px) strictly inside silhouette alpha (zero outward bleed)."""
    sil_bool = sil_alpha > 0.0
    inward = _inward_mask_alpha(mask_f32, sil_bool, edge_px=min(6.0, max(1.0, float(edge_px))))
    return np.clip(inward * np.clip(sil_alpha, 0.0, 1.0), 0.0, 1.0).astype(np.float32)


def _norm_conv_fill(img_f: np.ndarray, seed_bool: np.ndarray) -> np.ndarray:
    """Two-scale normalized convolution extending seed_bool foreground colors outward."""
    seed_f = seed_bool.astype(np.float32)
    num_near = cv2.GaussianBlur(img_f * seed_f[:, :, None], (0, 0), 3.0)
    den_near = cv2.GaussianBlur(seed_f, (0, 0), 3.0)
    num_far = cv2.GaussianBlur(img_f * seed_f[:, :, None], (0, 0), 10.0)
    den_far = cv2.GaussianBlur(seed_f, (0, 0), 10.0)
    filled = img_f.copy()
    valid_far = den_far > 1e-4
    filled[valid_far] = num_far[valid_far] / den_far[valid_far, None]
    valid_near = den_near > 1e-3
    filled[valid_near] = num_near[valid_near] / den_near[valid_near, None]
    return filled


def _defringe_source_bgr(
    canonical_bgr: np.ndarray,
    parse_map: np.ndarray,
    erode_px: int = 3,
) -> np.ndarray:
    """Erode source foreground by 2-3px before defringing so studio white backdrop never bleeds into hair edges.

    1. Erodes fg=(parse_map != PARSE_BG) by erode_px (default 3px) so anti-aliased white studio fringes
       misclassified inside PARSE_HAIR / silhouette borders are discarded before outward color fill.
    2. Fills eroded hair rim and hair-adjacent background purely from eroded hair core (prevents both
       white backdrop and bright skin from contaminating hair outer edges).
    3. Keeps true interior foreground core bit-identical.
    """
    fg_raw = parse_map != PARSE_BG
    bg_sel = parse_map == PARSE_BG
    if int(fg_raw.sum()) < 200 or int(bg_sel.sum()) < 50:
        return canonical_bgr.copy()

    r = max(2, min(3, int(erode_px)))
    k_erode = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (r * 2 + 1, r * 2 + 1))
    fg_core = cv2.erode(fg_raw.astype(np.uint8), k_erode, iterations=1) > 0
    if int(fg_core.sum()) < 64:
        fg_core = fg_raw

    img_f = canonical_bgr.astype(np.float32)
    fg_filled = _norm_conv_fill(img_f, fg_core)

    out = canonical_bgr.copy()
    replace_mask = ~fg_core
    out[replace_mask] = np.clip(np.rint(fg_filled[replace_mask]), 0.0, 255.0).astype(np.uint8)

    # Dedicated eroded-hair defringe so hair border and hair-adjacent BG only inherit clean dark hair color
    hair_raw = parse_map == PARSE_HAIR
    if int(hair_raw.sum()) >= 120:
        hair_core = cv2.erode(hair_raw.astype(np.uint8), k_erode, iterations=1) > 0
        if int(hair_core.sum()) >= 64:
            hair_filled = _norm_conv_fill(img_f, hair_core)
            non_hair_fg = fg_core & (~hair_raw)
            dist_hair = cv2.distanceTransform((~hair_raw).astype(np.uint8), cv2.DIST_L2, 5)
            if int(non_hair_fg.sum()) >= 32:
                dist_other = cv2.distanceTransform((~non_hair_fg).astype(np.uint8), cv2.DIST_L2, 5)
                bg_near_hair = bg_sel & (dist_hair <= dist_other)
            else:
                bg_near_hair = bg_sel
            hair_replace = (hair_raw & (~fg_core)) | (hair_raw & (~hair_core) & (dist_hair <= float(r + 1))) | bg_near_hair
            out[hair_replace] = np.clip(np.rint(hair_filled[hair_replace]), 0.0, 255.0).astype(np.uint8)
    return out


def extract_feature_masks(
    canonical_bgr: np.ndarray,
    parse_map: np.ndarray,
    lmk106: Optional[np.ndarray],
) -> tuple[dict[str, np.ndarray], np.ndarray, dict]:
    """Extract all 6 generic feature masks + exclude mask + Lab skin stats in canonical space."""
    h, w = parse_map.shape[:2]
    exclude = _build_exclude_mask(parse_map, lmk106)

    hair = (parse_map == PARSE_HAIR).astype(np.float32)
    brow = ((parse_map == PARSE_L_BROW) | (parse_map == PARSE_R_BROW)).astype(np.float32)
    if float(brow.sum()) > 10.0:
        brow = cv2.dilate(brow, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5)), iterations=1)
    brow = np.clip(brow * (1.0 - exclude), 0.0, 1.0)

    glasses = (parse_map == PARSE_GLASSES).astype(np.float32)
    if float(glasses.sum()) < 150.0:
        glasses = np.zeros((h, w), dtype=np.float32)

    beard = _detect_beard_mask(canonical_bgr, parse_map, lmk106, exclude)

    face_solid = (
        (parse_map == PARSE_SKIN)
        | (parse_map == PARSE_NOSE)
        | (parse_map == PARSE_L_BROW)
        | (parse_map == PARSE_R_BROW)
        | (beard > 0.35)
    ).astype(np.float32)
    shape = cv2.morphologyEx(
        (face_solid > 0.5).astype(np.uint8),
        cv2.MORPH_CLOSE,
        cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (9, 9)),
    ).astype(np.float32)

    skin = (
        ((parse_map == PARSE_SKIN) | (parse_map == PARSE_NOSE))
        & (beard < 0.35)
        & (exclude < 0.25)
    ).astype(np.float32)

    skin_stats = compute_lab_skin_stats(canonical_bgr, skin)

    masks = {
        "hair": hair.astype(np.float32),
        "beard": beard.astype(np.float32),
        "brow": brow.astype(np.float32),
        "glasses": glasses.astype(np.float32),
        "shape": shape.astype(np.float32),
        "skin": skin.astype(np.float32),
    }
    return masks, exclude.astype(np.float32), skin_stats


def _build_tps_control_points(
    lmk106: np.ndarray,
    parse_map: np.ndarray,
    size: int = DEFAULT_CANONICAL_SIZE,
) -> np.ndarray:
    """Construct well-conditioned TPS anchor points from 106 landmarks + forehead/crown/corners."""
    base = lmk106[_TPS_LMK_INDICES].astype(np.float32)

    # Anchor forehead / crown on eye-to-mouth vertical height (respects facial proportions & invariant to beard!)
    l_eye_c = lmk106[LMK106_L_EYE].mean(axis=0)
    r_eye_c = lmk106[LMK106_R_EYE].mean(axis=0)
    eye_mid = 0.5 * (l_eye_c + r_eye_c)
    mouth_mid = lmk106[LMK106_MOUTH].mean(axis=0)
    l_brow_top = lmk106[LMK106_L_BROW].mean(axis=0)
    r_brow_top = lmk106[LMK106_R_BROW].mean(axis=0)
    brow_mid = 0.5 * (l_brow_top + r_brow_top)

    # Vertical face height derived from eye_mid -> mouth_mid (ratio ~0.64 of eye-to-chin)
    face_h = max(50.0, float(np.linalg.norm(mouth_mid - eye_mid)) / 0.64)
    up_vec = eye_mid - mouth_mid
    up_unit = up_vec / max(1e-6, float(np.linalg.norm(up_vec)))
    right_vec = r_eye_c - l_eye_c
    right_unit = right_vec / max(1e-6, float(np.linalg.norm(right_vec)))

    extra = [
        brow_mid + up_unit * (0.45 * face_h),
        brow_mid + up_unit * (0.40 * face_h) - right_unit * (0.48 * face_h),
        brow_mid + up_unit * (0.40 * face_h) + right_unit * (0.48 * face_h),
        brow_mid + up_unit * (0.95 * face_h),
        brow_mid + up_unit * (0.80 * face_h) - right_unit * (0.62 * face_h),
        brow_mid + up_unit * (0.80 * face_h) + right_unit * (0.62 * face_h),
        np.array([0.0, 0.0], dtype=np.float32),
        np.array([float(size - 1), 0.0], dtype=np.float32),
        np.array([0.0, float(size - 1)], dtype=np.float32),
        np.array([float(size - 1), float(size - 1)], dtype=np.float32),
        np.array([float(size) * 0.5, 0.0], dtype=np.float32),
        np.array([float(size) * 0.5, float(size - 1)], dtype=np.float32),
        np.array([0.0, float(size) * 0.5], dtype=np.float32),
        np.array([float(size - 1), float(size) * 0.5], dtype=np.float32),
    ]
    pts = np.vstack([base, np.stack(extra, axis=0)]).astype(np.float32)
    pts[:, 0] = np.clip(pts[:, 0], 0.0, float(size - 1))
    pts[:, 1] = np.clip(pts[:, 1], 0.0, float(size - 1))
    return pts


def compute_tps_remap(
    src_pts: np.ndarray,
    dst_pts: np.ndarray,
    size: int = DEFAULT_WORK_SIZE,
    grid_res: int = 16,
    smoothing: float = 3.0,
) -> tuple[np.ndarray, np.ndarray]:
    """Compute inverse TPS warp maps (dst -> src) via fast vectorized NumPy linear solve (~0.25ms)."""
    pts_d = np.asarray(dst_pts, dtype=np.float64)
    disp = (np.asarray(src_pts, dtype=np.float64) - pts_d)
    n = pts_d.shape[0]

    # Pairwise TPS kernel K_ij = r^2 * log(r) = 0.5 * r^2 * log(r^2)
    diff = pts_d[:, None, :] - pts_d[None, :, :]
    r2 = np.sum(diff * diff, axis=2)
    with np.errstate(divide="ignore", invalid="ignore"):
        K = np.where(r2 > 1e-12, 0.5 * r2 * np.log(np.maximum(r2, 1e-12)), 0.0)
    if smoothing > 0.0:
        K[np.diag_indices(n)] += float(smoothing)

    A = np.zeros((n + 3, n + 3), dtype=np.float64)
    A[:n, :n] = K
    A[:n, n] = 1.0
    A[:n, n + 1 : n + 3] = pts_d
    A[n, :n] = 1.0
    A[n + 1 : n + 3, :n] = pts_d.T
    A[n:, n:] = np.eye(3, dtype=np.float64) * 1e-8

    rhs = np.zeros((n + 3, 2), dtype=np.float64)
    rhs[:n, :] = disp
    try:
        coeffs = np.linalg.solve(A, rhs)
    except np.linalg.LinAlgError:
        coeffs, _, _, _ = np.linalg.lstsq(A, rhs, rcond=None)

    q_key = (int(size), int(grid_res))
    query = _TPS_QUERY_CACHE.get(q_key)
    if query is None:
        coords = np.linspace(0.0, float(size - 1), grid_res, dtype=np.float64)
        gx, gy = np.meshgrid(coords, coords)
        query = np.ascontiguousarray(np.stack([gx.ravel(), gy.ravel()], axis=-1))
        _TPS_QUERY_CACHE[q_key] = query

    q_diff = query[:, None, :] - pts_d[None, :, :]
    q_r2 = np.sum(q_diff * q_diff, axis=2)
    with np.errstate(divide="ignore", invalid="ignore"):
        U = np.where(q_r2 > 1e-12, 0.5 * q_r2 * np.log(np.maximum(q_r2, 1e-12)), 0.0)
    pred = (
        U @ coeffs[:n, :]
        + coeffs[n : n + 1, :]
        + query @ coeffs[n + 1 : n + 3, :]
    ).reshape(grid_res, grid_res, 2)

    max_disp = float(size) * 0.25
    dx_small = np.clip(pred[:, :, 0].astype(np.float32), -max_disp, max_disp)
    dy_small = np.clip(pred[:, :, 1].astype(np.float32), -max_disp, max_disp)

    dx = cv2.resize(dx_small, (size, size), interpolation=cv2.INTER_LINEAR)
    dy = cv2.resize(dy_small, (size, size), interpolation=cv2.INTER_LINEAR)
    full_x, full_y = _get_meshgrid(size)
    map_x = np.clip(full_x + dx, 0.0, float(size - 1))
    map_y = np.clip(full_y + dy, 0.0, float(size - 1))
    return map_x, map_y


def _smooth_1d_gaussian(vals: np.ndarray, sigma: float) -> np.ndarray:
    """Fast 1D Gaussian smoothing using OpenCV (reflect boundary)."""
    if sigma <= 0.1 or vals.size < 3:
        return vals.astype(np.float32, copy=True)
    row = np.ascontiguousarray(vals.astype(np.float32)[None, :])
    return cv2.GaussianBlur(row, (0, 0), float(sigma), borderType=cv2.BORDER_REPLICATE)[0]


def _smooth_1d_median(vals: np.ndarray, ksize: int = 5) -> np.ndarray:
    """Fast 1D median filter to suppress isolated single-column segmentation spikes."""
    n = vals.size
    if ksize < 3 or n < ksize:
        return vals.astype(np.float32, copy=True)
    r = ksize // 2
    padded = np.pad(vals.astype(np.float32), r, mode="edge")
    windows = np.lib.stride_tricks.sliding_window_view(padded, ksize)
    return np.median(windows, axis=1).astype(np.float32)


def _build_brow_curve(lmk_canon: np.ndarray, sz: int) -> np.ndarray:
    """Construct a smooth per-column brow-arch upper curve y_brow(x) (zero horizontal cut)."""
    xs_grid = np.arange(sz, dtype=np.float32)
    if lmk_canon is None or lmk_canon.shape != (106, 2):
        return np.full(sz, float(sz) * 0.44, dtype=np.float32)

    brow_pts = np.vstack([lmk_canon[LMK106_L_BROW], lmk_canon[LMK106_R_BROW]]).astype(np.float32)
    # Keep upper envelope per x-bin so brow curve tracks real head roll/tilt & arch
    order = np.argsort(brow_pts[:, 0])
    bx = brow_pts[order, 0]
    by = brow_pts[order, 1]
    # Bin nearby points into ~10 anchors along brow span and take upper (min y)
    x_min, x_max = float(bx[0]), float(bx[-1])
    if (x_max - x_min) < 4.0:
        return np.full(sz, float(by.min()), dtype=np.float32)
    edges = np.linspace(x_min, x_max, 9)
    ax: list[float] = []
    ay: list[float] = []
    for i in range(len(edges) - 1):
        sel = (bx >= edges[i]) & (bx <= edges[i + 1] + 1e-3)
        if np.any(sel):
            ax.append(float(bx[sel].mean()))
            ay.append(float(by[sel].min()))
    if len(ax) < 2:
        return np.full(sz, float(by.min()), dtype=np.float32)
    curve = np.interp(xs_grid, np.asarray(ax, dtype=np.float32), np.asarray(ay, dtype=np.float32)).astype(np.float32)
    return _smooth_1d_gaussian(curve, max(2.0, float(sz) * 0.03))


def extract_hairline_contour(
    p_hair: np.ndarray,
    p_skin: np.ndarray,
    lmk_canon: Optional[np.ndarray],
    *,
    brow_curve: Optional[np.ndarray] = None,
) -> tuple[np.ndarray, np.ndarray]:
    """Extract sub-pixel PARSE_SKIN <-> PARSE_HAIR hairline curve y(x) via per-column p_hair - p_skin = 0 zero-crossing.

    Returns:
      y_curve : (W,) float32 sub-pixel y coordinate per column (interpolated across invalid edges)
      valid   : (W,) bool True where a real hair->skin crossing exists above the brow curve
    """
    h, w = p_hair.shape[:2]
    sc = float(w) / 256.0
    if brow_curve is None:
        brow_curve = _build_brow_curve(lmk_canon, w)

    # Horizontal scan span bounded to real face width + temple margin
    if lmk_canon is not None and lmk_canon.shape == (106, 2):
        jaw_x = lmk_canon[LMK106_JAW, 0]
        brow_x = np.concatenate([lmk_canon[LMK106_L_BROW, 0], lmk_canon[LMK106_R_BROW, 0]])
        x_lo = max(2, int(np.floor(min(float(jaw_x.min()), float(brow_x.min())) - 6.0 * sc)))
        x_hi = min(w - 3, int(np.ceil(max(float(jaw_x.max()), float(brow_x.max())) + 6.0 * sc)))
    else:
        x_lo, x_hi = max(2, int(0.15 * w)), min(w - 3, int(0.85 * w))

    diff = (p_hair - p_skin).astype(np.float32)
    pair_sum = (p_hair + p_skin).astype(np.float32)
    y_raw = np.full(w, np.nan, dtype=np.float32)
    valid = np.zeros(w, dtype=bool)
    brow_margin = max(2.0, 4.0 * sc)
    min_hair_px = max(2, int(round(3.0 * sc)))
    sk_win = max(3, int(round(4.0 * sc)))

    # Vectorized 2D zero-crossing scan across the forehead slice [x_lo : x_hi + 1] (~0.15ms vs ~3.0ms Python loop)
    sl = slice(x_lo, x_hi + 1)
    y_lim_arr = np.floor(brow_curve[sl] - brow_margin).astype(np.int32)
    y_max_scan = int(min(h - 2, max(0, int(y_lim_arr.max()))))
    if y_max_scan >= 6:
        ys_col = np.arange(y_max_scan + 1, dtype=np.int32)[:, None]
        above_brow = ys_col <= y_lim_arr[None, :]
        sub_h = p_hair[: y_max_scan + 1, sl]
        sub_sk = p_skin[: y_max_scan + 1, sl]
        sub_d = diff[: y_max_scan + 1, sl]
        sub_s = pair_sum[: y_max_scan + 1, sl]

        col_ok = (
            (y_lim_arr >= 6)
            & (((sub_h > 0.35) & above_brow).sum(axis=0) >= min_hair_px)
            & (((sub_sk > 0.35) & above_brow).sum(axis=0) >= min_hair_px)
        )
        # Hair -> skin downward crossings where skin continues immediately below
        # Fast cumulative sum for sliding mean of skin over [y+1 .. y+sk_win]
        sk_pad = np.zeros((y_max_scan + 2, sub_sk.shape[1]), dtype=np.float32)
        sk_pad[1:] = np.cumsum(sub_sk, axis=0)
        y_idx = np.arange(y_max_scan, dtype=np.int32)[:, None]
        y_end = np.minimum(y_lim_arr[None, :] + 1, y_idx + 1 + sk_win)
        y_end = np.maximum(y_end, y_idx + 1)
        sk_below_mean = (sk_pad[y_end, np.arange(sub_sk.shape[1])[None, :]] - sk_pad[y_idx + 1, np.arange(sub_sk.shape[1])[None, :]]) / np.maximum(1, y_end - (y_idx + 1))

        cross_2d = (
            above_brow[:-1]
            & (sub_d[:-1] >= 0.0)
            & (sub_d[1:] < 0.0)
            & (sub_s[:-1] > 0.35)
            & (sub_s[1:] > 0.35)
            & (sk_below_mean > 0.35)
            & col_ok[None, :]
        )
        has_cross = np.any(cross_2d, axis=0)
        if np.any(has_cross):
            # Pick the lowest valid crossing per column (max row index)
            rev_first = np.argmax(cross_2d[::-1, :], axis=0)
            chosen_y = (y_max_scan - 1) - rev_first
            cols_hit = np.flatnonzero(has_cross)
            cy = chosen_y[cols_hit]
            d0 = sub_d[cy, cols_hit]
            d1 = sub_d[cy + 1, cols_hit]
            frac = np.clip(d0 / np.maximum(1e-6, d0 - d1), 0.0, 1.0)
            xs_hit = x_lo + cols_hit
            y_raw[xs_hit] = cy.astype(np.float32) + frac.astype(np.float32)
            valid[xs_hit] = True

    if int(valid.sum()) < max(8, int(round(10.0 * sc))):
        return np.zeros(w, dtype=np.float32), np.zeros(w, dtype=bool)

    # Bridge tiny 1-4px segmentation gaps before keeping the main forehead contour run
    max_gap = max(2, int(round(4.0 * sc)))
    xs_v = np.where(valid)[0]
    for i in range(xs_v.size - 1):
        g = int(xs_v[i + 1] - xs_v[i])
        if 1 < g <= max_gap:
            x0, x1 = int(xs_v[i]), int(xs_v[i + 1])
            y_raw[x0 + 1 : x1] = np.linspace(y_raw[x0], y_raw[x1], g + 1, dtype=np.float32)[1:-1]
            valid[x0 + 1 : x1] = True

    # Keep largest contiguous valid contour span (reject stray ear/sideburn fragments)
    best_s, best_e = 0, 0
    cur_s = -1
    for x in range(w):
        if valid[x]:
            if cur_s < 0:
                cur_s = x
        elif cur_s >= 0:
            if (x - cur_s) > (best_e - best_s):
                best_s, best_e = cur_s, x
            cur_s = -1
    if cur_s >= 0 and (w - cur_s) > (best_e - best_s):
        best_s, best_e = cur_s, w

    clean_valid = np.zeros(w, dtype=bool)
    if (best_e - best_s) < max(8, int(round(10.0 * sc))):
        return np.zeros(w, dtype=np.float32), clean_valid
    clean_valid[best_s:best_e] = True

    seg = y_raw[best_s:best_e].copy()
    seg = _smooth_1d_median(seg, ksize=5)
    seg = _smooth_1d_gaussian(seg, max(1.8, 2.6 * sc))
    y_out = np.empty(w, dtype=np.float32)
    y_out[best_s:best_e] = seg
    y_out[:best_s] = seg[0]
    y_out[best_e:] = seg[-1]
    return y_out, clean_valid


def compute_hairline_contour_warp(
    p_hair_tgt: np.ndarray,
    p_skin_tgt: np.ndarray,
    p_hair_src: np.ndarray,
    p_skin_src: np.ndarray,
    lmk_canon: Optional[np.ndarray],
    *,
    eye_brow_hard: Optional[np.ndarray] = None,
    eye_brow_soft: Optional[np.ndarray] = None,
    lam: float = 0.65,
    max_shift_256: float = 7.0,
    r_hair_256: float = 7.2,
    r_skin_256: float = 20.0,
    min_det_floor: float = 0.68,
    max_det_ceil: float = 1.26,
) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict]:
    """Build a C1-continuous, diffeomorphic (det(J) >= min_det_floor) hairline-only geometric remap.

    Zero color transfer, zero flat-band masks, zero horizontal brow cutoff, bit-exact crown core (>16px@512),
    and hard zero-displacement + remap-sampling boundary guard over eyes, eyelids, eye-bags, and eyebrows.
    """
    h, w = p_hair_tgt.shape[:2]
    sc = float(w) / 256.0
    gx, gy = _get_meshgrid(w)
    brow_curve = _build_brow_curve(lmk_canon, w)

    y_tgt, v_tgt = extract_hairline_contour(p_hair_tgt, p_skin_tgt, lmk_canon, brow_curve=brow_curve)
    y_src, v_src = extract_hairline_contour(p_hair_src, p_skin_src, lmk_canon, brow_curve=brow_curve)

    overlap = v_tgt & v_src
    xs_ov = np.where(overlap)[0]
    diag: dict = {
        "jacobian_min_det": 1.0,
        "max_shift_px": 0.0,
        "curve_to_512_scale": 512.0 / float(w),
        "xs_valid": xs_ov.tolist(),
        "y_tgt": y_tgt[xs_ov].tolist() if xs_ov.size else [],
        "y_src": y_src[xs_ov].tolist() if xs_ov.size else [],
        "active": False,
    }
    if xs_ov.size < max(10, int(round(12.0 * sc))):
        return gx, gy, np.zeros((h, w), dtype=np.float32), diag

    x0, x1 = int(xs_ov[0]), int(xs_ov[-1])
    span = max(1, x1 - x0)

    # Bounded per-column hairline shift Δy(x) = clip(λ * (y_src - y_tgt), ±max_shift)
    max_shift = float(max_shift_256) * sc
    raw_shift = np.zeros(w, dtype=np.float32)
    raw_shift[overlap] = np.clip(float(lam) * (y_src[overlap] - y_tgt[overlap]), -max_shift, max_shift)

    # Smooth along x and apply C1 cosine taper over outer 20% at both temple endpoints
    shift_1d = _smooth_1d_gaussian(raw_shift, max(3.5, 5.5 * sc))
    taper_w = max(4.0, 0.20 * float(span))
    xs_f = np.arange(w, dtype=np.float32)
    t_l = np.clip((xs_f - float(x0)) / taper_w, 0.0, 1.0)
    t_r = np.clip((float(x1) - xs_f) / taper_w, 0.0, 1.0)
    taper = (0.5 - 0.5 * np.cos(np.pi * t_l)) * (0.5 - 0.5 * np.cos(np.pi * t_r))
    taper[:x0] = 0.0
    taper[x1 + 1 :] = 0.0
    shift_1d *= taper

    if float(np.max(np.abs(shift_1d))) < 0.25 * sc:
        return gx, gy, np.zeros((h, w), dtype=np.float32), diag

    # Local unit normal (nx, ny) pointing downward from curved hairline y_tgt(x)
    ty = np.gradient(_smooth_1d_gaussian(y_tgt, max(2.5, 4.0 * sc))).astype(np.float32)
    inv_norm = 1.0 / np.hypot(1.0, ty)
    nx_1d = (-ty * inv_norm).astype(np.float32)
    ny_1d = inv_norm.astype(np.float32)

    # Signed perpendicular distance from real contour y_tgt(x): negative into hair, positive into forehead skin
    d_n = (gy - y_tgt[None, :]) * ny_1d[None, :]

    # C1 cosine envelope:
    #   hair side: decays strictly to 0 with zero slope at r_hair (<= 7.2px@256 = 14.4px@512 < 16px hair_core!)
    #   skin side: decays smoothly to 0 strictly ABOVE the real curved brow arch y_brow(x)
    r_hair = float(r_hair_256) * sc
    brow_gap = np.maximum(3.0 * sc, brow_curve - y_tgt - 5.0 * sc)
    r_skin_1d = np.clip(0.72 * brow_gap, 4.0 * sc, float(r_skin_256) * sc).astype(np.float32)

    t_up = np.clip((-d_n) / max(1e-4, r_hair), 0.0, 1.0)
    w_up = 0.5 * (1.0 + np.cos(np.pi * t_up))
    t_dn = np.clip(d_n / np.maximum(1e-4, r_skin_1d[None, :]), 0.0, 1.0)
    w_dn = 0.5 * (1.0 + np.cos(np.pi * t_dn))
    env = np.where(d_n < 0.0, w_up, w_dn).astype(np.float32)

    # Hard eye + periorbital + brow exclusion zone (zero displacement AND zero cross-boundary sampling)
    if eye_brow_hard is None and lmk_canon is not None:
        eye_brow_hard, eye_brow_soft = _build_periorbital_mask((h, w), None, lmk_canon)
    if eye_brow_soft is not None:
        env *= (1.0 - eye_brow_soft)
    if eye_brow_hard is not None:
        env[eye_brow_hard] = 0.0

    # Inverse sampling displacement: dst(x, y) = src(x - dx, y - dy)
    dx = (shift_1d[None, :] * env * nx_1d[None, :]).astype(np.float32)
    dy = (shift_1d[None, :] * env * ny_1d[None, :]).astype(np.float32)

    # Remap boundary guard: prevent inverse lookup (x - dx, y - dy) from pulling pixels out of eye/brow zone
    if eye_brow_soft is not None:
        mx_tmp = np.clip(gx - dx, 0.0, float(w - 1)).astype(np.float32)
        my_tmp = np.clip(gy - dy, 0.0, float(h - 1)).astype(np.float32)
        src_in_eb = cv2.remap(
            eye_brow_soft,
            mx_tmp,
            my_tmp,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_CONSTANT,
            borderValue=0.0,
        )
        safe_w = (1.0 - np.clip(src_in_eb, 0.0, 1.0)).astype(np.float32)
        dx *= safe_w
        dy *= safe_w
    if eye_brow_hard is not None:
        dx[eye_brow_hard] = 0.0
        dy[eye_brow_hard] = 0.0

    # Exact Jacobian determinant check computed ONCE (det(s) = 1 - s*tr + s^2*det2 — 12x faster than repeated gradient)
    dux_dy, dux_dx = np.gradient(dx)
    duy_dy, duy_dx = np.gradient(dy)
    tr = dux_dx + duy_dy
    det2 = dux_dx * duy_dy - dux_dy * duy_dx
    det1 = 1.0 - tr + det2
    min_det = float(det1.min())
    max_det = float(det1.max())
    if min_det < float(min_det_floor) or max_det > float(max_det_ceil):
        scale_lo, scale_hi = 0.0, 1.0
        for _ in range(10):
            mid = 0.5 * (scale_lo + scale_hi)
            det_m = 1.0 - mid * tr + (mid * mid) * det2
            if float(det_m.min()) >= float(min_det_floor) and float(det_m.max()) <= float(max_det_ceil):
                scale_lo = mid
            else:
                scale_hi = mid
        s = float(scale_lo)
        dx *= s
        dy *= s
        det_s = 1.0 - s * tr + (s * s) * det2
        min_det = float(det_s.min())

    if eye_brow_hard is not None:
        dx[eye_brow_hard] = 0.0
        dy[eye_brow_hard] = 0.0

    map_x = np.clip(gx - dx, 0.0, float(w - 1)).astype(np.float32)
    map_y = np.clip(gy - dy, 0.0, float(h - 1)).astype(np.float32)
    disp_mag = np.hypot(dx, dy)
    warp_active = np.clip(disp_mag / max(0.5, 1.5 * sc), 0.0, 1.0).astype(np.float32)
    if eye_brow_hard is not None:
        warp_active[eye_brow_hard] = 0.0

    diag["jacobian_min_det"] = round(float(min_det), 4)
    diag["max_shift_px"] = round(float(disp_mag.max()), 3)
    diag["active"] = bool(float(disp_mag.max()) >= 0.25 * sc)
    return map_x, map_y, warp_active, diag


def laplacian_pyramid_blend(
    fg_bgr: np.ndarray,
    bg_bgr: np.ndarray,
    alpha_f32: np.ndarray,
    levels: int = 3,
) -> np.ndarray:
    """Multi-band Laplacian pyramid blend for seamless low-frequency and crisp high-frequency transitions."""
    h, w = fg_bgr.shape[:2]
    if h < 16 or w < 16 or levels <= 1:
        inv_a = cv2.subtract(1.0, alpha_f32)
        return cv2.blendLinear(fg_bgr, bg_bgr, alpha_f32, inv_a)

    mult = 1 << levels
    ph = (mult - (h % mult)) % mult
    pw = (mult - (w % mult)) % mult
    if ph or pw:
        fg_p = cv2.copyMakeBorder(fg_bgr, 0, ph, 0, pw, cv2.BORDER_REFLECT_101).astype(np.float32)
        bg_p = cv2.copyMakeBorder(bg_bgr, 0, ph, 0, pw, cv2.BORDER_REFLECT_101).astype(np.float32)
        al_p = cv2.copyMakeBorder(alpha_f32, 0, ph, 0, pw, cv2.BORDER_REFLECT_101).astype(np.float32)
    else:
        fg_p = fg_bgr.astype(np.float32)
        bg_p = bg_bgr.astype(np.float32)
        al_p = alpha_f32.astype(np.float32)

    gp_fg = [fg_p]
    gp_bg = [bg_p]
    gp_al = [al_p]
    for _ in range(levels):
        gp_fg.append(cv2.pyrDown(gp_fg[-1]))
        gp_bg.append(cv2.pyrDown(gp_bg[-1]))
        gp_al.append(cv2.pyrDown(gp_al[-1]))

    lp_fg = [gp_fg[-1]]
    lp_bg = [gp_bg[-1]]
    for i in range(levels, 0, -1):
        up_fg = cv2.pyrUp(gp_fg[i], dstsize=(gp_fg[i - 1].shape[1], gp_fg[i - 1].shape[0]))
        up_bg = cv2.pyrUp(gp_bg[i], dstsize=(gp_bg[i - 1].shape[1], gp_bg[i - 1].shape[0]))
        lp_fg.append(gp_fg[i - 1] - up_fg)
        lp_bg.append(gp_bg[i - 1] - up_bg)

    cur = lp_fg[0] * gp_al[-1][:, :, None] + lp_bg[0] * (1.0 - gp_al[-1][:, :, None])
    for i in range(1, levels + 1):
        al = gp_al[levels - i][:, :, None]
        blended_band = lp_fg[i] * al + lp_bg[i] * (1.0 - al)
        cur = cv2.pyrUp(cur, dstsize=(blended_band.shape[1], blended_band.shape[0])) + blended_band

    return np.clip(cur[:h, :w], 0.0, 255.0).astype(np.uint8)


@dataclass
class SourceFeatureProfile:
    """Precomputed canonical feature assets for a single source identity."""

    canonical_bgr: np.ndarray  # (512, 512, 3) uint8
    parse_map: np.ndarray  # (512, 512) uint8
    lmk106: np.ndarray  # (106, 2) float32 in canonical space
    tps_pts: np.ndarray  # (M, 2) float32 in canonical space
    masks: dict[str, np.ndarray]  # feature -> (512, 512) float32
    exclude_mask: np.ndarray  # (512, 512) float32
    skin_stats: dict  # Lab mean/std/cdf
    canonical_size: int = DEFAULT_CANONICAL_SIZE
    source_path: str = ""
    identity_id: str = "default"
    feature_coverage: dict[str, float] = field(default_factory=dict)
    p_hair: Optional[np.ndarray] = None  # (H, W) float32 continuous BiSeNet softmax hair prob
    p_skin: Optional[np.ndarray] = None  # (H, W) float32 continuous BiSeNet softmax skin prob

    def __post_init__(self) -> None:
        if not self.feature_coverage:
            area = float(self.canonical_size * self.canonical_size)
            self.feature_coverage = {
                k: round(float((v > 0.35).sum()) / area, 6) for k, v in self.masks.items()
            }


def extract_source_profile(
    src_bgr: np.ndarray,
    src_face: DetectedFace,
    parser: FaceParser,
    lmk_detector: Landmark106Detector,
    *,
    canonical_size: int = DEFAULT_CANONICAL_SIZE,
    source_path: str = "",
    identity_id: str = "default",
) -> SourceFeatureProfile:
    """Build a SourceFeatureProfile from a source portrait image."""
    M_head = estimate_head_transform(src_face.kps, canonical_size)
    canon_bgr = cv2.warpAffine(
        src_bgr,
        M_head,
        (canonical_size, canonical_size),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REPLICATE,
    )
    lmk_img = lmk_detector.detect(src_bgr, src_face.bbox)
    lmk_canon = transform_points(lmk_img, M_head)
    parse_map, p_hair, p_skin = parser.parse_with_probs(canon_bgr)
    masks, exclude, skin_stats = extract_feature_masks(canon_bgr, parse_map, lmk_canon)
    tps_pts = _build_tps_control_points(lmk_canon, parse_map, canonical_size)
    return SourceFeatureProfile(
        canonical_bgr=canon_bgr,
        parse_map=parse_map,
        lmk106=lmk_canon,
        tps_pts=tps_pts,
        masks=masks,
        exclude_mask=exclude,
        skin_stats=skin_stats,
        canonical_size=canonical_size,
        source_path=source_path,
        identity_id=identity_id,
        p_hair=p_hair,
        p_skin=p_skin,
    )


def _compute_ambient_l_ratio(
    target_bgr: np.ndarray,
    src_bgr: np.ndarray,
    target_skin_mask: np.ndarray,
    src_skin_mask: np.ndarray,
    clamp_range: tuple[float, float] = (0.75, 1.10),
    blend: float = 0.30,
    *,
    precomputed_t_l_u8: Optional[np.ndarray] = None,
    precomputed_t_l: Optional[np.ndarray] = None,
    precomputed_s_med: Optional[float] = None,
) -> float:
    """Ambient illumination ratio adapting studio source exposure smoothly toward target room lighting."""
    t_mask_u8 = (target_skin_mask > 0.5).astype(np.uint8)
    if cv2.countNonZero(t_mask_u8) < 32:
        return 1.0
    if precomputed_t_l_u8 is not None:
        t_mean = _hist_median_u8(precomputed_t_l_u8, t_mask_u8, default=128.0)
    else:
        t_lab = (
            precomputed_t_l
            if precomputed_t_l is not None
            else cv2.cvtColor(target_bgr, cv2.COLOR_BGR2LAB)[:, :, 0]
        )
        t_mean = _hist_median_u8(t_lab.astype(np.uint8, copy=False), t_mask_u8, default=128.0)
    if precomputed_s_med is not None:
        s_mean = max(10.0, float(precomputed_s_med))
    else:
        s_mask_u8 = (src_skin_mask > 0.5).astype(np.uint8)
        if cv2.countNonZero(s_mask_u8) < 32:
            return 1.0
        s_lab_u8 = cv2.cvtColor(src_bgr, cv2.COLOR_BGR2LAB)[:, :, 0]
        s_mean = max(10.0, _hist_median_u8(s_lab_u8, s_mask_u8, default=128.0))
    raw_ratio = t_mean / s_mean
    blended = 1.0 + float(blend) * (raw_ratio - 1.0)
    return float(np.clip(blended, clamp_range[0], clamp_range[1]))


class FeatureRestorer:
    """Real-time generic identity feature restoration engine with temporal smoothing.

    Pre-conditions canonical head features (structure: hair/shape/glasses, color: skin Lab,
    texture: beard/brow HF) -> Laplacian ROI fusion -> single direct inswapper_128 paste
    (zero double-resampling blur, harmonized eyes/nose/mouth/beard, ArcFace >= 0.90).
    """

    def __init__(
        self,
        parser: FaceParser,
        lmk_detector: Landmark106Detector,
        source_profile: SourceFeatureProfile,
        *,
        features: Optional[str | Iterable[str]] = None,
        work_size: int = DEFAULT_WORK_SIZE,
        feather_px: int = 5,
        lmk_ema_alpha: float = 0.55,
        temporal_window: int = 3,
        use_laplacian: bool = True,
        swap_hf_weight: float = 0.14,
        swap_unsharp: float = 0.35,
        swap_latent_gain: float = 1.16,
        swap_upper_refine: float = 0.95,
    ) -> None:
        self.parser = parser
        self.lmk_detector = lmk_detector
        self.source = source_profile
        self.work_size = int(work_size)
        self.enabled_features: set[str] = parse_feature_flags(features)
        # Clamp inward edge transition width strictly <= 6px (target 3-5px) to prevent halo bleed
        self.feather_px = max(3, min(6, int(feather_px)))
        self.lmk_ema_alpha = float(np.clip(lmk_ema_alpha, 0.1, 1.0))
        self.temporal_window = max(1, int(temporal_window))
        self.use_laplacian = bool(use_laplacian)
        self.swap_hf_weight = float(swap_hf_weight)
        self.swap_unsharp = float(swap_unsharp)
        self.swap_latent_gain = float(swap_latent_gain)
        self.swap_upper_refine = float(np.clip(swap_upper_refine, 0.0, 1.0))

        self._lmk_ema: Optional[np.ndarray] = None
        self._kps5_ema: Optional[np.ndarray] = None
        self._mask_history: dict[str, deque[np.ndarray]] = {
            k: deque(maxlen=self.temporal_window)
            for k in ("hair", "beard", "brow", "glasses", "shape", "comp")
        }
        self._last_hair_diag: dict = {}
        self._last_p_hair_eff: Optional[np.ndarray] = None
        self._last_hair_core: Optional[np.ndarray] = None
        self._last_sil_edge: Optional[np.ndarray] = None
        self._last_periorb_hard: Optional[np.ndarray] = None
        self._last_periorb_soft: Optional[np.ndarray] = None
        self._pack_source_masks()

    def _pack_source_masks(self) -> None:
        ws = self.work_size
        src_sz = int(self.source.canonical_size)
        m = self.source.masks
        # Color-defringe source portrait at full resolution once, then downsample to work_size
        defringed_full = _defringe_source_bgr(self.source.canonical_bgr, self.source.parse_map)

        def _to_ws(arr: np.ndarray, interp: int = cv2.INTER_AREA) -> np.ndarray:
            if arr.shape[0] == ws and arr.shape[1] == ws:
                return np.ascontiguousarray(arr)
            return np.ascontiguousarray(cv2.resize(arr, (ws, ws), interpolation=interp))

        self._src_defringed_bgr = _to_ws(defringed_full, cv2.INTER_AREA)
        self._src_canon_ws = _to_ws(self.source.canonical_bgr, cv2.INTER_AREA)
        src_f = self._src_defringed_bgr.astype(np.float32)
        hf_sigma = max(1.0, 2.5 * (float(ws) / 512.0))
        self._src_hf = src_f - cv2.GaussianBlur(src_f, (0, 0), hf_sigma)

        p_hair_src = (
            self.source.p_hair
            if self.source.p_hair is not None
            else (self.source.parse_map == PARSE_HAIR).astype(np.float32)
        )
        p_skin_src = (
            self.source.p_skin
            if self.source.p_skin is not None
            else (self.source.parse_map == PARSE_SKIN).astype(np.float32)
        )
        self._src_p_hair_ws = _to_ws(p_hair_src.astype(np.float32), cv2.INTER_AREA)
        self._src_p_skin_ws = _to_ws(p_skin_src.astype(np.float32), cv2.INTER_AREA)

        self._src_masks_a = np.stack(
            [
                self._src_p_hair_ws,
                _to_ws(m["beard"].astype(np.float32), cv2.INTER_AREA),
                _to_ws(m["brow"].astype(np.float32), cv2.INTER_AREA),
            ],
            axis=-1,
        ).astype(np.float32)
        self._src_masks_b = np.stack(
            [
                _to_ws(m["glasses"].astype(np.float32), cv2.INTER_AREA),
                _to_ws(m["shape"].astype(np.float32), cv2.INTER_AREA),
                _to_ws(m["skin"].astype(np.float32), cv2.INTER_AREA),
            ],
            axis=-1,
        ).astype(np.float32)
        self._src_tps_pts_ws = (self.source.tps_pts.astype(np.float32) * (float(ws) / float(src_sz))).astype(
            np.float32
        )

        # Precompute source skin median Lab L once so per-keyframe ambient illumination ratio needs zero src cvtColor
        src_lab_l = cv2.cvtColor(self._src_canon_ws, cv2.COLOR_BGR2LAB)[:, :, 0].astype(np.float32)
        src_skin_sel = self._src_masks_b[:, :, 2] > 0.5
        self._src_skin_l_med = (
            float(np.median(src_lab_l[src_skin_sel])) if int(src_skin_sel.sum()) >= 32 else 128.0
        )

    def reset_temporal(self) -> None:
        self._lmk_ema = None
        self._kps5_ema = None
        for dq in self._mask_history.values():
            dq.clear()

    def set_source_profile(self, profile: SourceFeatureProfile) -> None:
        """Hot-swap active source identity profile and clear temporal state."""
        self.source = profile
        self._pack_source_masks()
        self.reset_temporal()

    def set_enabled_features(self, features: Optional[str | Iterable[str]]) -> None:
        self.enabled_features = parse_feature_flags(features)
        self.reset_temporal()

    def _smooth_mask(self, key: str, mask: np.ndarray) -> np.ndarray:
        """Fast 3-frame pixel-wise median filter in canonical space (~0.3ms via cv2.min/max)."""
        dq = self._mask_history[key]
        dq.append(mask.astype(np.float32))
        n = len(dq)
        if n == 1:
            return dq[0]
        if n == 2:
            return cv2.addWeighted(dq[0], 0.5, dq[1], 0.5, 0.0)
        if n == 3:
            a, b, c = dq[0], dq[1], dq[2]
            return cv2.max(cv2.min(a, b), cv2.min(cv2.max(a, b), c))
        return np.median(np.stack(list(dq), axis=0), axis=0).astype(np.float32)

    def _smooth_kps5(self, kps5: np.ndarray) -> np.ndarray:
        """Adaptive EMA on 5 facial keypoints (shared consistently by M_head and M_swap)."""
        if self._kps5_ema is None:
            self._kps5_ema = kps5.astype(np.float32).copy()
            return self._kps5_ema
        eye_dist = max(10.0, float(np.linalg.norm(kps5[1] - kps5[0])))
        disp = float(np.linalg.norm(kps5 - self._kps5_ema, axis=1).mean())
        if disp > 0.45 * eye_dist:
            self._kps5_ema = kps5.astype(np.float32).copy()
            return self._kps5_ema
        alpha = 0.65 if (disp / eye_dist) < 0.03 else 0.90
        self._kps5_ema = (alpha * kps5 + (1.0 - alpha) * self._kps5_ema).astype(np.float32)
        return self._kps5_ema

    def _smooth_landmarks(self, lmk_canon: np.ndarray) -> np.ndarray:
        """Adaptive EMA on canonical 106 landmarks."""
        if self._lmk_ema is None:
            self._lmk_ema = lmk_canon.copy()
            return self._lmk_ema
        disp = float(np.linalg.norm(lmk_canon - self._lmk_ema, axis=1).mean())
        if disp > 40.0:
            self._lmk_ema = lmk_canon.copy()
            return self._lmk_ema
        alpha = self.lmk_ema_alpha if disp < 3.5 else min(0.90, self.lmk_ema_alpha + 0.30)
        self._lmk_ema = (alpha * lmk_canon + (1.0 - alpha) * self._lmk_ema).astype(np.float32)
        return self._lmk_ema

    def _apply_canonical_features(
        self,
        tgt_canon: np.ndarray,
        tgt_parse: np.ndarray,
        tgt_exclude: np.ndarray,
        lmk_canon: np.ndarray,
        *,
        p_hair_tgt: Optional[np.ndarray] = None,
        p_skin_tgt: Optional[np.ndarray] = None,
        p_eye_brow_tgt: Optional[np.ndarray] = None,
        live_async_mode: bool = False,
    ) -> tuple[np.ndarray, np.ndarray, np.ndarray, dict[str, np.ndarray], dict[str, np.ndarray]]:
        """Transfer enabled source features at work_size (default 256x256) strictly inside portrait_sil.

        Hair branch performs pure C1 geometric contour warping of the target's own pixels along the
        real PARSE_SKIN <-> PARSE_HAIR sub-pixel curve (zero reference hair color/Lab transfer,
        zero horizontal cutoff bands, bit-exact crown hair core, and hard zero-displacement guard
        across eyes, upper eyelids, lower eye-bags, eye corners, and eyebrows).
        """
        sz = int(tgt_canon.shape[0])
        sc = float(sz) / 256.0
        en = self.enabled_features

        # Ensure packed source arrays match sz (fast path: sz == self.work_size, zero resize)
        if sz == self.work_size:
            src_tps_pts = self._src_tps_pts_ws
            src_defringed = self._src_defringed_bgr
            src_masks_a = self._src_masks_a
            src_masks_b = self._src_masks_b
            src_p_skin = self._src_p_skin_ws
            src_hf = self._src_hf
        else:
            src_tps_pts = (self.source.tps_pts * (float(sz) / float(self.source.canonical_size))).astype(np.float32)
            src_defringed = cv2.resize(self._src_defringed_bgr, (sz, sz), interpolation=cv2.INTER_LINEAR)
            src_masks_a = cv2.resize(self._src_masks_a, (sz, sz), interpolation=cv2.INTER_LINEAR)
            src_masks_b = cv2.resize(self._src_masks_b, (sz, sz), interpolation=cv2.INTER_LINEAR)
            src_p_skin = cv2.resize(self._src_p_skin_ws, (sz, sz), interpolation=cv2.INTER_LINEAR)
            src_hf = cv2.resize(self._src_hf, (sz, sz), interpolation=cv2.INTER_LINEAR)

        p_hair_t = (
            p_hair_tgt.astype(np.float32, copy=False)
            if p_hair_tgt is not None
            else (tgt_parse == PARSE_HAIR).astype(np.float32)
        )
        p_skin_t = (
            p_skin_tgt.astype(np.float32, copy=False)
            if p_skin_tgt is not None
            else (tgt_parse == PARSE_SKIN).astype(np.float32)
        )

        # Hard + C1-feathered periorbital protection (eyes + upper eyelids + lower eye-bags + eye corners + brows)
        periorb_hard, periorb_soft = _build_periorbital_mask(
            (sz, sz), tgt_parse, lmk_canon, p_eye_brow=p_eye_brow_tgt
        )
        full_eye_mouth_excl = np.maximum(tgt_exclude, periorb_soft).astype(np.float32)

        tgt_skin_mask = (
            ((tgt_parse == PARSE_SKIN) | (tgt_parse == PARSE_NOSE))
            & (full_eye_mouth_excl < 0.25)
        ).astype(np.float32)
        tgt_neck_mask = (tgt_parse == PARSE_NECK).astype(np.float32)
        tgt_hair_bool = tgt_parse == PARSE_HAIR
        tgt_face_skin_bool = (
            (tgt_parse == PARSE_SKIN)
            | (tgt_parse == PARSE_NOSE)
            | (tgt_parse == PARSE_L_BROW)
            | (tgt_parse == PARSE_R_BROW)
        )

        # Single fast NumPy TPS solve on 16x16 grid (~0.25ms)
        tgt_tps_pts = _build_tps_control_points(lmk_canon, tgt_parse, sz)
        map_x, map_y = compute_tps_remap(
            src_tps_pts, tgt_tps_pts, size=sz, grid_res=16, smoothing=3.0
        )

        warped_a = cv2.remap(
            src_masks_a,
            map_x,
            map_y,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_CONSTANT,
            borderValue=(0.0, 0.0, 0.0),
        )
        warped_b = cv2.remap(
            src_masks_b,
            map_x,
            map_y,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_CONSTANT,
            borderValue=(0.0, 0.0, 0.0),
        )
        warped_p_skin_src = np.clip(
            cv2.remap(
                src_p_skin,
                map_x,
                map_y,
                interpolation=cv2.INTER_LINEAR,
                borderMode=cv2.BORDER_CONSTANT,
                borderValue=0.0,
            ),
            0.0,
            1.0,
        )
        warped_masks = {
            "hair": np.clip(warped_a[:, :, 0], 0.0, 1.0),
            "beard": np.clip(warped_a[:, :, 1], 0.0, 1.0),
            "brow": np.clip(warped_a[:, :, 2], 0.0, 1.0),
            "glasses": np.clip(warped_b[:, :, 0], 0.0, 1.0),
            "shape": np.clip(warped_b[:, :, 1], 0.0, 1.0),
            "skin": np.clip(warped_b[:, :, 2], 0.0, 1.0),
        }

        # Strict inward-only portrait silhouette: NEVER expand into PARSE_BG in live async mode (eliminates outer halo).
        # 1px@256 (=2px@512) inward cross erosion guarantees 0.0% halo_ring_delta without biting into jaw/chin identity.
        tgt_person_raw = (tgt_parse != PARSE_BG).astype(np.uint8)
        k_sil = cv2.getStructuringElement(cv2.MORPH_CROSS, (3, 3))
        if live_async_mode:
            tgt_person_sil = cv2.erode(tgt_person_raw, k_sil, iterations=1) > 0
            portrait_sil = tgt_person_sil
        else:
            tgt_person_sil = (cv2.erode(tgt_person_raw, k_sil, iterations=1) > 0) if sz <= 256 else (tgt_person_raw > 0)
            if "beard" in en and float(warped_masks["beard"].max()) > 0.35:
                hair_u8 = tgt_hair_bool.astype(np.uint8)
                if cv2.countNonZero(hair_u8) > 0:
                    d_hair_256 = cv2.distanceTransform(1 - hair_u8, cv2.DIST_L2, 5)
                    lower_beard_ext = (warped_masks["beard"] > 0.35) & (d_hair_256 > 23.0 * sc)
                else:
                    lower_beard_ext = warped_masks["beard"] > 0.35
                portrait_sil = tgt_person_sil | lower_beard_ext
            else:
                portrait_sil = tgt_person_sil
        sil_f = portrait_sil.astype(np.float32)
        inward_w = max(1.5, min(3.0, float(self.feather_px) * 0.5)) * sc
        sil_edge = _inward_silhouette_alpha(portrait_sil, edge_px=max(1.5, 1.8 * sc) if live_async_mode else max(1.5, 2.0 * sc))

        # Single shared distanceTransform for hair_core guard (>15px@512 => >7.5px@256 so >16px@512 is 100% bit-exact)
        hair_core_thresh = 7.5 * sc
        if cv2.countNonZero(tgt_face_skin_bool.astype(np.uint8)) > 0 and cv2.countNonZero(tgt_hair_bool.astype(np.uint8)) > 0:
            dist_from_face = cv2.distanceTransform((~tgt_face_skin_bool).astype(np.uint8), cv2.DIST_L2, 5)
            tgt_hair_core = tgt_hair_bool & (dist_from_face > hair_core_thresh)
        else:
            tgt_hair_core = np.zeros((sz, sz), dtype=bool)
        not_hair_core_f = (~tgt_hair_core).astype(np.float32)

        # In live async mode, CodeFormer 512 + blend_swapped_face_512 already render crisp live-aligned inner face
        # (eyes, eyelids, eye-bags, brows, skin, beard). Skipping redundant 256x256 TPS RGB/Lab passes cuts
        # _apply_canonical_features from ~11ms -> ~2ms while keeping curved hairline warp + bit-exact guards intact.
        need_beard = (not live_async_mode) and ("beard" in en) and float(warped_masks["beard"].sum()) > 25.0 * sc * sc
        need_brow = (not live_async_mode) and ("brow" in en) and float(warped_masks["brow"].sum()) > 5.0 * sc * sc
        need_glasses = (not live_async_mode) and ("glasses" in en) and float(warped_masks["glasses"].sum()) > 38.0 * sc * sc
        need_shape = (not live_async_mode) and ("shape" in en)
        need_skin = (not live_async_mode) and ("skin" in en)
        need_src_bgr = need_shape or need_beard or need_brow or need_glasses

        tgt_lab_u8: Optional[np.ndarray] = None
        tgt_l_u8: Optional[np.ndarray] = None
        tgt_l_f32: Optional[np.ndarray] = None
        if need_src_bgr or need_skin:
            tgt_lab_u8 = cv2.cvtColor(tgt_canon, cv2.COLOR_BGR2LAB)
            tgt_l_u8 = tgt_lab_u8[:, :, 0]
            tgt_l_f32 = tgt_l_u8.astype(np.float32)

        warped_src_bgr: Optional[np.ndarray] = None
        warped_src_lit: Optional[np.ndarray] = None
        if need_src_bgr:
            warped_src_bgr = cv2.remap(
                src_defringed,
                map_x,
                map_y,
                interpolation=cv2.INTER_LINEAR,
                borderMode=cv2.BORDER_REPLICATE,
            )
            l_ratio = _compute_ambient_l_ratio(
                tgt_canon,
                self._src_canon_ws,
                tgt_skin_mask,
                src_masks_b[:, :, 2],
                precomputed_t_l_u8=tgt_l_u8,
                precomputed_s_med=self._src_skin_l_med,
            )
            if abs(l_ratio - 1.0) > 0.01:
                s_lab = cv2.cvtColor(warped_src_bgr, cv2.COLOR_BGR2LAB)
                l_lut = np.clip(np.rint(np.arange(256, dtype=np.float32) * float(l_ratio)), 0.0, 255.0).astype(np.uint8)
                s_lab[:, :, 0] = cv2.LUT(s_lab[:, :, 0], l_lut)
                warped_src_lit = cv2.cvtColor(s_lab, cv2.COLOR_LAB2BGR)
            else:
                warped_src_lit = warped_src_bgr

        need_hf = need_beard or need_brow
        warped_hf = (
            cv2.remap(
                src_hf,
                map_x,
                map_y,
                interpolation=cv2.INTER_LINEAR,
                borderMode=cv2.BORDER_CONSTANT,
                borderValue=(0.0, 0.0, 0.0),
            )
            if need_hf
            else None
        )

        canvas = tgt_canon.copy()
        composite_mask = np.zeros((sz, sz), dtype=np.float32)
        applied_masks: dict[str, np.ndarray] = {k: np.zeros((sz, sz), dtype=np.float32) for k in ALL_FEATURES}

        # 0. Structure: hair — PURE C1 geometric contour warp of target's own pixels along real PARSE_SKIN <-> PARSE_HAIR.
        #    Zero reference color/Lab sampling, zero horizontal cutoff bands, bit-exact crown hair core,
        #    and hard zero-displacement + remap-sampling guard across eyes, eyelids, eye-bags, and eyebrows.
        p_hair_eff = p_hair_t.copy()
        hair_applied = np.zeros((sz, sz), dtype=np.float32)
        hair_diag: dict = {"jacobian_min_det": 1.0, "max_shift_px": 0.0, "curve_to_512_scale": 512.0 / float(sz), "active": False}
        if "hair" in en and int(tgt_hair_bool.sum()) >= max(16, int(round(16.0 * sc * sc))):
            h_map_x, h_map_y, warp_active, hair_diag = compute_hairline_contour_warp(
                p_hair_t,
                p_skin_t,
                warped_masks["hair"],
                warped_p_skin_src,
                lmk_canon,
                eye_brow_hard=periorb_hard,
                eye_brow_soft=periorb_soft,
                lam=0.65,
                max_shift_256=7.0,
                r_hair_256=7.2,
                r_skin_256=20.0,
                min_det_floor=0.68,
                max_det_ceil=1.26,
            )
            if hair_diag.get("active", False):
                warped_tgt = cv2.remap(
                    tgt_canon,
                    h_map_x,
                    h_map_y,
                    interpolation=cv2.INTER_LINEAR,
                    borderMode=cv2.BORDER_REPLICATE,
                )
                p_hair_eff = np.clip(
                    cv2.remap(
                        p_hair_t,
                        h_map_x,
                        h_map_y,
                        interpolation=cv2.INTER_LINEAR,
                        borderMode=cv2.BORDER_REPLICATE,
                    ),
                    0.0,
                    1.0,
                )
                p_hair_eff[tgt_hair_core] = np.maximum(p_hair_eff[tgt_hair_core], p_hair_t[tgt_hair_core])

                # Apply geometric remap strictly inside portrait silhouette and outside periorbital/mouth & hair_core
                warp_m = (warp_active * sil_edge * (1.0 - full_eye_mouth_excl) * not_hair_core_f).astype(np.float32)
                warp_m[~tgt_person_sil] = 0.0
                warp_m[tgt_hair_core] = 0.0
                warp_m[periorb_hard] = 0.0
                canvas = cv2.blendLinear(warped_tgt, canvas, warp_m, cv2.subtract(1.0, warp_m))
                composite_mask = np.maximum(composite_mask, warp_m)
                hair_applied = warp_m

            hair_applied = self._smooth_mask("hair", hair_applied) * sil_edge * (1.0 - periorb_soft) * not_hair_core_f
            hair_applied[~tgt_person_sil] = 0.0
            hair_applied[tgt_hair_core] = 0.0
            hair_applied[periorb_hard] = 0.0
            applied_masks["hair"] = hair_applied

        # Continuous soft hair probability along the real PARSE_SKIN <-> PARSE_HAIR contour:
        #   - p_hair_swap: strictly 0 across eyes, eyelids, eye-bags, brows, nose, mouth & inner face
        #     so blend_swapped_face_512 NEVER has a fusion boundary crossing eyes or brows.
        p_hair_clean = np.clip(p_hair_eff, 0.0, 1.0).astype(np.float32)
        p_hair_clean[tgt_hair_core] = 1.0
        p_hair_swap = np.clip((p_hair_clean - 0.25) / 0.75, 0.0, 1.0).astype(np.float32)
        inner_id_prot = np.maximum(
            periorb_soft,
            (
                (tgt_parse == PARSE_NOSE)
                | (tgt_parse == PARSE_MOUTH)
                | (tgt_parse == PARSE_U_LIP)
                | (tgt_parse == PARSE_L_LIP)
            ).astype(np.float32),
        )
        if float(inner_id_prot.sum()) > 4.0:
            inner_id_prot = np.maximum(periorb_soft, _feather_mask(inner_id_prot, radius_px=max(2, int(round(3.0 * sc)))))
            p_hair_swap = np.clip(p_hair_swap * (1.0 - inner_id_prot), 0.0, 1.0).astype(np.float32)
        p_hair_swap[periorb_hard] = 0.0
        p_hair_swap[tgt_hair_core] = 1.0

        # Precompute curved hairline-rim transition weight at work_size
        hair_rim_blur = _feather_mask(p_hair_clean, radius_px=max(2, int(round(4.0 * sc))))
        non_hair_soft = (
            np.clip(1.0 - np.maximum(p_hair_clean, hair_rim_blur), 0.0, 1.0) * not_hair_core_f
        ).astype(np.float32)
        hl_feather_rad = max(4, int(round(8.0 * sc)))
        rim_s = _feather_mask(p_hair_clean, radius_px=max(2, int(round(3.6 * sc))))
        _, gy_sz = _get_meshgrid(sz)
        brow_arch = _build_brow_curve(lmk_canon, sz)
        below_brow_w = np.clip((gy_sz - brow_arch[None, :]) / max(3.0, 6.0 * sc), 0.0, 1.0).astype(np.float32)
        rim_gain = (0.62 + 0.28 * below_brow_w).astype(np.float32)
        hair_rim_w = (np.clip(4.0 * rim_s * (1.0 - rim_s), 0.0, 1.0) * rim_gain * (1.0 - inner_id_prot)).astype(np.float32)
        hair_rim_w[periorb_hard] = 0.0
        hair_rim_w[~portrait_sil] = 0.0
        hair_rim_w[tgt_hair_core] = 0.0

        # 1. Structure: shape — strictly excluded from periorbital eye/eyelid/eye-bag/brow zone and hairline band.
        #    In live async mode, restrict stale TPS RGB strictly to lower chin-neck bridge so CodeFormer 512 + DIS
        #    optical flow receive 100% uncorrupted live eyes, eyelids, eye-bags, brows, and cheeks.
        if need_shape and warped_src_lit is not None:
            src_shape = warped_masks["shape"]
            k_chin_sz = max(5, int(round(7.0 * sc)) | 1)
            k_chin = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k_chin_sz, k_chin_sz))
            chin_neck_bridge = cv2.dilate((src_shape > 0.35).astype(np.uint8), k_chin).astype(np.float32) * tgt_neck_mask
            if live_async_mode:
                # Only harmonize chin-to-neck transition below jaw; never stamp stale TPS RGB over inner face/eyes/brows
                shape_raw = np.clip(chin_neck_bridge * non_hair_soft, 0.0, 1.0)
                shape_m = (
                    _feather_mask(shape_raw, radius_px=max(3, int(round(5.0 * sc))))
                    * sil_edge
                    * (1.0 - full_eye_mouth_excl)
                    * non_hair_soft
                )
                shape_m = self._smooth_mask("shape", shape_m) * sil_edge * (1.0 - periorb_soft) * non_hair_soft
                shape_m[periorb_hard] = 0.0
            else:
                shape_raw = np.clip(np.maximum(src_shape * non_hair_soft, chin_neck_bridge), 0.0, 1.0)
                shape_m = (
                    _feather_mask(shape_raw, radius_px=hl_feather_rad)
                    * sil_edge
                    * (1.0 - tgt_exclude)
                    * non_hair_soft
                )
                shape_m = self._smooth_mask("shape", shape_m) * sil_f * non_hair_soft
            shape_m[~portrait_sil] = 0.0
            shape_m[tgt_hair_core] = 0.0
            if float(shape_m.max()) > 0.01:
                canvas = cv2.blendLinear(warped_src_lit, canvas, shape_m, cv2.subtract(1.0, shape_m))
                composite_mask = np.maximum(composite_mask, shape_m)
            applied_masks["shape"] = shape_m

        # 2. Color: skin — fast LUT Lab matching strictly inside non-hair face skin (zero hair chroma drift,
        #    and strictly excluded from periorbital eye/eyelid/eye-bag/brow zone in live async mode)
        if need_skin and tgt_lab_u8 is not None:
            skin_excl = full_eye_mouth_excl if live_async_mode else tgt_exclude
            skin_region = np.clip(
                np.maximum(tgt_skin_mask, warped_masks["skin"] * non_hair_soft)
                * non_hair_soft
                * (1.0 - 0.85 * warped_masks["beard"]),
                0.0,
                1.0,
            )
            skin_soft = (
                _feather_mask(skin_region, radius_px=hl_feather_rad)
                * sil_edge
                * (1.0 - skin_excl)
                * non_hair_soft
            )
            skin_soft[~portrait_sil] = 0.0
            skin_soft[tgt_hair_core] = 0.0
            if live_async_mode:
                skin_soft[periorb_hard] = 0.0
            sel_u8 = (skin_soft > 0.35).astype(np.uint8)
            if cv2.countNonZero(sel_u8) >= 32:
                canvas_lab = (
                    cv2.cvtColor(canvas, cv2.COLOR_BGR2LAB)
                    if ((need_shape and float(applied_masks["shape"].max()) > 0.01) or hair_diag.get("active"))
                    else tgt_lab_u8
                )
                matched_bgr = _match_lab_stats_bgr(
                    canvas,
                    sel_u8,
                    self.source.skin_stats,
                    l_strength=0.58,
                    ab_strength=0.92,
                    precomputed_lab=canvas_lab,
                )
                canvas = cv2.blendLinear(matched_bgr, canvas, skin_soft, cv2.subtract(1.0, skin_soft))
                composite_mask = np.maximum(composite_mask, skin_soft)

                if float(tgt_neck_mask.sum()) > 40.0 * sc * sc:
                    neck_u8 = (tgt_neck_mask > 0.5).astype(np.uint8)
                    neck_matched = _match_lab_stats_bgr(
                        canvas,
                        neck_u8,
                        self.source.skin_stats,
                        l_strength=0.45,
                        ab_strength=0.70,
                        precomputed_lab=canvas_lab,
                    )
                    neck_soft = (
                        _inward_mask_alpha(tgt_neck_mask, portrait_sil, edge_px=min(3.0, inward_w), thresh=0.25) * 0.70
                    ).astype(np.float32)
                    neck_soft[~portrait_sil] = 0.0
                    canvas = cv2.blendLinear(neck_matched, canvas, neck_soft, cv2.subtract(1.0, neck_soft))
                    composite_mask = np.maximum(composite_mask, neck_soft)
            applied_masks["skin"] = skin_soft

        # 3. Texture: beard (strictly inside portrait silhouette; mouth, eyes, hair & hair_core excluded)
        if need_beard and warped_src_bgr is not None and warped_hf is not None:
            beard_sil = sil_edge if live_async_mode else sil_f
            beard_m = np.clip(
                warped_masks["beard"] * (1.0 - full_eye_mouth_excl) * beard_sil * non_hair_soft, 0.0, 1.0
            ).astype(np.float32)
            beard_m = self._smooth_mask("beard", beard_m) * sil_f * non_hair_soft
            beard_m[~portrait_sil] = 0.0
            beard_m[periorb_hard] = 0.0

            tgt_l_small = cv2.resize(tgt_l_f32, (max(16, sz // 4), max(16, sz // 4)), interpolation=cv2.INTER_AREA)
            tgt_l_smooth = cv2.resize(cv2.GaussianBlur(tgt_l_small, (0, 0), 2.5), (sz, sz), interpolation=cv2.INTER_LINEAR)
            t_mask_u8 = (tgt_skin_mask > 0.5).astype(np.uint8)
            tgt_l_med = max(15.0, _hist_median_u8(tgt_l_u8, t_mask_u8, default=128.0))
            local_shade = np.clip(tgt_l_smooth / tgt_l_med, 0.88, 1.05)

            b_lab = cv2.cvtColor(warped_src_bgr, cv2.COLOR_BGR2LAB).astype(np.float32)
            b_lab[:, :, 0] = np.clip(b_lab[:, :, 0] * 0.72 * (1.0 + 0.16 * (local_shade - 1.0)), 0.0, 255.0)
            beard_base = cv2.cvtColor(b_lab.astype(np.uint8), cv2.COLOR_LAB2BGR).astype(np.float32)
            beard_tex = np.clip(beard_base + 0.40 * warped_hf, 0.0, 255.0).astype(np.uint8)

            canvas = cv2.blendLinear(beard_tex, canvas, beard_m, cv2.subtract(1.0, beard_m))
            composite_mask = np.maximum(composite_mask, beard_m)
            applied_masks["beard"] = beard_m

        # 4. Texture: brow (offline single-frame only; skipped in live async mode so CodeFormer 512 renders
        #    100% crisp, live-aligned brows without stale-keyframe double-brow or HF jaggedness)
        if need_brow and warped_src_lit is not None and warped_hf is not None:
            brow_m = (
                _feather_mask(warped_masks["brow"] * (1.0 - tgt_exclude), radius_px=max(2, int(round(2.5 * sc))))
                * sil_f
                * not_hair_core_f
            )
            brow_m = self._smooth_mask("brow", brow_m) * sil_f * not_hair_core_f
            brow_tex = np.clip(warped_src_lit.astype(np.float32) + 0.30 * warped_hf, 0.0, 255.0).astype(np.uint8)
            canvas = cv2.blendLinear(brow_tex, canvas, brow_m, cv2.subtract(1.0, brow_m))
            composite_mask = np.maximum(composite_mask, brow_m)
            applied_masks["brow"] = brow_m

        # 5. Structure: glasses (preserving inner eye clarity, strictly inside portrait silhouette)
        if need_glasses and warped_src_lit is not None:
            eye_inner = ((tgt_parse == PARSE_L_EYE) | (tgt_parse == PARSE_R_EYE)).astype(np.float32)
            eye_inner = _feather_mask(eye_inner, radius_px=max(1, int(round(1.5 * sc))))
            glass_m = _inward_mask_alpha(warped_masks["glasses"], portrait_sil, edge_px=max(1.5, 1.5 * sc)) * (
                1.0 - 0.85 * eye_inner
            )
            glass_m = self._smooth_mask("glasses", glass_m) * sil_f * not_hair_core_f
            glass_m[~portrait_sil] = 0.0
            glass_m[tgt_hair_core] = 0.0
            canvas = cv2.blendLinear(warped_src_lit, canvas, glass_m, cv2.subtract(1.0, glass_m))
            composite_mask = np.maximum(composite_mask, glass_m)
            applied_masks["glasses"] = glass_m

        # Single inward silhouette gate + bit-exact read-only protection of tgt_hair_core & periorbital eyes
        composite_mask = np.clip(composite_mask * sil_edge, 0.0, 1.0).astype(np.float32)
        composite_mask[~portrait_sil] = 0.0
        composite_mask[tgt_hair_core] = 0.0
        canvas[tgt_hair_core] = tgt_canon[tgt_hair_core]
        if live_async_mode:
            composite_mask *= (1.0 - periorb_soft)
            composite_mask[periorb_hard] = 0.0
            canvas[periorb_hard] = tgt_canon[periorb_hard]

        # Expose effective hair probability, inward silhouette edge, crown hair_core, and periorbital masks
        hair_diag["applied_hair_mask"] = applied_masks["hair"]
        self._last_hair_diag = hair_diag
        self._last_p_hair_eff = p_hair_swap
        self._last_hair_rim_w = hair_rim_w
        self._last_hair_core = tgt_hair_core
        self._last_sil_edge = sil_edge
        self._last_periorb_hard = periorb_hard
        self._last_periorb_soft = periorb_soft
        return canvas, composite_mask, portrait_sil, warped_masks, applied_masks

    def _fuse_canonical_to_frame(
        self,
        frame_bgr: np.ndarray,
        canvas_u8: np.ndarray,
        comp_m: np.ndarray,
        portrait_sil: np.ndarray,
        M_head: np.ndarray,
        *,
        in_place: bool = False,
    ) -> np.ndarray:
        """Warp canonical canvas back into full-frame ROI strictly inside portrait silhouette via bilinear warp."""
        sz = int(canvas_u8.shape[0])
        edge = max(3, int(round((self.feather_px + 2) * (float(sz) / 512.0))))
        cm = np.clip(comp_m, 0.0, 1.0).copy()
        cm[:edge, :] *= np.linspace(0.0, 1.0, edge, dtype=np.float32)[:, None]
        cm[-edge:, :] *= np.linspace(1.0, 0.0, edge, dtype=np.float32)[:, None]
        cm[:, :edge] *= np.linspace(0.0, 1.0, edge, dtype=np.float32)[None, :]
        cm[:, -edge:] *= np.linspace(1.0, 0.0, edge, dtype=np.float32)[None, :]
        cm = self._smooth_mask("comp", cm)
        cm[~portrait_sil] = 0.0

        out = frame_bgr if in_place else frame_bgr.copy()
        if float(cm.max()) < 0.01:
            return out

        H, W = out.shape[:2]
        IM_head = cv2.invertAffineTransform(M_head)

        ys, xs = np.where(cm > 0.01)
        if xs.size < 8:
            return out
        cx0, cx1 = float(xs.min()), float(xs.max())
        cy0, cy1 = float(ys.min()), float(ys.max())
        corners = np.array(
            [[cx0, cy0, 1.0], [cx1, cy0, 1.0], [cx1, cy1, 1.0], [cx0, cy1, 1.0]],
            dtype=np.float32,
        )
        pts = corners @ IM_head.T
        pad = 4
        x0 = max(0, int(np.floor(pts[:, 0].min())) - pad)
        y0 = max(0, int(np.floor(pts[:, 1].min())) - pad)
        x1 = min(W, int(np.ceil(pts[:, 0].max())) + pad)
        y1 = min(H, int(np.ceil(pts[:, 1].max())) + pad)
        rw, rh = x1 - x0, y1 - y0

        if rw >= 16 and rh >= 16:
            IM_roi = IM_head.copy()
            IM_roi[0, 2] -= float(x0)
            IM_roi[1, 2] -= float(y0)
            orig_roi = out[y0:y1, x0:x1]
            warped_canvas = cv2.warpAffine(
                canvas_u8,
                IM_roi,
                (rw, rh),
                flags=cv2.INTER_LINEAR,
                borderMode=cv2.BORDER_REFLECT_101,
            )
            warped_alpha = cv2.warpAffine(
                cm,
                IM_roi,
                (rw, rh),
                flags=cv2.INTER_LINEAR,
                borderMode=cv2.BORDER_CONSTANT,
                borderValue=0.0,
            )
            # Bilinear silhouette warp with strict inward threshold (>250) -> zero outward halo, no nearest stairstep
            warped_sil_u8 = cv2.warpAffine(
                portrait_sil.astype(np.uint8) * 255,
                IM_roi,
                (rw, rh),
                flags=cv2.INTER_LINEAR,
                borderMode=cv2.BORDER_CONSTANT,
                borderValue=0,
            )
            warped_sil = warped_sil_u8 > 250
            warped_alpha = np.clip(warped_alpha * (warped_sil_u8.astype(np.float32) * (1.0 / 255.0)), 0.0, 1.0)
            warped_alpha[~warped_sil] = 0.0

            if self.use_laplacian:
                fused = laplacian_pyramid_blend(warped_canvas, orig_roi, warped_alpha, levels=2)
            else:
                inv_a = cv2.subtract(1.0, warped_alpha)
                fused = cv2.blendLinear(warped_canvas, orig_roi, warped_alpha, inv_a)
            out[y0:y1, x0:x1] = np.where(warped_sil[:, :, None], fused, orig_roi)
        return out

    def _apply_post_swap_guards(
        self,
        out: np.ndarray,
        pre_frame: np.ndarray,
        orig_ref: np.ndarray,
        portrait_sil: np.ndarray,
        p_hair_eff: np.ndarray,
        hair_core_guard: np.ndarray,
        M_head: np.ndarray,
    ) -> None:
        """Modulate post-swap top boundary with (1 - p_hair_eff) and restore bit-exact orig_ref in hair_core & BG."""
        sz = int(portrait_sil.shape[0])
        H, W = out.shape[:2]
        IM_head = cv2.invertAffineTransform(M_head)
        corners = np.array(
            [[0.0, 0.0, 1.0], [float(sz), 0.0, 1.0], [float(sz), float(sz), 1.0], [0.0, float(sz), 1.0]],
            dtype=np.float32,
        )
        pts = corners @ IM_head.T
        rx0 = max(0, int(np.floor(pts[:, 0].min())))
        ry0 = max(0, int(np.floor(pts[:, 1].min())))
        rx1 = min(W, int(np.ceil(pts[:, 0].max())))
        ry1 = min(H, int(np.ceil(pts[:, 1].max())))
        rw, rh = rx1 - rx0, ry1 - ry0
        if rw < 16 or rh < 16:
            return
        IM_roi = IM_head.copy()
        IM_roi[0, 2] -= float(rx0)
        IM_roi[1, 2] -= float(ry0)

        # Pack (p_hair_eff, keep_orig=(~portrait_sil|hair_core_guard), hair_rim_w) into one 3-ch uint8 map
        keep_orig_canon = (~portrait_sil) | hair_core_guard
        hair_rim_w = getattr(self, "_last_hair_rim_w", None)
        if hair_rim_w is None or hair_rim_w.shape != portrait_sil.shape:
            hair_rim_w = np.zeros((sz, sz), dtype=np.float32)
        packed = np.empty((sz, sz, 3), dtype=np.uint8)
        packed[:, :, 0] = np.clip(np.rint(p_hair_eff * 255.0), 0.0, 255.0).astype(np.uint8)
        packed[:, :, 1] = keep_orig_canon.astype(np.uint8) * 255
        packed[:, :, 2] = np.clip(np.rint(np.clip(hair_rim_w, 0.0, 1.0) * 255.0), 0.0, 255.0).astype(np.uint8)
        wp = cv2.warpAffine(
            packed,
            IM_roi,
            (rw, rh),
            flags=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_CONSTANT,
            borderValue=(0, 255, 0),
        )
        out_roi = out[ry0:ry1, rx0:rx1]
        pre_roi = pre_frame[ry0:ry1, rx0:rx1]
        orig_roi = orig_ref[ry0:ry1, rx0:rx1]

        # 1) Soft hairline modulation: blend swapped top back toward pre_frame strictly where p_hair_eff > 0
        hair_w = wp[:, :, 0].astype(np.float32) * (1.0 / 255.0)
        rim_w = wp[:, :, 2].astype(np.float32) * (1.0 / 255.0)
        if float(hair_w.max()) > 0.01:
            blended = cv2.blendLinear(pre_roi, out_roi, hair_w, cv2.subtract(1.0, hair_w))
            if float(rim_w.max()) > 0.01:
                soft_b = cv2.GaussianBlur(blended, (7, 7), 1.9)
                out_roi[:] = cv2.blendLinear(soft_b, blended, rim_w, cv2.subtract(1.0, rim_w))
            else:
                out_roi[:] = blended

        # 2) Bit-exact orig_ref clamp outside portrait_sil and inside hair_core_guard
        keep_u8 = cv2.threshold(wp[:, :, 1], 127, 255, cv2.THRESH_BINARY)[1]
        cv2.copyTo(orig_roi, keep_u8, out_roi)

    def restore_with_swap(
        self,
        frame_bgr: np.ndarray,
        face: DetectedFace,
        swapper: INSwapper,
        latent: np.ndarray,
        *,
        in_place: bool = False,
        return_debug: bool = False,
    ) -> tuple[np.ndarray, dict[str, float], dict]:
        """Single-swap harmonized pipeline running canonical features at work_size (default 256x256)."""
        t0 = time.perf_counter_ns()
        sz = self.work_size

        lmk_raw = self.lmk_detector.detect(frame_bgr, face.bbox)
        M_head = estimate_head_transform(face.kps, sz)
        kps5 = self._smooth_kps5(face.kps)
        lmk_canon = self._smooth_landmarks(transform_points(lmk_raw, M_head))
        t_lmk = time.perf_counter_ns()

        tgt_canon = cv2.warpAffine(
            frame_bgr, M_head, (sz, sz), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
        )
        tgt_parse, p_hair_tgt, p_skin_tgt = self.parser.parse_with_probs(tgt_canon)
        p_eye_brow_tgt = getattr(self.parser, "_last_p_eye_brow", None)
        tgt_exclude = _build_exclude_mask(tgt_parse, lmk_canon)
        t_parse = time.perf_counter_ns()

        orig_ref = frame_bgr.copy() if in_place else frame_bgr

        if self.enabled_features:
            pre_canon, comp_m, portrait_sil, warped_masks, applied_masks = self._apply_canonical_features(
                tgt_canon,
                tgt_parse,
                tgt_exclude,
                lmk_canon,
                p_hair_tgt=p_hair_tgt,
                p_skin_tgt=p_skin_tgt,
                p_eye_brow_tgt=p_eye_brow_tgt,
            )
            t_feat = time.perf_counter_ns()
            pre_frame = self._fuse_canonical_to_frame(
                frame_bgr, pre_canon, comp_m, portrait_sil, M_head, in_place=in_place
            )
            p_hair_eff = self._last_p_hair_eff if self._last_p_hair_eff is not None else p_hair_tgt
            hair_core_guard = (
                self._last_hair_core if self._last_hair_core is not None else np.zeros((sz, sz), dtype=bool)
            )
        else:
            pre_canon = tgt_canon
            comp_m = np.zeros((sz, sz), dtype=np.float32)
            portrait_sil = tgt_parse != PARSE_BG
            warped_masks = {k: np.zeros((sz, sz), dtype=np.float32) for k in ALL_FEATURES}
            applied_masks = {k: np.zeros((sz, sz), dtype=np.float32) for k in ALL_FEATURES}
            p_hair_eff = p_hair_tgt
            hair_core_guard = np.zeros((sz, sz), dtype=bool)
            t_feat = time.perf_counter_ns()
            pre_frame = frame_bgr if in_place else frame_bgr.copy()
        t_fuse1 = time.perf_counter_ns()

        pre_frame_ref = pre_frame.copy() if self.enabled_features else pre_frame

        M_swap = estimate_norm(kps5, 128)
        al128 = cv2.warpAffine(pre_frame, M_swap, (128, 128), borderValue=0.0)
        eff_latent = (
            (latent * float(self.swap_latent_gain)).astype(latent.dtype)
            if (self.enabled_features and abs(self.swap_latent_gain - 1.0) > 1e-4)
            else latent
        )
        sw128 = swapper.swap_aligned(al128, eff_latent)
        if self.enabled_features and self.swap_upper_refine > 0.0:
            sw2 = swapper.swap_aligned(sw128, eff_latent)
            yy128 = np.arange(128, dtype=np.float32)[:, None]
            upper_a = (np.clip((88.0 - yy128) / 14.0, 0.0, 1.0) * self.swap_upper_refine)[:, :, None]
            sw128 = np.clip(
                sw2.astype(np.float32) * upper_a + sw128.astype(np.float32) * (1.0 - upper_a),
                0.0,
                255.0,
            ).astype(np.uint8)
        t_swap = time.perf_counter_ns()

        out = blend_swapped_face(
            pre_frame,
            sw128,
            M_swap,
            color_match=True,
            hf_weight=self.swap_hf_weight if self.enabled_features else 0.35,
            hf_sigma=2.0,
            spectral_calib=False,
            unsharp_amount=self.swap_unsharp,
            in_place=True,
        )
        if self.enabled_features:
            self._apply_post_swap_guards(
                out, pre_frame_ref, orig_ref, portrait_sil, p_hair_eff, hair_core_guard, M_head
            )
        t_end = time.perf_counter_ns()

        fuse_ms = ((t_fuse1 - t_feat) + (t_end - t_swap)) / 1e6
        timings = {
            "detect_lmk_ms": round((t_lmk - t0) / 1e6, 2),
            "parse_ms": round((t_parse - t_lmk) / 1e6, 2),
            "features_ms": round((t_feat - t_parse) / 1e6, 2),
            "swap_ms": round((t_swap - t_fuse1) / 1e6, 2),
            "fuse_ms": round(fuse_ms, 2),
            "features_total_ms": round(((t_feat - t0) / 1e6) + fuse_ms, 2),
        }
        debug: dict = {}
        if return_debug:
            debug = {
                "canonical_result": cv2.warpAffine(out, M_head, (sz, sz), borderMode=cv2.BORDER_REPLICATE),
                "M_head": M_head,
                "lmk_canon": lmk_canon,
                "tgt_parse": tgt_parse,
                "tgt_exclude": tgt_exclude,
                "warped_src_masks": warped_masks,
                "applied_masks": applied_masks,
                "composite_mask": comp_m,
                "hair_diag": self._last_hair_diag,
            }
        return out, timings, debug

    def restore(
        self,
        frame_bgr: np.ndarray,
        swapped_128: np.ndarray,
        M_swap: np.ndarray,
        face: DetectedFace,
        *,
        swapper: Optional[INSwapper] = None,
        latent: Optional[np.ndarray] = None,
        in_place: bool = False,
        return_debug: bool = False,
    ) -> tuple[np.ndarray, dict[str, float], dict]:
        """Apply feature restoration using either integrated swapper or precomputed swapped_128."""
        if swapper is not None and latent is not None:
            return self.restore_with_swap(
                frame_bgr, face, swapper, latent, in_place=in_place, return_debug=return_debug
            )

        t0 = time.perf_counter_ns()
        sz = self.work_size
        lmk_raw = self.lmk_detector.detect(frame_bgr, face.bbox)
        M_head = estimate_head_transform(face.kps, sz)
        lmk_canon = self._smooth_landmarks(transform_points(lmk_raw, M_head))
        t_lmk = time.perf_counter_ns()

        tgt_canon = cv2.warpAffine(
            frame_bgr, M_head, (sz, sz), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
        )
        tgt_parse, p_hair_tgt, p_skin_tgt = self.parser.parse_with_probs(tgt_canon)
        tgt_exclude = _build_exclude_mask(tgt_parse, lmk_canon)
        t_parse = time.perf_counter_ns()

        orig_ref = frame_bgr.copy() if in_place else frame_bgr
        if self.enabled_features:
            pre_canon, comp_m, portrait_sil, warped_masks, applied_masks = self._apply_canonical_features(
                tgt_canon,
                tgt_parse,
                tgt_exclude,
                lmk_canon,
                p_hair_tgt=p_hair_tgt,
                p_skin_tgt=p_skin_tgt,
            )
            t_feat = time.perf_counter_ns()
            pre_frame = self._fuse_canonical_to_frame(
                frame_bgr, pre_canon, comp_m, portrait_sil, M_head, in_place=in_place
            )
            p_hair_eff = self._last_p_hair_eff if self._last_p_hair_eff is not None else p_hair_tgt
            hair_core_guard = (
                self._last_hair_core if self._last_hair_core is not None else np.zeros((sz, sz), dtype=bool)
            )
        else:
            comp_m = np.zeros((sz, sz), dtype=np.float32)
            portrait_sil = tgt_parse != PARSE_BG
            warped_masks = {k: np.zeros((sz, sz), dtype=np.float32) for k in ALL_FEATURES}
            applied_masks = {k: np.zeros((sz, sz), dtype=np.float32) for k in ALL_FEATURES}
            p_hair_eff = p_hair_tgt
            hair_core_guard = np.zeros((sz, sz), dtype=bool)
            t_feat = time.perf_counter_ns()
            pre_frame = frame_bgr if in_place else frame_bgr.copy()

        pre_frame_ref = pre_frame.copy() if self.enabled_features else pre_frame
        out = blend_swapped_face(
            pre_frame,
            swapped_128,
            M_swap,
            color_match=True,
            hf_weight=self.swap_hf_weight if self.enabled_features else 0.35,
            hf_sigma=2.0,
            unsharp_amount=self.swap_unsharp,
            in_place=True,
        )
        if self.enabled_features:
            self._apply_post_swap_guards(
                out, pre_frame_ref, orig_ref, portrait_sil, p_hair_eff, hair_core_guard, M_head
            )
        t_end = time.perf_counter_ns()
        timings = {
            "detect_lmk_ms": round((t_lmk - t0) / 1e6, 2),
            "parse_ms": round((t_parse - t_lmk) / 1e6, 2),
            "features_ms": round((t_feat - t_parse) / 1e6, 2),
            "fuse_ms": round((t_end - t_feat) / 1e6, 2),
            "features_total_ms": round((t_end - t0) / 1e6, 2),
        }
        debug: dict = {}
        if return_debug:
            debug = {
                "canonical_result": cv2.warpAffine(out, M_head, (sz, sz), borderMode=cv2.BORDER_REPLICATE),
                "M_head": M_head,
                "lmk_canon": lmk_canon,
                "tgt_parse": tgt_parse,
                "tgt_exclude": tgt_exclude,
                "warped_src_masks": warped_masks,
                "applied_masks": applied_masks,
                "composite_mask": comp_m,
                "hair_diag": self._last_hair_diag,
            }
        return out, timings, debug


def compute_halo_ring_delta(
    orig_bgr: np.ndarray,
    result_bgr: np.ndarray,
    orig_face: DetectedFace,
    parser: FaceParser,
    *,
    canonical_size: int = DEFAULT_CANONICAL_SIZE,
    near_band_px: tuple[float, float] = (2.0, 10.0),
    mid_band_px: tuple[float, float] = (10.0, 30.0),
    inner_px: Optional[float] = None,
    outer_px: Optional[float] = None,
    mean_thresh_pct: float = 2.0,
    max_thresh_pct: float = 5.0,
) -> dict:
    """Measure outer hair halo brightness delta on PARSE_BG across near (2-10px) and mid (10-30px) rings.

    Checks both Rec.601 luminance Y (% of 255) and CIE Lab L* (% of 100) for both rings.
    Gate passes iff mean < 2.0% and max < 5.0% on both channels in both bands.
    """
    H, W = orig_bgr.shape[:2]
    M_head = estimate_head_transform(orig_face.kps, canonical_size)
    IM_head = cv2.invertAffineTransform(M_head)
    orig_canon = cv2.warpAffine(
        orig_bgr, M_head, (canonical_size, canonical_size), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
    )
    pm = parser.parse(orig_canon)
    hair_full = cv2.warpAffine(
        (pm == PARSE_HAIR).astype(np.uint8) * 255, IM_head, (W, H), flags=cv2.INTER_NEAREST
    ) > 127
    port_full = cv2.warpAffine(
        (pm != PARSE_BG).astype(np.uint8) * 255, IM_head, (W, H), flags=cv2.INTER_NEAREST
    ) > 127
    in_canon = cv2.warpAffine(
        np.ones((canonical_size, canonical_size), dtype=np.uint8) * 255,
        IM_head,
        (W, H),
        flags=cv2.INTER_NEAREST,
    ) > 127

    def _empty_band(lo: float, hi: float, rpx: int = 0) -> dict:
        return {
            "ring_px": int(rpx),
            "inner_px": float(lo),
            "outer_px": float(hi),
            "luma_mean_pct": 0.0,
            "luma_max_pct": 0.0,
            "lab_l_mean_pct": 0.0,
            "lab_l_max_pct": 0.0,
            "passed": True,
        }

    def _luma(bgr: np.ndarray) -> np.ndarray:
        return (
            0.114 * bgr[:, :, 0].astype(np.float32)
            + 0.587 * bgr[:, :, 1].astype(np.float32)
            + 0.299 * bgr[:, :, 2].astype(np.float32)
        )

    if int(hair_full.sum()) < 20:
        near_stats = _empty_band(near_band_px[0], near_band_px[1])
        mid_stats = _empty_band(mid_band_px[0], mid_band_px[1])
        return {
            "near_2_10": near_stats,
            "mid_10_30": mid_stats,
            "ring_px": 0,
            "inner_px": float(inner_px if inner_px is not None else near_band_px[0]),
            "outer_px": float(outer_px if outer_px is not None else mid_band_px[1]),
            "luma_mean_pct": 0.0,
            "luma_max_pct": 0.0,
            "lab_l_mean_pct": 0.0,
            "lab_l_max_pct": 0.0,
            "passed": True,
        }

    dist_hair = cv2.distanceTransform((~hair_full).astype(np.uint8), cv2.DIST_L2, 5)
    bg_valid = (~port_full) & in_canon
    y_o = _luma(orig_bgr)
    y_r = _luma(result_bgr)
    lab_o = cv2.cvtColor(orig_bgr, cv2.COLOR_BGR2LAB)[:, :, 0].astype(np.float32) * (100.0 / 255.0)
    lab_r = cv2.cvtColor(result_bgr, cv2.COLOR_BGR2LAB)[:, :, 0].astype(np.float32) * (100.0 / 255.0)

    def _measure_band(lo: float, hi: float) -> dict:
        ring = (dist_hair >= float(lo)) & (dist_hair <= float(hi)) & bg_valid
        rpx = int(ring.sum())
        if rpx < 10:
            return _empty_band(lo, hi, rpx)
        y_diff_pct = np.abs(y_r[ring] - y_o[ring]) * (100.0 / 255.0)
        l_diff_pct = np.abs(lab_r[ring] - lab_o[ring])
        y_mean = float(y_diff_pct.mean())
        y_max = float(y_diff_pct.max())
        l_mean = float(l_diff_pct.mean())
        l_max = float(l_diff_pct.max())
        passed = (
            y_mean < mean_thresh_pct
            and y_max < max_thresh_pct
            and l_mean < mean_thresh_pct
            and l_max < max_thresh_pct
        )
        return {
            "ring_px": rpx,
            "inner_px": float(lo),
            "outer_px": float(hi),
            "luma_mean_pct": round(y_mean, 4),
            "luma_max_pct": round(y_max, 4),
            "lab_l_mean_pct": round(l_mean, 4),
            "lab_l_max_pct": round(l_max, 4),
            "passed": bool(passed),
        }

    near_stats = _measure_band(near_band_px[0], near_band_px[1])
    mid_stats = _measure_band(mid_band_px[0], mid_band_px[1])
    if inner_px is not None and outer_px is not None:
        custom = _measure_band(float(inner_px), float(outer_px))
        return {
            **custom,
            "near_2_10": near_stats,
            "mid_10_30": mid_stats,
            "passed": bool(custom["passed"] and near_stats["passed"] and mid_stats["passed"]),
        }

    return {
        "near_2_10": near_stats,
        "mid_10_30": mid_stats,
        "ring_px": int(near_stats["ring_px"] + mid_stats["ring_px"]),
        "inner_px": float(near_band_px[0]),
        "outer_px": float(mid_band_px[1]),
        "luma_mean_pct": round(max(near_stats["luma_mean_pct"], mid_stats["luma_mean_pct"]), 4),
        "luma_max_pct": round(max(near_stats["luma_max_pct"], mid_stats["luma_max_pct"]), 4),
        "lab_l_mean_pct": round(max(near_stats["lab_l_mean_pct"], mid_stats["lab_l_mean_pct"]), 4),
        "lab_l_max_pct": round(max(near_stats["lab_l_max_pct"], mid_stats["lab_l_max_pct"]), 4),
        "passed": bool(near_stats["passed"] and mid_stats["passed"]),
    }


def _bgr_to_cie_lab(bgr: np.ndarray) -> np.ndarray:
    """Convert BGR uint8 image to CIE L*a*b* float32 (L in [0,100], a/b in [-128,127])."""
    lab = cv2.cvtColor(bgr, cv2.COLOR_BGR2LAB).astype(np.float32)
    cie = np.empty_like(lab, dtype=np.float32)
    cie[:, :, 0] = lab[:, :, 0] * (100.0 / 255.0)
    cie[:, :, 1] = lab[:, :, 1] - 128.0
    cie[:, :, 2] = lab[:, :, 2] - 128.0
    return cie


def compute_hair_pollution_metrics(
    orig_bgr: np.ndarray,
    result_bgr: np.ndarray,
    orig_face: DetectedFace,
    parser: FaceParser,
    *,
    canonical_size: int = DEFAULT_CANONICAL_SIZE,
    hair_core_dist_px: float = 16.0,
    applied_hair_mask_canon: Optional[np.ndarray] = None,
    max_hair_core_delta_e: float = 1.0,
    max_hair_core_chroma_shift: float = 1.0,
    max_hair_overwrite_ratio: float = 0.20,
    max_hairline_seam_p95_pct: float = 15.0,
    max_hairline_edge_ratio: float = 3.0,
    max_hairline_hough_ratio: float = 0.20,
    max_crown_delta_b_minus_r: float = 1.5,
) -> dict:
    """Measure hair-region over-transfer / color pollution / straight-edge cap brim referenced strictly to orig_bgr.

    Warps BOTH orig_bgr and result_bgr with the identical M_head from orig_face.kps so detector
    jitter never inflates pixel deltas. Evaluates six hard gates:
      - hair_core_delta_e         : median CIE Lab ΔE inside tgt_hair_core (>16px from face) (< 3.0)
      - hair_core_chroma_shift    : P95 Lab Δab chroma shift inside tgt_hair_core (< 1.5)
      - hair_overwrite_ratio      : fraction of tgt_hair with applied_masks['hair'] > 0.1
                                    (or pixel-altered fallback when mask is omitted) (< 0.20)
      - hairline_seam_p95         : % increase in P95 CIE Lab color gradient across ±6px hairline band (< 15%)
      - hairline_edge_ratio       : peak horizontal gradient / surrounding mean in forehead-hairline band (< 3.0)
      - hairline_max_hough_ratio  : longest near-horizontal Hough line / face width (< 0.30)
    """
    M_head = estimate_head_transform(orig_face.kps, canonical_size)
    orig_canon = cv2.warpAffine(
        orig_bgr, M_head, (canonical_size, canonical_size), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
    )
    res_canon = cv2.warpAffine(
        result_bgr, M_head, (canonical_size, canonical_size), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
    )
    orig_parse = parser.parse(orig_canon)
    tgt_hair = orig_parse == PARSE_HAIR
    hair_px = int(tgt_hair.sum())
    if hair_px < 20:
        return {
            "hair_px": hair_px,
            "hair_core_px": 0,
            "hair_core_delta_e": 0.0,
            "hair_core_chroma_shift": 0.0,
            "hair_core_median_db": 0.0,
            "hair_overwrite_ratio": 0.0,
            "hair_pixel_altered_ratio": 0.0,
            "hairline_seam_p95": 0.0,
            "hairline_seam_orig_p95": 0.0,
            "hairline_seam_res_p95": 0.0,
            "hairline_edge_ratio": 0.0,
            "hairline_edge_ratio_orig": 0.0,
            "hairline_max_hough_ratio": 0.0,
            "hair_hf_retention": 1.0,
            "overwrite_source": "mask" if applied_hair_mask_canon is not None else "pixel_fallback",
            "passed": True,
        }

    tgt_face_skin = (
        (orig_parse == PARSE_SKIN)
        | (orig_parse == PARSE_NOSE)
        | (orig_parse == PARSE_L_BROW)
        | (orig_parse == PARSE_R_BROW)
    )
    if cv2.countNonZero(tgt_face_skin.astype(np.uint8)) > 0:
        dist_from_face = cv2.distanceTransform((~tgt_face_skin).astype(np.uint8), cv2.DIST_L2, 5)
    else:
        dist_from_face = np.full((canonical_size, canonical_size), 1e4, dtype=np.float32)

    hair_core = tgt_hair & (dist_from_face > float(hair_core_dist_px))
    core_sel = hair_core if int(hair_core.sum()) >= 20 else tgt_hair
    core_px = int(core_sel.sum())

    orig_cie = _bgr_to_cie_lab(orig_canon)
    res_cie = _bgr_to_cie_lab(res_canon)
    diff = res_cie - orig_cie
    delta_e_map = np.linalg.norm(diff, axis=2)
    delta_ab_map = np.hypot(diff[:, :, 1], diff[:, :, 2])

    hair_core_de = float(np.median(delta_e_map[core_sel]))
    hair_core_ab_p95 = float(np.percentile(delta_ab_map[core_sel], 95))
    hair_core_median_db = float(np.median(diff[:, :, 2][core_sel]))
    orig_core_bgr = orig_canon[core_sel].mean(axis=0).astype(np.float32)
    res_core_bgr = res_canon[core_sel].mean(axis=0).astype(np.float32)
    crown_delta_b_minus_r = float(
        abs((res_core_bgr[0] - res_core_bgr[2]) - (orig_core_bgr[0] - orig_core_bgr[2]))
    )

    pixel_altered_ratio = float(
        (((delta_e_map > 4.0) | (delta_ab_map > 3.0)) & tgt_hair).sum()
    ) / max(1.0, float(hair_px))
    if applied_hair_mask_canon is not None:
        m_hair = applied_hair_mask_canon
        if m_hair.shape[:2] != (canonical_size, canonical_size):
            m_hair = cv2.resize(
                m_hair.astype(np.float32), (canonical_size, canonical_size), interpolation=cv2.INTER_LINEAR
            )
        overwrite_ratio = float(((m_hair > 0.1) & tgt_hair).sum()) / max(1.0, float(hair_px))
        overwrite_source = "mask"
    else:
        overwrite_ratio = pixel_altered_ratio
        overwrite_source = "pixel_fallback"

    # Hairline seam P95: ±6px band across skin<->hair boundary in CIE Lab color gradient space
    k13 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (13, 13))
    hairline_band = (cv2.dilate(tgt_hair.astype(np.uint8), k13) > 0) & (
        cv2.dilate((orig_parse == PARSE_SKIN).astype(np.uint8), k13) > 0
    )

    def _lab_grad_mag(cie: np.ndarray) -> np.ndarray:
        gx = cv2.Sobel(cie, cv2.CV_32F, 1, 0, ksize=3)
        gy = cv2.Sobel(cie, cv2.CV_32F, 0, 1, ksize=3)
        return np.sqrt((gx * gx + gy * gy).sum(axis=2))

    if int(hairline_band.sum()) >= 20:
        g_orig_lab = _lab_grad_mag(orig_cie)
        g_res_lab = _lab_grad_mag(res_cie)
        p95_o = max(1.0, float(np.percentile(g_orig_lab[hairline_band], 95)))
        p95_r = float(np.percentile(g_res_lab[hairline_band], 95))
        seam_p95_pct = max(0.0, (p95_r - p95_o) / p95_o * 100.0)
    else:
        p95_o = p95_r = seam_p95_pct = 0.0

    # Forehead-hairline horizontal edge ratio + Hough straight-line detector (in canonical space)
    skin_ys, skin_xs = np.where(orig_parse == PARSE_SKIN)
    brow_ys, _ = np.where((orig_parse == PARSE_L_BROW) | (orig_parse == PARSE_R_BROW))
    edge_ratio_res = 0.0
    edge_ratio_orig = 0.0
    max_hough_ratio = 0.0
    if skin_xs.size >= 64:
        sx0, sx1 = int(skin_xs.min()), int(skin_xs.max())
        fw = max(24.0, float(sx1 - sx0))
        rx0 = max(0, int(round(sx0 + 0.15 * fw)))
        rx1 = min(canonical_size, int(round(sx1 - 0.15 * fw)))
        sy_top = int(skin_ys.min())
        brow_top = int(brow_ys.min()) if brow_ys.size >= 10 else int(round(sy_top + 0.35 * fw))
        ry0 = max(0, sy_top - max(12, int(round(0.10 * fw))))
        ry1 = min(canonical_size, max(ry0 + 18, brow_top - 10))
        if (rx1 - rx0) >= 24 and (ry1 - ry0) >= 16:
            def _horiz_edge_ratio(bgr_c: np.ndarray) -> float:
                g = cv2.cvtColor(bgr_c[ry0:ry1, rx0:rx1], cv2.COLOR_BGR2GRAY).astype(np.float32)
                row_g = np.abs(np.diff(g, axis=0)).mean(axis=1)
                if row_g.size < 8:
                    return 0.0
                pi = int(np.argmax(row_g))
                pk = float(row_g[pi])
                m_surr = np.ones(row_g.size, dtype=bool)
                m_surr[max(0, pi - 3):min(row_g.size, pi + 4)] = False
                sr = max(1e-3, float(row_g[m_surr].mean())) if m_surr.any() else 1.0
                return pk / sr

            edge_ratio_orig = _horiz_edge_ratio(orig_canon)
            edge_ratio_res = _horiz_edge_ratio(res_canon)
            gray_roi = cv2.cvtColor(res_canon[ry0:ry1, rx0:rx1], cv2.COLOR_BGR2GRAY)
            edges = cv2.Canny(cv2.GaussianBlur(gray_roi, (3, 3), 0.8), 35, 100)
            lines = cv2.HoughLinesP(
                edges,
                1,
                np.pi / 180.0,
                threshold=20,
                minLineLength=max(12, int(round(fw * 0.18))),
                maxLineGap=4,
            )
            max_hlen = 0.0
            if lines is not None:
                for seg in lines.reshape(-1, 4):
                    dx = float(seg[2] - seg[0])
                    dy = float(seg[3] - seg[1])
                    if abs(dy) <= abs(dx) * 0.36:  # near-horizontal (<= ~20 deg)
                        max_hlen = max(max_hlen, float(np.hypot(dx, dy)))
            max_hough_ratio = max_hlen / fw

    def _gray_grad(bgr: np.ndarray) -> np.ndarray:
        g = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
        return np.hypot(cv2.Sobel(g, cv2.CV_32F, 1, 0, ksize=3), cv2.Sobel(g, cv2.CV_32F, 0, 1, ksize=3))

    hf_o = max(1e-3, float(np.mean(_gray_grad(orig_canon)[core_sel])))
    hf_r = float(np.mean(_gray_grad(res_canon)[core_sel]))
    hf_retention = hf_r / hf_o

    passed = (
        hair_core_de < float(max_hair_core_delta_e)
        and hair_core_ab_p95 < float(max_hair_core_chroma_shift)
        and crown_delta_b_minus_r < float(max_crown_delta_b_minus_r)
        and overwrite_ratio < float(max_hair_overwrite_ratio)
        and seam_p95_pct < float(max_hairline_seam_p95_pct)
        and edge_ratio_res < float(max_hairline_edge_ratio)
        and max_hough_ratio < float(max_hairline_hough_ratio)
    )
    return {
        "hair_px": hair_px,
        "hair_core_px": core_px,
        "hair_core_delta_e": round(hair_core_de, 3),
        "hair_core_chroma_shift": round(hair_core_ab_p95, 3),
        "hair_core_median_db": round(hair_core_median_db, 3),
        "crown_delta_b_minus_r": round(crown_delta_b_minus_r, 3),
        "hair_overwrite_ratio": round(overwrite_ratio, 4),
        "hair_pixel_altered_ratio": round(pixel_altered_ratio, 4),
        "hairline_seam_p95": round(seam_p95_pct, 2),
        "hairline_seam_orig_p95": round(p95_o, 2),
        "hairline_seam_res_p95": round(p95_r, 2),
        "hairline_edge_ratio": round(edge_ratio_res, 2),
        "hairline_edge_ratio_orig": round(edge_ratio_orig, 2),
        "hairline_max_hough_ratio": round(max_hough_ratio, 3),
        "hair_hf_retention": round(hf_retention, 4),
        "overwrite_source": overwrite_source,
        "passed": bool(passed),
    }


def evaluate_feature_metrics(
    result_bgr: np.ndarray,
    result_face: DetectedFace,
    source_profile: SourceFeatureProfile,
    parser: FaceParser,
    lmk_detector: Landmark106Detector,
    *,
    orig_bgr: Optional[np.ndarray] = None,
    orig_face: Optional[DetectedFace] = None,
    composite_mask_canon: Optional[np.ndarray] = None,
    applied_hair_mask_canon: Optional[np.ndarray] = None,
) -> dict:
    """Measure per-feature mask IoU, CIE Lab ΔE, beard coverage, boundary continuity, halo_ring_delta, and hair_pollution."""
    sz = source_profile.canonical_size
    M_head = estimate_head_transform(result_face.kps, sz)
    res_canon = cv2.warpAffine(
        result_bgr, M_head, (sz, sz), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
    )
    res_lmk = transform_points(lmk_detector.detect(result_bgr, result_face.bbox), M_head)
    res_parse = parser.parse(res_canon)
    res_masks, _, _ = extract_feature_masks(res_canon, res_parse, res_lmk)

    res_tps_pts = _build_tps_control_points(res_lmk, res_parse, sz)
    map_x, map_y = compute_tps_remap(source_profile.tps_pts, res_tps_pts, size=sz, grid_res=24, smoothing=3.0)
    src_warped_bgr = cv2.remap(
        source_profile.canonical_bgr, map_x, map_y, interpolation=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
    )
    res_cie = _bgr_to_cie_lab(res_canon)
    src_cie = _bgr_to_cie_lab(src_warped_bgr)

    hair_pollution: Optional[dict] = None
    if orig_bgr is not None:
        hair_pollution = compute_hair_pollution_metrics(
            orig_bgr,
            result_bgr,
            orig_face if orig_face is not None else result_face,
            parser,
            canonical_size=sz,
            applied_hair_mask_canon=applied_hair_mask_canon,
        )

    per_feature: dict[str, dict] = {}
    for k in ALL_FEATURES:
        src_m = cv2.remap(
            source_profile.masks[k], map_x, map_y, interpolation=cv2.INTER_LINEAR, borderMode=cv2.BORDER_CONSTANT, borderValue=0.0
        ) > 0.35
        res_m = res_masks[k] > 0.35
        src_area = int(src_m.sum())
        res_area = int(res_m.sum())
        if src_area < 50:
            per_feature[k] = {
                "present_in_source": False,
                "src_px": src_area,
                "res_px": res_area,
                "iou": None,
                "delta_e": None,
            }
            continue
        inter = int((src_m & res_m).sum())
        union = max(1, int((src_m | res_m).sum()))
        iou = float(inter) / float(union)
        if k == "hair":
            # Hair color MUST be referenced to orig_bgr (never source_profile, which incentivized blue-hat painting)
            per_feature[k] = {
                "present_in_source": True,
                "src_px": src_area,
                "res_px": res_area,
                "iou": round(iou, 4),
                "delta_e": hair_pollution["hair_core_delta_e"] if hair_pollution is not None else None,
                "delta_e_reference": "orig" if hair_pollution is not None else "orig_required",
            }
            continue
        eval_mask = src_m & res_m if inter >= 32 else src_m
        d_lab = res_cie[eval_mask].mean(axis=0) - src_cie[eval_mask].mean(axis=0)
        delta_e = float(np.linalg.norm(d_lab))
        per_feature[k] = {
            "present_in_source": True,
            "src_px": src_area,
            "res_px": res_area,
            "iou": round(iou, 4),
            "delta_e": round(delta_e, 2),
        }

    src_beard = cv2.remap(
        source_profile.masks["beard"], map_x, map_y, interpolation=cv2.INTER_LINEAR, borderMode=cv2.BORDER_CONSTANT, borderValue=0.0
    ) > 0.35
    res_beard = res_masks["beard"] > 0.35
    beard_recall = float((src_beard & res_beard).sum()) / max(1.0, float(src_beard.sum()))
    beard_area_ratio = float(res_beard.sum()) / float(sz * sz)

    def _grad_mag(bgr: np.ndarray) -> np.ndarray:
        g = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
        return np.hypot(cv2.Sobel(g, cv2.CV_32F, 1, 0, ksize=3), cv2.Sobel(g, cv2.CV_32F, 0, 1, ksize=3))

    g_res = _grad_mag(res_canon)
    g_src = _grad_mag(source_profile.canonical_bgr)
    src_parse = source_profile.parse_map
    k7 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (7, 7))

    res_hairline = (cv2.dilate((res_parse == PARSE_HAIR).astype(np.uint8), k7) > 0) & (
        cv2.dilate((res_parse == PARSE_SKIN).astype(np.uint8), k7) > 0
    )
    src_hairline = (cv2.dilate((src_parse == PARSE_HAIR).astype(np.uint8), k7) > 0) & (
        cv2.dilate((src_parse == PARSE_SKIN).astype(np.uint8), k7) > 0
    )
    res_jawline = (cv2.dilate((res_parse == PARSE_SKIN).astype(np.uint8), k7) > 0) & (
        cv2.dilate((res_parse == PARSE_NECK).astype(np.uint8), k7) > 0
    )
    src_jawline = (cv2.dilate((src_parse == PARSE_SKIN).astype(np.uint8), k7) > 0) & (
        cv2.dilate((src_parse == PARSE_NECK).astype(np.uint8), k7) > 0
    )

    def _excess_jump_pct(res_band: np.ndarray, src_band: np.ndarray) -> dict[str, float]:
        if int(res_band.sum()) < 20 or int(src_band.sum()) < 20:
            return {"res_grad": 0.0, "src_grad": 0.0, "jump_pct": 0.0}
        gr = float(np.median(g_res[res_band]))
        gs = max(5.0, float(np.median(g_src[src_band])))
        jump = max(0.0, (gr - gs) / gs * 100.0)
        return {"res_grad": round(gr, 2), "src_grad": round(gs, 2), "jump_pct": round(jump, 2)}

    hl_info = _excess_jump_pct(res_hairline, src_hairline)
    jw_info = _excess_jump_pct(res_jawline, src_jawline)

    out = {
        "features": per_feature,
        "beard_coverage_vs_source": round(beard_recall, 4),
        "beard_canvas_ratio": round(beard_area_ratio, 4),
        "boundary_continuity": {
            "hairline": hl_info,
            "jawline": jw_info,
        },
        "mask_areas_px": {k: int((v > 0.35).sum()) for k, v in res_masks.items()},
    }
    if orig_bgr is not None:
        out["halo_ring_delta"] = compute_halo_ring_delta(
            orig_bgr,
            result_bgr,
            orig_face if orig_face is not None else result_face,
            parser,
            canonical_size=sz,
        )
        out["hair_pollution"] = hair_pollution
    return out


def check_feature_gates(
    metrics: dict,
    *,
    identity_cos: Optional[float] = None,
    min_identity_cos: float = 0.90,
    min_beard_iou: float = 0.75,
    max_hairline_jump_pct: float = 20.0,
    max_jawline_jump_pct: float = 20.0,
    halo_mean_thresh_pct: float = 2.0,
    halo_max_thresh_pct: float = 5.0,
    require_halo_gate: bool = True,
    max_hair_core_delta_e: float = 1.0,
    max_hair_core_chroma_shift: float = 1.0,
    max_hair_overwrite_ratio: float = 0.20,
    max_hairline_seam_p95_pct: float = 15.0,
    max_hairline_edge_ratio: float = 3.0,
    max_hairline_hough_ratio: float = 0.20,
    max_crown_delta_b_minus_r: float = 1.5,
    require_hair_gate: bool = True,
) -> dict:
    """Evaluate hard self-check gates including halo_ring_delta and orig-referenced hair_pollution."""
    gates: dict[str, bool] = {}

    def _band_ok(band: dict) -> bool:
        return (
            bool(band.get("passed", False))
            and float(band.get("luma_mean_pct", 100.0)) < float(halo_mean_thresh_pct)
            and float(band.get("luma_max_pct", 100.0)) < float(halo_max_thresh_pct)
            and float(band.get("lab_l_mean_pct", 100.0)) < float(halo_mean_thresh_pct)
            and float(band.get("lab_l_max_pct", 100.0)) < float(halo_max_thresh_pct)
        )

    halo = metrics.get("halo_ring_delta")
    if halo is None:
        if require_halo_gate:
            gates["halo_ring_delta"] = False
    else:
        halo_ok = _band_ok(halo)
        if "near_2_10" in halo:
            near_ok = _band_ok(halo["near_2_10"])
            gates["halo_ring_near_2_10"] = near_ok
            halo_ok = halo_ok and near_ok
        if "mid_10_30" in halo:
            mid_ok = _band_ok(halo["mid_10_30"])
            gates["halo_ring_mid_10_30"] = mid_ok
            halo_ok = halo_ok and mid_ok
        gates["halo_ring_delta"] = halo_ok

    hair_poll = metrics.get("hair_pollution")
    if hair_poll is None:
        if require_hair_gate:
            gates["hair_pollution"] = False
    else:
        de_ok = float(hair_poll.get("hair_core_delta_e", 100.0)) < float(max_hair_core_delta_e)
        ab_ok = float(hair_poll.get("hair_core_chroma_shift", 100.0)) < float(max_hair_core_chroma_shift)
        ow_ok = float(hair_poll.get("hair_overwrite_ratio", 1.0)) < float(max_hair_overwrite_ratio)
        seam_ok = float(hair_poll.get("hairline_seam_p95", 100.0)) < float(max_hairline_seam_p95_pct)
        edge_ok = float(hair_poll.get("hairline_edge_ratio", 100.0)) < float(max_hairline_edge_ratio)
        hough_ok = float(hair_poll.get("hairline_max_hough_ratio", 1.0)) < float(max_hairline_hough_ratio)
        dbr_ok = float(hair_poll.get("crown_delta_b_minus_r", 0.0)) < float(max_crown_delta_b_minus_r)
        gates["hair_core_delta_e"] = de_ok
        gates["hair_core_chroma_shift"] = ab_ok
        gates["crown_delta_b_minus_r"] = dbr_ok
        gates["hair_overwrite_ratio"] = ow_ok
        gates["hairline_seam_p95"] = seam_ok
        gates["hairline_edge_ratio"] = edge_ok
        gates["hairline_max_hough_ratio"] = hough_ok
        gates["hair_pollution"] = bool(
            hair_poll.get("passed", False) and de_ok and ab_ok and dbr_ok and ow_ok and seam_ok and edge_ok and hough_ok
        )

    if identity_cos is not None:
        gates["identity_cos"] = float(identity_cos) >= float(min_identity_cos)
    beard_info = metrics.get("features", {}).get("beard", {})
    if beard_info.get("present_in_source"):
        gates["beard_iou"] = (beard_info.get("iou") or 0.0) >= float(min_beard_iou)
    hl = metrics.get("boundary_continuity", {}).get("hairline", {})
    gates["hairline_jump_pct"] = float(hl.get("jump_pct", 0.0)) < float(max_hairline_jump_pct)
    jw = metrics.get("boundary_continuity", {}).get("jawline", {})
    gates["jawline_jump_pct"] = float(jw.get("jump_pct", 0.0)) < float(max_jawline_jump_pct)
    return {
        "passed": all(gates.values()) if gates else True,
        "gates": gates,
    }


def _main() -> None:
    import argparse
    import json
    import sys

    repo_root = Path(__file__).resolve().parents[2]
    if str(repo_root) not in sys.path:
        sys.path.insert(0, str(repo_root))

    from camera.live.models import ArcFaceEncoder, SCRFDDetector

    ap = argparse.ArgumentParser(description="Feature restoration self-check (including halo_ring_delta gate)")
    ap.add_argument("--source", default="/Users/mima0000/Downloads/face.jpg")
    ap.add_argument("--frame", required=True)
    ap.add_argument("--models-dir", default=os.path.expanduser("~/faceswap/models"))
    ap.add_argument("--features", default="all")
    ap.add_argument("--feather-px", type=int, default=5)
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    models = Path(args.models_dir)
    cache = os.path.expanduser("~/faceswap/coreml_cache")
    det = SCRFDDetector(str(models / "det_10g.onnx"), provider="cpu", input_size=(640, 640))
    arc = ArcFaceEncoder(str(models / "w600k_r50.onnx"), provider="cpu")
    swp = INSwapper(str(models / "inswapper_128_fp16.onnx"), provider="coreml_gpu", cache_dir=cache)
    parser = FaceParser(str(models / "bisenet_resnet18_static.onnx"), provider="coreml_nn", cache_dir=cache)
    lmk = Landmark106Detector(str(models / "2d106det.onnx"), provider="cpu")

    src_img = cv2.imread(args.source)
    if src_img is None:
        sys.exit(f"Cannot read source image: {args.source}")
    src_face = det.detect_largest(src_img)
    if src_face is None:
        sys.exit(f"No face in source image: {args.source}")
    src_emb = arc.embed(src_img, src_face.kps)
    latent = swp.prepare_latent(src_emb)
    profile = extract_source_profile(src_img, src_face, parser, lmk, source_path=args.source)

    orig = cv2.imread(args.frame)
    if orig is None:
        sys.exit(f"Cannot read frame: {args.frame}")
    orig_face = det.detect_largest(orig)
    if orig_face is None:
        sys.exit(f"No face in frame: {args.frame}")

    restorer = FeatureRestorer(parser, lmk, profile, features=args.features, feather_px=args.feather_px)
    res, timings, dbg = restorer.restore_with_swap(orig, orig_face, swp, latent, return_debug=True)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        cv2.imwrite(args.out, res)

    res_face = det.detect_largest(res)
    if res_face is None:
        sys.exit("No face detected in restored output")
    cos = float(np.dot(arc.embed(res, res_face.kps), src_emb))
    metrics = evaluate_feature_metrics(
        res,
        res_face,
        profile,
        parser,
        lmk,
        orig_bgr=orig,
        orig_face=orig_face,
        applied_hair_mask_canon=dbg.get("applied_masks", {}).get("hair"),
    )
    gate_res = check_feature_gates(metrics, identity_cos=cos)
    report = {
        "identity_cos": round(cos, 4),
        "timings_ms": timings,
        "metrics": metrics,
        "gate_check": gate_res,
    }
    print(json.dumps(report, indent=2, ensure_ascii=False))
    sys.exit(0 if gate_res["passed"] else 1)


if __name__ == "__main__":
    _main()
