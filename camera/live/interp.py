"""ROI-level DIS optical-flow face interpolation, FB-consistency occlusion fallback, and 512x512 compositing.

Scope & integration contract (with camera/live/restore.py and camera/live/features.py):
  - Keyframe path (10-15fps):
      aligned_128 -> inswapper_128 -> restore_512 (optional)
      -> features_keyframe_cb(face_512, orig_512, kps, meta) (optional)
      -> ROIFlowInterpolator.update_keyframe(...)
  - Output path (30fps):
      ROIFlowInterpolator.synthesize(frame_bgr, kps, M_512) -> InterpResult(face_512, occ_mask_512, meta)
      -> blend_swapped_face_512(frame_bgr, face_512, M_512, ...)
      -> features_frame_cb(comp_bgr, orig_bgr, kps, occ_mask_512, meta) (optional)

This module never imports camera.live.features directly; callbacks are injected by the caller.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import threading
import time
from typing import Any, Callable, Optional

import cv2
import numpy as np

from camera.live.models import estimate_norm

CANVAS_SIZE = 512
FLOW_SIZE = 256

# Canonical 256x256 ArcFace ROI boxes (derived from get_arcface_dst(256)):
#   left eye ~(92.6, 103.4), right eye ~(163.1, 103.0), mouth ~(99.1..157.5, 184.5)
_LEFT_EYE_BOX_256 = (68, 84, 118, 122)    # x0, y0, x1, y1
_RIGHT_EYE_BOX_256 = (138, 84, 188, 122)
_MOUTH_BOX_256 = (88, 162, 168, 216)


def _build_base_mask(size: int) -> np.ndarray:
    """Precompute smooth feathered elliptical face mask matching blend.py geometry."""
    mask = np.zeros((128, 128), dtype=np.float32)
    cv2.ellipse(
        mask,
        center=(64, 66),
        axes=(47, 55),
        angle=0.0,
        startAngle=0.0,
        endAngle=360.0,
        color=1.0,
        thickness=-1,
    )
    mask[:6, :] = 0.0
    mask[-5:, :] = 0.0
    mask[:, :6] = 0.0
    mask[:, -6:] = 0.0
    mask = cv2.GaussianBlur(mask, (17, 17), 5.0)
    max_v = float(mask.max())
    if max_v > 1e-6:
        mask /= max_v
    if size != 128:
        mask = cv2.resize(mask, (size, size), interpolation=cv2.INTER_LINEAR)
    return np.ascontiguousarray(mask, dtype=np.float32)


_BASE_MASK_128 = _build_base_mask(128)
_CORE_MASK_128_U8 = (_BASE_MASK_128 > 0.55).astype(np.uint8)
_BASE_MASK_256 = _build_base_mask(FLOW_SIZE)
_ROI_EVAL_MASK_256 = _BASE_MASK_256 > 0.25
_BASE_MASK_512 = _build_base_mask(CANVAS_SIZE)

_CORNERS_512 = np.array(
    [
        [0.0, 0.0, 1.0],
        [float(CANVAS_SIZE), 0.0, 1.0],
        [float(CANVAS_SIZE), float(CANVAS_SIZE), 1.0],
        [0.0, float(CANVAS_SIZE), 1.0],
    ],
    dtype=np.float32,
)

# Precomputed coordinate grids for fast cv2.remap (zero per-frame meshgrid allocation)
_GRID_X_256, _GRID_Y_256 = np.meshgrid(
    np.arange(FLOW_SIZE, dtype=np.float32),
    np.arange(FLOW_SIZE, dtype=np.float32),
)
_GRID_X_512, _GRID_Y_512 = np.meshgrid(
    np.arange(CANVAS_SIZE, dtype=np.float32),
    np.arange(CANVAS_SIZE, dtype=np.float32),
)


@dataclass(frozen=True)
class InterpConfig:
    """Configuration for ROI DIS optical-flow interpolation and adaptive keyframe guards."""

    flow_size: int = FLOW_SIZE
    canvas_size: int = CANVAS_SIZE
    base_stride: int = 2                 # 2 => 15fps keyframes @ 30fps output; 3 => 10fps
    min_stride: int = 2                  # Downshift floor when motion/occlusion spikes (3x -> 2x)
    max_stride: int = 3                  # Upper cap for 10fps fallback tier
    fb_thresh_px: float = 2.0            # Pixels with fb_err > fb_thresh_px fall back to keyframe
    fb_soft_margin_px: float = 0.6       # Smooth feather ramp [fb_thresh - margin, fb_thresh]
    occ_ratio_trigger: float = 0.15      # Frame-level guard: >15% occluded ROI -> force keyframe
    eye_jump_trigger: float = 4.2        # Mean-normalized MAD jump in eye boxes (calibrated on real blink)
    mouth_jump_trigger: float = 6.0      # Mean-normalized MAD jump in mouth box (calibrated on real mouth)
    kps_jump_ratio: float = 0.08         # Relative 5-kps normalized pose/yaw jump trigger
    downshift_cooldown_frames: int = 15  # Hold 2x multiplier before relaxing back to 3x
    dis_preset: int = cv2.DISOPTICAL_FLOW_PRESET_MEDIUM
    flow_blur_sigma: float = 0.65        # Light pre-filter on grayscale flow input only
    kf_crossfade_alpha: float = 0.68     # Weight of new keyframe on non-forced boundary (1.0 = off)


@dataclass
class KeyframeSnapshot:
    """Immutable snapshot of the most recent swapped (+ restored + feature-refined) keyframe."""

    seq: int
    frame_idx: int
    timestamp_ns: int
    face_512: np.ndarray                 # (512, 512, 3) uint8 BGR
    orig_512: np.ndarray                 # (512, 512, 3) uint8 BGR
    orig_gray_256: np.ndarray            # (256, 256) uint8 blurred luma for DIS
    orig_raw_gray_256: np.ndarray        # (256, 256) uint8 unblurred luma for eye/mouth jump
    kps: np.ndarray                      # (5, 2) float32
    M_512: np.ndarray                    # (2, 3) float32
    pose_sig: np.ndarray                 # (3,) float32 [yaw_ratio, pitch_ratio, mouth_ratio]
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass
class InterpResult:
    """Output of synthesizing a 512x512 aligned face for the current 30fps frame."""

    face_512: np.ndarray                 # (512, 512, 3) uint8 BGR
    M_512: np.ndarray                    # (2, 3) float32
    occ_mask_512: np.ndarray             # (512, 512) float32 in [0, 1] (1 = fell back to keyframe)
    is_interpolated: bool
    keyframe_seq: int
    fb_err_mean: float
    fb_err_p95: float
    occ_ratio: float
    eye_jump: float
    mouth_jump: float
    pose_jump: float
    force_keyframe: bool
    force_reason: str
    active_stride: int
    interp_ms: float
    meta: dict[str, Any] = field(default_factory=dict)


def _compute_pose_signature(kps: np.ndarray) -> np.ndarray:
    """Scale-invariant 5-keypoint facial geometry vector: [yaw_ratio, pitch_ratio, mouth_ratio]."""
    le, re, nose, lm, rm = kps[0], kps[1], kps[2], kps[3], kps[4]
    eye_vec = re - le
    eye_dist = float(np.linalg.norm(eye_vec)) + 1e-5
    eye_mid = 0.5 * (le + re)
    mouth_mid = 0.5 * (lm + rm)
    mouth_w = float(np.linalg.norm(rm - lm))
    yaw_ratio = float(nose[0] - eye_mid[0]) / eye_dist
    pitch_ratio = float(nose[1] - eye_mid[1]) / eye_dist
    mouth_ratio = (float(mouth_mid[1] - nose[1]) + 0.5 * mouth_w) / eye_dist
    return np.array([yaw_ratio, pitch_ratio, mouth_ratio], dtype=np.float32)


def _patch_luma_mad(g0: np.ndarray, g1: np.ndarray, box: tuple[int, int, int, int]) -> float:
    """Illumination-compensated mean absolute difference inside a canonical 256x256 patch."""
    x0, y0, x1, y1 = box
    p0 = g0[y0:y1, x0:x1].astype(np.float32)
    p1 = g1[y0:y1, x0:x1].astype(np.float32)
    diff = (p1 - float(p1.mean())) - (p0 - float(p0.mean()))
    return float(np.mean(np.abs(diff)))


def _prepare_flow_grays(
    orig_512: np.ndarray, flow_size: int, blur_sigma: float
) -> tuple[np.ndarray, np.ndarray]:
    """Return (flow_gray_256, raw_gray_256) from an aligned 512x512 BGR face."""
    small = cv2.resize(orig_512, (flow_size, flow_size), interpolation=cv2.INTER_AREA)
    raw_gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
    if blur_sigma > 0.0:
        flow_gray = cv2.GaussianBlur(raw_gray, (3, 3), blur_sigma)
    else:
        flow_gray = raw_gray
    return flow_gray, raw_gray


def align_face_512(frame_bgr: np.ndarray, kps: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Align full camera frame to canonical 512x512 ArcFace canvas."""
    M_512 = estimate_norm(kps, CANVAS_SIZE)
    orig_512 = cv2.warpAffine(
        frame_bgr,
        M_512,
        (CANVAS_SIZE, CANVAS_SIZE),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REFLECT_101,
    )
    return orig_512, M_512


def _build_color_lut(
    o_mean: np.ndarray,
    o_std: np.ndarray,
    s_mean: np.ndarray,
    s_std: np.ndarray,
) -> np.ndarray:
    """Build a (1, 256, 3) uint8 LUT for fast per-channel mean/std color transfer."""
    scale = np.clip(o_std / s_std, 0.65, 1.45)
    vals = np.arange(256, dtype=np.float32).reshape(1, 256, 1)
    mapped = (vals - s_mean) * scale + o_mean
    return np.clip(np.rint(mapped), 0.0, 255.0).astype(np.uint8)


def blend_swapped_face_512(
    frame_bgr: np.ndarray,
    face_512: np.ndarray,
    M_512: np.ndarray,
    *,
    color_match: bool = True,
    hf_weight: float = 0.60,
    hf_sigma: float = 2.0,
    unsharp_amount: float = 0.0,
    in_place: bool = False,
) -> np.ndarray:
    """Composite a 512x512 aligned face onto frame_bgr strictly inside the warped face ROI.

    Uses a 256-entry uint8 LUT for O(1) color matching on 512x512 and OpenCV NEON
    addWeighted / blendLinear so full 512 compositing stays within ~2.5-4.0ms on M5 Pro.
    """
    out = frame_bgr if in_place else frame_bgr.copy()
    H, W = out.shape[:2]

    IM = cv2.invertAffineTransform(M_512.astype(np.float32))
    pts = _CORNERS_512 @ IM.T
    pad = 4
    x0 = max(0, int(np.floor(pts[:, 0].min())) - pad)
    y0 = max(0, int(np.floor(pts[:, 1].min())) - pad)
    x1 = min(W, int(np.ceil(pts[:, 0].max())) + pad)
    y1 = min(H, int(np.ceil(pts[:, 1].max())) + pad)
    rw = x1 - x0
    rh = y1 - y0
    if rw < 8 or rh < 8:
        return out

    IM_roi = IM.copy()
    IM_roi[0, 2] -= float(x0)
    IM_roi[1, 2] -= float(y0)

    orig_roi = out[y0:y1, x0:x1]

    warped_mask = cv2.warpAffine(
        _BASE_MASK_512,
        IM_roi,
        (rw, rh),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=0.0,
    )

    src_face = face_512
    if src_face.shape[0] != CANVAS_SIZE or src_face.shape[1] != CANVAS_SIZE:
        src_face = cv2.resize(src_face, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_CUBIC)

    if unsharp_amount > 0.0:
        blur_s = cv2.GaussianBlur(src_face, (0, 0), 1.5)
        src_face = cv2.addWeighted(src_face, 1.0 + unsharp_amount, blur_s, -unsharp_amount, 0.0)

    if color_match:
        core_u8 = (warped_mask > 0.55).astype(np.uint8)
        if cv2.countNonZero(core_u8) >= 32:
            o_m, o_s = cv2.meanStdDev(orig_roi, mask=core_u8)
            src_128 = cv2.resize(src_face, (128, 128), interpolation=cv2.INTER_AREA)
            s_m, s_s = cv2.meanStdDev(src_128, mask=_CORE_MASK_128_U8)
            o_mean = o_m.reshape(1, 1, 3).astype(np.float32)
            s_mean = s_m.reshape(1, 1, 3).astype(np.float32)
            o_std = o_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            s_std = s_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            lut = _build_color_lut(o_mean, o_std, s_mean, s_std)
            src_face = cv2.LUT(src_face, lut)

    warped_face = cv2.warpAffine(
        src_face,
        IM_roi,
        (rw, rh),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REFLECT_101,
    )

    if hf_weight > 0.0:
        low_orig = cv2.GaussianBlur(orig_roi, (0, 0), hf_sigma)
        hf_shifted = cv2.addWeighted(orig_roi, float(hf_weight), low_orig, -float(hf_weight), 128.0)
        wf_hf = cv2.addWeighted(warped_face, 1.0, hf_shifted, 1.0, -128.0)
    else:
        wf_hf = warped_face

    inv_mask = cv2.subtract(1.0, warped_mask)
    out[y0:y1, x0:x1] = cv2.blendLinear(wf_hf, orig_roi, warped_mask, inv_mask)
    return out


class ROIFlowInterpolator:
    """ROI-level DIS optical-flow interpolator with FB-consistency fallback and frame-level guards."""

    def __init__(self, config: Optional[InterpConfig] = None) -> None:
        self.cfg = config or InterpConfig()
        if not hasattr(cv2, "DISOpticalFlow_create"):
            raise RuntimeError("OpenCV build lacks DISOpticalFlow_create")
        # Separate DIS instances so backward & forward flows run concurrently on 2 cores (GIL-free C++)
        self._dis_bwd = cv2.DISOpticalFlow_create(self.cfg.dis_preset)
        self._dis_fwd = cv2.DISOpticalFlow_create(self.cfg.dis_preset)
        self._flow_lock = threading.Lock()
        self._flow_req_cond = threading.Condition(self._flow_lock)
        self._flow_done_cond = threading.Condition(self._flow_lock)
        self._fwd_job: Optional[tuple[np.ndarray, np.ndarray]] = None
        self._fwd_result: Optional[np.ndarray] = None
        self._fwd_ready: bool = False
        self._fwd_stop: bool = False
        self._fwd_thread = threading.Thread(target=self._fwd_flow_loop, name="dis-fwd", daemon=True)
        self._fwd_thread.start()

        self._lock = threading.Lock()
        self._kf: Optional[KeyframeSnapshot] = None
        self._prev_kf: Optional[KeyframeSnapshot] = None
        self._kf_seq: int = 0
        self._active_stride: int = max(1, int(self.cfg.base_stride))
        self._cooldown_left: int = 0

    def _fwd_flow_loop(self) -> None:
        while True:
            with self._flow_lock:
                while not self._fwd_stop and self._fwd_job is None:
                    self._flow_req_cond.wait(timeout=0.1)
                if self._fwd_stop:
                    return
                kf_g, cur_g = self._fwd_job
                self._fwd_job = None
            res = self._dis_fwd.calc(kf_g, cur_g, None)
            with self._flow_lock:
                self._fwd_result = res
                self._fwd_ready = True
                self._flow_done_cond.notify()

    def close(self) -> None:
        with self._flow_lock:
            self._fwd_stop = True
            self._flow_req_cond.notify_all()
        self._fwd_thread.join(timeout=1.0)

    @property
    def active_stride(self) -> int:
        with self._lock:
            return self._active_stride

    def set_base_stride(self, stride: int) -> None:
        """Update nominal stride (e.g. 2 for 15fps, 3 for 10fps)."""
        clamped = max(1, min(self.cfg.max_stride, int(stride)))
        with self._lock:
            self.cfg = InterpConfig(
                **{**self.cfg.__dict__, "base_stride": clamped}
            )
            if self._cooldown_left == 0:
                self._active_stride = clamped
            else:
                self._active_stride = min(self._active_stride, clamped)

    def reset(self) -> None:
        with self._lock:
            self._kf = None
            self._prev_kf = None
            self._cooldown_left = 0
            self._active_stride = self.cfg.base_stride

    def get_keyframe(self) -> Optional[KeyframeSnapshot]:
        with self._lock:
            return self._kf

    def update_keyframe(
        self,
        face_512: np.ndarray,
        orig_512: np.ndarray,
        kps: np.ndarray,
        M_512: np.ndarray,
        *,
        frame_idx: int = 0,
        timestamp_ns: Optional[int] = None,
        meta: Optional[dict[str, Any]] = None,
    ) -> KeyframeSnapshot:
        """Publish a newly computed swapped (+ restored + features-refined) 512x512 keyframe."""
        if face_512.shape[0] != CANVAS_SIZE or face_512.shape[1] != CANVAS_SIZE:
            face_512 = cv2.resize(face_512, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_CUBIC)
        if orig_512.shape[0] != CANVAS_SIZE or orig_512.shape[1] != CANVAS_SIZE:
            orig_512 = cv2.resize(orig_512, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_AREA)

        flow_gray, raw_gray = _prepare_flow_grays(
            orig_512, self.cfg.flow_size, self.cfg.flow_blur_sigma
        )
        pose_sig = _compute_pose_signature(kps)
        ts = time.perf_counter_ns() if timestamp_ns is None else int(timestamp_ns)

        with self._lock:
            self._kf_seq += 1
            snap = KeyframeSnapshot(
                seq=self._kf_seq,
                frame_idx=int(frame_idx),
                timestamp_ns=ts,
                face_512=np.ascontiguousarray(face_512, dtype=np.uint8),
                orig_512=np.ascontiguousarray(orig_512, dtype=np.uint8),
                orig_gray_256=flow_gray,
                orig_raw_gray_256=raw_gray,
                kps=np.asarray(kps, dtype=np.float32).copy(),
                M_512=np.asarray(M_512, dtype=np.float32).copy(),
                pose_sig=pose_sig,
                meta=dict(meta) if meta else {},
            )
            self._prev_kf = self._kf
            self._kf = snap
            return snap

    def _compute_fb_flow_256(
        self, cur_gray_256: np.ndarray, kf_gray_256: np.ndarray
    ) -> tuple[np.ndarray, np.ndarray]:
        """Compute backward flow (cur -> kf) and forward flow (kf -> cur) in parallel at 256x256."""
        # Dispatch forward flow to helper thread while caller runs backward flow (both release GIL)
        with self._flow_lock:
            self._fwd_ready = False
            self._fwd_result = None
            self._fwd_job = (kf_gray_256, cur_gray_256)
            self._flow_req_cond.notify()

        flow_bwd = self._dis_bwd.calc(cur_gray_256, kf_gray_256, None)

        with self._flow_lock:
            while not self._fwd_ready and not self._fwd_stop:
                self._flow_done_cond.wait(timeout=0.5)
            flow_fwd = self._fwd_result
        if flow_fwd is None:
            flow_fwd = self._dis_fwd.calc(kf_gray_256, cur_gray_256, None)

        map_u = _GRID_X_256 + flow_bwd[:, :, 0]
        map_v = _GRID_Y_256 + flow_bwd[:, :, 1]

        fwd_at_bwd = cv2.remap(
            flow_fwd,
            map_u,
            map_v,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REPLICATE,
        )
        cycle_x = flow_bwd[:, :, 0] + fwd_at_bwd[:, :, 0]
        cycle_y = flow_bwd[:, :, 1] + fwd_at_bwd[:, :, 1]
        fb_err = np.hypot(cycle_x, cycle_y)

        # Out-of-bounds backward targets are strictly invalid / disoccluded
        oob = (
            (map_u < 0.0)
            | (map_u > float(FLOW_SIZE - 1))
            | (map_v < 0.0)
            | (map_v > float(FLOW_SIZE - 1))
            | (~np.isfinite(fb_err))
        )
        if np.any(oob):
            fb_err = fb_err.copy()
            fb_err[oob] = 99.0

        return flow_bwd, fb_err

    def check_frame_guard(
        self,
        orig_512: np.ndarray,
        kps: np.ndarray,
        kf: KeyframeSnapshot,
        fb_err: Optional[np.ndarray] = None,
    ) -> tuple[bool, str, float, float, float, float]:
        """Evaluate occlusion ratio, eye/mouth sudden jump, and pose jump against keyframe."""
        _, raw_gray = _prepare_flow_grays(orig_512, self.cfg.flow_size, 0.0)
        left_eye = _patch_luma_mad(kf.orig_raw_gray_256, raw_gray, _LEFT_EYE_BOX_256)
        right_eye = _patch_luma_mad(kf.orig_raw_gray_256, raw_gray, _RIGHT_EYE_BOX_256)
        eye_jump = max(left_eye, right_eye)
        mouth_jump = _patch_luma_mad(kf.orig_raw_gray_256, raw_gray, _MOUTH_BOX_256)

        cur_pose = _compute_pose_signature(kps)
        pose_jump = float(np.linalg.norm(cur_pose - kf.pose_sig))

        occ_ratio = 0.0
        if fb_err is not None:
            roi_err = fb_err[_ROI_EVAL_MASK_256]
            occ_ratio = float(np.mean(roi_err > self.cfg.fb_thresh_px)) if roi_err.size else 0.0

        reasons: list[str] = []
        if occ_ratio > self.cfg.occ_ratio_trigger:
            reasons.append(f"occ={occ_ratio:.3f}")
        if eye_jump > self.cfg.eye_jump_trigger:
            reasons.append(f"eye={eye_jump:.1f}")
        if mouth_jump > self.cfg.mouth_jump_trigger:
            reasons.append(f"mouth={mouth_jump:.1f}")
        if pose_jump > self.cfg.kps_jump_ratio:
            reasons.append(f"pose={pose_jump:.3f}")

        return bool(reasons), ",".join(reasons), occ_ratio, eye_jump, mouth_jump, pose_jump

    def synthesize(
        self,
        frame_bgr: np.ndarray,
        kps: np.ndarray,
        M_512: Optional[np.ndarray] = None,
        *,
        orig_512: Optional[np.ndarray] = None,
        keyframe: Optional[KeyframeSnapshot] = None,
        is_keyframe_exact: bool = False,
    ) -> InterpResult:
        """Synthesize the 512x512 swapped face for the current frame via ROI DIS flow + FB fallback."""
        ns0 = time.perf_counter_ns()
        kf = keyframe if keyframe is not None else self.get_keyframe()
        if kf is None:
            raise RuntimeError("ROIFlowInterpolator.synthesize called before any keyframe was set")

        if M_512 is None:
            M_512 = estimate_norm(kps, CANVAS_SIZE)

        if is_keyframe_exact:
            with self._lock:
                prev_kf = self._prev_kf
                if self._cooldown_left > 0:
                    self._cooldown_left -= 1
                    if self._cooldown_left == 0:
                        self._active_stride = self.cfg.base_stride
                stride_now = self._active_stride

            face_out = kf.face_512
            occ_out = np.zeros((CANVAS_SIZE, CANVAS_SIZE), dtype=np.float32)
            alpha = float(self.cfg.kf_crossfade_alpha)
            is_forced = bool(kf.meta.get("forced", False))

            # Occlusion-gated 1-frame crossfade on non-forced keyframe transition:
            # smooths interp->key neural step without polluting the stored keyframe cache.
            if (
                prev_kf is not None
                and prev_kf.seq != kf.seq
                and (not is_forced)
                and 0.0 < alpha < 1.0
            ):
                flow_bwd, fb_err = self._compute_fb_flow_256(kf.orig_gray_256, prev_kf.orig_gray_256)
                roi_err = fb_err[_ROI_EVAL_MASK_256]
                occ_r = float(np.mean(roi_err > self.cfg.fb_thresh_px)) if roi_err.size else 0.0
                left_e = _patch_luma_mad(prev_kf.orig_raw_gray_256, kf.orig_raw_gray_256, _LEFT_EYE_BOX_256)
                right_e = _patch_luma_mad(prev_kf.orig_raw_gray_256, kf.orig_raw_gray_256, _RIGHT_EYE_BOX_256)
                mouth_j = _patch_luma_mad(prev_kf.orig_raw_gray_256, kf.orig_raw_gray_256, _MOUTH_BOX_256)
                if (
                    occ_r <= self.cfg.occ_ratio_trigger
                    and max(left_e, right_e) <= self.cfg.eye_jump_trigger
                    and mouth_j <= self.cfg.mouth_jump_trigger
                ):
                    lo = max(0.0, self.cfg.fb_thresh_px - self.cfg.fb_soft_margin_px)
                    denom = max(1e-4, self.cfg.fb_thresh_px - lo)
                    occ_256 = np.clip((fb_err - lo) / denom, 0.0, 1.0).astype(np.float32)
                    occ_256 = cv2.GaussianBlur(occ_256, (5, 5), 1.0)
                    occ_256 = np.where(fb_err > self.cfg.fb_thresh_px, 1.0, occ_256).astype(np.float32)
                    clean_flow = flow_bwd * (1.0 - occ_256)[:, :, None]
                    scale_xy = float(CANVAS_SIZE) / float(FLOW_SIZE)
                    flow_512 = cv2.resize(
                        clean_flow, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_LINEAR
                    ) * scale_xy
                    prev_warped = cv2.remap(
                        prev_kf.face_512,
                        _GRID_X_512 + flow_512[:, :, 0],
                        _GRID_Y_512 + flow_512[:, :, 1],
                        interpolation=cv2.INTER_LINEAR,
                        borderMode=cv2.BORDER_REFLECT_101,
                    )
                    occ_out = cv2.resize(occ_256, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_LINEAR)
                    # Blend weight for new keyframe: alpha on valid flow pixels, 1.0 on occluded pixels
                    w_new = alpha + (1.0 - alpha) * occ_out
                    w_prev = cv2.subtract(1.0, w_new)
                    face_out = cv2.blendLinear(kf.face_512, prev_warped, w_new, w_prev)

            ms = (time.perf_counter_ns() - ns0) / 1e6
            return InterpResult(
                face_512=face_out,
                M_512=M_512,
                occ_mask_512=occ_out,
                is_interpolated=False,
                keyframe_seq=kf.seq,
                fb_err_mean=0.0,
                fb_err_p95=0.0,
                occ_ratio=0.0,
                eye_jump=0.0,
                mouth_jump=0.0,
                pose_jump=0.0,
                force_keyframe=False,
                force_reason="",
                active_stride=stride_now,
                interp_ms=ms,
                meta={
                    "M_512": M_512,
                    "is_interpolated": False,
                    "keyframe_seq": kf.seq,
                    "fb_err_p95": 0.0,
                    "occ_ratio": 0.0,
                    "active_stride": stride_now,
                },
            )

        if orig_512 is None:
            orig_512 = cv2.warpAffine(
                frame_bgr,
                M_512,
                (CANVAS_SIZE, CANVAS_SIZE),
                flags=cv2.INTER_LINEAR,
                borderMode=cv2.BORDER_REFLECT_101,
            )

        cur_flow_gray, cur_raw_gray = _prepare_flow_grays(
            orig_512, self.cfg.flow_size, self.cfg.flow_blur_sigma
        )
        flow_bwd, fb_err = self._compute_fb_flow_256(cur_flow_gray, kf.orig_gray_256)

        roi_err = fb_err[_ROI_EVAL_MASK_256]
        fb_err_mean = float(np.mean(roi_err)) if roi_err.size else 0.0
        fb_err_p95 = float(np.percentile(roi_err, 95)) if roi_err.size else 0.0
        occ_ratio = float(np.mean(roi_err > self.cfg.fb_thresh_px)) if roi_err.size else 0.0

        # Eye/mouth & pose sudden-jump frame guard
        left_eye = _patch_luma_mad(kf.orig_raw_gray_256, cur_raw_gray, _LEFT_EYE_BOX_256)
        right_eye = _patch_luma_mad(kf.orig_raw_gray_256, cur_raw_gray, _RIGHT_EYE_BOX_256)
        eye_jump = max(left_eye, right_eye)
        mouth_jump = _patch_luma_mad(kf.orig_raw_gray_256, cur_raw_gray, _MOUTH_BOX_256)
        cur_pose = _compute_pose_signature(kps)
        pose_jump = float(np.linalg.norm(cur_pose - kf.pose_sig))

        reasons: list[str] = []
        if occ_ratio > self.cfg.occ_ratio_trigger:
            reasons.append(f"occ={occ_ratio:.3f}")
        if eye_jump > self.cfg.eye_jump_trigger:
            reasons.append(f"eye={eye_jump:.1f}")
        if mouth_jump > self.cfg.mouth_jump_trigger:
            reasons.append(f"mouth={mouth_jump:.1f}")
        if pose_jump > self.cfg.kps_jump_ratio:
            reasons.append(f"pose={pose_jump:.3f}")
        force_kf = bool(reasons)
        force_reason = ",".join(reasons)

        with self._lock:
            if force_kf:
                # Immediately downshift 3x -> 2x when guard trips
                if self._active_stride > self.cfg.min_stride:
                    self._active_stride = self.cfg.min_stride
                self._cooldown_left = self.cfg.downshift_cooldown_frames
            elif self._cooldown_left > 0:
                self._cooldown_left -= 1
                if self._cooldown_left == 0:
                    self._active_stride = self.cfg.base_stride
            stride_now = self._active_stride

        # Pixel-level FB consistency fallback mask:
        #   fb_err > fb_thresh_px -> strictly 1.0 (fall back to keyframe)
        #   smooth ramp in [fb_thresh_px - margin, fb_thresh_px] avoids hard step seams
        lo = max(0.0, self.cfg.fb_thresh_px - self.cfg.fb_soft_margin_px)
        denom = max(1e-4, self.cfg.fb_thresh_px - lo)
        occ_256 = np.clip((fb_err - lo) / denom, 0.0, 1.0).astype(np.float32)
        occ_256 = cv2.GaussianBlur(occ_256, (5, 5), 1.0)
        # Re-enforce hard fallback guarantee for pixels strictly exceeding fb_thresh_px
        occ_256 = np.where(fb_err > self.cfg.fb_thresh_px, 1.0, occ_256).astype(np.float32)

        # Zero out flow in hard-occluded pixels before upsampling to prevent ringing bleed
        valid_256 = (1.0 - occ_256)[:, :, None]
        clean_flow_256 = flow_bwd * valid_256

        # Upsample 256x256 flow to 512x512 (scale displacements by 2.0) and remap keyframe face
        scale_xy = float(CANVAS_SIZE) / float(FLOW_SIZE)
        flow_512 = cv2.resize(
            clean_flow_256, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_LINEAR
        ) * scale_xy
        map_x = _GRID_X_512 + flow_512[:, :, 0]
        map_y = _GRID_Y_512 + flow_512[:, :, 1]

        warped_512 = cv2.remap(
            kf.face_512,
            map_x,
            map_y,
            interpolation=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REFLECT_101,
        )

        occ_512 = cv2.resize(occ_256, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_LINEAR)
        inv_occ_512 = cv2.subtract(1.0, occ_512)
        synth_512 = cv2.blendLinear(kf.face_512, warped_512, occ_512, inv_occ_512)

        ms = (time.perf_counter_ns() - ns0) / 1e6
        meta = {
            "M_512": M_512,
            "is_interpolated": True,
            "keyframe_seq": kf.seq,
            "fb_err_mean": fb_err_mean,
            "fb_err_p95": fb_err_p95,
            "occ_ratio": occ_ratio,
            "eye_jump": eye_jump,
            "mouth_jump": mouth_jump,
            "pose_jump": pose_jump,
            "force_keyframe": force_kf,
            "force_reason": force_reason,
            "active_stride": stride_now,
        }
        return InterpResult(
            face_512=synth_512,
            M_512=M_512,
            occ_mask_512=occ_512,
            is_interpolated=True,
            keyframe_seq=kf.seq,
            fb_err_mean=fb_err_mean,
            fb_err_p95=fb_err_p95,
            occ_ratio=occ_ratio,
            eye_jump=eye_jump,
            mouth_jump=mouth_jump,
            pose_jump=pose_jump,
            force_keyframe=force_kf,
            force_reason=force_reason,
            active_stride=stride_now,
            interp_ms=ms,
            meta=meta,
        )


KeyframeInferFn = Callable[[np.ndarray, np.ndarray, np.ndarray], tuple[np.ndarray, dict[str, float]]]
RestoreFn = Callable[[np.ndarray], tuple[np.ndarray, float]]
FeaturesKeyframeFn = Callable[[np.ndarray, np.ndarray, np.ndarray, dict[str, Any]], np.ndarray]
FeaturesFrameFn = Callable[[np.ndarray, np.ndarray, np.ndarray, np.ndarray, dict[str, Any]], np.ndarray]


class AsyncKeyframeWorker:
    """Single-slot background worker running heavy keyframe stages off the 30fps output loop.

    Keyframe chain:
      aligned_128 -> swap_fn -> [restore_fn (512)] -> [features_keyframe_cb] -> interp.update_keyframe
    """

    def __init__(
        self,
        interpolator: ROIFlowInterpolator,
        swap_128_fn: Callable[[np.ndarray], tuple[np.ndarray, float]],
        *,
        restore_fn: Optional[RestoreFn] = None,
        features_keyframe_cb: Optional[FeaturesKeyframeFn] = None,
        on_thread_start: Optional[Callable[[], None]] = None,
    ) -> None:
        self.interpolator = interpolator
        self._swap_128_fn = swap_128_fn
        self._restore_fn = restore_fn
        self._features_keyframe_cb = features_keyframe_cb
        self._on_thread_start = on_thread_start

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._pending: Optional[tuple[np.ndarray, np.ndarray, np.ndarray, int, int]] = None
        self._busy: bool = False
        self._stop: bool = False
        self._last_timings: dict[str, float] = {
            "swap": 0.0,
            "restore": 0.0,
            "features_kf": 0.0,
            "keyframe_total": 0.0,
        }
        self._last_error: Optional[str] = None
        self._thread = threading.Thread(target=self._loop, name="keyframe-gpu", daemon=True)
        self._thread.start()

    @property
    def busy(self) -> bool:
        with self._lock:
            return self._busy

    def last_timings(self) -> dict[str, float]:
        with self._lock:
            return dict(self._last_timings)

    def submit(
        self,
        frame_bgr: np.ndarray,
        kps: np.ndarray,
        M_512: np.ndarray,
        frame_idx: int,
        rx_ts_ns: int,
        *,
        force: bool = False,
    ) -> bool:
        """Queue a keyframe job (drop-oldest semantics). Returns True if accepted."""
        with self._cond:
            if self._busy and not force and self._pending is not None:
                return False
            self._pending = (frame_bgr, kps.copy(), M_512.copy(), int(frame_idx), int(rx_ts_ns))
            self._cond.notify()
            return True

    def run_sync(
        self,
        frame_bgr: np.ndarray,
        kps: np.ndarray,
        M_512: np.ndarray,
        frame_idx: int,
        rx_ts_ns: int,
    ) -> tuple[KeyframeSnapshot, dict[str, float]]:
        """Execute the full keyframe chain synchronously (used for bootstrap and deterministic replay)."""
        t0 = time.perf_counter_ns()
        orig_512 = cv2.warpAffine(
            frame_bgr,
            M_512,
            (CANVAS_SIZE, CANVAS_SIZE),
            flags=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REFLECT_101,
        )
        M_128 = M_512 * (128.0 / float(CANVAS_SIZE))
        aligned_128 = cv2.warpAffine(frame_bgr, M_128, (128, 128), borderValue=0.0)

        swapped_128, swap_ms = self._swap_128_fn(aligned_128)

        restore_ms = 0.0
        if self._restore_fn is not None:
            face_512, restore_ms = self._restore_fn(swapped_128)
        else:
            face_512 = cv2.resize(
                swapped_128, (CANVAS_SIZE, CANVAS_SIZE), interpolation=cv2.INTER_CUBIC
            )

        feat_ms = 0.0
        meta: dict[str, Any] = {
            "M_512": M_512,
            "is_interpolated": False,
            "frame_idx": int(frame_idx),
        }
        if self._features_keyframe_cb is not None:
            tf0 = time.perf_counter_ns()
            face_512 = self._features_keyframe_cb(face_512, orig_512, kps, meta)
            feat_ms = (time.perf_counter_ns() - tf0) / 1e6

        snap = self.interpolator.update_keyframe(
            face_512=face_512,
            orig_512=orig_512,
            kps=kps,
            M_512=M_512,
            frame_idx=frame_idx,
            timestamp_ns=rx_ts_ns,
            meta=meta,
        )
        total_ms = (time.perf_counter_ns() - t0) / 1e6
        timings = {
            "swap": float(swap_ms),
            "restore": float(restore_ms),
            "features_kf": float(feat_ms),
            "keyframe_total": float(total_ms),
        }
        with self._lock:
            self._last_timings = timings
        return snap, timings

    def _loop(self) -> None:
        if self._on_thread_start is not None:
            try:
                self._on_thread_start()
            except Exception:
                pass
        while True:
            with self._cond:
                while not self._stop and self._pending is None:
                    self._cond.wait(timeout=0.1)
                if self._stop:
                    return
                item = self._pending
                self._pending = None
                self._busy = True
            try:
                frame_bgr, kps, M_512, frame_idx, rx_ts_ns = item
                self.run_sync(frame_bgr, kps, M_512, frame_idx, rx_ts_ns)
            except Exception as exc:
                with self._lock:
                    self._last_error = str(exc)
            finally:
                with self._lock:
                    self._busy = False

    def close(self) -> None:
        with self._cond:
            self._stop = True
            self._cond.notify_all()
        self._thread.join(timeout=2.0)
