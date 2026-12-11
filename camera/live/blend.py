"""Fast ROI-localized face compositing with lighting match and original HF residual preservation."""
from __future__ import annotations

import cv2
import numpy as np


def _build_base_mask_128() -> np.ndarray:
    """Precompute a smooth feathered mask inside the 128x128 aligned face canvas."""
    mask = np.zeros((128, 128), dtype=np.float32)
    # Ellipse covering forehead-to-chin & cheeks while staying cleanly inside 128x128 edges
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
    # Trim top/bottom/side borders slightly to avoid warp edge seams
    mask[:6, :] = 0.0
    mask[-5:, :] = 0.0
    mask[:, :6] = 0.0
    mask[:, -6:] = 0.0
    mask = cv2.GaussianBlur(mask, (17, 17), 5.0)
    max_v = float(mask.max())
    if max_v > 1e-6:
        mask /= max_v
    return mask


_BASE_MASK_128 = _build_base_mask_128()
_CORNERS_128 = np.array(
    [[0.0, 0.0, 1.0], [128.0, 0.0, 1.0], [128.0, 128.0, 1.0], [0.0, 128.0, 1.0]],
    dtype=np.float32,
)


def blend_swapped_face(
    frame_bgr: np.ndarray,
    swapped_128: np.ndarray,
    M: np.ndarray,
    *,
    color_match: bool = True,
    hf_weight: float = 0.35,
    hf_sigma: float = 2.0,
    unsharp_amount: float = 0.0,
    in_place: bool = False,
) -> np.ndarray:
    """Paste 128x128 swapped face back onto frame_bgr strictly inside the warped ROI.

    Preserves 100% of original background pixels, lighting, motion blur, and camera noise.
    Inside the face mask:
      1. Matches per-channel mean & clamped std to the real face lighting.
      2. Transfers high-frequency residual from the real camera ROI so sensor grain
         and real motion blur remain present (keeping radial FFT spectral slope beta
         close to the real camera).
    """
    out = frame_bgr if in_place else frame_bgr.copy()
    H, W = out.shape[:2]

    IM = cv2.invertAffineTransform(M.astype(np.float32))
    # Map 128x128 corners into frame coordinates to crop a tight ROI
    pts = _CORNERS_128 @ IM.T
    pad = 4
    x0 = max(0, int(np.floor(pts[:, 0].min())) - pad)
    y0 = max(0, int(np.floor(pts[:, 1].min())) - pad)
    x1 = min(W, int(np.ceil(pts[:, 0].max())) + pad)
    y1 = min(H, int(np.ceil(pts[:, 1].max())) + pad)
    rw = x1 - x0
    rh = y1 - y0
    if rw < 8 or rh < 8:
        return out

    # Shift inverse affine matrix into ROI-local coordinates
    IM_roi = IM.copy()
    IM_roi[0, 2] -= float(x0)
    IM_roi[1, 2] -= float(y0)

    # Optional mild unsharp on 128x128 swapped face before warp to counteract 128->ROI upscaling softness
    src_face = swapped_128
    if unsharp_amount > 0.0:
        blur_s = cv2.GaussianBlur(src_face, (0, 0), 1.0)
        src_face = cv2.addWeighted(src_face, 1.0 + unsharp_amount, blur_s, -unsharp_amount, 0.0)

    warped_face = cv2.warpAffine(
        src_face,
        IM_roi,
        (rw, rh),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REFLECT_101,
    )
    warped_mask = cv2.warpAffine(
        _BASE_MASK_128,
        IM_roi,
        (rw, rh),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=0.0,
    )

    orig_roi = out[y0:y1, x0:x1]
    orig_f = orig_roi.astype(np.float32)
    swap_f = warped_face.astype(np.float32)

    if color_match:
        # cv2.meanStdDev with uint8 mask is ~90x faster than float32 boolean fancy indexing
        core_u8 = (warped_mask > 0.55).astype(np.uint8)
        if cv2.countNonZero(core_u8) >= 32:
            o_m, o_s = cv2.meanStdDev(orig_roi, mask=core_u8)
            s_m, s_s = cv2.meanStdDev(warped_face, mask=core_u8)
            o_mean = o_m.reshape(1, 1, 3).astype(np.float32)
            s_mean = s_m.reshape(1, 1, 3).astype(np.float32)
            o_std = o_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            s_std = s_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            scale = np.clip(o_std / s_std, 0.65, 1.45)
            swap_f = (swap_f - s_mean) * scale + o_mean

    if hf_weight > 0.0:
        # uint8 GaussianBlur is ~2.7x faster than float32 on arm64 NEON
        low_orig = cv2.GaussianBlur(orig_roi, (0, 0), hf_sigma).astype(np.float32)
        hf_orig = orig_f - low_orig
        swap_f = swap_f + (hf_weight * hf_orig)

    alpha = warped_mask[:, :, None]
    comp = swap_f * alpha + orig_f * (1.0 - alpha)
    out[y0:y1, x0:x1] = np.clip(comp, 0.0, 255.0).astype(np.uint8)
    return out
