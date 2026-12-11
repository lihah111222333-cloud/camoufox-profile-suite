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
_CORE_MASK_128_U8 = (_BASE_MASK_128 > 0.55).astype(np.uint8)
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

    Optimized for minimal memory traffic under browser CPU contention:
      1. Color/lighting transfer runs on the 128x128 face BEFORE inverse affine warp
         (16k pixels vs ~250k ROI pixels).
      2. High-frequency residual from real camera ROI uses uint8 NEON GaussianBlur and
         in-place float32 accumulation to avoid multi-pass full-ROI temporaries.
    """
    out = frame_bgr if in_place else frame_bgr.copy()
    H, W = out.shape[:2]

    IM = cv2.invertAffineTransform(M.astype(np.float32))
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

    IM_roi = IM.copy()
    IM_roi[0, 2] -= float(x0)
    IM_roi[1, 2] -= float(y0)

    orig_roi = out[y0:y1, x0:x1]

    warped_mask = cv2.warpAffine(
        _BASE_MASK_128,
        IM_roi,
        (rw, rh),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_CONSTANT,
        borderValue=0.0,
    )

    src_face = swapped_128
    if unsharp_amount > 0.0:
        blur_s = cv2.GaussianBlur(src_face, (0, 0), 1.0)
        src_face = cv2.addWeighted(src_face, 1.0 + unsharp_amount, blur_s, -unsharp_amount, 0.0)

    if color_match:
        # Match skin lighting on 128x128 BEFORE warpAffine (~16x fewer pixels than full ROI)
        core_u8 = (warped_mask > 0.55).astype(np.uint8)
        if cv2.countNonZero(core_u8) >= 32:
            o_m, o_s = cv2.meanStdDev(orig_roi, mask=core_u8)
            s_m, s_s = cv2.meanStdDev(src_face, mask=_CORE_MASK_128_U8)
            o_mean = o_m.reshape(1, 1, 3).astype(np.float32)
            s_mean = s_m.reshape(1, 1, 3).astype(np.float32)
            o_std = o_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            s_std = s_s.reshape(1, 1, 3).astype(np.float32) + 1e-4
            scale = np.clip(o_std / s_std, 0.65, 1.45)
            matched_128 = (src_face.astype(np.float32) - s_mean) * scale + o_mean
            src_face = np.clip(matched_128, 0.0, 255.0).astype(np.uint8)

    warped_face = cv2.warpAffine(
        src_face,
        IM_roi,
        (rw, rh),
        flags=cv2.INTER_LINEAR,
        borderMode=cv2.BORDER_REFLECT_101,
    )

    # Pure C++ NEON path (releases Python GIL; ~6x faster than numpy float32 temporaries):
    # hf_shifted = clamp(hf_weight * (orig - low) + 128, 0, 255) -> fits losslessly in uint8
    # wf_hf      = clamp(warped_face + (hf_shifted - 128), 0, 255)
    # comp       = blendLinear(wf_hf, orig_roi, warped_mask, 1 - warped_mask)
    if hf_weight > 0.0:
        low_orig = cv2.GaussianBlur(orig_roi, (0, 0), hf_sigma)
        hf_shifted = cv2.addWeighted(orig_roi, float(hf_weight), low_orig, -float(hf_weight), 128.0)
        wf_hf = cv2.addWeighted(warped_face, 1.0, hf_shifted, 1.0, -128.0)
    else:
        wf_hf = warped_face

    inv_mask = cv2.subtract(1.0, warped_mask)
    out[y0:y1, x0:x1] = cv2.blendLinear(wf_hf, orig_roi, warped_mask, inv_mask)
    return out
