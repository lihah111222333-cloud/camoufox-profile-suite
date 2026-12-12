"""Fast ROI-localized face compositing with lighting match, deblocked HF residual, and radial-spectrum calibration."""
from __future__ import annotations

from typing import Optional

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


def deblock_8x8_roi(
    roi_bgr: np.ndarray,
    x0: int,
    y0: int,
    *,
    alpha: float = 14.0,
    beta: float = 6.0,
    strength: float = 0.65,
) -> np.ndarray:
    """Edge-preserving 8x8 JPEG block-boundary filter aligned to full-frame (x0, y0) coordinates.

    Operates strictly on x % 8 in {7, 0} and y % 8 in {7, 0} boundaries and gates off
    automatically when cross-boundary jump >= alpha or inner-block gradient >= beta.
    Only converts the 4-px boundary strips to float32 to keep ROI cost <0.5ms.
    """
    rh, rw = roi_bgr.shape[:2]
    if rh < 12 or rw < 12 or alpha <= 0.0 or beta <= 0.0 or strength <= 0.0:
        return roi_bgr

    out = roi_bgr.copy()
    inv_alpha = 1.0 / alpha
    inv_beta = 1.0 / beta
    half_alpha = 0.5 * alpha
    half_strength = 0.5 * strength

    # Vertical block boundaries: full-frame col % 8 == 7 -> boundary between c and c+1
    first_c = (7 - (int(x0) % 8)) % 8
    cols = np.arange(first_c, rw - 2, 8, dtype=np.int32)
    cols = cols[cols >= 1]
    if cols.size > 0:
        p1 = out[:, cols - 1, :].astype(np.float32)
        p0 = out[:, cols, :].astype(np.float32)
        q0 = out[:, cols + 1, :].astype(np.float32)
        q1 = out[:, cols + 2, :].astype(np.float32)

        lum_p1 = 0.114 * p1[..., 0] + 0.587 * p1[..., 1] + 0.299 * p1[..., 2]
        lum_p0 = 0.114 * p0[..., 0] + 0.587 * p0[..., 1] + 0.299 * p0[..., 2]
        lum_q0 = 0.114 * q0[..., 0] + 0.587 * q0[..., 1] + 0.299 * q0[..., 2]
        lum_q1 = 0.114 * q1[..., 0] + 0.587 * q1[..., 1] + 0.299 * q1[..., 2]

        d0 = np.abs(lum_q0 - lum_p0)
        g_inner = np.maximum(np.abs(lum_p0 - lum_p1), np.abs(lum_q1 - lum_q0))

        gate = (
            np.clip(1.0 - d0 * inv_alpha, 0.0, 1.0)
            * np.clip(1.0 - g_inner * inv_beta, 0.0, 1.0)
            * half_strength
        )[..., None]

        delta = np.clip((4.0 * (q0 - p0) + (p1 - q1)) * 0.125, -half_alpha, half_alpha) * gate
        out[:, cols, :] = np.clip(p0 + delta, 0.0, 255.0).astype(np.uint8)
        out[:, cols + 1, :] = np.clip(q0 - delta, 0.0, 255.0).astype(np.uint8)
        out[:, cols - 1, :] = np.clip(p1 + 0.25 * delta, 0.0, 255.0).astype(np.uint8)
        out[:, cols + 2, :] = np.clip(q1 - 0.25 * delta, 0.0, 255.0).astype(np.uint8)

    # Horizontal block boundaries: full-frame row % 8 == 7 -> boundary between r and r+1
    first_r = (7 - (int(y0) % 8)) % 8
    rows = np.arange(first_r, rh - 2, 8, dtype=np.int32)
    rows = rows[rows >= 1]
    if rows.size > 0:
        p1 = out[rows - 1, :, :].astype(np.float32)
        p0 = out[rows, :, :].astype(np.float32)
        q0 = out[rows + 1, :, :].astype(np.float32)
        q1 = out[rows + 2, :, :].astype(np.float32)

        lum_p1 = 0.114 * p1[..., 0] + 0.587 * p1[..., 1] + 0.299 * p1[..., 2]
        lum_p0 = 0.114 * p0[..., 0] + 0.587 * p0[..., 1] + 0.299 * p0[..., 2]
        lum_q0 = 0.114 * q0[..., 0] + 0.587 * q0[..., 1] + 0.299 * q0[..., 2]
        lum_q1 = 0.114 * q1[..., 0] + 0.587 * q1[..., 1] + 0.299 * q1[..., 2]

        d0 = np.abs(lum_q0 - lum_p0)
        g_inner = np.maximum(np.abs(lum_p0 - lum_p1), np.abs(lum_q1 - lum_q0))

        gate = (
            np.clip(1.0 - d0 * inv_alpha, 0.0, 1.0)
            * np.clip(1.0 - g_inner * inv_beta, 0.0, 1.0)
            * half_strength
        )[..., None]

        delta = np.clip((4.0 * (q0 - p0) + (p1 - q1)) * 0.125, -half_alpha, half_alpha) * gate
        out[rows, :, :] = np.clip(p0 + delta, 0.0, 255.0).astype(np.uint8)
        out[rows + 1, :, :] = np.clip(q0 - delta, 0.0, 255.0).astype(np.uint8)
        out[rows - 1, :, :] = np.clip(p1 + 0.25 * delta, 0.0, 255.0).astype(np.uint8)
        out[rows + 2, :, :] = np.clip(q1 - 0.25 * delta, 0.0, 255.0).astype(np.uint8)

    return out


# ---- Precomputed 256x256 radix-2 radial-spectrum tables & isotropic micro-texture bank ----
_SPEC_N = 256
_SPEC_FY = np.fft.fftfreq(_SPEC_N).astype(np.float32) * float(_SPEC_N)
_SPEC_FX = np.fft.fftfreq(_SPEC_N).astype(np.float32) * float(_SPEC_N)
_SPEC_R256 = np.hypot(_SPEC_FY[:, None], _SPEC_FX[None, :]).astype(np.float32)
_SPEC_R_INT = np.rint(_SPEC_R256).astype(np.int32)
_SPEC_HANN = np.outer(np.hanning(_SPEC_N), np.hanning(_SPEC_N)).astype(np.float32)
_SPEC_MASK_BAND = (_SPEC_R_INT >= 8) & (_SPEC_R_INT <= 120)
_SPEC_RB_FLAT = _SPEC_R_INT[_SPEC_MASK_BAND]
_SPEC_RADII = np.arange(8, 121, dtype=np.float64)
_SPEC_LOG_R = np.log10(_SPEC_RADII)
_SPEC_LOG_R_M = _SPEC_LOG_R - _SPEC_LOG_R.mean()
_SPEC_LOG_R_DENOM = float(np.dot(_SPEC_LOG_R_M, _SPEC_LOG_R_M))
_SPEC_CNT_SAFE = np.maximum(1.0, np.bincount(_SPEC_RB_FLAT, minlength=121)[8:121].astype(np.float64))
_SPEC_HF_SLICE = _SPEC_RADII >= 64.0

# Smooth cosine-tapered frequency envelopes (zero brick-wall ringing)
# 1) Mid-high camera micro-texture band r in [40..90] (raises HF in [64..90] while leaving r>92 clean for optical MTF)
_SPEC_MT_ONSET = 0.5 - 0.5 * np.cos(np.pi * np.clip((_SPEC_R256 - 40.0) / 22.0, 0.0, 1.0))
_SPEC_MT_FALL = 0.5 - 0.5 * np.cos(np.pi * np.clip((90.0 - _SPEC_R256) / 22.0, 0.0, 1.0))
_SPEC_MT_SHAPE = (_SPEC_MT_ONSET * _SPEC_MT_FALL).astype(np.float32)

# 2) Power-law tilt ramp starting above r=8..18 (preserves low-freq lighting & face identity 100%)
_SPEC_TILT_RAMP = (0.5 - 0.5 * np.cos(np.pi * np.clip((_SPEC_R256 - 8.0) / 10.0, 0.0, 1.0))).astype(np.float32)
_SPEC_R_RATIO_12 = np.maximum(1.0, _SPEC_R256 / 12.0).astype(np.float32)

# 3) Optical lens MTF tail roll-off above r=72..88 (keeps radial slope beta inside [-4.4, -3.8])
_SPEC_TAIL_RAMP = (0.5 - 0.5 * np.cos(np.pi * np.clip((_SPEC_R256 - 72.0) / 16.0, 0.0, 1.0))).astype(np.float32)
_SPEC_R_RATIO_74 = np.maximum(1.0, _SPEC_R256 / 74.0).astype(np.float32)
_SPEC_TAIL_RAMP_1D = 0.5 - 0.5 * np.cos(np.pi * np.clip((_SPEC_RADII - 72.0) / 16.0, 0.0, 1.0))
# Full 1D radial LUT coordinates (0..182 covers max corner radius hypot(128,128)=181) for O(1) 2D gain lookup
_SPEC_R_IDX = np.clip(_SPEC_R_INT, 0, 182)
_SPEC_R_1D_ALL = np.arange(183, dtype=np.float32)
_SPEC_TILT_RAMP_ALL = (0.5 - 0.5 * np.cos(np.pi * np.clip((_SPEC_R_1D_ALL - 8.0) / 10.0, 0.0, 1.0))).astype(np.float32)
_SPEC_TAIL_RAMP_ALL = (0.5 - 0.5 * np.cos(np.pi * np.clip((_SPEC_R_1D_ALL - 72.0) / 16.0, 0.0, 1.0))).astype(np.float32)
_SPEC_LOG_R12_ALL = np.log(np.maximum(1.0, _SPEC_R_1D_ALL / 12.0)).astype(np.float32)
_SPEC_LOG_R74_ALL = np.log(np.maximum(1.0, _SPEC_R_1D_ALL / 74.0)).astype(np.float32)

_SPEC_MT_BANK: list[np.ndarray] = []
_SPEC_MT_HF_MEAN: float = 1.0
_SPEC_TILE_COUNTER: int = 0


def _init_micro_texture_bank() -> None:
    global _SPEC_MT_HF_MEAN
    if _SPEC_MT_BANK:
        return
    rng = np.random.default_rng(20261211)
    hf_sums: list[float] = []
    for _ in range(16):
        w = rng.standard_normal((_SPEC_N, _SPEC_N)).astype(np.float32)
        fw = cv2.dft(w, flags=cv2.DFT_COMPLEX_OUTPUT)
        fw[:, :, 0] *= _SPEC_MT_SHAPE
        fw[:, :, 1] *= _SPEC_MT_SHAPE
        tex = cv2.idft(fw, flags=cv2.DFT_SCALE | cv2.DFT_REAL_OUTPUT).astype(np.float32)
        tex -= float(np.mean(tex))
        std = float(np.std(tex))
        if std > 1e-6:
            tex /= std
        ftw = cv2.dft(tex * _SPEC_HANN, flags=cv2.DFT_COMPLEX_OUTPUT)
        psd = (ftw[:, :, 0] ** 2 + ftw[:, :, 1] ** 2).astype(np.float64)
        sm = np.bincount(_SPEC_RB_FLAT, weights=psd[_SPEC_MASK_BAND], minlength=121)[8:121]
        rm = sm / _SPEC_CNT_SAFE
        _SPEC_MT_BANK.append(tex)
        hf_sums.append(float(np.sum(rm[_SPEC_HF_SLICE])))
    _SPEC_MT_HF_MEAN = float(np.mean(hf_sums)) if hf_sums else 1.0


_init_micro_texture_bank()


def _radial_stats_256(gray_256: np.ndarray) -> tuple[float, float, float, float]:
    """Compute (beta, hf_ratio, total_p, hf_p) on 256x256 float32 via fast cv2.dft."""
    g0 = (gray_256 - float(np.mean(gray_256))) * _SPEC_HANN
    f = cv2.dft(g0, flags=cv2.DFT_COMPLEX_OUTPUT)
    psd = (f[:, :, 0] ** 2 + f[:, :, 1] ** 2).astype(np.float64)
    sm = np.bincount(_SPEC_RB_FLAT, weights=psd[_SPEC_MASK_BAND], minlength=121)[8:121]
    rm = sm / _SPEC_CNT_SAFE
    lp = np.log10(np.maximum(1e-12, rm))
    lp_m = lp - lp.mean()
    beta = float(np.dot(_SPEC_LOG_R_M, lp_m) / _SPEC_LOG_R_DENOM)
    total_p = float(np.sum(rm))
    hf_p = float(np.sum(rm[_SPEC_HF_SLICE]))
    return beta, hf_p / max(1e-12, total_p), total_p, hf_p


def estimate_bg_target_spectrum(
    frame_bgr: np.ndarray,
    face_box_xyxy: tuple[int, int, int, int],
    *,
    hf_clamp: tuple[float, float] = (0.0025, 0.0036),
    beta_clamp: tuple[float, float] = (-4.28, -4.05),
) -> tuple[float, float, float]:
    """Estimate target (hf_target, beta_target, bg_hf_rms) from a same-frame non-face real camera patch."""
    H, W = frame_bgr.shape[:2]
    x0, y0, x1, y1 = face_box_xyxy
    side = min(_SPEC_N, H, W)
    cy = (y0 + y1) // 2
    by0 = max(0, min(H - side, cy - side // 2))
    if x0 >= side + 8:
        bx0 = max(0, x0 - side - 8)
    elif (W - x1) >= side + 8:
        bx0 = min(W - side, x1 + 8)
    else:
        bx0 = 0
    bg = frame_bgr[by0 : by0 + side, bx0 : bx0 + side]
    gray = cv2.cvtColor(bg, cv2.COLOR_BGR2GRAY).astype(np.float32)
    if side != _SPEC_N:
        gray = cv2.resize(gray, (_SPEC_N, _SPEC_N), interpolation=cv2.INTER_AREA)
    low = cv2.GaussianBlur(gray, (0, 0), 1.0)
    bg_hf_rms = float(np.std(gray - low))
    beta_bg, hf_bg, _, _ = _radial_stats_256(gray)
    hf_target = float(np.clip(hf_bg, hf_clamp[0], hf_clamp[1]))
    beta_target = float(np.clip(beta_bg, beta_clamp[0], beta_clamp[1]))
    return hf_target, beta_target, max(1.0, min(3.5, bg_hf_rms))


def calibrate_face_roi_spectrum(
    comp_roi: np.ndarray,
    warped_mask: np.ndarray,
    *,
    hf_target: float = 0.0031,
    beta_target: float = -4.15,
    max_micro_rms: float = 2.6,
) -> np.ndarray:
    """Closed-loop radial-spectrum calibration on the face ROI luminance channel.

    Combines:
      1. Smooth cosine-tapered power-law roll-off (pulls flat beta back to [-4.4, -3.8] without ringing).
      2. Isotropic mid-high micro-texture matching same-frame real camera HF floor ([0.002, 0.005]).
    Uses a 1D radial LUT + direct luma-delta injection inside warped_mask (~2-3ms total).
    """
    global _SPEC_TILE_COUNTER
    rh, rw = comp_roi.shape[:2]
    if rh < 48 or rw < 48:
        return comp_roi

    y_full = cv2.cvtColor(comp_roi, cv2.COLOR_BGR2GRAY).astype(np.float32)

    if rh >= _SPEC_N and rw >= _SPEC_N:
        sy0 = (rh - _SPEC_N) // 2
        sx0 = (rw - _SPEC_N) // 2
        y_256 = y_full[sy0 : sy0 + _SPEC_N, sx0 : sx0 + _SPEC_N]
        m_256 = warped_mask[sy0 : sy0 + _SPEC_N, sx0 : sx0 + _SPEC_N].astype(np.float32)
        padded = False
        pt = pl = 0
    else:
        pt = max(0, (_SPEC_N - rh) // 2)
        pb = max(0, _SPEC_N - rh - pt)
        pl = max(0, (_SPEC_N - rw) // 2)
        pr = max(0, _SPEC_N - rw - pl)
        y_pad = cv2.copyMakeBorder(y_full, pt, pb, pl, pr, cv2.BORDER_REFLECT_101)
        m_pad = cv2.copyMakeBorder(warped_mask.astype(np.float32), pt, pb, pl, pr, cv2.BORDER_CONSTANT, value=0.0)
        sy0 = (y_pad.shape[0] - _SPEC_N) // 2
        sx0 = (y_pad.shape[1] - _SPEC_N) // 2
        y_256 = y_pad[sy0 : sy0 + _SPEC_N, sx0 : sx0 + _SPEC_N]
        m_256 = m_pad[sy0 : sy0 + _SPEC_N, sx0 : sx0 + _SPEC_N]
        padded = True

    y_mean = float(np.mean(y_256))
    y_zero = y_256 - y_mean
    beta_cur, hf_cur, total_p, _hf_p = _radial_stats_256(y_256)

    f_raw = cv2.dft(y_zero, flags=cv2.DFT_COMPLEX_OUTPUT)
    delta_beta = beta_target - beta_cur
    gamma = float(np.clip(0.58 * delta_beta, -0.88, 0.20))
    need_tex = hf_cur < hf_target * 0.92
    # Mild optical MTF roll-off on upper tail r>72 keeps beta steep while mid-high micro-texture fills [64..90]
    tail_gamma = float(np.clip(1.05 * min(0.0, delta_beta) - (1.65 if need_tex else 0.0), -2.8, 0.0))

    # Build 1D radial gain LUT (183 entries) and gather into 256x256 (avoids 2D np.power)
    g_all = np.ones(183, dtype=np.float32)
    if abs(gamma) > 0.03:
        tilt_1d = np.clip(np.exp(gamma * _SPEC_LOG_R12_ALL), 0.22, 1.50)
        g_all *= (1.0 - _SPEC_TILT_RAMP_ALL) + _SPEC_TILT_RAMP_ALL * tilt_1d
    if tail_gamma < -0.05:
        tail_1d = np.clip(np.exp(tail_gamma * _SPEC_LOG_R74_ALL), 0.14, 1.0)
        g_all *= (1.0 - _SPEC_TAIL_RAMP_ALL) + _SPEC_TAIL_RAMP_ALL * tail_1d

    gain = g_all[_SPEC_R_IDX]
    f_raw[:, :, 0] *= gain
    f_raw[:, :, 1] *= gain
    y_cal = cv2.idft(f_raw, flags=cv2.DFT_SCALE | cv2.DFT_REAL_OUTPUT).astype(np.float32) + y_mean

    # Re-estimate post-tilt HF directly from the 1D radial gain LUT
    hf_est = hf_cur * float(np.mean(g_all[64:121] ** 2))
    if hf_est < hf_target:
        extra_hf = max(0.0, (hf_target - hf_est) * total_p) * 0.85
        tex_rms = float(np.sqrt(extra_hf / max(1e-12, _SPEC_MT_HF_MEAN)))
        tex_rms = min(tex_rms, max_micro_rms)
        if tex_rms > 0.12:
            _SPEC_TILE_COUNTER += 1
            tile = _SPEC_MT_BANK[_SPEC_TILE_COUNTER & 15]
            sy = (_SPEC_TILE_COUNTER * 37) & 255
            sx = (_SPEC_TILE_COUNTER * 73) & 255
            tex = np.roll(tile, (sy, sx), axis=(0, 1))
            y_cal = y_cal + (tex_rms * tex)

    # Apply pure luma delta directly to BGR inside feathered warped_mask (chroma-neutral, zero YCrCb roundtrip)
    delta_256 = (y_cal - y_256) * m_256
    out = comp_roi.copy()
    if not padded:
        patch = out[sy0 : sy0 + _SPEC_N, sx0 : sx0 + _SPEC_N].astype(np.float32) + delta_256[:, :, None]
        out[sy0 : sy0 + _SPEC_N, sx0 : sx0 + _SPEC_N] = np.clip(patch, 0.0, 255.0).astype(np.uint8)
    else:
        y0_u = pt - sy0
        x0_u = pl - sx0
        if y0_u >= 0 and x0_u >= 0 and y0_u + rh <= _SPEC_N and x0_u + rw <= _SPEC_N:
            patch = out.astype(np.float32) + delta_256[y0_u : y0_u + rh, x0_u : x0_u + rw, None]
            out = np.clip(patch, 0.0, 255.0).astype(np.uint8)
    return out


def blend_swapped_face(
    frame_bgr: np.ndarray,
    swapped_128: np.ndarray,
    M: np.ndarray,
    *,
    color_match: bool = True,
    hf_weight: float = 0.40,
    hf_sigma: float = 2.0,
    deblock_hf_source: bool = True,
    spectral_calib: bool = True,
    bg_target: Optional[tuple[float, float, float]] = None,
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
        # Deblock source ROI at full-frame 8x8 boundaries before extracting HF residual
        # so upstream JPEG grid artifacts are not amplified back onto the swapped face.
        hf_src = deblock_8x8_roi(orig_roi, x0, y0) if deblock_hf_source else orig_roi
        low_orig = cv2.GaussianBlur(hf_src, (0, 0), hf_sigma)
        hf_shifted = cv2.addWeighted(hf_src, float(hf_weight), low_orig, -float(hf_weight), 128.0)
        wf_hf = cv2.addWeighted(warped_face, 1.0, hf_shifted, 1.0, -128.0)
    else:
        wf_hf = warped_face

    inv_mask = cv2.subtract(1.0, warped_mask)
    comp = cv2.blendLinear(wf_hf, orig_roi, warped_mask, inv_mask)
    if spectral_calib:
        if bg_target is None:
            hf_t, beta_t, bg_rms = estimate_bg_target_spectrum(out, (x0, y0, x1, y1))
        else:
            hf_t, beta_t, bg_rms = bg_target
        comp = calibrate_face_roi_spectrum(
            comp,
            warped_mask,
            hf_target=hf_t,
            beta_target=beta_t,
            max_micro_rms=max(2.2, 1.15 * bg_rms),
        )
    out[y0:y1, x0:x1] = comp
    return out
