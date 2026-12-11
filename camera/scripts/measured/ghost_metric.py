#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""可复现的摇头残影与视觉瑕疵综合测量脚本。

测量口径（单帧或动作目录，每动作取 首帧 / 1/4 / 1/2 / 3/4 四帧，输出中位数与最大值）：
  1. 水平双边缘计数（dualEdgeH）：
     - 灰度图 |Sobel_x|，y in [0.35h, 0.75h) 步长 12px，x in [0.20w, 0.80w)
     - 单行阈值 mean + 2.2*std，相邻超阈值峰间隔 4–30px 的峰对数
  2. 竖直双边缘计数（dualEdgeV）：
     - 灰度图 |Sobel_y|，x in [0.20w, 0.80w) 步长 12px，y in [0.15h, 0.85h)
     - 单列阈值 mean + 2.2*std，相邻超阈值峰间隔 4–30px 的峰对数（抓漂浮块上下边界与发际晕边）
  3. 孤立暗块计数与最大面积（isolatedDarkCount, isolatedDarkMaxArea）：
     - 在头部主体掩膜外的背景区（门框右侧、衣领上方）统计与头部不相连的暗色连通域
     - 统计面积 > 200px^2 的孤立暗块数量与最大面积
  4. 发际羽化带亮度跳变（haloJumpPct）：
     - 沿头顶/发际外轮廓均匀采样 40 点，沿外法线比较羽化带（d in [-2, +6]px）相对对应位置干净背景板（无光照坡度偏置）的最大正向亮度过冲（%）
  5. 门框竖线连续性（doorBreakPct）：
     - 在参考图顶部干净背景定位左侧主门框竖线 x 列（及其内沿），统计该竖线在背景有效纵向区间内边缘断裂比例（%）
  6. faceGradientP95：
     - ROI x in [0.30w, 0.70w), y in [0.20h, 0.80h)，Sobel 幅值 95 分位
  7. backgroundDiff：
     - 与首帧的绝对均值差，掩膜为上 20% ∪ 左 25%

用法：
  python camera/scripts/measured/ghost_metric.py --image /path/to/frame.jpg [--ref /path/to/frame0.jpg]
  python camera/scripts/measured/ghost_metric.py --dir ~/facecam/gestures_face [--source ~/facecam/identity_face.jpg]
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import statistics
import sys

import cv2
import numpy as np


DEFAULT_ACTIONS = ("idle", "left", "right", "turn", "up", "down", "nod", "mouth", "blink")


def _count_1d_peak_pairs(row: np.ndarray, sigma_k: float = 2.2, min_gap: int = 4, max_gap: int = 30) -> list[tuple[int, int]]:
    if row.size == 0:
        return []
    thr = float(row.mean() + sigma_k * row.std())
    above = row > thr
    peaks: list[int] = []
    i = 0
    n = int(row.size)
    while i < n:
        if above[i]:
            j = i
            while j < n and above[j]:
                j += 1
            peaks.append(i + int(np.argmax(row[i:j])))
            i = j
        else:
            i += 1
    pairs = []
    for a, b in zip(peaks, peaks[1:]):
        if min_gap <= (b - a) <= max_gap:
            pairs.append((a, b))
    return pairs


def compute_dual_edge_horizontal(
    gray: np.ndarray,
    *,
    y_start_ratio: float = 0.35,
    y_end_ratio: float = 0.75,
    y_step: int = 12,
    x_start_ratio: float = 0.20,
    x_end_ratio: float = 0.80,
    sigma_k: float = 2.2,
    min_gap: int = 4,
    max_gap: int = 30,
) -> dict:
    h, w = gray.shape[:2]
    gx = np.abs(cv2.Sobel(gray.astype(np.float32), cv2.CV_32F, 1, 0, ksize=3))
    x0, x1 = int(w * x_start_ratio), int(w * x_end_ratio)
    y0, y1 = int(h * y_start_ratio), int(h * y_end_ratio)
    cx = w * 0.5
    total = left_half = right_half = 0
    for y in range(y0, y1, y_step):
        for a, b in _count_1d_peak_pairs(gx[y, x0:x1], sigma_k, min_gap, max_gap):
            total += 1
            if (x0 + 0.5 * (a + b)) < cx:
                left_half += 1
            else:
                right_half += 1
    return {"dualEdgeCount": int(total), "dualEdgeLeft": int(left_half), "dualEdgeRight": int(right_half)}


def compute_dual_edge_vertical(
    gray: np.ndarray,
    *,
    x_start_ratio: float = 0.20,
    x_end_ratio: float = 0.80,
    x_step: int = 12,
    y_start_ratio: float = 0.15,
    y_end_ratio: float = 0.85,
    sigma_k: float = 2.2,
    min_gap: int = 4,
    max_gap: int = 30,
) -> int:
    h, w = gray.shape[:2]
    gy = np.abs(cv2.Sobel(gray.astype(np.float32), cv2.CV_32F, 0, 1, ksize=3))
    x0, x1 = int(w * x_start_ratio), int(w * x_end_ratio)
    y0, y1 = int(h * y_start_ratio), int(h * y_end_ratio)
    total = 0
    for x in range(x0, x1, x_step):
        total += len(_count_1d_peak_pairs(gy[y0:y1, x], sigma_k, min_gap, max_gap))
    return int(total)


def compute_face_gradient_p95(gray: np.ndarray) -> float:
    h, w = gray.shape[:2]
    roi = gray[int(h * 0.20) : int(h * 0.80), int(w * 0.30) : int(w * 0.70)].astype(np.float32)
    if roi.size == 0:
        return 0.0
    gx = cv2.Sobel(roi, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(roi, cv2.CV_32F, 0, 1, ksize=3)
    return float(np.percentile(np.hypot(gx, gy), 95))


def compute_background_diff(bgr: np.ndarray, ref_bgr: np.ndarray | None) -> float:
    if ref_bgr is None or bgr.shape != ref_bgr.shape:
        return 0.0
    h, w = bgr.shape[:2]
    bg_mask = np.zeros((h, w), dtype=bool)
    bg_mask[: max(1, int(h * 0.20)), :] = True
    bg_mask[:, : max(1, int(w * 0.25))] = True
    diff = np.abs(bgr.astype(np.float32) - ref_bgr.astype(np.float32))
    return float(diff[bg_mask].mean())


class _HeadMaskExtractor:
    """优先使用 ParseNet 提取头部主体掩膜；无权重时回退到基于人脸中心连通的暗部+肤色轮廓。"""

    def __init__(self, repo: str, parsing_weights: str):
        self.repo = os.path.expanduser(repo)
        self.parsing_weights = os.path.expanduser(parsing_weights)
        self.segmenter = None
        self.crop_fn = None
        self.transform_fn = None
        self.face_bbox_fn = None
        self.make_crop_fn = None
        self.bgr_mod = None
        self._init_models()

    def _init_models(self) -> None:
        try:
            scripts_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            if os.path.isdir(self.repo) and self.repo not in sys.path:
                sys.path.insert(0, self.repo)
            import torch
            import build_gestures_retarget as bgr
            from src.utils.crop import crop_image_by_bbox, _transform_img

            device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
            seg = bgr.PortraitSegmenter(self.parsing_weights, device=device, use_half=torch.cuda.is_available())
            if seg.available:
                self.segmenter = seg
                self.crop_fn = crop_image_by_bbox
                self.transform_fn = _transform_img
                self.face_bbox_fn = bgr.face_bbox
                self.make_crop_fn = bgr.make_crop
                self.bgr_mod = bgr
        except Exception:
            self.segmenter = None

    def prepare_ref(self, ref_bgr: np.ndarray) -> dict:
        h, w = ref_bgr.shape[:2]
        rgb = cv2.cvtColor(ref_bgr, cv2.COLOR_BGR2RGB)
        bbox = (int(w * 0.36), int(h * 0.25), int(w * 0.64), int(h * 0.86))
        M_c2o = None
        if self.segmenter is not None and self.face_bbox_fn is not None:
            try:
                bbox, _ = self.face_bbox_fn(rgb, repo=self.repo)
                crop = self.make_crop_fn(rgb, bbox, 2.15, 512, self.crop_fn, vy_ratio=-0.05)
                M_c2o = crop["M_c2o"]
            except Exception:
                M_c2o = None
        # 自动定位顶部干净区左侧门框竖线（优先在 [0.31w, 0.38w] 找最显著的门框边）
        gray = cv2.cvtColor(ref_bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
        gx = np.abs(cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3))
        top_y0, top_y1 = int(h * 0.05), int(h * 0.25)
        sx0, sx1 = int(w * 0.31), int(w * 0.38)
        prof = gx[top_y0:top_y1, sx0:sx1].mean(axis=0)
        # 取白门框外沿与内沿中最靠近人脸一侧的显著竖线（即最易被头发/inpaint 啃断的门框内边）
        door_x = int(sx0 + int(np.argmax(prof))) if prof.size else int(w * 0.35)
        door_inner_x = door_x
        if prof.size >= 16:
            p_max = float(prof.max())
            # 搜索主峰右侧 10..24px 内的显著次峰（白门框右沿，例如 x=438 旁边的 x=453）
            rel_pk = int(np.argmax(prof))
            sub_lo = min(prof.size - 1, rel_pk + 10)
            sub_hi = min(prof.size, rel_pk + 26)
            if sub_hi > sub_lo:
                sub_pk = sub_lo + int(np.argmax(prof[sub_lo:sub_hi]))
                if float(prof[sub_pk]) >= p_max * 0.55:
                    door_inner_x = int(sx0 + sub_pk)
        # 干净墙面亮度（取头部右侧干净墙面区域 y=0.25h..0.65h 的 75 分位，避开顶部暗框与头发）
        wx0 = min(w - 16, max(int(bbox[2] + 60), int(w * 0.68)))
        wx1 = min(w, max(wx0 + 16, int(w * 0.82)))
        wall_roi = gray[int(h * 0.25) : int(h * 0.65), wx0:wx1]
        wall_luma = float(np.percentile(wall_roi, 70)) if wall_roi.size else float(np.percentile(gray, 75))
        # 源图完整未裁切头部+衣物掩膜及干净静态背景板（供孤立暗块检测与零坡度偏置白晕测量复用）
        src_head_full = None
        src_cloth_full = None
        static_bg_gray = None
        if self.segmenter is not None and M_c2o is not None:
            try:
                import torch
                c_src = self.make_crop_fn(rgb, bbox, 2.15, 512, self.crop_fn, vy_ratio=-0.05)["img_crop"]
                inp = torch.from_numpy(c_src).float().permute(2, 0, 1).unsqueeze(0).to(self.segmenter.device) / 127.5 - 1.0
                with torch.no_grad():
                    out, _ = self.segmenter.net(inp)
                pred = out.argmax(dim=1)[0].detach().cpu().numpy()
                fg = ((pred >= 1) & (pred <= 17)).astype(np.uint8)
                cl = (pred == 18).astype(np.uint8)
                n_cc, lbl_cc, st_cc, _ = cv2.connectedComponentsWithStats(fg, connectivity=8)
                if n_cc > 1:
                    lg = 1 + int(np.argmax(st_cc[1:, cv2.CC_STAT_AREA]))
                    fg = (lbl_cc == lg).astype(np.uint8)
                src_head_full = (self.transform_fn(fg * 255, M_c2o, dsize=(w, h)) > 127).astype(np.uint8)
                src_cloth_full = (self.transform_fn(cl * 255, M_c2o, dsize=(w, h)) > 127).astype(np.uint8)
                if self.bgr_mod is not None:
                    _, pre_door_x = self.bgr_mod.detect_background_vertical_lines(rgb, src_head_full, bbox=bbox)
                    src_seg_bg = self.bgr_mod.expand_dark_hair_for_bg(rgb, bbox, src_head_full, src_cloth_full, pre_door_x)
                    sbg, _ = self.bgr_mod.build_clean_background(rgb, src_seg_bg, cloth_mask_u8=src_cloth_full, bbox=bbox)
                    static_bg_gray = cv2.cvtColor(np.clip(np.rint(sbg), 0, 255).astype(np.uint8), cv2.COLOR_RGB2GRAY).astype(np.float32)
            except Exception:
                src_head_full = None
                src_cloth_full = None
                static_bg_gray = None
        return {
            "bbox": bbox,
            "M_c2o": M_c2o,
            "door_x": door_x,
            "door_inner_x": door_inner_x,
            "wall_luma": wall_luma,
            "src_head_full": src_head_full,
            "src_cloth_full": src_cloth_full,
            "static_bg_gray": static_bg_gray,
        }

    def head_mask(self, bgr: np.ndarray, ctx: dict) -> np.ndarray:
        h, w = bgr.shape[:2]
        if self.segmenter is not None and ctx.get("M_c2o") is not None:
            rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
            crop = self.make_crop_fn(rgb, ctx["bbox"], 2.15, 512, self.crop_fn, vy_ratio=-0.05)["img_crop"]
            s512 = self.segmenter.segment_512(crop)
            if s512 is not None:
                sfull = (self.transform_fn(s512 * 255, ctx["M_c2o"], dsize=(w, h)) > 127).astype(np.uint8)
                num, lbl, st, _ = cv2.connectedComponentsWithStats(sfull, connectivity=8)
                if num > 1:
                    largest = 1 + int(np.argmax(st[1:, cv2.CC_STAT_AREA]))
                    return (lbl == largest).astype(np.uint8)
                return sfull
        # 纯 OpenCV 退路：以人脸框为中心连通的暗部+人脸椭圆
        fx0, fy0, fx1, fy1 = ctx["bbox"]
        mask = np.zeros((h, w), dtype=np.uint8)
        cx, cy = int(round((fx0 + fx1) * 0.5)), int(round((fy0 + fy1) * 0.5))
        cv2.ellipse(mask, (cx, cy), (int((fx1 - fx0) * 0.62), int((fy1 - fy0) * 0.65)), 0, 0, 360, 1, -1)
        return mask


def compute_isolated_dark_blobs(bgr: np.ndarray, head_mask: np.ndarray, ctx: dict, min_area: int = 200) -> dict:
    """检测头部主体掩膜外、头部扫掠背景区内与头部不相连的孤立暗色连通域（抓漂浮黑发与旧发残留）。"""
    h, w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
    fx0, fy0, fx1, fy1 = ctx["bbox"]
    head_excl = cv2.dilate(head_mask, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (13, 13)))

    src_head = ctx.get("src_head_full")
    src_cloth = ctx.get("src_cloth_full")
    if src_head is not None:
        sweep = cv2.dilate(src_head, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (51, 51)))
    else:
        sweep = np.zeros((h, w), dtype=np.uint8)
        sweep[max(0, int(h * 0.12)) : min(h, int(h * 0.85)), max(0, int(w * 0.30)) : min(w, int(w * 0.72))] = 1
    if src_cloth is not None:
        cloth_excl = cv2.dilate(src_cloth, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (15, 15)))
    else:
        cloth_excl = np.zeros((h, w), dtype=np.uint8)
        cloth_excl[min(h, int(fy1 - 0.08 * (fy1 - fy0))) :, :] = 1

    # 门框最左暗木门外（x >= door_x + 4）的头部扫掠区，纵向限定在发际至衣领间（排除顶部静态顶棚与底边静态衣角）
    x_lo = max(0, int(ctx.get("door_x", int(w * 0.34))) + 4)
    fh = max(1, fy1 - fy0)
    valid = (sweep > 0) & (head_excl == 0) & (cloth_excl == 0)
    valid[:, :x_lo] = False
    valid[: max(0, int(fy0)), :] = False
    valid[min(h, int(fy1 - 0.04 * fh)) :, :] = False

    # 纯黑发残留阈值 gray < 50（精准区分黑发 <45 与右侧固有暗背景 55–65）
    dark_bg = ((gray < 50.0) & valid).astype(np.uint8)
    num, _, stats, _ = cv2.connectedComponentsWithStats(dark_bg, connectivity=8)
    areas = []
    blobs = []
    for k in range(1, num):
        a = int(stats[k, cv2.CC_STAT_AREA])
        if a >= 30:
            areas.append(a)
            if a > min_area:
                blobs.append({
                    "area": a,
                    "bbox": [
                        int(stats[k, cv2.CC_STAT_LEFT]),
                        int(stats[k, cv2.CC_STAT_TOP]),
                        int(stats[k, cv2.CC_STAT_WIDTH]),
                        int(stats[k, cv2.CC_STAT_HEIGHT]),
                    ],
                })
    blobs.sort(key=lambda b: b["area"], reverse=True)
    return {
        "isolatedDarkCount": int(len(blobs)),
        "isolatedDarkMaxArea": int(max(areas)) if areas else 0,
        "isolatedDarkBlobs": blobs[:5],
    }


def compute_hairline_halo_jump(bgr: np.ndarray, head_mask: np.ndarray, ctx: dict, n_samples: int = 40) -> dict:
    """沿发际上弧均匀采样 40 点，测量跨羽化带（d in [-2, +6]px）相对对应位置干净背景的最大正向亮度过冲（%）。

    当 ctx 含有 static_bg_gray 时，逐像素对比真实背景板以完全消除墙面自然光照坡度的伪影；
    无参考背景板时退回外侧干净墙面（d in [7, 14]px）中位数基准。
    """
    h, w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
    sbg_gray = ctx.get("static_bg_gray")
    fx0, fy0, fx1, fy1 = ctx["bbox"]
    fh = max(1, fy1 - fy0)
    door_lim = int(ctx.get("door_inner_x", int(w * 0.35))) + 8

    cnts, _ = cv2.findContours(head_mask, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_NONE)
    if not cnts:
        return {"haloJumpMaxPct": 0.0, "haloJumpP90Pct": 0.0, "haloSamples": 0}
    cnt = max(cnts, key=cv2.contourArea).reshape(-1, 2)
    ys_h, xs_h = np.nonzero(head_mask)
    if len(xs_h) == 0:
        return {"haloJumpMaxPct": 0.0, "haloJumpP90Pct": 0.0, "haloSamples": 0}
    hcx, hcy = float(xs_h.mean()), float(ys_h.mean())

    # 覆盖头顶与左右发际弧（排除左侧暗木门交界与下方脸颊/颈部）
    upper = cnt[(cnt[:, 1] < int(fy0 + 0.55 * fh)) & (cnt[:, 0] > door_lim)]
    if len(upper) < 8:
        upper = cnt[cnt[:, 1] < int(fy0 + 0.55 * fh)]
    ang = np.arctan2(upper[:, 1] - hcy, upper[:, 0] - hcx)
    upper = upper[np.argsort(ang)]
    idxs = np.linspace(0, len(upper) - 1, min(n_samples, len(upper))).astype(int)

    jumps: list[float] = []
    for pt in upper[idxs]:
        vx, vy = float(pt[0] - hcx), float(pt[1] - hcy)
        norm = max(1e-6, (vx * vx + vy * vy) ** 0.5)
        nx, ny = vx / norm, vy / norm
        in_vals = []
        for d in range(-8, -2):
            px, py = int(round(pt[0] + d * nx)), int(round(pt[1] + d * ny))
            if 0 <= px < w and 0 <= py < h:
                in_vals.append(float(gray[py, px]))
        if not in_vals:
            continue
        in_med = float(np.median(in_vals))

        if sbg_gray is not None and sbg_gray.shape == gray.shape:
            best = 0.0
            valid_pt = False
            for d in range(-2, 7):
                px, py = int(round(pt[0] + d * nx)), int(round(pt[1] + d * ny))
                if 0 <= px < w and 0 <= py < h:
                    bg_ref = float(sbg_gray[py, px])
                    # 仅在亮背景（>=120）且内侧为暗发（in_med < bg_ref - 20）时检测亮晕过冲
                    if bg_ref >= 120.0 and in_med < bg_ref - 20.0:
                        valid_pt = True
                        ov = max(0.0, (float(gray[py, px]) - bg_ref) / bg_ref * 100.0)
                        if ov > best:
                            best = ov
            if valid_pt:
                jumps.append(best)
        else:
            band_vals = []
            bg_vals = []
            for d in range(-2, 7):
                px, py = int(round(pt[0] + d * nx)), int(round(pt[1] + d * ny))
                if 0 <= px < w and 0 <= py < h:
                    band_vals.append(float(gray[py, px]))
            for d in range(7, 14):
                px, py = int(round(pt[0] + d * nx)), int(round(pt[1] + d * ny))
                if 0 <= px < w and 0 <= py < h:
                    bg_vals.append(float(gray[py, px]))
            if not band_vals or not bg_vals:
                continue
            bg_med = float(np.median(bg_vals))
            if bg_med < 120.0 or float(np.std(bg_vals)) > 10.0 or in_med >= bg_med - 20.0:
                continue
            jumps.append(max(0.0, (max(band_vals) - bg_med) / max(1.0, bg_med) * 100.0))

    if not jumps:
        return {"haloJumpMaxPct": 0.0, "haloJumpP90Pct": 0.0, "haloSamples": 0}
    return {
        "haloJumpMaxPct": round(float(max(jumps)), 2),
        "haloJumpP90Pct": round(float(np.percentile(jumps, 90)), 2),
        "haloSamples": int(len(jumps)),
    }


def compute_door_continuity(bgr: np.ndarray, head_mask: np.ndarray, ctx: dict) -> dict:
    """测量左侧主门框竖线在 y in [340, 560]（覆盖 380–520 易啃断区）的边缘断裂比例（%）。"""
    h, w = bgr.shape[:2]
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
    gx = np.abs(cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3))
    col = int(ctx.get("door_x", int(w * 0.34)))
    # 在顶部干净区 [0.05h, 0.25h] 建立该门框竖线的基线边缘强度
    top_e = gx[int(h * 0.05) : int(h * 0.25), max(0, col - 3) : min(w, col + 4)].max(axis=1)
    ref_e = float(np.median(top_e)) if top_e.size else 40.0
    thr = max(12.0, ref_e * 0.35)

    # 在 y in [340, 560]（且未被当前帧头部主体真正遮挡的行）检查竖线连续性
    y0, y1 = int(h * 0.47), int(h * 0.78)  # 720p 下 y=338..561，完整覆盖 380..520
    col_e = gx[y0:y1, max(0, col - 3) : min(w, col + 4)].max(axis=1)
    occ = head_mask[y0:y1, max(0, col - 3) : min(w, col + 4)].max(axis=1) > 0
    valid = ~occ
    if valid.sum() < 20:
        valid = np.ones_like(occ, dtype=bool)
    broken = (col_e[valid] < thr)
    break_pct = float(broken.mean() * 100.0)
    return {
        "doorColX": col,
        "doorBreakPct": round(break_pct, 2),
        "doorEvalRows": int(valid.sum()),
    }


def measure_frame(
    bgr: np.ndarray,
    ref_bgr: np.ndarray | None = None,
    extractor: _HeadMaskExtractor | None = None,
    ctx: dict | None = None,
) -> dict:
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    edge_h = compute_dual_edge_horizontal(gray)
    edge_v = compute_dual_edge_vertical(gray)
    fgrad = compute_face_gradient_p95(gray)
    bgdiff = compute_background_diff(bgr, ref_bgr)

    res = {
        "dualEdgeCount": edge_h["dualEdgeCount"],
        "dualEdgeLeft": edge_h["dualEdgeLeft"],
        "dualEdgeRight": edge_h["dualEdgeRight"],
        "dualEdgeV": edge_v,
        "faceGradientP95": round(fgrad, 2),
        "backgroundDiff": round(bgdiff, 4),
    }
    if extractor is not None and ctx is not None:
        hmask = extractor.head_mask(bgr, ctx)
        dark = compute_isolated_dark_blobs(bgr, hmask, ctx)
        halo = compute_hairline_halo_jump(bgr, hmask, ctx)
        door = compute_door_continuity(bgr, hmask, ctx)
        res.update({
            "isolatedDarkCount": dark["isolatedDarkCount"],
            "isolatedDarkMaxArea": dark["isolatedDarkMaxArea"],
            "isolatedDarkBlobs": dark["isolatedDarkBlobs"],
            "haloJumpMaxPct": halo["haloJumpMaxPct"],
            "haloJumpP90Pct": halo["haloJumpP90Pct"],
            "haloSamples": halo["haloSamples"],
            "doorColX": door["doorColX"],
            "doorBreakPct": door["doorBreakPct"],
        })
    return res


def measure_action_dir(action_dir: str, extractor: _HeadMaskExtractor | None, ctx: dict | None) -> dict | None:
    jpgs = sorted(glob.glob(os.path.join(action_dir, "frame_*.jpg")))
    if not jpgs:
        jpgs = sorted(
            os.path.join(action_dir, f)
            for f in os.listdir(action_dir)
            if f.lower().endswith((".jpg", ".jpeg", ".png"))
        )
    if not jpgs:
        return None
    n = len(jpgs)
    # 4 帧采样：首帧 / 1/4 / 1/2 / 3/4
    sample_indices = [0, n // 4, n // 2, (3 * n) // 4]
    ref_bgr = cv2.imread(jpgs[0], cv2.IMREAD_COLOR)
    if ref_bgr is None:
        return None

    samples = []
    for idx in sample_indices:
        fp = jpgs[min(idx, n - 1)]
        im = cv2.imread(fp, cv2.IMREAD_COLOR)
        if im is None:
            continue
        m = measure_frame(im, ref_bgr, extractor=extractor, ctx=ctx)
        m["frameIndex"] = int(idx)
        m["frameFile"] = os.path.basename(fp)
        samples.append(m)

    if not samples:
        return None

    bg_max_all = 0.0
    for fp in jpgs:
        im = cv2.imread(fp, cv2.IMREAD_COLOR)
        if im is not None:
            bg_max_all = max(bg_max_all, compute_background_diff(im, ref_bgr))

    def med_max(key: str, ndigits: int = 2):
        vals = [float(s[key]) for s in samples if key in s]
        if not vals:
            return None, None
        return round(float(statistics.median(vals)), ndigits), round(float(max(vals)), ndigits)

    dh_med, dh_max = med_max("dualEdgeCount", 1)
    dv_med, dv_max = med_max("dualEdgeV", 1)
    fg_med, fg_min_or_max = med_max("faceGradientP95", 2)
    fg_min = round(float(min(s["faceGradientP95"] for s in samples)), 2)
    dk_med, dk_max = med_max("isolatedDarkCount", 1)
    da_med, da_max = med_max("isolatedDarkMaxArea", 0)
    hl_med, hl_max = med_max("haloJumpMaxPct", 2)
    dr_med, dr_max = med_max("doorBreakPct", 2)

    return {
        "framesTotal": n,
        "sampleIndices": sample_indices,
        "samples": samples,
        "dualEdgeMedian": dh_med,
        "dualEdgeMax": dh_max,
        "dualEdgeValues": [s["dualEdgeCount"] for s in samples],
        "dualEdgeVMedian": dv_med,
        "dualEdgeVMax": dv_max,
        "dualEdgeVValues": [s["dualEdgeV"] for s in samples],
        "dualEdgeLeftMedian": round(float(statistics.median([s["dualEdgeLeft"] for s in samples])), 1),
        "dualEdgeRightMedian": round(float(statistics.median([s["dualEdgeRight"] for s in samples])), 1),
        "isolatedDarkCountMed": dk_med,
        "isolatedDarkCountMax": dk_max,
        "isolatedDarkAreaMed": da_med,
        "isolatedDarkAreaMax": da_max,
        "haloJumpMedPct": hl_med,
        "haloJumpMaxPct": hl_max,
        "doorBreakMedPct": dr_med,
        "doorBreakMaxPct": dr_max,
        "doorColX": samples[0].get("doorColX"),
        "faceGradientP95Median": fg_med,
        "faceGradientP95Min": fg_min,
        "backgroundDiffMedian": round(float(statistics.median([s["backgroundDiff"] for s in samples])), 4),
        "backgroundDiffMax": round(float(bg_max_all), 4),
    }


def main() -> None:
    ap = argparse.ArgumentParser(description="Measure horizontal/vertical ghosting, isolated dark blobs, halo jump, door continuity, sharpness, and bg stillness.")
    ap.add_argument("--image", default=None, help="Single image path to measure.")
    ap.add_argument("--ref", default=None, help="Optional reference first frame path for --image.")
    ap.add_argument("--dir", default=None, help="Gestures directory containing per-action subdirectories.")
    ap.add_argument("--source", default=os.path.expanduser("~/facecam/identity_face.jpg"), help="Reference source image for door-line & wall-luma detection.")
    ap.add_argument("--repo", default=os.path.expanduser("~/facecam-build/LivePortrait"))
    ap.add_argument("--parsing-weights", default=os.path.expanduser("~/facecam-build/restore-weights/gfpgan/weights/parsing_parsenet.pth"))
    ap.add_argument("--actions", default=",".join(DEFAULT_ACTIONS), help="Comma-separated actions for --dir mode.")
    ap.add_argument("--json", action="store_true", help="Output JSON instead of formatted table.")
    args = ap.parse_args()

    if not args.image and not args.dir:
        ap.error("Must specify either --image or --dir.")

    extractor = _HeadMaskExtractor(args.repo, args.parsing_weights)

    if args.image:
        img = cv2.imread(os.path.expanduser(args.image), cv2.IMREAD_COLOR)
        if img is None:
            raise SystemExit(f"[err] cannot read image: {args.image}")
        ref = cv2.imread(os.path.expanduser(args.ref), cv2.IMREAD_COLOR) if args.ref else None
        src_path = os.path.expanduser(args.source)
        ctx_ref = ref
        if ctx_ref is None and os.path.isfile(src_path):
            ctx_ref = cv2.imread(src_path, cv2.IMREAD_COLOR)
        ctx = extractor.prepare_ref(ctx_ref if ctx_ref is not None else img)
        res = measure_frame(img, ref, extractor=extractor, ctx=ctx)
        res["image"] = os.path.expanduser(args.image)
        if args.json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"image={res['image']} H={res['dualEdgeCount']}(L={res['dualEdgeLeft']},R={res['dualEdgeRight']}) "
                f"V={res['dualEdgeV']} dark={res.get('isolatedDarkCount')}(maxArea={res.get('isolatedDarkMaxArea')}) "
                f"halo={res.get('haloJumpMaxPct')}% doorBreak={res.get('doorBreakPct')}% "
                f"fgrad={res['faceGradientP95']:.2f} bg={res['backgroundDiff']:.4f}"
            )
        return

    gdir = os.path.expanduser(args.dir)
    src_path = os.path.expanduser(args.source)
    ref_for_ctx = cv2.imread(src_path, cv2.IMREAD_COLOR) if os.path.isfile(src_path) else None
    if ref_for_ctx is None:
        idle0 = os.path.join(gdir, "idle", "frame_00000.jpg")
        ref_for_ctx = cv2.imread(idle0, cv2.IMREAD_COLOR) if os.path.isfile(idle0) else None
    ctx = extractor.prepare_ref(ref_for_ctx) if ref_for_ctx is not None else None

    actions = [a.strip() for a in args.actions.split(",") if a.strip()]
    results: dict[str, dict] = {}
    for act in actions:
        sub = os.path.join(gdir, act)
        if os.path.isdir(sub):
            m = measure_action_dir(sub, extractor=extractor, ctx=ctx)
            if m is not None:
                results[act] = m

    idle_h = results.get("idle", {}).get("dualEdgeMedian")
    idle_v = results.get("idle", {}).get("dualEdgeVMedian")
    left_h = results.get("left", {}).get("dualEdgeMedian")
    right_h = results.get("right", {}).get("dualEdgeMedian")
    turn_h = results.get("turn", {}).get("dualEdgeMedian")

    thr_h = round(idle_h * 1.15, 2) if idle_h is not None else 78.0
    thr_v = round(idle_v * 1.15, 2) if idle_v is not None else None
    lr_diff_pct = None
    if left_h is not None and right_h is not None and max(left_h, right_h) > 0:
        lr_diff_pct = round(abs(left_h - right_h) / max(left_h, right_h) * 100.0, 2)

    summary = {
        "dir": gdir,
        "doorColX": ctx.get("door_x") if ctx else None,
        "wallLuma": round(ctx["wall_luma"], 1) if ctx else None,
        "idleMedianH": idle_h,
        "idleMedianV": idle_v,
        "dualEdgeHThreshold": thr_h,
        "dualEdgeVThreshold": thr_v,
        "leftRightDiffPct": lr_diff_pct,
        "actions": results,
    }

    if args.json:
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return

    print(f"Dir: {gdir}  (doorColX={summary['doorColX']}, wallLuma={summary['wallLuma']}, samples=0,1/4,1/2,3/4)")
    print(
        f"{'Action':<7} {'H(med/max)':>11} {'V(med/max)':>11} {'DarkCnt(m/M)':>12} "
        f"{'DarkArea(m/M)':>13} {'Halo%(m/M)':>12} {'DoorBrk%(m/M)':>13} {'FGrad(med)':>10} {'BgMax':>7}"
    )
    print("-" * 106)
    for act, m in results.items():
        h_s = f"{m['dualEdgeMedian']:.1f}/{m['dualEdgeMax']:.0f}"
        v_s = f"{m['dualEdgeVMedian']:.1f}/{m['dualEdgeVMax']:.0f}"
        dc_s = f"{m['isolatedDarkCountMed']:.0f}/{m['isolatedDarkCountMax']:.0f}" if m['isolatedDarkCountMed'] is not None else "N/A"
        da_s = f"{m['isolatedDarkAreaMed']:.0f}/{m['isolatedDarkAreaMax']:.0f}" if m['isolatedDarkAreaMed'] is not None else "N/A"
        hl_s = f"{m['haloJumpMedPct']:.2f}/{m['haloJumpMaxPct']:.2f}" if m['haloJumpMedPct'] is not None else "N/A"
        dr_s = f"{m['doorBreakMedPct']:.1f}/{m['doorBreakMaxPct']:.1f}" if m['doorBreakMedPct'] is not None else "N/A"
        print(
            f"{act:<7} {h_s:>11} {v_s:>11} {dc_s:>12} {da_s:>13} {hl_s:>12} {dr_s:>13} "
            f"{m['faceGradientP95Median']:>10.2f} {m['backgroundDiffMax']:>7.4f}"
        )
    print("-" * 106)
    print(
        f"H limit <= 78 (idle*1.15={thr_h:.1f}) | left={left_h} right={right_h} turn={turn_h} | "
        f"L/R diff={lr_diff_pct}% (<15%) | V limit (idle*1.15)={thr_v}"
    )


if __name__ == "__main__":
    main()
