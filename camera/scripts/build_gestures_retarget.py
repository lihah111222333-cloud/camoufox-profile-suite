#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""模型驱动的摄像头动作按钮 —— LivePortrait retarget 版（不需要驱动视频）。

思路（LivePortrait 的 retarget 能力，而不是 2D canvas 形变）：
  1. 源图按人脸框裁成 512 方形（模型标准输入域），Resize 256 喂给 F / M 网络；
  2. M(MotionExtractor) 给出 canonical keypoint `kp`、表情偏移 `exp`、scale/t 与
     pitch/yaw/roll（度）——这一步完全由模型估出来；
  3. 每个动作按曲线改写 pitch/yaw/roll（度），嘴部动作额外走
     S/R 里的 lip-retarget 子网 `R_lip(x_s; c_s, c_d)` 得到嘴部 keypoint delta；
  4. 逐帧 W(WarpingNetwork) + G(SPADEGenerator) 解码出 512 裁剪域画面，
     再仿射贴回原图，按 25fps 落成 JPEG 序列到 ~/facecam/gestures/<action>/。

serve.py 的 /gesture?action=left|right|up|down|nod|turn|mouth 会直接播放这些目录，
播完自动回 idle。

用法（在 GB10 的 LivePortrait venv 里跑）：
  ~/facecam-build/LivePortrait/.venv/bin/python ~/camera/scripts/build_gestures_retarget.py \
      --source ~/facecam/still.npy --source-index 0 --out ~/facecam/gestures

  # 只渲染标定帧，检查方向/幅度/清晰度：
  ... --actions left,up,mouth --frames 8 --probe /tmp/probe

依赖：LivePortrait 仓库（$HOME/facecam-build/LivePortrait）+ 其 venv（torch cu130）。
"""
from __future__ import annotations

import argparse
import glob
import json
import math
import os
import shutil
import sys
import time

import cv2
import numpy as np
import torch

ACTIONS = ("left", "right", "up", "down", "nod", "turn", "mouth", "blink")


# ------------------------------------------------------------------ 基础工具
def smooth(x: float) -> float:
    """smoothstep：0->0, 1->1，两端导数为 0。"""
    x = min(1.0, max(0.0, x))
    return x * x * (3.0 - 2.0 * x)


def decay(t: float, hold: float = 0.22) -> float:
    """一上来就是峰值（按钮按下的即时反馈），前 hold 段保持，之后平滑收回中性。"""
    if t <= hold:
        return 1.0
    if t >= 1.0:
        return 0.0
    return smooth((1.0 - t) / (1.0 - hold))


def osc(t: float, cycles: float, hold: float = 0.15) -> float:
    """从峰值起振的余弦，尾段收回中性（点头 / 张嘴用）。"""
    return math.cos(2 * math.pi * cycles * t) * decay(t, hold)


def load_source(path: str, index: int) -> np.ndarray:
    """读源图，统一返回 RGB uint8。.npy 帧库按 BGR 存（serve.py 直接 imencode）。"""
    path = os.path.expanduser(path)
    if path.endswith(".npy"):
        arr = np.load(path, mmap_mode="r")
        if arr.ndim == 4:
            bgr = np.array(arr[index % arr.shape[0]])
        else:
            bgr = np.array(arr)
        rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
    else:
        bgr = cv2.imread(path, cv2.IMREAD_COLOR)
        if bgr is None:
            raise SystemExit(f"[err] 读不到源图 {path}")
        rgb = cv2.cvtColor(bgr, cv2.COLOR_BGR2RGB)
    return np.ascontiguousarray(rgb)


def face_bbox_colordiff(rgb: np.ndarray, thr: float = 28.0) -> tuple[int, int, int, int]:
    """按背景色差取人脸外接框（仅作 SCRFD 不可用时的兜底）；背景不干净时退回中央区域。"""
    h, w = rgb.shape[:2]
    bg = np.median(rgb.reshape(-1, 3).astype(np.float32), axis=0)
    diff = np.abs(rgb.astype(np.float32) - bg).sum(axis=2)
    ys, xs = np.nonzero(diff > thr)
    if len(xs) < 0.002 * h * w:
        return int(w * 0.22), int(h * 0.05), int(w * 0.78), int(h * 0.95)
    return int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1


def detect_face_scrfd(rgb: np.ndarray, repo: str) -> tuple[int, int, int, int] | None:
    """用 LivePortrait 自带 SCRFD (det_10g.onnx) 检出主脸外接框，不依赖 insightface/requests。"""
    import importlib.util

    rf = os.path.join(repo, "src/utils/dependencies/insightface/model_zoo/retinaface.py")
    model = os.path.join(repo, "pretrained_weights/insightface/models/buffalo_l/det_10g.onnx")
    if not (os.path.isfile(rf) and os.path.isfile(model)):
        return None
    try:
        import onnxruntime

        spec = importlib.util.spec_from_file_location("lp_retinaface_retarget", rf)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        sess = onnxruntime.InferenceSession(model, providers=["CPUExecutionProvider"])
        det = mod.RetinaFace(model_file=model, session=sess)
        bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
        boxes, _kps = det.detect(bgr, input_size=(640, 640), max_num=0)
        if boxes is None or len(boxes) == 0:
            if hasattr(det, "det_thresh"):
                det.det_thresh = 0.25
            boxes, _kps = det.detect(bgr, input_size=(640, 640), max_num=0)
        if boxes is None or len(boxes) == 0:
            return None
        h, w = rgb.shape[:2]
        best = None
        best_area = -1.0
        for b in boxes:
            x1, y1, x2, y2 = [float(v) for v in b[:4]]
            area = max(0.0, x2 - x1) * max(0.0, y2 - y1)
            if area > best_area:
                best_area = area
                best = (
                    max(0, min(w - 1, int(round(x1)))),
                    max(0, min(h - 1, int(round(y1)))),
                    max(1, min(w, int(round(x2)))),
                    max(1, min(h, int(round(y2)))),
                )
        return best
    except Exception as exc:
        print(f"[warn] SCRFD 人脸检测失败，将回退颜色差分框：{exc}", flush=True)
        return None


class Landmark106Detector:
    """纯 onnxruntime 封装 insightface 2d106det.onnx（无 requests/onnx 依赖）。"""

    def __init__(self, repo: str):
        self.model_path = os.path.join(
            repo, "pretrained_weights/insightface/models/buffalo_l/2d106det.onnx"
        )
        self.sess = None
        self.input_name = None
        self.output_name = None
        self.in_size = 192
        self.input_mean = 0.0
        self.input_std = 1.0
        if not os.path.isfile(self.model_path):
            return
        try:
            import onnxruntime

            self.sess = onnxruntime.InferenceSession(
                self.model_path, providers=["CPUExecutionProvider"]
            )
            inp = self.sess.get_inputs()[0]
            out = self.sess.get_outputs()[0]
            self.input_name = inp.name
            self.output_name = out.name
            if len(inp.shape) >= 4 and isinstance(inp.shape[2], int):
                self.in_size = int(inp.shape[2])
        except Exception as exc:
            print(f"[warn] 2d106det.onnx 加载失败，将回退椭圆遮罩：{exc}", flush=True)
            self.sess = None

    @property
    def available(self) -> bool:
        return self.sess is not None

    def detect(self, rgb: np.ndarray, bbox: tuple[int, int, int, int]) -> np.ndarray | None:
        if not self.available:
            return None
        try:
            x1, y1, x2, y2 = [float(v) for v in bbox]
            bw, bh = max(1.0, x2 - x1), max(1.0, y2 - y1)
            cx, cy = (x1 + x2) / 2.0, (y1 + y2) / 2.0
            in_sz = self.in_size
            scale = in_sz / (max(bw, bh) * 1.5)
            M = np.array(
                [
                    [scale, 0.0, in_sz / 2.0 - cx * scale],
                    [0.0, scale, in_sz / 2.0 - cy * scale],
                ],
                dtype=np.float32,
            )
            bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
            aimg = cv2.warpAffine(bgr, M, (in_sz, in_sz), borderValue=0.0)
            blob = cv2.dnn.blobFromImage(
                aimg,
                1.0 / self.input_std,
                (in_sz, in_sz),
                (self.input_mean, self.input_mean, self.input_mean),
                swapRB=True,
            )
            pred = self.sess.run([self.output_name], {self.input_name: blob})[0][0]
            pred = pred.reshape((-1, 2)).astype(np.float32)
            if pred.shape[0] < 68 or not np.all(np.isfinite(pred)):
                return None
            pred = (pred + 1.0) * (in_sz // 2)
            IM = cv2.invertAffineTransform(M)
            ones = np.ones((pred.shape[0], 1), dtype=np.float32)
            pts = (np.hstack([pred, ones]) @ IM.T).astype(np.float32)
            # 合理性校验：地标外接框应与检测人脸框尺度匹配
            pw = float(pts[:, 0].max() - pts[:, 0].min())
            ph = float(pts[:, 1].max() - pts[:, 1].min())
            if pw < bw * 0.35 or ph < bh * 0.35 or pw > bw * 2.2 or ph > bh * 2.2:
                return None
            return pts
        except Exception as exc:
            print(f"[warn] 106点人脸地标推理失败：{exc}", flush=True)
            return None


def face_bbox(rgb: np.ndarray, repo: str | None = None, thr: float = 28.0) -> tuple[tuple[int, int, int, int], str]:
    """优先 SCRFD 检出真实人脸框；不可用时退回色差法。返回 (bbox, source)。"""
    if repo:
        b = detect_face_scrfd(rgb, repo)
        if b is not None:
            return b, "scrfd"
    return face_bbox_colordiff(rgb, thr=thr), "colordiff_fallback"


def make_crop(rgb: np.ndarray, bbox, crop_scale: float, dsize: int, crop_image_by_bbox, vy_ratio: float = -0.05):
    """以人脸框中心取方形裁剪（LivePortrait 的 512 输入域），略上移以兼顾发际线与颈部。"""
    x0, y0, x1, y1 = bbox
    bw, bh = float(x1 - x0), float(y1 - y0)
    cx = (x0 + x1) / 2.0
    cy = (y0 + y1) / 2.0 + vy_ratio * bh
    side = crop_scale * max(bw, bh)
    sq = (cx - side / 2.0, cy - side / 2.0, cx + side / 2.0, cy + side / 2.0)
    return crop_image_by_bbox(rgb, sq, dsize=dsize)


class PortraitSegmenter:
    """优先使用 ParseNet（parsing_parsenet.pth）提取完整人像头部+头发+耳朵+颈部剪影。

    CelebAMask-HQ 19 类语义：0=bg, 1..17=皮肤/五官/双耳/头发(13)/帽子/颈部(17), 18=衣物。
    只取 1..17 并保留与中心人脸连通的主体，避免暗门框/家具被衣物类误吸。
    """

    def __init__(self, weights_path: str, device, use_half: bool = True):
        self.weights_path = os.path.expanduser(weights_path)
        self.device = device
        self.use_half = bool(use_half and str(device).startswith("cuda"))
        self.net = None
        if not os.path.isfile(self.weights_path):
            return
        try:
            for sp in sorted(
                glob.glob(os.path.expanduser("~/facecam-build/restore-venv/lib/python*/site-packages"))
            ):
                if sp not in sys.path:
                    sys.path.append(sp)
            from facexlib.parsing.parsenet import ParseNet

            net = ParseNet(in_size=512, out_size=512, parsing_ch=19)
            ckpt = torch.load(self.weights_path, map_location=self.device, weights_only=True)
            net.load_state_dict(ckpt)
            net.to(self.device).eval()
            self.net = net
        except Exception as exc:
            print(f"[warn] ParseNet 人像分割加载失败，将回退 1.35x+k15 轮廓遮罩：{exc}", flush=True)
            self.net = None

    @property
    def available(self) -> bool:
        return self.net is not None

    def _predict_classes_512(self, crop_rgb: np.ndarray) -> np.ndarray | None:
        if not self.available:
            return None
        if crop_rgb.shape[:2] != (512, 512):
            img_in = cv2.resize(crop_rgb, (512, 512), interpolation=cv2.INTER_AREA)
        else:
            img_in = crop_rgb
        inp = (
            torch.from_numpy(img_in)
            .float()
            .permute(2, 0, 1)
            .unsqueeze(0)
            .to(self.device)
            / 127.5
            - 1.0
        )
        with torch.no_grad():
            if self.use_half:
                with torch.amp.autocast("cuda", dtype=torch.float16):
                    out, _ = self.net(inp)
            else:
                out, _ = self.net(inp)
        return out.argmax(dim=1)[0].detach().cpu().numpy()

    def segment_512(self, crop_rgb: np.ndarray) -> np.ndarray | None:
        if not self.available:
            return None
        try:
            pred = self._predict_classes_512(crop_rgb)
            if pred is None:
                return None
            fg = ((pred >= 1) & (pred <= 17)).astype(np.uint8)
            num, labels, stats, _ = cv2.connectedComponentsWithStats(fg, connectivity=8)
            if num <= 1:
                return None
            # 仅保留触及人脸中心区的单个最大连通域，彻底丢弃与头部断开的暗色碎块
            center_labels = set(np.unique(labels[128:384, 128:384]).tolist()) - {0}
            if center_labels:
                largest = max(center_labels, key=lambda l: int(stats[l, cv2.CC_STAT_AREA]))
            else:
                largest = 1 + int(np.argmax(stats[1:, cv2.CC_STAT_AREA]))
            clean = (labels == largest).astype(np.uint8)
            k_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (11, 11))
            clean = cv2.morphologyEx(clean, cv2.MORPH_CLOSE, k_close)
            return clean
        except Exception as exc:
            print(f"[warn] ParseNet 单帧分割失败：{exc}", flush=True)
            return None

    def segment_head_and_cloth_512(self, crop_rgb: np.ndarray) -> tuple[np.ndarray | None, np.ndarray | None]:
        if not self.available:
            return None, None
        try:
            pred = self._predict_classes_512(crop_rgb)
            if pred is None:
                return None, None
            fg = ((pred >= 1) & (pred <= 17)).astype(np.uint8)
            cloth = (pred == 18).astype(np.uint8)
            num, labels, stats, _ = cv2.connectedComponentsWithStats(fg, connectivity=8)
            if num <= 1:
                return None, cloth
            center_labels = set(np.unique(labels[128:384, 128:384]).tolist()) - {0}
            if center_labels:
                largest = max(center_labels, key=lambda l: int(stats[l, cv2.CC_STAT_AREA]))
            else:
                largest = 1 + int(np.argmax(stats[1:, cv2.CC_STAT_AREA]))
            clean = (labels == largest).astype(np.uint8)
            k_close = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (11, 11))
            clean = cv2.morphologyEx(clean, cv2.MORPH_CLOSE, k_close)
            return clean, cloth
        except Exception as exc:
            print(f"[warn] ParseNet 头/衣分割失败：{exc}", flush=True)
            return None, None


def verify_hair_coverage(rgb: np.ndarray, bbox: tuple[int, int, int, int], mask_bin: np.ndarray) -> float:
    """用原图头部周围的暗部+强边像素校验遮罩对头发区域的覆盖率（避开远处背景门框）。"""
    h, w = rgb.shape[:2]
    x0, y0, x1, y1 = [int(v) for v in bbox]
    bw, bh = max(1, x1 - x0), max(1, y1 - y0)
    rx0 = max(0, int(x0 - 0.18 * bw))
    rx1 = min(w, int(x1 + 0.18 * bw))
    ry0 = max(0, int(y0 - 0.40 * bh))
    ry1 = min(h, int(y0 + 0.45 * bh))
    if rx1 <= rx0 + 8 or ry1 <= ry0 + 8:
        return 1.0
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY).astype(np.float32)
    bg_samples = np.concatenate([
        gray[:max(1, int(h * 0.15)), :].ravel(),
        gray[:, :max(1, int(w * 0.10))].ravel(),
        gray[:, min(w - 1, int(w * 0.90)):].ravel(),
    ])
    bg_luma = float(np.median(bg_samples))
    roi = gray[ry0:ry1, rx0:rx1]
    gx = np.abs(cv2.Sobel(roi, cv2.CV_32F, 1, 0, ksize=3))
    gy = np.abs(cv2.Sobel(roi, cv2.CV_32F, 0, 1, ksize=3))
    grad = np.hypot(gx, gy)
    dark_or_edge = (roi < max(25.0, bg_luma - 42.0)) & ((roi < bg_luma - 55.0) | (grad > 14.0))
    num, labels = cv2.connectedComponents(dark_or_edge.astype(np.uint8))
    if num <= 1:
        return 1.0
    m_roi = (mask_bin[ry0:ry1, rx0:rx1] > 0)
    seed_labels = set(np.unique(labels[m_roi]).tolist()) - {0}
    if not seed_labels:
        return float(m_roi[dark_or_edge].mean()) if dark_or_edge.any() else 1.0
    hair_cand = np.isin(labels, list(seed_labels))
    if not hair_cand.any():
        return 1.0
    return round(float(m_roi[hair_cand].mean()), 4)


def build_head_bounds_mask(shape, bbox: tuple[int, int, int, int]) -> np.ndarray:
    """解剖学头部+头发+颈部安全包络：防止分割模型把邻近暗门框/家具误吸进头发类。"""
    h, w = shape[:2]
    fx0, fy0, fx1, fy1 = [float(v) for v in bbox]
    bw, bh = max(1.0, fx1 - fx0), max(1.0, fy1 - fy0)
    cx = (fx0 + fx1) / 2.0
    bounds = np.zeros((h, w), dtype=np.uint8)
    ey_top = max(0, int(fy0 - 0.42 * bh))
    ey_bot = min(h, int(fy1 + 0.15 * bh))
    ecy = (ey_top + ey_bot) // 2
    ery = max(10, (ey_bot - ey_top) // 2)
    erx = max(10, int(0.67 * bw))
    cv2.ellipse(bounds, (int(round(cx)), ecy), (erx, ery), 0, 0, 360, 1, -1)
    nx0 = max(0, int(cx - 0.48 * bw))
    nx1 = min(w, int(cx + 0.48 * bw))
    cv2.rectangle(bounds, (nx0, int(fy1 - 0.10 * bh)), (nx1, h), 1, -1)
    return bounds


def build_lp_uniform_wall_input(
    rgb: np.ndarray,
    bbox: tuple[int, int, int, int],
    src_seg_full: np.ndarray,
    static_bg: np.ndarray,
) -> np.ndarray:
    """仅用于 LivePortrait 输入的纯色墙面底图：避免大角度转头时把暗门框/背景家具拽进头发区域。"""
    _, fy0, _, fy1 = [int(v) for v in bbox]
    head_area = (src_seg_full > 0)
    head_area[min(rgb.shape[0], fy1):, :] = False
    if head_area.any():
        wall_color = np.percentile(static_bg[head_area], 50, axis=0).astype(np.float32)
    else:
        wall_color = np.array([168.0, 165.0, 160.0], dtype=np.float32)
    # 贴近暗中性墙面亮度（~136–144），既保证与黑发（~25）对比充足供 ParseNet 稳定分割，又杜绝向发际注入白色亮晕
    mean_w = float(wall_color.mean())
    if mean_w < 134.0:
        wall_color = np.clip(wall_color * (140.0 / max(1.0, mean_w)), 0.0, 150.0)
    elif mean_w > 146.0:
        wall_color = np.clip(wall_color * (140.0 / mean_w), 0.0, 150.0)
    k3 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    m_in = cv2.GaussianBlur(
        cv2.dilate((src_seg_full > 0).astype(np.uint8), k3).astype(np.float32),
        (0, 0),
        sigmaX=2.0,
        borderType=cv2.BORDER_REPLICATE,
    )[..., None]
    lp_rgb = m_in * rgb.astype(np.float32) + (1.0 - m_in) * wall_color[None, None, :]
    return np.clip(np.rint(lp_rgb), 0, 255).astype(np.uint8)


def detect_background_vertical_lines(
    rgb: np.ndarray,
    src_mask_u8: np.ndarray,
    bbox: tuple[int, int, int, int] | None = None,
) -> tuple[np.ndarray, int]:
    """检测背景中的长竖直直线结构（仅限人脸框外侧的真实门框/墙角线），返回 (vline_cols_bool[W], door_x)。"""
    h, w = rgb.shape[:2]
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY).astype(np.float32)
    gx = np.abs(cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3))
    clean_bg = (src_mask_u8 == 0)

    vline_cols = np.zeros(w, dtype=bool)
    fx0 = int(bbox[0]) if bbox is not None else int(w * 0.38)
    fx1 = int(bbox[2]) if bbox is not None else int(w * 0.62)

    def _is_outer_bg_col(x: int) -> bool:
        # 仅保护人脸外侧真实门框/墙角竖线，避免把头顶正上方的弱阴影硬挤出成竖条纹
        return x < max(0, fx0 - 6) or x > min(w - 1, fx1 + 6)

    # 1. HoughLinesP 检测背景长竖直线段
    gx_thr = max(24.0, float(np.percentile(gx[clean_bg], 93)) if clean_bg.any() else 30.0)
    edge_u8 = ((gx > gx_thr) & clean_bg).astype(np.uint8) * 255
    lines = cv2.HoughLinesP(
        edge_u8,
        rho=1.0,
        theta=np.pi / 180.0,
        threshold=max(32, int(h * 0.08)),
        minLineLength=max(72, int(h * 0.14)),
        maxLineGap=16,
    )
    if lines is not None:
        for seg in lines.reshape(-1, 4):
            x1, y1, x2, y2 = [int(v) for v in seg]
            if abs(x2 - x1) <= 2 and abs(y2 - y1) >= max(72, int(h * 0.14)):
                xm = int(round(0.5 * (x1 + x2)))
                if _is_outer_bg_col(xm):
                    vline_cols[max(0, xm - 5) : min(w, xm + 6)] = True

    # 2. 顶部干净区列梯度能量补充检出（仅在人脸外侧保护强门框边）
    top_y0, top_y1 = int(h * 0.04), int(h * 0.28)
    top_gx = gx[top_y0:top_y1, :]
    top_clean = clean_bg[top_y0:top_y1, :]
    col_counts = top_clean.sum(axis=0)
    col_energy = np.where(col_counts >= 16, (top_gx * top_clean).sum(axis=0) / np.maximum(1, col_counts), 0.0)
    med_e = float(np.median(col_energy[col_energy > 0])) if (col_energy > 0).any() else 5.0
    strong_cols = np.nonzero(col_energy > max(32.0, med_e * 4.0))[0]
    for x in strong_cols:
        xi = int(x)
        if _is_outer_bg_col(xi):
            vline_cols[max(0, xi - 5) : min(w, xi + 6)] = True

    # 定位左侧主门框外沿 x（用于后续背景暗块检测避开左侧暗木门）
    sx0, sx1 = int(w * 0.30), int(w * 0.38)
    sub_e = col_energy[sx0:sx1]
    door_x = int(sx0 + int(np.argmax(sub_e))) if sub_e.size and float(sub_e.max()) > 12.0 else int(w * 0.34)
    return vline_cols, door_x


def expand_dark_hair_for_bg(
    rgb: np.ndarray,
    bbox: tuple[int, int, int, int],
    src_seg_unclipped: np.ndarray,
    cloth_mask_u8: np.ndarray | None,
    door_x: int,
) -> np.ndarray:
    """用源图暗发种子生长补全 ParseNet 漏检的侧边/耳下长黑发（避免背景板残留漂浮黑发块）。

    仅在发际到下颌 y in [fy0, fy1 + 0.06*bh]、门框右侧 x >= door_x + 4 且严格在头发包络内生长：
    - 左侧亮墙区（x <= fx0 + 40）按 gray < 80 吸收漏检黑发与发缘，不越过左侧暗木门；
    - 右侧区（x <= fx1 + 0.20*bw）仅按 gray < 50 吸收纯黑发，绝不误抹右侧固有暗背景结构。
    """
    h, w = rgb.shape[:2]
    fx0, fy0, fx1, fy1 = [int(v) for v in bbox]
    bw, bh = max(1, fx1 - fx0), max(1, fy1 - fy0)
    gray = cv2.cvtColor(rgb, cv2.COLOR_RGB2GRAY).astype(np.float32)

    rx0 = max(0, int(door_x) + 4)
    rx_mid = min(w, max(rx0, int(fx0 + 40)))
    rx1 = min(w, int(fx1 + 0.20 * bw))
    ry0 = max(0, int(fy0))
    ry1 = min(h, int(fy1 + 0.06 * bh))

    dark_cand = np.zeros((h, w), dtype=np.uint8)
    if ry1 > ry0:
        if rx_mid > rx0:
            dark_cand[ry0:ry1, rx0:rx_mid] = (gray[ry0:ry1, rx0:rx_mid] < 80.0).astype(np.uint8)
        if rx1 > rx_mid:
            dark_cand[ry0:ry1, rx_mid:rx1] = (gray[ry0:ry1, rx_mid:rx1] < 50.0).astype(np.uint8)

    if cloth_mask_u8 is not None:
        cloth_low = np.zeros((h, w), dtype=np.uint8)
        y_cl = min(h, int(fy1 - 0.04 * bh))
        cloth_low[y_cl:, :] = (cloth_mask_u8[y_cl:, :] > 0).astype(np.uint8)
        dark_cand = np.where(cloth_low > 0, 0, dark_cand).astype(np.uint8)

    seed = cv2.dilate((src_seg_unclipped > 0).astype(np.uint8), cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (17, 17)))
    num, labels, _, _ = cv2.connectedComponentsWithStats(dark_cand, connectivity=8)
    grown = (src_seg_unclipped > 0).astype(np.uint8).copy()
    for k in range(1, num):
        comp = (labels == k)
        if (comp & (seed > 0)).any():
            grown[comp] = 1
    return grown


def build_clean_background(
    rgb: np.ndarray,
    src_mask_u8: np.ndarray,
    cloth_mask_u8: np.ndarray | None = None,
    bbox: tuple[int, int, int, int] | None = None,
) -> tuple[np.ndarray, dict]:
    """构建无旧人像残留且保护门框竖线的静止背景板：
    - 先检测背景长竖直线（门框/墙角线），直线区域仅做沿竖线方向的 1D 填充且零横向模糊，保护门框连续性；
    - 非直线背景区沿垂直列从头顶上方干净墙像素向下延续并与水平中值温和融合；
    - 静态衣物/肩部区域默认保留原图不擦除，避免肩部撕裂。
    """
    h, w = rgb.shape[:2]
    src_bin = (src_mask_u8 > 0).astype(np.uint8)
    cloth_bin = (
        cv2.dilate((cloth_mask_u8 > 0).astype(np.uint8), cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5)))
        if cloth_mask_u8 is not None
        else np.zeros((h, w), dtype=np.uint8)
    )
    vline_cols, door_x = detect_background_vertical_lines(rgb, src_bin, bbox=bbox)

    # 非直线墙面区适度外扩 8px 彻底清除发丝/阴影；竖直线保护区仅外扩 2px 防止啃蚀干净门框
    hole_wall = cv2.dilate(src_bin, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (17, 17)))
    hole_line = cv2.dilate(src_bin, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5)))
    hole = np.where(vline_cols[None, :], hole_line, hole_wall).astype(np.uint8)
    # 仅在颈部下方保护静态衣物，避免侧边被误判成衣物的黑发阻止洞修补
    if cloth_mask_u8 is not None:
        ys_h = np.nonzero(src_bin)[0]
        y_cut = int(np.percentile(ys_h, 88)) if len(ys_h) else int(h * 0.80)
        cloth_prot_low = np.zeros_like(cloth_bin)
        cloth_prot_low[y_cut:, :] = cloth_bin[y_cut:, :]
        hole = np.where(cloth_prot_low > 0, 0, hole).astype(np.uint8)
        cloth_bin = cloth_prot_low

    # 水平基准（仅用于非直线区底色参照，跳过衣物像素）
    bg_h = rgb.astype(np.float32).copy()
    hole_or_cloth = ((hole > 0) | (cloth_bin > 0)).astype(np.uint8)
    for y in range(h):
        xs = np.nonzero(hole[y])[0]
        if len(xs) == 0:
            continue
        x_l, x_r = int(xs[0]), int(xs[-1])
        # 在洞左/右找干净非衣物背景样本
        l_cands = np.nonzero(hole_or_cloth[y, max(0, x_l - 24) : x_l] == 0)[0]
        r_cands = np.nonzero(hole_or_cloth[y, x_r + 1 : min(w, x_r + 25)] == 0)[0]
        c_l = np.median(rgb[y, max(0, x_l - 24) + l_cands[-10:]], axis=0) if len(l_cands) else None
        c_r = np.median(rgb[y, x_r + 1 + r_cands[:10]], axis=0) if len(r_cands) else None
        if c_l is None and c_r is None:
            continue
        if c_l is None:
            c_l = c_r
        if c_r is None:
            c_r = c_l
        alpha = np.linspace(0.0, 1.0, x_r - x_l + 1, dtype=np.float32)[:, None]
        bg_h[y, x_l : x_r + 1] = c_l * (1.0 - alpha) + c_r * alpha

    # 逐列填充：直线区严格 1D 沿竖线方向填充（零横向混合）；非直线区垂直延续 + 温和水平底色
    bg_filled = bg_h.copy()
    bg_line_1d = rgb.astype(np.float32).copy()
    for x in range(w):
        ys = np.nonzero(hole[:, x])[0]
        if len(ys) == 0:
            continue
        y_top = int(ys[0])
        y_bot = int(ys[-1])
        clean_above = np.nonzero(hole_or_cloth[:y_top, x] == 0)[0]
        clean_below = np.nonzero(hole_or_cloth[y_bot + 1 :, x] == 0)[0] + (y_bot + 1)
        col_top = np.median(rgb[clean_above[-24:], x].astype(np.float32), axis=0) if len(clean_above) >= 8 else None
        col_bot = np.median(rgb[clean_below[:24], x].astype(np.float32), axis=0) if len(clean_below) >= 8 else None

        if vline_cols[x]:
            # 沿竖直直线方向严格 1D 填充，绝不混入邻列颜色
            if col_top is not None and col_bot is not None:
                t_y = ((ys.astype(np.float32) - y_top) / max(1.0, float(y_bot - y_top)))[:, None]
                bg_line_1d[ys, x] = col_top[None, :] * (1.0 - t_y) + col_bot[None, :] * t_y
            elif col_top is not None:
                bg_line_1d[ys, x] = col_top[None, :]
            elif col_bot is not None:
                bg_line_1d[ys, x] = col_bot[None, :]
            bg_filled[ys, x] = bg_line_1d[ys, x]
        else:
            if col_top is not None:
                t_y = np.clip((ys.astype(np.float32) - y_top) / max(1.0, float(h - y_top)), 0.0, 1.0)
                w_v = (0.85 - 0.30 * t_y)[:, None]
                bg_filled[ys, x] = w_v * col_top[None, :] + (1.0 - w_v) * bg_h[ys, x]

    # 直线列只做 1D 竖直平滑（sigmaX=0 零横模糊），非直线墙面做温和 2D 平滑
    bg_wall_blur = cv2.GaussianBlur(bg_filled, (0, 0), sigmaX=2.5, sigmaY=6.0)
    bg_line_blur = cv2.GaussianBlur(bg_line_1d, (1, 15), sigmaX=0.0, sigmaY=2.5)
    bg_comb = np.where(vline_cols[None, :, None], bg_line_blur, bg_wall_blur)

    # 直线列硬切保护防横羽化模糊门框，非直线洞边轻微 2px 过渡，洞外 100% 保持原图静止像素
    m_soft_wall = cv2.GaussianBlur(hole.astype(np.float32), (0, 0), sigmaX=2.0)
    m_soft_line = cv2.GaussianBlur(hole.astype(np.float32), (1, 9), sigmaX=0.0, sigmaY=1.5)
    m_soft = np.where(vline_cols[None, :], m_soft_line, m_soft_wall)[..., None]
    out = bg_comb * m_soft + rgb.astype(np.float32) * (1.0 - m_soft)
    info = {
        "door_x": int(door_x),
        "vline_col_count": int(vline_cols.sum()),
    }
    return np.clip(out, 0.0, 255.0).astype(np.float32), info


def correct_feather_halo(
    frame_f: np.ndarray,
    face_full: np.ndarray,
    static_bg: np.ndarray,
    alpha_hw: np.ndarray,
    seg_bin_hw: np.ndarray,
) -> np.ndarray:
    """羽化带亮度连续性校正：对暗发际外沿的亮晕过冲按带外静态背景亮度严格限幅（跳变 <2%），不引入额外暗边。"""
    k9 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (9, 9))
    inner_f = cv2.erode(seg_bin_hw, k9)
    rim = (alpha_hw > 0.01) & (inner_f == 0)

    y_fg = 0.299 * face_full[..., 0] + 0.587 * face_full[..., 1] + 0.114 * face_full[..., 2]
    y_bg = 0.299 * static_bg[..., 0] + 0.587 * static_bg[..., 1] + 0.114 * static_bg[..., 2]
    y_cur = 0.299 * frame_f[..., 0] + 0.587 * frame_f[..., 1] + 0.114 * frame_f[..., 2]

    inner_fl = inner_f.astype(np.float32)
    num_in = cv2.GaussianBlur(y_fg * inner_fl, (0, 0), sigmaX=6.0, borderType=cv2.BORDER_REPLICATE)
    den_in = cv2.GaussianBlur(inner_fl, (0, 0), sigmaX=6.0, borderType=cv2.BORDER_REPLICATE)
    y_in = np.where(den_in > 1e-3, num_in / np.maximum(den_in, 1e-3), y_fg)

    # 当内侧为暗发（y_in < y_bg - 15）时，线性混合亮度绝不应超过静态背景亮度 y_bg
    need_fix = rim & (y_in < y_bg - 15.0) & (y_cur > y_bg)
    if not np.any(need_fix):
        return frame_f

    scale = np.ones_like(y_cur, dtype=np.float32)
    scale[need_fix] = np.clip(y_bg[need_fix] / np.maximum(y_cur[need_fix], 1.0), 0.20, 1.0)
    return np.clip(frame_f * scale[..., None], 0.0, 255.0)


def suppress_isolated_dark_blobs(
    frame_f: np.ndarray,
    static_bg: np.ndarray,
    head_mask_hw: np.ndarray,
    sweep_valid_mask: np.ndarray,
    min_area: int = 180,
) -> np.ndarray:
    """反向检查：在掩膜外背景区检测面积 >180px² 且与头部不相连的孤立纯黑发残留，强制用背景板覆盖。"""
    head_excl = cv2.dilate(head_mask_hw, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (13, 13)))
    y_cur = 0.299 * frame_f[..., 0] + 0.587 * frame_f[..., 1] + 0.114 * frame_f[..., 2]
    cand = ((y_cur < 52.0) & sweep_valid_mask & (head_excl == 0)).astype(np.uint8)
    num, labels, stats, _ = cv2.connectedComponentsWithStats(cand, connectivity=8)
    if num <= 1:
        return frame_f
    remove_mask = np.zeros_like(cand, dtype=np.uint8)
    found = False
    for k in range(1, num):
        if int(stats[k, cv2.CC_STAT_AREA]) > min_area:
            remove_mask[labels == k] = 1
            found = True
    if not found:
        return frame_f
    remove_mask = cv2.dilate(remove_mask, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (7, 7)))
    w_rm = cv2.GaussianBlur(remove_mask.astype(np.float32), (0, 0), sigmaX=2.0)[..., None]
    return np.clip(frame_f * (1.0 - w_rm) + static_bg * w_rm, 0.0, 255.0)


def build_face_neck_mask(
    shape,
    bbox: tuple[int, int, int, int],
    pts106: np.ndarray | None = None,
    expand: float = 0.35,
    sigma_ratio: float = 0.012,
    dilate_kernel: int = 15,
) -> tuple[np.ndarray, np.ndarray, dict]:
    """退路遮罩（当 ParseNet 不可用时）：106点面部轮廓 1.35x 外扩 + 形态学膨胀 k=15 + 高斯羽化 σ=0.012W。

    返回 (feathered_mask_hw1, binary_silhouette_hw_u8, info)。
    """
    h, w = shape[:2]
    x0, y0, x1, y1 = [float(v) for v in bbox]
    bw = max(1.0, x1 - x0)
    bh = max(1.0, y1 - y0)
    sigma = max(1.5, float(w) * float(sigma_ratio))
    mask = np.zeros((h, w), dtype=np.float32)

    if pts106 is not None and len(pts106) >= 68:
        source = "landmark106_1.35x_fallback"
        lx0, ly0 = float(pts106[:, 0].min()), float(pts106[:, 1].min())
        lx1, ly1 = float(pts106[:, 0].max()), float(pts106[:, 1].max())
        lw = max(1.0, lx1 - lx0)
        lh = max(1.0, ly1 - ly0)
        lcx = (lx0 + lx1) / 2.0

        forehead_top = max(0.0, min(y0 - 0.24 * bh, ly0 - 0.55 * lh))
        brow_base_y = ly0 + 0.08 * lh
        angles = np.linspace(math.pi, 0.0, 15, dtype=np.float32)
        arch_rx = lw * 0.56
        arch_ry = max(12.0, brow_base_y - forehead_top)
        forehead_pts = np.stack(
            [lcx + arch_rx * np.cos(angles), brow_base_y - arch_ry * np.sin(angles)],
            axis=1,
        )
        ear_y_top = ly0 + 0.12 * lh
        ear_y_bot = ly0 + 0.58 * lh
        ear_pts = np.array(
            [
                [lx0 - 0.08 * lw, ear_y_top],
                [lx0 - 0.07 * lw, ear_y_bot],
                [lx1 + 0.08 * lw, ear_y_top],
                [lx1 + 0.07 * lw, ear_y_bot],
            ],
            dtype=np.float32,
        )

        combined = np.vstack([pts106.astype(np.float32), forehead_pts, ear_pts])
        hull = cv2.convexHull(combined).reshape(-1, 2)
        centroid = hull.mean(axis=0, keepdims=True)
        hull_exp = centroid + (hull - centroid) * (1.0 + float(expand))
        hull_exp[:, 0] = np.clip(hull_exp[:, 0], 0.0, float(w - 1))
        hull_exp[:, 1] = np.clip(hull_exp[:, 1], 0.0, float(h - 1))
        cv2.fillConvexPoly(mask, np.round(hull_exp).astype(np.int32), 1.0, lineType=cv2.LINE_AA)

        chin_idx = int(np.argmax(pts106[:, 1]))
        chin_x = 0.5 * float(pts106[chin_idx, 0]) + 0.5 * lcx
        chin_y = ly1
        neck_top_y = max(0.0, chin_y - 0.16 * lh)
        neck_mid_y = min(float(h), chin_y + 0.16 * bh)
        neck_bot_y = min(float(h), chin_y + 0.52 * bh)
        neck_hw_top = lw * 0.36 * (1.0 + 0.5 * float(expand))
        neck_hw_bot = lw * 0.42 * (1.0 + 0.5 * float(expand))
        neck_poly = np.array(
            [
                [chin_x - neck_hw_top, neck_top_y],
                [chin_x + neck_hw_top, neck_top_y],
                [chin_x + (neck_hw_top + neck_hw_bot) * 0.5, neck_mid_y],
                [chin_x + neck_hw_bot, neck_bot_y],
                [chin_x - neck_hw_bot, neck_bot_y],
                [chin_x - (neck_hw_top + neck_hw_bot) * 0.5, neck_mid_y],
            ],
            dtype=np.float32,
        )
        neck_poly[:, 0] = np.clip(neck_poly[:, 0], 0.0, float(w - 1))
        neck_poly[:, 1] = np.clip(neck_poly[:, 1], 0.0, float(h))
        cv2.fillConvexPoly(mask, np.round(neck_poly).astype(np.int32), 1.0, lineType=cv2.LINE_AA)
    else:
        source = "ellipse_fallback"
        print(
            "[warn] 106点人脸地标检测失败或模型缺失，已回退为 1.35x 羽化椭圆+颈部遮罩（--pasteback mask）",
            flush=True,
        )
        cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
        ax = max(2, int(round(bw * 0.5 * (1.0 + float(expand)))))
        ay = max(2, int(round(bh * 0.5 * (1.0 + float(expand)))))
        cv2.ellipse(mask, (int(round(cx)), int(round(cy))), (ax, ay), 0, 0, 360, 1.0, -1, lineType=cv2.LINE_AA)
        neck_top_y = y1 - 0.15 * bh
        neck_bot_y = min(float(h), y1 + 0.48 * bh)
        neck_hw = bw * 0.40 * (1.0 + 0.5 * float(expand))
        neck_poly = np.array(
            [
                [cx - neck_hw * 0.9, neck_top_y],
                [cx + neck_hw * 0.9, neck_top_y],
                [cx + neck_hw, neck_bot_y],
                [cx - neck_hw, neck_bot_y],
            ],
            dtype=np.float32,
        )
        cv2.fillConvexPoly(mask, np.round(neck_poly).astype(np.int32), 1.0, lineType=cv2.LINE_AA)

    if dilate_kernel and int(dilate_kernel) >= 3:
        k_sz = int(dilate_kernel) | 1
        k_el = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (k_sz, k_sz))
        mask = cv2.dilate(mask, k_el)

    bin_u8 = (mask > 0.5).astype(np.uint8)
    mask = cv2.GaussianBlur(mask, (0, 0), sigmaX=sigma, sigmaY=sigma, borderType=cv2.BORDER_REPLICATE)
    mask = np.clip(mask, 0.0, 1.0)
    ys, xs = np.nonzero(mask > 0.05)
    mask_bbox = (
        [int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())]
        if len(xs) > 0
        else [0, 0, 0, 0]
    )
    info = {
        "source": source,
        "expand": float(expand),
        "dilate_kernel": int(dilate_kernel),
        "sigma": round(sigma, 3),
        "coverage_ratio": round(float((mask > 0.5).mean()), 4),
        "mask_bbox": mask_bbox,
    }
    return mask[..., None], bin_u8, info


def build_legacy_mask(shape, bbox, grow: float = 1.25):
    """旧版椭圆遮罩（仅在 --pasteback none 回退模式下使用）。"""
    h, w = shape[:2]
    x0, y0, x1, y1 = bbox
    cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    ax = max(2, int((x1 - x0) / 2.0 * grow))
    ay = max(2, int((y1 - y0) / 2.0 * grow))
    mask = np.zeros((h, w), np.float32)
    cv2.ellipse(mask, (int(round(cx)), int(round(cy))), (ax, ay), 0, 0, 360, 1.0, -1)
    mask = cv2.GaussianBlur(mask, (0, 0), max(2.0, 0.012 * max(x1 - x0, y1 - y0)))
    return mask[..., None]


# ------------------------------------------------------------------ 动作曲线
class Rig:
    def __init__(self, args):
        self.args = args
        self.amp_yaw = args.amp_yaw
        self.amp_pitch = args.amp_pitch
        self.amp_turn = args.amp_turn
        self.amp_roll = args.amp_roll
        self.yaw_sign = args.yaw_sign
        self.pitch_sign = args.pitch_sign
        self.lip_src = args.lip_neutral
        self.lip_open = args.lip_open
        self.eye_open = args.eye_open
        self.eye_close = args.eye_close

    def pose(self, action: str, t: float):
        """返回 (dpitch, dyaw, droll, lip_ratio_target or None, dshift, eye_ratio_target or None)，都是「相对源姿态」的增量。"""
        p = decay(t)
        sh = self.args.amp_shift
        if action == "left":
            return 0.0, self.yaw_sign * self.amp_yaw * p, 0.0, None, 0.0, None
        if action == "right":
            return 0.0, -self.yaw_sign * self.amp_yaw * p, 0.0, None, 0.0, None
        if action == "turn":
            return 0.0, self.yaw_sign * self.amp_turn * p, -self.amp_roll * p, None, 0.0, None
        if action == "up":
            return self.pitch_sign * self.amp_pitch * p, 0.0, 0.0, None, -sh * p, None
        if action == "down":
            return -self.pitch_sign * self.amp_pitch * p, 0.0, 0.0, None, sh * p, None
        if action == "nod":
            # 从抬头峰值起振，2 个来回后收回中性
            return self.pitch_sign * self.amp_pitch * 1.15 * osc(t, 2.0), 0.0, 0.0, None, 0.0, None
        if action == "mouth":
            # 从张嘴峰值起振：开→合→开→合，尾部收回
            k = max(0.0, osc(t, 1.5))
            return 0.0, 0.0, 0.0, self.lip_src + (self.lip_open - self.lip_src) * k, 0.0, None
        if action == "blink":
            # 从闭眼峰值起振：闭→睁→闭→睁，尾部收回睁眼
            k = max(0.0, osc(t, 1.5))
            return 0.0, 0.0, 0.0, None, 0.0, self.eye_open + (self.eye_close - self.eye_open) * k
        raise SystemExit(f"[err] 未知动作 {action}")


# ------------------------------------------------------------------ 生成主体
def make_renderer(args):
    """加载模型并返回 (render, rig, meta)。render(dpitch, dyaw, droll, lip_target, dshift) -> BGR 帧。"""
    repo = os.path.expanduser(args.repo)
    if not os.path.isdir(repo):
        raise SystemExit(f"[err] 找不到 LivePortrait 仓库 {repo}")
    sys.path.insert(0, repo)
    from src.config.inference_config import InferenceConfig          # noqa: E402
    from src.live_portrait_wrapper import LivePortraitWrapper       # noqa: E402
    from src.utils.crop import crop_image_by_bbox, _transform_img    # noqa: E402

    flag_stitching = not bool(getattr(args, "allow_no_stitch", False))
    cfg = InferenceConfig(device_id=args.device,
                          flag_use_half_precision=not args.no_half,
                          flag_force_cpu=False,
                          flag_do_crop=False,
                          flag_pasteback=False,
                          flag_stitching=flag_stitching,
                          flag_relative_motion=True)
    if cfg.flag_stitching is not True:
        if getattr(args, "allow_no_stitch", False):
            print(
                "[warn] 已启用 --allow-no-stitch 逃生开关，flag_stitching=False 可能导致背景漂移（实测 12.94 灰阶）",
                flush=True,
            )
        else:
            raise SystemExit(
                "[err] stitching must stay enabled: 关闭会导致背景漂移（实测 12.94 灰阶）"
            )
    rig = Rig(args)
    t0 = time.time()
    wrapper = LivePortraitWrapper(inference_cfg=cfg)
    print(f"[i] 模型就绪 {time.time()-t0:.1f}s device={wrapper.device}", flush=True)

    rgb = load_source(args.source, args.source_index)
    static_bg = rgb.astype(np.float32)
    pasteback_mode = getattr(args, "pasteback", "mask") if cfg.flag_stitching else "none"
    bbox, bbox_source = face_bbox(rgb, repo=repo if pasteback_mode == "mask" else None)

    # 真实 SCRFD 紧框需要约 2.15x 才能在 512 裁剪域完整包住额头/发际线/双耳与颈部；
    # 退化全画幅色差框沿用旧的 1.35x。
    if args.crop_scale > 0:
        crop_scale = float(args.crop_scale)
    else:
        crop_scale = 2.15 if bbox_source == "scrfd" else 1.35

    vy_ratio = -0.05 if bbox_source == "scrfd" else 0.0
    crop = make_crop(rgb, bbox, crop_scale, args.dsize, crop_image_by_bbox, vy_ratio=vy_ratio)
    img_crop = crop["img_crop"]
    M_c2o = crop["M_c2o"]
    img_crop_256 = cv2.resize(img_crop, (256, 256), interpolation=cv2.INTER_AREA)

    H, W = rgb.shape[:2]
    out_w, out_h = (int(v) for v in args.size.lower().split("x"))

    segmenter = None
    dynamic_parsenet = False
    head_bounds = build_head_bounds_mask(rgb.shape, bbox) if pasteback_mode == "mask" else None
    # 收窄羽化带 σ <= 3.5px（远低于 ≤6px 上限），兼顾柔和发际过渡与零白晕
    seg_feather_sigma = min(3.5, max(2.2, float(W) * 0.002735))
    seg_k3 = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    usm_erode_k = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (7, 7))
    in_mask_usm = float(getattr(args, "in_mask_usm", 1.0))
    sweep_valid_mask = None

    if pasteback_mode == "mask":
        segmenter = PortraitSegmenter(
            getattr(args, "parsing_weights", "~/facecam-build/restore-weights/gfpgan/weights/parsing_parsenet.pth"),
            device=wrapper.device,
            use_half=not args.no_half,
        )
        src_seg_512, src_cloth_512 = (
            segmenter.segment_head_and_cloth_512(img_crop) if segmenter.available else (None, None)
        )
        if src_seg_512 is not None:
            dynamic_parsenet = True
            # 背景修补必须使用未裁切 + 暗发种子生长补全的完整源图头/发掩膜，杜绝漂浮旧黑发残留！
            src_seg_unclipped = (_transform_img(src_seg_512 * 255, M_c2o, dsize=(W, H)) > 127).astype(np.uint8)
            src_cloth_full = (
                (_transform_img(src_cloth_512 * 255, M_c2o, dsize=(W, H)) > 127).astype(np.uint8)
                if src_cloth_512 is not None
                else None
            )
            _, pre_door_x = detect_background_vertical_lines(rgb, src_seg_unclipped, bbox=bbox)
            src_seg_bg = expand_dark_hair_for_bg(rgb, bbox, src_seg_unclipped, src_cloth_full, pre_door_x)
            static_bg, bg_info = build_clean_background(rgb, src_seg_bg, cloth_mask_u8=src_cloth_full, bbox=bbox)

            # 构建掩膜外孤立暗块兜底清理域（头部扫掠区内、门框右侧、排除静态衣物）
            sweep = cv2.dilate(src_seg_bg, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (51, 51)))
            cloth_excl = (
                cv2.dilate(src_cloth_full, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (15, 15)))
                if src_cloth_full is not None
                else np.zeros((H, W), dtype=np.uint8)
            )
            sweep_valid_mask = (sweep > 0) & (cloth_excl == 0)
            sweep_valid_mask[:, : max(0, bg_info["door_x"] + 4)] = False
            sweep_valid_mask[:, min(W, int(bbox[2] + 0.24 * max(1, bbox[2] - bbox[0]))):] = False
            sweep_valid_mask[: max(0, int(bbox[1])), :] = False
            sweep_valid_mask[min(H, int(bbox[3] - 0.04 * (bbox[3] - bbox[1]))) :, :] = False

            src_seg_full = src_seg_unclipped & head_bounds
            # 给 LivePortrait 喂纯色高对比墙面底图，避免转头时把暗门框/家具拽入头发干扰分割
            lp_rgb = build_lp_uniform_wall_input(rgb, bbox, src_seg_full, static_bg)
            crop_lp = make_crop(lp_rgb, bbox, crop_scale, args.dsize, crop_image_by_bbox, vy_ratio=vy_ratio)
            img_crop = crop_lp["img_crop"]
            M_c2o = crop_lp["M_c2o"]
            img_crop_256 = cv2.resize(img_crop, (256, 256), interpolation=cv2.INTER_AREA)

            m_src_f = ((_transform_img(
                src_seg_512 * 255, M_c2o, dsize=(W, H)
            ) > 127).astype(np.uint8) & head_bounds).astype(np.float32)
            m_src_f = np.clip(
                cv2.GaussianBlur(
                    m_src_f,
                    (0, 0),
                    sigmaX=seg_feather_sigma,
                    sigmaY=seg_feather_sigma,
                    borderType=cv2.BORDER_REPLICATE,
                ),
                0.0,
                1.0,
            )
            mask = m_src_f[..., None]
            ys, xs = np.nonzero(src_seg_full > 0)
            mask_info = {
                "source": "parsenet_dynamic",
                "bg_inpaint": "vertical_line_1d_inpaint",
                "lp_input_bg": "uniform_wall",
                "in_mask_usm": in_mask_usm,
                "sigma": round(seg_feather_sigma, 3),
                "door_x": bg_info["door_x"],
                "vline_cols": bg_info["vline_col_count"],
                "coverage_ratio": round(float(src_seg_full.mean()), 4),
                "hair_coverage": verify_hair_coverage(rgb, bbox, src_seg_unclipped),
                "mask_bbox": [int(xs.min()), int(ys.min()), int(xs.max()), int(ys.max())] if len(xs) else [0, 0, 0, 0],
            }
        else:
            print(
                "[warn] ParseNet 人像分割不可用，已回退 1.35x+k15+σ=0.012W 头部轮廓遮罩 + 竖线保护背景补全",
                flush=True,
            )
            lmk_detector = Landmark106Detector(repo)
            pts106 = lmk_detector.detect(rgb, bbox) if lmk_detector.available else None
            mask, bin_u8, mask_info = build_face_neck_mask(
                rgb.shape,
                bbox,
                pts106=pts106,
                expand=args.mask_expand,
                sigma_ratio=args.mask_sigma_ratio,
                dilate_kernel=15,
            )
            static_bg, bg_info = build_clean_background(rgb, bin_u8, bbox=bbox)
            mask_info["bg_inpaint"] = "vertical_line_1d_inpaint"
            mask_info["hair_coverage"] = verify_hair_coverage(rgb, bbox, bin_u8)
    else:
        mask = build_legacy_mask(rgb.shape, bbox, grow=args.mask_grow)
        mask_info = {
            "source": "legacy_none",
            "bg_inpaint": "none",
            "expand": float(args.mask_grow),
            "sigma": None,
            "coverage_ratio": round(float((mask > 0.5).mean()), 4),
        }

    I_s = wrapper.prepare_source(img_crop_256)
    kp_info = wrapper.get_kp_info(I_s)
    f_s = wrapper.extract_feature_3d(I_s)
    x_s = wrapper.transform_keypoint(kp_info)
    pose0 = tuple(float(v) for v in kp_info["pitch"].flatten()) + \
        tuple(float(v) for v in kp_info["yaw"].flatten()) + \
        tuple(float(v) for v in kp_info["roll"].flatten())
    print(f"[i] 源图 {rgb.shape[1]}x{rgb.shape[0]} 人脸框 {bbox} ({bbox_source}) 裁剪 {crop_scale:.2f}x "
          f"pasteback={pasteback_mode} mask={mask_info['source']} hair_cov={mask_info.get('hair_coverage')} "
          f"bg_inpaint={mask_info.get('bg_inpaint')} sigma={mask_info.get('sigma')} "
          f"模型估出 pose(pitch,yaw,roll)={pose0}", flush=True)

    def lip_delta(ratio_target: float) -> torch.Tensor:
        t = torch.tensor([[rig.lip_src, ratio_target]], dtype=torch.float32, device=wrapper.device)
        return wrapper.retarget_lip(x_s, t)

    def eye_delta(ratio_target: float) -> torch.Tensor:
        t = torch.tensor([[rig.eye_open, rig.eye_open, ratio_target]], dtype=torch.float32, device=wrapper.device)
        return wrapper.retarget_eye(x_s, t)

    def render(dpitch: float, dyaw: float, droll: float, lip_target=None, dshift: float = 0.0, eye_target=None) -> np.ndarray:
        info = {k: (v.clone() if torch.is_tensor(v) else v) for k, v in kp_info.items()}
        if dpitch:
            info["pitch"] = info["pitch"] + float(dpitch)
        if dyaw:
            info["yaw"] = info["yaw"] + float(dyaw)
        if droll:
            info["roll"] = info["roll"] + float(droll)
        if dshift:
            info["t"] = info["t"].clone()
            info["t"][:, 1] += float(dshift)
        kp_d = wrapper.transform_keypoint(info)
        if lip_target is not None:
            kp_d = kp_d + lip_delta(float(lip_target))
        if eye_target is not None:
            kp_d = kp_d + eye_delta(float(eye_target))
        out = wrapper.warp_decode(f_s, x_s, kp_d)
        face_crop = wrapper.parse_output(out["out"])[0]          # RGB 512x512

        # 按转头/俯仰幅度自适应 USM：静止/小角度帧保持原图自然锐度不过度锐化，大角度转头帧按比例补偿清晰度
        pose_mag = math.hypot(float(dpitch), float(dyaw))
        eff_usm = in_mask_usm * min(1.0, max(0.0, (pose_mag - 6.0) / 30.0)) if in_mask_usm > 0.0 else 0.0

        # 先在未锐化裁剪域做 ParseNet 最大连通域分割，再仅对内脸做无亮晕 USM
        frame_mask = mask
        seg_full_bin = None
        if dynamic_parsenet and segmenter is not None:
            seg_512 = segmenter.segment_512(face_crop)
            if seg_512 is not None:
                if pasteback_mode == "mask" and eff_usm > 0.0:
                    inner_512 = cv2.GaussianBlur(
                        cv2.erode(seg_512, usm_erode_k).astype(np.float32),
                        (0, 0),
                        sigmaX=1.5,
                    )[..., None]
                    blur_c = cv2.GaussianBlur(face_crop, (0, 0), sigmaX=1.0)
                    fc_sharp = np.clip(
                        cv2.addWeighted(face_crop, 1.0 + eff_usm, blur_c, -eff_usm, 0), 0, 255
                    ).astype(np.float32)
                    # 外缘发际只保留暗化锐化、彻底禁止正过冲提亮（零 USM 白晕，同时保持内脸与发缘清晰度）
                    fc_rim = np.minimum(fc_sharp, face_crop.astype(np.float32))
                    face_crop = np.clip(
                        np.rint(inner_512 * fc_sharp + (1.0 - inner_512) * fc_rim), 0, 255
                    ).astype(np.uint8)
                # 0px 膨胀（不向外膨胀进合成白墙，也不向内缩边）+ 窄羽化 σ<=3.5px
                seg_full = ((_transform_img(
                    seg_512 * 255, M_c2o, dsize=(W, H)
                ) > 127).astype(np.uint8)) & head_bounds
                # 经 head_bounds 截断后再取单个最大连通域，防止产生脱离主体的碎片
                n_cc, lbl_cc, st_cc, _ = cv2.connectedComponentsWithStats(seg_full, connectivity=8)
                if n_cc > 1:
                    lg_cc = 1 + int(np.argmax(st_cc[1:, cv2.CC_STAT_AREA]))
                    seg_full = (lbl_cc == lg_cc).astype(np.uint8)
                seg_full_bin = seg_full
                m_f = cv2.GaussianBlur(
                    seg_full.astype(np.float32),
                    (0, 0),
                    sigmaX=seg_feather_sigma,
                    sigmaY=seg_feather_sigma,
                    borderType=cv2.BORDER_REPLICATE,
                )
                frame_mask = np.clip(m_f, 0.0, 1.0)[..., None]
        elif pasteback_mode == "mask" and eff_usm > 0.0:
            blur_c = cv2.GaussianBlur(face_crop, (0, 0), sigmaX=1.0)
            face_crop = np.clip(
                cv2.addWeighted(face_crop, 1.0 + eff_usm, blur_c, -eff_usm, 0), 0, 255
            ).astype(np.uint8)

        face_full = _transform_img(face_crop, M_c2o, dsize=(W, H)).astype(np.float32)
        frame_f = frame_mask * face_full + (1.0 - frame_mask) * static_bg

        # 羽化带亮度连续性校正（消除发际白晕弧，跨带过冲 <2%）+ 对合成后画面做反向孤立暗块检测并强制用背景板覆盖
        if pasteback_mode == "mask" and seg_full_bin is not None:
            frame_f = correct_feather_halo(frame_f, face_full, static_bg, frame_mask[..., 0], seg_full_bin)
            if sweep_valid_mask is not None:
                check_head = seg_full_bin
                if dynamic_parsenet and segmenter is not None:
                    comp_u8 = np.clip(np.rint(frame_f), 0, 255).astype(np.uint8)
                    comp_crop = make_crop(comp_u8, bbox, crop_scale, args.dsize, crop_image_by_bbox, vy_ratio=vy_ratio)["img_crop"]
                    s_comp = segmenter.segment_512(comp_crop)
                    if s_comp is not None:
                        s_comp_full = (_transform_img(s_comp * 255, M_c2o, dsize=(W, H)) > 127).astype(np.uint8)
                        nc_c, lb_c, st_c, _ = cv2.connectedComponentsWithStats(s_comp_full, connectivity=8)
                        if nc_c > 1:
                            lg_c = 1 + int(np.argmax(st_c[1:, cv2.CC_STAT_AREA]))
                            check_head = (lb_c == lg_c).astype(np.uint8)
                frame_f = suppress_isolated_dark_blobs(frame_f, static_bg, check_head, sweep_valid_mask, min_area=180)

        frame = np.clip(np.rint(frame_f), 0, 255).astype(np.uint8)
        if (out_w, out_h) != (W, H):
            frame = cv2.resize(frame, (out_w, out_h), interpolation=cv2.INTER_AREA)
        return frame

    return render, rig, {
        "pose0": pose0,
        "size": (out_w, out_h),
        "bbox": bbox,
        "bbox_source": bbox_source,
        "crop_scale": crop_scale,
        "flag_stitching": bool(cfg.flag_stitching),
        "pasteback": pasteback_mode,
        "mask_info": mask_info,
        "src_size": (W, H),
        "img_crop": img_crop,
        "mask": mask,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source", default=os.path.expanduser("~/facecam/still.npy"))
    ap.add_argument("--source-index", type=int, default=0)
    ap.add_argument("--out", default=os.path.expanduser("~/facecam/gestures"))
    ap.add_argument("--repo", default=os.path.expanduser("~/facecam-build/LivePortrait"))
    ap.add_argument("--actions", default=",".join(ACTIONS))
    ap.add_argument("--frames", type=int, default=32, help="每段帧数（25fps 下 1.28s）")
    ap.add_argument("--fps", type=float, default=25.0)
    ap.add_argument("--size", default="1280x720", help="输出分辨率，与 idle 帧一致")
    ap.add_argument("--dsize", type=int, default=512, help="裁剪域尺寸（模型输出 512）")
    ap.add_argument("--crop-scale", type=float, default=0.0, help="裁剪边长 / 人脸最长边（0=自动：SCRFD 2.15x，色差兜底 1.35x）")
    ap.add_argument("--pasteback", choices=["mask", "none"], default="mask",
                    help="贴回模式：mask=ParseNet全头剪影+水平inpaint背景板（默认，无分割时退回1.35x+k15）；none=旧版行为")
    ap.add_argument("--parsing-weights",
                    default=os.path.expanduser("~/facecam-build/restore-weights/gfpgan/weights/parsing_parsenet.pth"),
                    help="ParseNet 19类人像分割权重路径")
    ap.add_argument("--allow-no-stitch", action="store_true",
                    help="显式逃生开关：允许关闭 flag_stitching（默认关闭，开启将输出 WARNING）")
    ap.add_argument("--mask-expand", type=float, default=0.35, help="退路106点轮廓外扩比例（默认 0.35 = 1.35x）")
    ap.add_argument("--mask-sigma-ratio", type=float, default=0.012, help="退路羽化高斯模糊 sigma / 帧宽（默认 0.012）")
    ap.add_argument("--in-mask-usm", type=float, default=1.0, help="大角度转头内脸自适应 USM 锐化上限（0=关闭，外缘禁止亮晕过冲，不影响静止背景）")
    ap.add_argument("--quality", type=int, default=92)
    ap.add_argument("--amp-yaw", type=float, default=15.0)
    ap.add_argument("--amp-pitch", type=float, default=18.0)
    ap.add_argument("--amp-turn", type=float, default=30.0)
    ap.add_argument("--amp-roll", type=float, default=5.0)
    ap.add_argument("--amp-shift", type=float, default=0.015, help="up/down 时的整体位移（kp 归一化单位）")
    ap.add_argument("--yaw-sign", type=float, default=1.0)
    ap.add_argument("--pitch-sign", type=float, default=1.0)
    ap.add_argument("--lip-neutral", type=float, default=0.02, help="源的唇闭合比（小=闭嘴）")
    ap.add_argument("--lip-open", type=float, default=0.45, help="张到最大时的唇闭合比")
    ap.add_argument("--eye-open", type=float, default=0.42, help="源的眼部睁开比（约 0.4=正常睁眼）")
    ap.add_argument("--eye-close", type=float, default=0.0, help="闭眼目标比（0.0=完全闭眼）")
    ap.add_argument("--mask-grow", type=float, default=1.25, help="贴回遮罩相对人脸框的放大系数")
    ap.add_argument("--probe", default=None, help="只渲染标定帧到该目录，不写 gestures")
    ap.add_argument("--probe-poses", default=None,
                    help='自定义标定姿势，如 "yaw:14,yaw:-14,pitch:16,roll:5,lip:0.45"')
    ap.add_argument("--device", type=int, default=0)
    ap.add_argument("--no-half", action="store_true", help="关闭 fp16 autocast")
    args = ap.parse_args()

    render, rig, _meta = make_renderer(args)
    out_w, out_h = _meta["size"]
    img_crop = _meta["img_crop"]
    mask = _meta["mask"]

    # ---- 标定模式：只出关键帧，方便肉眼核对方向/幅度/清晰度
    if args.probe:
        os.makedirs(args.probe, exist_ok=True)
        probe_set = {"00_base": (0.0, 0.0, 0.0, None, 0.0)}
        if args.probe_poses:
            for k, item in enumerate(args.probe_poses.split(",")):
                kv = item.split(":")
                name = f"{k+1:02d}_{kv[0]}"
                val = float(kv[1])
                if kv[0] == "yaw":
                    probe_set[name] = (0.0, val, 0.0, None, 0.0)
                elif kv[0] == "pitch":
                    probe_set[name] = (val, 0.0, 0.0, None, 0.0)
                elif kv[0] == "roll":
                    probe_set[name] = (0.0, 0.0, val, None, 0.0)
                elif kv[0] == "lip":
                    probe_set[name] = (0.0, 0.0, 0.0, val, 0.0)
                elif kv[0] == "shift":
                    probe_set[name] = (0.0, 0.0, 0.0, None, val)
        else:
            probe_set.update({
                "01_yaw_pos": (0.0, +args.amp_yaw, 0.0, None, 0.0),
                "02_yaw_neg": (0.0, -args.amp_yaw, 0.0, None, 0.0),
                "03_pitch_pos": (+args.amp_pitch, 0.0, 0.0, None, 0.0),
                "04_pitch_neg": (-args.amp_pitch, 0.0, 0.0, None, 0.0),
                "05_roll_pos": (0.0, 0.0, +args.amp_roll, None, 0.0),
                "06_lip_open": (0.0, 0.0, 0.0, args.lip_open, 0.0),
            })
        for name, (dp, dy, dr, lip, ds) in probe_set.items():
            t1 = time.time()
            img = render(dp, dy, dr, lip, ds)
            bgr = cv2.cvtColor(img, cv2.COLOR_RGB2BGR)
            cv2.imwrite(os.path.join(args.probe, f"{name}.png"), bgr)
            print(f"[probe] {name} -> {name}.png ({time.time()-t1:.2f}s)", flush=True)
        cv2.imwrite(os.path.join(args.probe, "crop_512.png"), cv2.cvtColor(img_crop, cv2.COLOR_RGB2BGR))
        cv2.imwrite(os.path.join(args.probe, "mask.png"), (mask[..., 0] * 255).astype(np.uint8))
        print("[probe] done", flush=True)
        return

    actions = [a.strip() for a in args.actions.split(",") if a.strip()]
    valid_actions = [a for a in actions if a in ACTIONS]
    for a in actions:
        if a not in ACTIONS:
            print(f"[!] 跳过未知动作 {a}", flush=True)

    target_out = os.path.expanduser(args.out).rstrip("/")
    direct_staging = target_out.endswith(".new")
    work_out = target_out if direct_staging else (target_out + ".new")
    old_out = target_out + ".old"

    if not direct_staging and os.path.exists(work_out):
        shutil.rmtree(work_out, ignore_errors=True)
    os.makedirs(work_out, exist_ok=True)

    summary = {}
    try:
        for action in valid_actions:
            frames_dir = os.path.join(work_out, action)
            os.makedirs(frames_dir, exist_ok=True)
            for f in os.listdir(frames_dir):
                if f.endswith(".jpg") or f == "meta.json":
                    os.remove(os.path.join(frames_dir, f))
            t_start = time.time()
            for i in range(args.frames):
                t = i / max(1, args.frames - 1)
                dp, dy, dr, lip, ds, eye = rig.pose(action, t)
                frame = render(dp, dy, dr, lip, ds, eye)
                bgr = cv2.cvtColor(frame, cv2.COLOR_RGB2BGR)
                cv2.imwrite(os.path.join(frames_dir, f"frame_{i:05d}.jpg"),
                            bgr, [int(cv2.IMWRITE_JPEG_QUALITY), args.quality])
            cost = time.time() - t_start
            meta = {"action": action, "fps": args.fps, "frames": args.frames,
                    "size": [out_w, out_h], "crop_scale": _meta["crop_scale"],
                    "flag_stitching": _meta["flag_stitching"],
                    "pasteback": _meta["pasteback"], "mask_info": _meta["mask_info"],
                    "amp_yaw": float(args.amp_yaw), "amp_pitch": float(args.amp_pitch),
                    "amp_turn": float(args.amp_turn), "amp_roll": float(args.amp_roll),
                    "amp_shift": float(args.amp_shift),
                    "source": os.path.basename(os.path.expanduser(args.source)),
                    "source_index": args.source_index, "gen_seconds": round(cost, 2),
                    "engine": "liveportrait-retarget"}
            json.dump(meta, open(os.path.join(frames_dir, "meta.json"), "w"), indent=2)
            summary[action] = {"frames": args.frames, "seconds": round(cost, 2)}
            print(f"[ok] {action}: {args.frames} 帧，{cost:.2f}s "
                  f"({args.frames/max(cost,1e-6):.1f} fps) -> {frames_dir}", flush=True)

        # 校验全部请求动作目录均已落盘 >= args.frames 张非空可读帧
        for action in valid_actions:
            frames_dir = os.path.join(work_out, action)
            jpgs = sorted(os.path.join(frames_dir, f) for f in os.listdir(frames_dir) if f.endswith(".jpg"))
            readable = 0
            for fp in jpgs:
                if os.path.getsize(fp) > 0 and cv2.imread(fp, cv2.IMREAD_COLOR) is not None:
                    readable += 1
            if readable < args.frames:
                raise RuntimeError(f"动作 {action} 可读帧数不足 ({readable} < {args.frames})")

        json.dump(summary, open(os.path.join(work_out, "index.json"), "w"), indent=2)

        if not direct_staging:
            if os.path.isdir(old_out):
                shutil.rmtree(old_out, ignore_errors=True)
            if os.path.exists(target_out):
                os.rename(target_out, old_out)
            os.rename(work_out, target_out)
            if os.path.isdir(old_out):
                shutil.rmtree(old_out, ignore_errors=True)
    except Exception as exc:
        if not direct_staging and os.path.exists(work_out):
            shutil.rmtree(work_out, ignore_errors=True)
        print(f"[err] 动作帧生成失败，已清理暂存目录并保留旧目录：{exc}", flush=True)
        raise SystemExit(1)

    print("[done]", json.dumps(summary, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
