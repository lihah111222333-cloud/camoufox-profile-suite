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


def build_face_neck_mask(
    shape,
    bbox: tuple[int, int, int, int],
    pts106: np.ndarray | None = None,
    expand: float = 0.08,
    sigma_ratio: float = 0.008,
) -> tuple[np.ndarray, dict]:
    """构建原图坐标系下的人脸+颈部羽化遮罩（只把生成的人脸/颈部贴回静态原背景）。

    优先使用 106 点人脸地标轮廓（外扩 ~8% 覆盖发际线与下颌线，并向下平滑延伸覆盖颈部）；
    地标检测失败时回退为羽化椭圆+颈部遮罩并明确告警。
    羽化统一使用高斯模糊 sigma = frame_width * sigma_ratio（默认 0.008）。
    """
    h, w = shape[:2]
    x0, y0, x1, y1 = [float(v) for v in bbox]
    bw = max(1.0, x1 - x0)
    bh = max(1.0, y1 - y0)
    sigma = max(1.5, float(w) * float(sigma_ratio))
    mask = np.zeros((h, w), dtype=np.float32)

    if pts106 is not None and len(pts106) >= 68:
        source = "landmark106"
        lx0, ly0 = float(pts106[:, 0].min()), float(pts106[:, 1].min())
        lx1, ly1 = float(pts106[:, 0].max()), float(pts106[:, 1].max())
        lw = max(1.0, lx1 - lx0)
        lh = max(1.0, ly1 - ly0)
        lcx = (lx0 + lx1) / 2.0

        # 106点顶部止于眉毛，补一段平滑额头+发冠拱顶（覆盖发际线与头发顶部，避免抬头/转头出现双发际线）
        forehead_top = max(0.0, min(y0 - 0.22 * bh, ly0 - 0.52 * lh))
        brow_base_y = ly0 + 0.08 * lh
        angles = np.linspace(math.pi, 0.0, 15, dtype=np.float32)
        arch_rx = lw * 0.54
        arch_ry = max(12.0, brow_base_y - forehead_top)
        forehead_pts = np.stack(
            [lcx + arch_rx * np.cos(angles), brow_base_y - arch_ry * np.sin(angles)],
            axis=1,
        )
        # 补左右耳缘参考点（106点止于太阳穴/颧骨，略含双耳以防大角度转头时静态背景耳朵露边）
        ear_y_top = ly0 + 0.14 * lh
        ear_y_bot = ly0 + 0.56 * lh
        ear_pts = np.array(
            [
                [lx0 - 0.06 * lw, ear_y_top],
                [lx0 - 0.05 * lw, ear_y_bot],
                [lx1 + 0.06 * lw, ear_y_top],
                [lx1 + 0.05 * lw, ear_y_bot],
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

        # 颈部平滑多边形：从下颌下方承接并向下自然覆盖颈部，宽度收于双耳内侧，不触碰左右背景门框
        chin_idx = int(np.argmax(pts106[:, 1]))
        chin_x = 0.5 * float(pts106[chin_idx, 0]) + 0.5 * lcx
        chin_y = ly1
        neck_top_y = max(0.0, chin_y - 0.16 * lh)
        neck_mid_y = min(float(h), chin_y + 0.16 * bh)
        neck_bot_y = min(float(h), chin_y + 0.52 * bh)
        neck_hw_top = lw * 0.34 * (1.0 + 0.5 * float(expand))
        neck_hw_bot = lw * 0.40 * (1.0 + 0.5 * float(expand))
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
            "[warn] 106点人脸地标检测失败或模型缺失，已回退为羽化椭圆+颈部遮罩（--pasteback mask）",
            flush=True,
        )
        cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
        ax = max(2, int(round(bw * 0.5 * (1.0 + float(expand)))))
        ay = max(2, int(round(bh * 0.5 * (1.0 + float(expand)))))
        cv2.ellipse(mask, (int(round(cx)), int(round(cy))), (ax, ay), 0, 0, 360, 1.0, -1, lineType=cv2.LINE_AA)
        neck_top_y = y1 - 0.15 * bh
        neck_bot_y = min(float(h), y1 + 0.48 * bh)
        neck_hw = bw * 0.38 * (1.0 + 0.5 * float(expand))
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

    # BORDER_REPLICATE 避免颈部抵达画面底边时底部出现向 0 衰减的黑/静边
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
        "sigma": round(sigma, 3),
        "coverage_ratio": round(float((mask > 0.5).mean()), 4),
        "mask_bbox": mask_bbox,
    }
    return mask[..., None], info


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

    lmk_detector = Landmark106Detector(repo) if pasteback_mode == "mask" else None
    pts106 = lmk_detector.detect(rgb, bbox) if (lmk_detector and lmk_detector.available) else None

    if pasteback_mode == "mask":
        mask, mask_info = build_face_neck_mask(
            rgb.shape,
            bbox,
            pts106=pts106,
            expand=args.mask_expand,
            sigma_ratio=args.mask_sigma_ratio,
        )
    else:
        mask = build_legacy_mask(rgb.shape, bbox, grow=args.mask_grow)
        mask_info = {
            "source": "legacy_none",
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
          f"pasteback={pasteback_mode} mask={mask_info['source']} sigma={mask_info.get('sigma')} "
          f"模型估出 pose(pitch,yaw,roll)={pose0}", flush=True)

    H, W = rgb.shape[:2]
    out_w, out_h = (int(v) for v in args.size.lower().split("x"))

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
        face_full = _transform_img(face_crop, M_c2o, dsize=(W, H)).astype(np.float32)

        # 始终贴回静态原背景 static_bg：背景像素权重为 1-mask，所有帧共用同一未形变背景
        frame_f = mask * face_full + (1.0 - mask) * static_bg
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
                    help="贴回模式：mask=106点人脸+颈部羽化遮罩贴回静态原背景（默认）；none=保留旧版贴回行为")
    ap.add_argument("--allow-no-stitch", action="store_true",
                    help="显式逃生开关：允许关闭 flag_stitching（默认关闭，开启将输出 WARNING）")
    ap.add_argument("--mask-expand", type=float, default=0.08, help="106点人脸轮廓外扩比例（默认 0.08 = 8%%）")
    ap.add_argument("--mask-sigma-ratio", type=float, default=0.008, help="羽化高斯模糊 sigma / 帧宽（默认 0.008）")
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
