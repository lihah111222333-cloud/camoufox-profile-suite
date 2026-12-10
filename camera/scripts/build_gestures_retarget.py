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


def face_bbox(rgb: np.ndarray, thr: float = 28.0) -> tuple[int, int, int, int]:
    """按背景色差取人脸外接框；背景不干净时退回中央区域。"""
    h, w = rgb.shape[:2]
    bg = np.median(rgb.reshape(-1, 3).astype(np.float32), axis=0)
    diff = np.abs(rgb.astype(np.float32) - bg).sum(axis=2)
    ys, xs = np.nonzero(diff > thr)
    if len(xs) < 0.002 * h * w:
        return int(w * 0.22), int(h * 0.05), int(w * 0.78), int(h * 0.95)
    return int(xs.min()), int(ys.min()), int(xs.max()) + 1, int(ys.max()) + 1


def make_crop(rgb: np.ndarray, bbox, crop_scale: float, dsize: int, crop_image_by_bbox):
    """以人脸框中心取方形裁剪（LivePortrait 的 512 输入域）。"""
    x0, y0, x1, y1 = bbox
    cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    side = crop_scale * max(x1 - x0, y1 - y0)
    sq = (cx - side / 2.0, cy - side / 2.0, cx + side / 2.0, cy + side / 2.0)
    return crop_image_by_bbox(rgb, sq, dsize=dsize)


def build_mask(shape, bbox, grow: float = 1.04):
    """原图坐标系下的羽化椭圆遮罩：只把生成的人脸区域贴回去，背景保持原样。"""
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

    cfg = InferenceConfig(device_id=args.device,
                          flag_use_half_precision=not args.no_half,
                          flag_force_cpu=False,
                          flag_do_crop=False,
                          flag_pasteback=False,
                          flag_stitching=False,
                          flag_relative_motion=True)
    rig = Rig(args)
    t0 = time.time()
    wrapper = LivePortraitWrapper(inference_cfg=cfg)
    print(f"[i] 模型就绪 {time.time()-t0:.1f}s device={wrapper.device}", flush=True)

    rgb = load_source(args.source, args.source_index)
    bbox = face_bbox(rgb)
    crop = make_crop(rgb, bbox, args.crop_scale, args.dsize, crop_image_by_bbox)
    img_crop = crop["img_crop"]
    M_c2o = crop["M_c2o"]
    img_crop_256 = cv2.resize(img_crop, (256, 256), interpolation=cv2.INTER_AREA)
    mask = build_mask(rgb.shape, bbox, grow=args.mask_grow)

    I_s = wrapper.prepare_source(img_crop_256)
    kp_info = wrapper.get_kp_info(I_s)
    f_s = wrapper.extract_feature_3d(I_s)
    x_s = wrapper.transform_keypoint(kp_info)
    pose0 = tuple(float(v) for v in kp_info["pitch"].flatten()) + \
        tuple(float(v) for v in kp_info["yaw"].flatten()) + \
        tuple(float(v) for v in kp_info["roll"].flatten())
    print(f"[i] 源图 {rgb.shape[1]}x{rgb.shape[0]} 人脸框 {bbox} 裁剪 {args.crop_scale}x "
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
        face_full = _transform_img(face_crop, M_c2o, dsize=(W, H))
        frame = (mask * face_full + (1.0 - mask) * rgb).astype(np.uint8)
        if (out_w, out_h) != (W, H):
            frame = cv2.resize(frame, (out_w, out_h), interpolation=cv2.INTER_AREA)
        return frame

    return render, rig, {
        "pose0": pose0,
        "size": (out_w, out_h),
        "bbox": bbox,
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
    ap.add_argument("--crop-scale", type=float, default=1.35, help="裁剪边长 / 人脸最长边")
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
    summary = {}
    os.makedirs(args.out, exist_ok=True)
    for action in actions:
        if action not in ACTIONS:
            print(f"[!] 跳过未知动作 {action}", flush=True)
            continue
        frames_dir = os.path.join(args.out, action)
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
                "size": [out_w, out_h], "crop_scale": args.crop_scale,
                "source": os.path.basename(os.path.expanduser(args.source)),
                "source_index": args.source_index, "gen_seconds": round(cost, 2),
                "engine": "liveportrait-retarget"}
        json.dump(meta, open(os.path.join(frames_dir, "meta.json"), "w"), indent=2)
        summary[action] = {"frames": args.frames, "seconds": round(cost, 2)}
        print(f"[ok] {action}: {args.frames} 帧，{cost:.2f}s "
              f"({args.frames/max(cost,1e-6):.1f} fps) -> {frames_dir}", flush=True)

    json.dump(summary, open(os.path.join(args.out, "index.json"), "w"), indent=2)
    print("[done]", json.dumps(summary, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
