#!/usr/bin/env python3
"""一张图 -> 带呼吸/微晃/曝气/噪声的「有人坐在摄像头前」帧库。

定位：档位 1。不生成表情、不换头，只把单图做成 2D 微动视频。
够用于「站点只要求摄像头能出画面 / 能拍照 / 能识别出人脸」的场景；
要过眨眼、口语、动作指令类活体，走 camera/live/diffusion_swap.py --mode full-pack（录播素材包）或 camera/live/daemon.py（实时换脸）。

用法:
  python one_image_motion.py --img SOURCE_FACE.jpg --out still.npy --sec 20 --fps 30
  python one_image_motion.py --img face.jpg --out still.npy --bg-fit blur
"""
from __future__ import annotations

import argparse
import json
import os

import cv2
import numpy as np


def fit_face(frame: np.ndarray, img: np.ndarray, mode: str) -> np.ndarray:
    """把单图铺到目标画幅：cover / contain / blur(模糊铺底 + 居中留白)。"""
    H, W = frame.shape[:2]
    ih, iw = img.shape[:2]
    s = max(W / iw, H / ih)
    if mode == "contain":
        s = min(W / iw, H / ih)
    nw, nh = int(round(iw * s)), int(round(ih * s))
    resized = cv2.resize(img, (nw, nh), interpolation=cv2.INTER_CUBIC)

    if mode == "blur":
        bg = cv2.resize(img, (W, H), interpolation=cv2.INTER_LINEAR)
        bg = cv2.GaussianBlur(bg, (0, 0), 40)
        bg = (bg * 0.55).astype(np.uint8)
        x0, y0 = (W - nw) // 2, (H - nh) // 2
        roi = bg[max(0, y0):max(0, y0) + nh, max(0, x0):max(0, x0) + nw]
        hh, ww = min(roi.shape[0], nh), min(roi.shape[1], nw)
        bg[max(0, y0):max(0, y0) + hh, max(0, x0):max(0, x0) + ww] = resized[:hh, :ww]
        return bg

    out = np.zeros((H, W, 3), np.uint8)
    x0, y0 = (W - nw) // 2, (H - nh) // 2
    sx0, sy0 = max(0, -x0), max(0, -y0)
    dx0, dy0 = max(0, x0), max(0, y0)
    cw, ch = min(W - dx0, nw - sx0), min(H - dy0, nh - sy0)
    out[dy0:dy0 + ch, dx0:dx0 + cw] = resized[sy0:sy0 + ch, sx0:sx0 + cw]
    return out


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--img", required=True)
    ap.add_argument("--out", required=True, help="输出 .npy 帧库")
    ap.add_argument("--sec", type=float, default=20.0)
    ap.add_argument("--fps", type=float, default=30.0)
    ap.add_argument("--size", default="1280x720")
    ap.add_argument("--bg-fit", default="cover", choices=["cover", "contain", "blur"])
    ap.add_argument("--sway", type=float, default=1.0, help="头部微晃强度倍数")
    ap.add_argument("--noise", type=float, default=2.2)
    ap.add_argument("--seed", type=int, default=11)
    args = ap.parse_args()

    rng = np.random.default_rng(args.seed)
    W, H = (int(x) for x in args.size.lower().split("x"))
    n = int(round(args.sec * args.fps))

    src = cv2.imread(args.img, cv2.IMREAD_COLOR)
    if src is None:
        raise SystemExit(f"[err] 读不到图片: {args.img}")
    base = fit_face(np.zeros((H, W, 3), np.uint8), src, args.bg_fit)

    # 呼吸周期（约 4.2s）+ 两轴慢漂，周期与总帧数互质位，循环处无拍频
    t = np.arange(n) / args.fps
    breath = 1.0 + 0.0035 * args.sway * np.sin(2 * np.pi * t / 4.2)
    ax = 2.6 * args.sway * np.sin(2 * np.pi * t / 7.3 + rng.uniform(0, 6.28))
    ay = 1.8 * args.sway * np.sin(2 * np.pi * t / 9.1 + rng.uniform(0, 6.28))
    rot = 0.30 * args.sway * np.sin(2 * np.pi * t / 11.7 + rng.uniform(0, 6.28))
    expo = 1.0 + 0.012 * np.sin(2 * np.pi * t / 5.9 + rng.uniform(0, 6.28))

    arr = np.lib.format.open_memmap(args.out, mode="w+", dtype=np.uint8, shape=(n, H, W, 3))
    cx, cy = W / 2.0, H / 2.0

    for i in range(n):
        m = cv2.getRotationMatrix2D((cx, cy), float(rot[i]), float(breath[i]))
        m[0, 2] += cx * (1 - breath[i]) + ax[i]
        m[1, 2] += cy * (1 - breath[i]) + ay[i]
        frame = cv2.warpAffine(base, m, (W, H), flags=cv2.INTER_LINEAR,
                               borderMode=cv2.BORDER_REPLICATE).astype(np.float32)
        frame *= expo[i]
        if args.noise > 0:
            frame += rng.normal(0, args.noise, frame.shape).astype(np.float32)
        arr[i] = np.clip(frame, 0, 255).astype(np.uint8)

    arr.flush()
    del arr

    with open(os.path.splitext(args.out)[0] + ".json", "w", encoding="utf-8") as fh:
        json.dump({"fps": args.fps, "width": W, "height": H, "frames": n,
                   "seconds": args.sec, "source": os.path.abspath(args.img),
                   "tier": "static-motion"}, fh, ensure_ascii=False, indent=2)
    print(f"[ok] {args.out}  {W}x{H} @{args.fps}fps  {n} 帧 / {args.sec}s")


if __name__ == "__main__":
    main()
