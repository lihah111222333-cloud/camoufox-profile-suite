#!/usr/bin/env python3
"""把成品换脸视频做成「可无限循环 + 带真实相机噪声」的帧库（.npy memmap）。

为什么需要它：
  - 直接循环播放 mp4，接缝处会跳帧，每 N 秒出现一次完全相同的画面周期，
    任何做重复性/时序检测的 SDK 都能抓到。
  - 这里做两件事：首尾交叉淡化实现无缝接环；逐帧注入噪声、亮度慢漂、亚像素抖动，
    让每帧都不同，任何 20 秒窗口都不会重复。

用法:
  python make_loop.py --in swapped.mp4 --out loop.npy --fade 1.5 --noise 2.5
  python make_loop.py --in swapped.mp4 --out loop.npy --max-sec 20 --start 3
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import cv2
import numpy as np


def read_frames(path: str, start: float, max_sec: float):
    cap = cv2.VideoCapture(path)
    if not cap.isOpened():
        sys.exit(f"[err] 打不开视频: {path}")
    fps = cap.get(cv2.CAP_PROP_FPS) or 30.0
    if start > 0:
        cap.set(cv2.CAP_PROP_POS_MSEC, start * 1000.0)
    limit = int(fps * max_sec)
    frames = []
    while len(frames) < limit:
        ok, f = cap.read()
        if not ok:
            break
        frames.append(f)
    cap.release()
    if len(frames) < 8:
        sys.exit(f"[err] 有效帧太少({len(frames)})，检查 --start / --max-sec")
    return fps, frames


def seamless_body(frames, fade_n: int):
    """返回 (indices, weights) 计划：out[i] = frames[idx[i]] * w[i] + frames[idx2[i]] * (1-w)。

    连续性的数学依据：
      设 A = frames[0:L]，B = frames[L:N]（长度 F），L = N - F。
      out[i] = lerp(B[i], A[i], i/F)   , i < F
             = A[i]                     , i >= F
    循环点发生在上一次 out[L-1] = frames[L-1] 之后接 out[0] = frames[L]，
    而 frames[L] 本来就在 frames[L-1] 后面 —— 天然连续，无跳帧。
    """
    n = len(frames)
    f = max(1, min(fade_n, n // 3))
    loop_len = n - f
    plan = []
    for i in range(loop_len):
        if i < f:
            w = i / f
            plan.append((i, loop_len + i, w))
        else:
            plan.append((i, i, 1.0))
    return plan


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="src", required=True)
    ap.add_argument("--out", dest="dst", required=True, help="输出 .npy（memmap 帧库）")
    ap.add_argument("--start", type=float, default=0.0, help="从第几秒开始截取")
    ap.add_argument("--max-sec", type=float, default=25.0)
    ap.add_argument("--fade", type=float, default=1.5, help="首尾交叉淡化秒数")
    ap.add_argument("--noise", type=float, default=2.5, help="逐帧高斯噪声 sigma（0=关闭）")
    ap.add_argument("--drift", type=float, default=0.018, help="亮度慢漂幅度（相对值）")
    ap.add_argument("--jitter", type=float, default=0.45, help="亚像素抖动上限 px")
    ap.add_argument("--size", default=None, help="强制输出分辨率 如 1280x720")
    ap.add_argument("--fmt", default="npy", choices=["npy", "jpeg"],
                    help="npy=memmap 帧库(快,大)；jpeg=帧目录(小 30 倍,便于拷到本机)")
    ap.add_argument("--quality", type=int, default=92)
    ap.add_argument("--seed", type=int, default=7)
    args = ap.parse_args()

    rng = np.random.default_rng(args.seed)
    fps, frames = read_frames(args.src, args.start, args.max_sec)

    if args.size:
        w, h = (int(x) for x in args.size.lower().split("x"))
        frames = [cv2.resize(f, (w, h), interpolation=cv2.INTER_AREA) for f in frames]

    h, w = frames[0].shape[:2]
    fade_n = int(round(fps * args.fade))
    plan = seamless_body(frames, fade_n)
    loop_len = len(plan)

    jpeg_dir = None
    if args.fmt == "jpeg":
        jpeg_dir = args.dst if os.path.isdir(args.dst) or args.dst.endswith(os.sep) \
            else os.path.splitext(args.dst)[0]
        os.makedirs(jpeg_dir, exist_ok=True)
        arr = None
    else:
        # 内存安全：直接写 memmap，不把 1080p×600 帧全塞进 RAM
        arr = np.lib.format.open_memmap(args.dst, mode="w+", dtype=np.uint8,
                                        shape=(loop_len, h, w, 3))

    # 亮度漂：几个正弦叠加 + 随机相位，周期与 loop_len 无整数关系
    k1, k2 = rng.uniform(0.8, 1.3), rng.uniform(2.1, 3.4)
    p1, p2 = rng.uniform(0, 6.283), rng.uniform(0, 6.283)
    tt = np.arange(loop_len)

    for i, (ia, ib, wgt) in enumerate(plan):
        if wgt >= 0.999:
            frame = frames[ia].astype(np.float32)
        else:
            frame = frames[ia].astype(np.float32) * wgt + frames[ib].astype(np.float32) * (1.0 - wgt)

        # 亮度慢漂（模拟自动曝光呼吸）
        if args.drift > 0:
            g = 1.0 + args.drift * (0.6 * np.sin(2 * np.pi * tt[i] / loop_len * k1 + p1)
                                    + 0.4 * np.sin(2 * np.pi * tt[i] / loop_len * k2 + p2))
            frame *= g

        # 亚像素抖动（手持微动）
        if args.jitter > 0:
            dx, dy = rng.uniform(-args.jitter, args.jitter, 2)
            m = np.float32([[1, 0, dx], [0, 1, dy]])
            frame = cv2.warpAffine(frame, m, (w, h), flags=cv2.INTER_LINEAR,
                                   borderMode=cv2.BORDER_REPLICATE)

        if args.noise > 0:
            frame += rng.normal(0.0, args.noise, frame.shape).astype(np.float32)

        out_frame = np.clip(frame, 0, 255).astype(np.uint8)
        if jpeg_dir:
            cv2.imwrite(os.path.join(jpeg_dir, f"frame_{i:06d}.jpg"), out_frame,
                        [int(cv2.IMWRITE_JPEG_QUALITY), args.quality])
        else:
            arr[i] = out_frame

    if jpeg_dir:
        meta_dir = jpeg_dir
    else:
        arr.flush()
        del arr
        meta_dir = os.path.splitext(args.dst)[0]

    meta = {"fps": round(fps, 3),
            "width": w,
            "height": h,
            "frames": loop_len,
            "seconds": round(loop_len / fps, 3),
            "source": os.path.abspath(args.src),
            }
    with open(meta_dir + ".json" if not jpeg_dir else os.path.join(meta_dir, "meta.json"),
              "w", encoding="utf-8") as fh:
        json.dump(meta, fh, ensure_ascii=False, indent=2)

    if jpeg_dir:
        size = sum(os.path.getsize(os.path.join(jpeg_dir, f)) for f in os.listdir(jpeg_dir))
        where = jpeg_dir
    else:
        size = os.path.getsize(args.dst)
        where = args.dst
    print(f"[ok] {where}  {w}x{h} @{fps:.2f}fps  {loop_len} 帧 / {meta['seconds']}s  "
          f"{size/1e6:.0f}MB")


if __name__ == "__main__":
    main()
