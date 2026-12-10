#!/usr/bin/env python3
"""把帧库推给虚拟摄像头，供指纹浏览器 / 目标 App 采集。

三条投递路径（--mode）:
  pyvirtualcam  <- 首选。macOS 走 OBS 的 CoreMediaIO DAL 插件（--backend obs），
                   Linux 走 v4l2loopback（--backend v4l2），Windows 走 unitycapture/obs。
  ffmpeg        <- Linux 无 python 依赖的兜底：rawvideo 管到 ffmpeg -f v4l2
  file          <- 导出 mp4，供指纹浏览器自带的「自定义摄像头视频」入口直接读

反重复周期（关键）：单纯的顺序循环每 N 帧就是同一段字节，帧哈希一比对就露出。
本脚本在播放层做三件事：
  1. 速率随机游走（1.0 ± rate-jitter），帧选择永不回到同一序列；
  2. 每帧叠加新生成的传感器噪声（噪声库随机平移 + 随机强度），同一索引两次读出的字节不同；
  3. 跳过/回退由速率自然产生，无可见卡顿。

用法:
  python feed_vcam.py --npy loop.npy
  python feed_vcam.py --npy loop.npy --backend obs
  python feed_vcam.py --npy frames_jpeg/ --mode pyvirtualcam --backend v4l2 --device /dev/video10
  python feed_vcam.py --npy loop.npy --mode ffmpeg --v4l2 /dev/video10
  python feed_vcam.py --npy loop.npy --mode file --out cam.mp4 --seconds 60
  python feed_vcam.py --list
"""
from __future__ import annotations

import argparse
import json
import os
import random
import shutil
import subprocess
import sys
import time

import cv2
import numpy as np


# ---------------------------------------------------------------- frame store
class FrameStore:
    """支持 .npy 帧库（memmap，零拷贝随机访问）与 JPEG 帧目录（体积小 30 倍，边解码边推）。"""

    def __init__(self, path: str):
        self.path = path
        meta_path = os.path.join(path, "meta.json") if os.path.isdir(path) else \
            os.path.splitext(path)[0] + ".json"
        self.meta = {"fps": 30.0}
        if os.path.exists(meta_path):
            with open(meta_path, encoding="utf-8") as fh:
                self.meta = json.load(fh)

        if os.path.isdir(path):
            self.kind = "jpeg"
            files = sorted(f for f in os.listdir(path) if f.endswith(".jpg"))
            if not files:
                sys.exit(f"[err] 目录里没有 jpg: {path}")
            self.files = [os.path.join(path, f) for f in files]
            self.n = len(self.files)
            probe = cv2.imread(self.files[0], cv2.IMREAD_COLOR)
            self.h, self.w = probe.shape[:2]
            self._cache: dict[int, np.ndarray] = {}
        elif path.endswith(".npy"):
            self.kind = "npy"
            self.arr = np.load(path, mmap_mode="r")
            self.n, self.h, self.w = self.arr.shape[:3]
        else:
            sys.exit(f"[err] 只认 .npy 或 JPEG 帧目录: {path}")

        self.fps = float(self.meta.get("fps", 30.0))

    def get(self, i: int) -> np.ndarray:
        i %= self.n
        if self.kind == "npy":
            return np.asarray(self.arr[i])
        hit = self._cache.get(i)
        if hit is not None:
            return hit
        frame = cv2.imread(self.files[i], cv2.IMREAD_COLOR)
        if frame is None:
            frame = np.zeros((self.h, self.w, 3), np.uint8)
        if len(self._cache) > 128:
            self._cache.clear()
        self._cache[i] = frame
        return frame


# ---------------------------------------------------------------- 噪声库
def noise_banks(h: int, w: int, count: int, seed: int = 0) -> list[np.ndarray]:
    """预生成 float32 噪声图（单通道），播放时随机 roll + 随机强度，
    等效于每次都有新的传感器噪声，代价只有一次 roll（~2ms/1080p）。"""
    rng = np.random.default_rng(seed)
    return [rng.normal(0.0, 1.0, (h, w, 1)).astype(np.float32) for _ in range(count)]


def frame_stream(store: FrameStore, perturb: float, rate_jitter: float,
                 rng: random.Random, np_rng: np.random.Generator):
    banks = noise_banks(store.h, store.w, 12, seed=rng.randrange(1 << 30)) if perturb > 0 else []
    pos = 0.0
    rate = 1.0
    while True:
        frame = store.get(int(pos)).astype(np.float32)
        if banks:
            bank = banks[rng.randrange(len(banks))]
            dy, dx = rng.randrange(store.h), rng.randrange(store.w)
            frame += np.roll(bank, (dy, dx), axis=(0, 1)) * perturb
            frame *= 1.0 + np_rng.normal(0, 0.002)          # 传感器增益微抖
        yield np.clip(frame, 0, 255).astype(np.uint8)
        if rng.random() < 0.05:
            rate = 1.0 + rng.uniform(-rate_jitter, rate_jitter)
        pos += max(0.4, rate)


# ---------------------------------------------------------------- 三种投递
def run_pyvirtualcam(store, args, rng):
    try:
        import pyvirtualcam
    except ImportError:
        sys.exit("[err] 缺 pyvirtualcam：pip install pyvirtualcam")

    backend = args.backend or ("obs" if sys.platform == "darwin" else
                               ("v4l2" if sys.platform.startswith("linux") else "unitycapture"))
    kwargs = {"width": store.w, "height": store.h, "fps": store.fps, "print_fps": args.print_fps}
    if backend:
        kwargs["backend"] = backend
    if args.device:
        kwargs["device"] = args.device

    with pyvirtualcam.Camera(**kwargs) as cam:
        print(f"[ok] 虚拟摄像头就绪  device={cam.device}  backend={cam.backend}  "
              f"{store.w}x{store.h}@{store.fps:g}")
        stream = frame_stream(store, args.perturb, args.rate_jitter, rng,
                              np.random.default_rng())
        t0 = time.monotonic()
        for i, bgr in enumerate(stream):
            cam.send(bgr[:, :, ::-1])
            target = t0 + (i + 1) / store.fps
            now = time.monotonic()
            if target > now:
                time.sleep(target - now)
            else:
                t0 = now - (i + 1) / store.fps


def run_ffmpeg(store, args, rng):
    if not shutil.which("ffmpeg"):
        sys.exit("[err] 没有 ffmpeg")
    if not args.v4l2:
        sys.exit("[err] --mode ffmpeg 需要 --v4l2 /dev/videoN")
    cmd = ["ffmpeg", "-hide_banner", "-loglevel", "error", "-f", "rawvideo",
           "-pix_fmt", "bgr24", "-s", f"{store.w}x{store.h}", "-r", f"{store.fps:g}", "-i", "-",
           "-f", "v4l2", args.v4l2]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE)
    stream = frame_stream(store, args.perturb, args.rate_jitter, rng,
                          np.random.default_rng())
    limit = int(args.seconds * store.fps) if args.seconds else None
    t0 = time.monotonic()
    try:
        for i, bgr in enumerate(stream):
            proc.stdin.write(bgr.tobytes())
            if limit and i >= limit:
                break
            target = t0 + (i + 1) / store.fps
            now = time.monotonic()
            if target > now:
                time.sleep(target - now)
            else:
                t0 = now - (i + 1) / store.fps
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    finally:
        try:
            proc.stdin.close()
        except Exception:
            pass
        proc.wait()


def run_file(store, args, rng):
    limit = int(args.seconds * store.fps) if args.seconds else store.n * 3
    proc = subprocess.Popen(
        ["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-f", "rawvideo",
         "-pix_fmt", "bgr24", "-s", f"{store.w}x{store.h}", "-r", f"{store.fps:g}", "-i", "-",
         "-c:v", "libx264", "-preset", "veryfast", "-crf", "18", "-pix_fmt", "yuv420p",
         "-movflags", "+faststart", args.out],
        stdin=subprocess.PIPE)
    stream = frame_stream(store, args.perturb, args.rate_jitter, rng,
                          np.random.default_rng())
    for i, bgr in enumerate(stream):
        if i >= limit:
            break
        proc.stdin.write(bgr.tobytes())
    proc.stdin.close()
    proc.wait()
    print(f"[ok] 已导出 {args.out}  {limit / store.fps:.1f}s  {store.w}x{store.h}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--npy", help="帧库：.npy 或 JPEG 帧目录")
    ap.add_argument("--mode", default="pyvirtualcam", choices=["pyvirtualcam", "ffmpeg", "file"])
    ap.add_argument("--backend", default=None, help="pyvirtualcam 后端: obs / v4l2 / unitycapture")
    ap.add_argument("--device", default=None, help="后端设备，如 /dev/video10")
    ap.add_argument("--v4l2", default=None)
    ap.add_argument("--out", default="cam.mp4")
    ap.add_argument("--seconds", type=float, default=0, help="0=一直跑")
    ap.add_argument("--perturb", type=float, default=2.0, help="播放期噪声 sigma（0=关闭反重复）")
    ap.add_argument("--rate-jitter", type=float, default=0.02)
    ap.add_argument("--print-fps", action="store_true")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    if args.list:
        try:
            import pyvirtualcam
            vers = getattr(pyvirtualcam, "__version__", "?")
            print(f"pyvirtualcam {vers}")
        except ImportError:
            print("pyvirtualcam 未安装")
        if sys.platform == "darwin":
            print("macOS: --backend obs（装 OBS 并启动一次以注册 CoreMediaIO DAL 插件）")
        elif sys.platform.startswith("linux"):
            print("Linux: --backend v4l2（sudo modprobe v4l2loopback video_nr=10 "
                  "exclusive_caps=1 card_label=\"HD Webcam\"）")
        else:
            print("Windows: --backend unitycapture（需装 Unity Capture）或 obs")
        return

    if not args.npy:
        ap.error("--npy 必填")

    store = FrameStore(args.npy)
    print(f"[i] 帧库 {args.npy}  {store.w}x{store.h} @{store.fps:g}fps  {store.n} 帧  ({store.kind})")
    rng = random.Random(args.seed)

    if args.mode == "pyvirtualcam":
        run_pyvirtualcam(store, args, rng)
    elif args.mode == "ffmpeg":
        run_ffmpeg(store, args, rng)
    else:
        run_file(store, args, rng)


if __name__ == "__main__":
    main()
