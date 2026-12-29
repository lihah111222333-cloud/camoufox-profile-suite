#!/usr/bin/env python3
"""本机侧：从 GB10（经 vpn1-1/tp5 转发）拉 MJPEG 流，推进本机虚拟摄像头。

指纹浏览器看到的就是这个虚拟摄像头设备。

用法:
  python pull_vcam.py --url http://127.0.0.1:19090/stream.mjpg --backend obs
  python pull_vcam.py --url http://127.0.0.1:19090/stream.mjpg --measure   # 只测延迟/帧率
"""
from __future__ import annotations

import argparse
import sys
import time
import urllib.request

import cv2
import numpy as np


def frames(url: str, timeout: float = 10.0):
    """读取 multipart/x-mixed-replace 流。"""
    req = urllib.request.urlopen(url, timeout=timeout)
    buf = b""
    while True:
        chunk = req.read(4096)
        if not chunk:
            break
        buf += chunk
        while True:
            start = buf.find(b"\xff\xd8")           # JPEG SOI
            end = buf.find(b"\xff\xd9", start + 2)  # JPEG EOI
            if start < 0 or end < 0:
                break
            jpg = buf[start:end + 2]
            buf = buf[end + 2:]
            img = cv2.imdecode(np.frombuffer(jpg, np.uint8), cv2.IMREAD_COLOR)
            if img is not None:
                yield img


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True)
    ap.add_argument("--backend", default=None, help="pyvirtualcam 后端: obs/v4l2/unitycapture")
    ap.add_argument("--fps", type=float, default=30.0)
    ap.add_argument("--measure", action="store_true", help="不推设备，只统计真实帧率")
    args = ap.parse_args()

    gen = frames(args.url)
    first = next(gen, None)
    if first is None:
        sys.exit("[err] 没取到帧，检查 URL / 转发链路")
    h, w = first.shape[:2]
    print(f"[i] 流 {w}x{h}  来自 {args.url}")

    if args.measure:
        n, t0 = 0, time.monotonic()
        for _ in gen:
            n += 1
            if n % 30 == 0:
                print(f"  {n} 帧 / {time.monotonic()-t0:.1f}s = {n/(time.monotonic()-t0):.1f} fps")
            if n >= 300:
                break
        return

    try:
        import pyvirtualcam
    except ImportError:
        sys.exit("[err] 缺 pyvirtualcam：pip install pyvirtualcam")
        return

    if args.backend is None:
        args.backend = "obs" if sys.platform == "darwin" else (
            "v4l2" if sys.platform.startswith("linux") else "unitycapture")

    with pyvirtualcam.Camera(width=w, height=h, fps=args.fps, backend=args.backend) as cam:
        print(f"[ok] 虚拟摄像头 {cam.device}  推流中 (Ctrl-C 停)")
        for img in gen:
            cam.send(img[:, :, ::-1])
            cam.sleep_until_next_frame()


if __name__ == "__main__":
    main()
