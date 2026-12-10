#!/usr/bin/env python3
"""本机边缘端：采集 → 裁人脸 → 上行 → 收推理块 → 合成 → 虚拟摄像头。

设计目标（链路只有 ~3 Mbps）：
  只在隧道里传「人脸小块」，不传整帧。整帧合成、上采样、编码全部在本机做。
    - 上行：256x256 JPEG q80 ≈ 12KB/帧，12fps ≈ 1.2 Mbps
    - 下行：同上 ≈ 1.2 Mbps
    - 合计 2.4 Mbps，留在 tp5↔vpn1 的 3 Mbps 余量内
  远端只做 inswapper/LivePortrait 推理，不做编码、不做合成。

两种运行模式:
  --source loop.mp4 --synthetic    从预生成帧库造"摄像头"，验证整条链路
  --source 0                       用本机真摄像头（需要有它，才能对着活体用）

用法:
  python edge_client.py --url http://156.240.236.16:29190 --source loop.mp4 --synthetic --measure
  python edge_client.py --url http://156.240.236.16:29190 --source 0 --backend obs
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request

import cv2
import numpy as np

CASCADE = cv2.CascadeClassifier(cv2.data.haarcascades + "haarcascade_frontalface_default.xml")


def detect_face(frame: np.ndarray, scale: float = 1.0):
    """本地检测，纯 cv2 自带级联，不需要 insightface。"""
    gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
    if scale != 1.0:
        gray = cv2.resize(gray, None, fx=scale, fy=scale)
    faces = CASCADE.detectMultiScale(gray, 1.15, 5, minSize=(60, 60))
    if len(faces) == 0:
        return None
    x, y, w, h = max(faces, key=lambda f: f[2] * f[3])
    if scale != 1.0:
        x, y, w, h = (int(v / scale) for v in (x, y, w, h))
    pad = int(0.35 * max(w, h))
    H, W = frame.shape[:2]
    return (max(0, x - pad), max(0, y - pad), min(W, x + w + pad), min(H, y + h + pad))


def post_patch(url: str, patch: np.ndarray, ident: str, timeout: float = 3.0):
    ok, enc = cv2.imencode(".jpg", patch, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
    if not ok:
        return None
    req = urllib.request.Request(f"{url}/swap", data=enc.tobytes(),
                                 headers={"Content-Type": "image/jpeg",
                                          "X-Identity": ident})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        buf = r.read()
        bbox = json.loads(r.headers.get("X-Bbox", "null") or "null")
    img = cv2.imdecode(np.frombuffer(buf, np.uint8), cv2.IMREAD_COLOR)
    return img, bbox


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", required=True, help="远端推理入口，如 http://156.240.236.16:29190")
    ap.add_argument("--identity", default="id0", help="远端已 ingest 的身份名")
    ap.add_argument("--source", default="0", help="摄像头 index 或视频文件")
    ap.add_argument("--synthetic", action="store_true", help="source 是视频文件时也按摄像头处理")
    ap.add_argument("--size", default="1280x720")
    ap.add_argument("--remote-fps", type=float, default=12.0, help="上行推理频率")
    ap.add_argument("--out-fps", type=float, default=30.0)
    ap.add_argument("--backend", default=None)
    ap.add_argument("--measure", action="store_true", help="只统计上行/下行流量与 fps")
    args = ap.parse_args()

    W, H = (int(v) for v in args.size.lower().split("x"))
    cap = cv2.VideoCapture(int(args.source) if args.source.isdigit() else args.source)
    if not cap.isOpened():
        sys.exit(f"[err] 打不开源: {args.source}")

    interval = 1.0 / args.remote_fps
    last_t, last_patch, last_box = 0.0, None, None
    up_bytes = down_bytes = 0
    sent = 0
    path = args.url.rstrip("/")

    cam = None
    if not args.measure:
        try:
            import pyvirtualcam
        except ImportError:
            sys.exit("[err] 缺 pyvirtualcam；macOS 可改用 OBS 媒体源直接播 loop.mp4")
            return
        backend = args.backend or "obs"
        cam = pyvirtualcam.Camera(width=W, height=H, fps=args.out_fps, backend=backend)
        print(f"[ok] 虚拟摄像头 {cam.device}")

    t_start = time.monotonic()
    frames = 0
    try:
        while True:
            ok, frame = cap.read()
            if not ok:
                cap.set(cv2.CAP_PROP_POS_FRAMES, 0)   # 循环
                continue
            frame = cv2.resize(frame, (W, H), interpolation=cv2.INTER_AREA)

            now = time.monotonic()
            if now - last_t >= interval:
                last_t = now
                box = detect_face(frame)
                if box:
                    x0, y0, x1, y1 = box
                    patch = cv2.resize(frame[y0:y1, x0:x1], (256, 256), interpolation=cv2.INTER_AREA)
                    ok_enc, enc = cv2.imencode(".jpg", patch, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
                    if ok_enc:
                        up_bytes += len(enc)
                        try:
                            req = urllib.request.Request(
                                f"{path}/swap", data=enc.tobytes(),
                                headers={"Content-Type": "image/jpeg",
                                         "X-Identity": args.identity})
                            with urllib.request.urlopen(req, timeout=3.0) as r:
                                body = r.read()
                                bbox = json.loads(r.headers.get("X-Bbox", "null") or "null")
                            down_bytes += len(body)
                            img = cv2.imdecode(np.frombuffer(body, np.uint8), cv2.IMREAD_COLOR)
                            if img is not None:
                                last_patch, last_box = img, bbox or box
                                sent += 1
                        except (urllib.error.URLError, TimeoutError, OSError):
                            pass

            out = frame
            if last_patch is not None and last_box is not None:
                x0, y0, x1, y1 = (int(v) for v in last_box)
                try:
                    resized = cv2.resize(last_patch, (x1 - x0, y1 - y0), interpolation=cv2.INTER_LINEAR)
                    # 软边羽化，避免贴回矩形接缝
                    m = np.zeros((y1 - y0, x1 - x0, 1), np.float32)
                    cv2.ellipse(m, ((x1 - x0) // 2, (y1 - y0) // 2),
                                ((x1 - x0) // 2 - 2, (y1 - y0) // 2 - 2), 0, 0, 360, 1.0, -1)
                    m = cv2.GaussianBlur(m, (0, 0), max(2.0, (x1 - x0) * 0.03))[..., None]
                    roi = out[y0:y1, x0:x1].astype(np.float32)
                    out[y0:y1, x0:x1] = np.clip(roi * (1 - m) + resized * m, 0, 255).astype(np.uint8)
                except cv2.error:
                    pass

            if cam is not None:
                cam.send(out[:, :, ::-1])
                cam.sleep_until_next_frame()
            frames += 1
    except KeyboardInterrupt:
        pass
    finally:
        el = time.monotonic() - t_start
        mb = max(el, 1e-6)
        print(f"[stat] {el:.1f}s  {frames/el:.1f} fps 出帧  {sent/el:.1f} 次推理/s  "
              f"上行 {up_bytes/mb/125000:.2f} Mbps  下行 {down_bytes/mb/125000:.2f} Mbps")


if __name__ == "__main__":
    main()
