#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""把真实动作视频转成"同一序列 × 多种换脸策略"的对照序列。

用途：视频级评测需要**连续帧**。本脚本保证 real / full / m45 / w55 四个变体
逐帧严格对应（同一输入帧、同一 JPEG 质量、同一尺寸），唯一变量是换脸策略。

策略：
  full : 生产同款（INSwapper + blend_swapped_face，hf=0.60，不出 CodeFormer）
  m45  : 生产假脸 × 椭圆掩膜(0.45/0.42, 羽化 0.12·半轴) 回贴到真帧
  w55  : 生产假脸 × 椭圆掩膜(0.55/0.50, 羽化 0.30·半轴) 回贴到真帧

用法：
  ~/faceswap/venv/bin/python camera/scripts/measured/make_swap_sequences.py \
      --videos ~/faceswap/recordings/user-real-01/raw/idle.mp4 \
               ~/faceswap/recordings/user-real-01/raw/turn.mp4 \
      --source-face ~/Downloads/face.jpg --out .tmp/seq-01 --variants full,m45,w55
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import cv2
import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from camera.live.blend import blend_swapped_face  # noqa: E402
from camera.live.models import ArcFaceEncoder, INSwapper, SCRFDDetector, estimate_norm  # noqa: E402

MASK = {"m45": (0.45, 0.42, 0.12), "w55": (0.55, 0.50, 0.30)}


def read_videos(paths: list[Path], limit: int) -> list[np.ndarray]:
    frames: list[np.ndarray] = []
    for p in paths:
        cap = cv2.VideoCapture(str(p))
        while len(frames) < limit:
            ok, fr = cap.read()
            if not ok:
                break
            frames.append(fr)
        cap.release()
        if len(frames) >= limit:
            break
    return frames


def composite(real: np.ndarray, fake: np.ndarray, bbox, spec: tuple[float, float, float]) -> np.ndarray:
    h, w = real.shape[:2]
    ax_f, ay_f, feather_f = spec
    x0, y0, x1, y1 = bbox if bbox is not None else (w * 0.3, h * 0.2, w * 0.7, h * 0.8)
    cx, cy = (x0 + x1) / 2.0, (y0 + y1) / 2.0
    ax, ay = (x1 - x0) * ax_f, (y1 - y0) * ay_f
    m = np.zeros((h, w), np.uint8)
    cv2.ellipse(m, (int(cx), int(cy)), (int(max(ax, 2)), int(max(ay, 2))), 0, 0, 360, 255, -1)
    m = cv2.GaussianBlur(m, (0, 0), max(1.5, ax * feather_f)).astype(np.float32) / 255.0
    return (fake.astype(np.float32) * m[..., None] + real.astype(np.float32) * (1 - m[..., None])).astype(np.uint8)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--videos", nargs="+", required=True)
    ap.add_argument("--source-face", required=True)
    ap.add_argument("--models", default=str(Path.home() / "faceswap" / "models"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--variants", default="full,m45,w55")
    ap.add_argument("--limit", type=int, default=240)
    ap.add_argument("--jpeg-quality", type=int, default=95)
    ap.add_argument("--provider", default="coreml")
    args = ap.parse_args()

    models = Path(args.models).expanduser()
    out = Path(args.out).expanduser()
    variants = [v.strip() for v in args.variants.split(",") if v.strip()]
    for v in ["real", *variants]:
        (out / v).mkdir(parents=True, exist_ok=True)

    det = SCRFDDetector(str(models / "det_10g.onnx"), provider=args.provider)
    arc = ArcFaceEncoder(str(models / "w600k_r50.onnx"), provider="cpu")
    swap = INSwapper(str(models / "inswapper_128_fp16.onnx"), provider=args.provider)

    src = cv2.imread(str(Path(args.source_face).expanduser()))
    if src is None:
        sys.exit("cannot read source face")
    src_face = det.detect_largest(src)
    if src_face is None:
        sys.exit("no face in source")
    latent = swap.prepare_latent(arc.embed(src, src_face.kps))

    frames = read_videos([Path(v).expanduser() for v in args.videos], args.limit)
    if not frames:
        sys.exit("no frames read")

    q = [cv2.IMWRITE_JPEG_QUALITY, args.jpeg_quality]
    records = []
    for i, fr in enumerate(frames):
        face = det.detect_largest(fr)
        if face is None:
            continue
        M = estimate_norm(face.kps, 128)
        aligned = cv2.warpAffine(fr, M, (128, 128), borderValue=0.0)
        sw = swap.swap_aligned(aligned, latent)
        full = blend_swapped_face(fr, sw, M, hf_weight=0.60, hf_sigma=2.0,
                                  deblock_hf_source=True, spectral_calib=True, in_place=False)
        name = f"f{i:04d}.jpg"
        cv2.imwrite(str(out / "real" / name), fr, q)
        if "full" in variants:
            cv2.imwrite(str(out / "full" / name), full, q)
        for v in ("m45", "w55"):
            if v in variants:
                cv2.imwrite(str(out / v / name), composite(fr, full, face.bbox, MASK[v]), q)
        records.append({"idx": i, "name": name, "bbox": [float(x) for x in face.bbox],
                        "face_score": float(face.score)})

    (out / "manifest.json").write_text(json.dumps(
        {"videos": args.videos, "source_face": args.source_face, "variants": variants,
         "mask": MASK, "frames": len(records), "jpeg_quality": args.jpeg_quality,
         "records": records}, indent=2))
    print(f"frames={len(records)}  variants={['real', *variants]}  -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
