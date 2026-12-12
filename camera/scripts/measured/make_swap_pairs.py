#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""用生产同款参数把真实帧做成 domain-matched 换脸对（real/fake 只差换脸这一个变量）。

为什么需要它：跨会话 / 跨采集链的 real 与 fake 会带来域差异，任何 CLIP 线性探针
都能靠「哪台相机、哪条压缩链」把 AUC 拉到 1.0。要判断内容级检测到底能不能绕，
必须让同一帧的 real 与 fake 只差 swap 这一步。

用法：
  ~/faceswap/venv/bin/python camera/scripts/measured/make_swap_pairs.py \
      --frames ~/faceswap/recordings/user-real-01/idle \
      --source-face ~/Downloads/face.jpg \
      --out .tmp/pairs-user-real-01 --limit 120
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--frames", required=True, help="真实帧目录（jpg/png）")
    ap.add_argument("--source-face", required=True, help="目标身份照片")
    ap.add_argument("--models", default=str(Path.home() / "faceswap" / "models"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=120)
    ap.add_argument("--hf-weight", type=float, default=0.60)
    ap.add_argument("--provider", default="coreml")
    args = ap.parse_args()

    models = Path(args.models).expanduser()
    out = Path(args.out).expanduser()
    (out / "real").mkdir(parents=True, exist_ok=True)
    (out / "fake").mkdir(parents=True, exist_ok=True)

    det = SCRFDDetector(str(models / "det_10g.onnx"), provider=args.provider)
    arc = ArcFaceEncoder(str(models / "w600k_r50.onnx"), provider="cpu")
    swap = INSwapper(str(models / "inswapper_128_fp16.onnx"), provider=args.provider)

    src_img = cv2.imread(str(Path(args.source_face).expanduser()), cv2.IMREAD_COLOR)
    if src_img is None:
        sys.exit(f"cannot read source face: {args.source_face}")
    src_face = det.detect_largest(src_img)
    if src_face is None:
        sys.exit("no face in source image")
    src_emb = arc.embed(src_img, src_face.kps)
    latent = swap.prepare_latent(src_emb)

    frames = sorted(
        [p for p in Path(args.frames).expanduser().rglob("*") if p.suffix.lower() in {".jpg", ".png"}]
    )
    if not frames:
        sys.exit(f"no frames under {args.frames}")

    records = []
    for path in frames:
        if len(records) >= args.limit:
            break
        bgr = cv2.imread(str(path), cv2.IMREAD_COLOR)
        if bgr is None:
            continue
        face = det.detect_largest(bgr)
        if face is None:
            continue
        M = estimate_norm(face.kps, 128)
        aligned = cv2.warpAffine(bgr, M, (128, 128), borderValue=0.0)
        sw = swap.swap_aligned(aligned, latent)
        fake = blend_swapped_face(
            bgr,
            sw,
            M,
            hf_weight=args.hf_weight,
            hf_sigma=2.0,
            deblock_hf_source=True,
            spectral_calib=True,
            in_place=False,
        )
        name = f"{path.parent.name}_{path.stem}.png"
        cv2.imwrite(str(out / "real" / name), bgr)
        cv2.imwrite(str(out / "fake" / name), fake)
        cos_orig = float(np.dot(arc.embed(bgr, face.kps), src_emb))
        fake_face = det.detect_largest(fake)
        if fake_face is not None:
            cos_fake = float(np.dot(arc.embed(fake, fake_face.kps), src_emb))
        else:
            cos_fake = float("nan")
        records.append(
            {
                "name": name,
                "face_score": float(face.score),
                "cos_orig": round(cos_orig, 4),
                "cos_fake": round(cos_fake, 4),
                "bbox": [float(v) for v in face.bbox],
            }
        )

    (out / "pairs.json").write_text(json.dumps({"source_face": args.source_face, "records": records}, indent=2))
    cos_o = [r["cos_orig"] for r in records]
    cos_f = [r["cos_fake"] for r in records]
    print(f"pairs: {len(records)}  -> {out}")
    print(f"identity cos  orig mean={np.mean(cos_o):.4f}   fake mean={np.mean(cos_f):.4f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
