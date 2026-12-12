#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""真机传感器基线盒（纯 numpy/cv2，无 torch 依赖）。

用途：为任何「换脸候选管线」提供可复现的验收判据。
摄像头真实帧的取证统计构成一个盒子（p5..p95），候选输出必须落进盒子里，
否则就是「超真实/合成」特征，与检测器无关。

用法：
  ~/faceswap/venv/bin/python camera/scripts/measured/sensor_baseline.py \
      --data ~/faceswap/recordings/user-real-01 --frames-per-video 30 \
      --out .tmp/sensor-baseline-user-real-01.json
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

import cv2
import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import importlib.util  # noqa: E402

# 直接按文件加载，绕开 detectors/__init__.py 对 torch 的依赖
_spec = importlib.util.spec_from_file_location(
    "forensic_pure", HERE / "detectors" / "forensic_pure.py"
)
_fp = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(_fp)
compute_blockiness_strength = _fp.compute_blockiness_strength
compute_jpeg_grid_strength = _fp.compute_jpeg_grid_strength
compute_radial_spectrum_stats = _fp.compute_radial_spectrum_stats


def noise_sigma(bgr: np.ndarray) -> float:
    """高频残差的标准差（Immerkaer 快速噪声估计的稳健版）。"""
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
    k = np.array([[1, -2, 1], [-2, 4, -2], [1, -2, 1]], dtype=np.float32)
    resp = cv2.filter2D(gray, -1, k)
    mad = float(np.median(np.abs(resp - np.median(resp))))
    return mad / 0.6745 / 6.0


def gradient_p95(bgr: np.ndarray) -> float:
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    gx = cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3)
    gy = cv2.Sobel(gray, cv2.CV_32F, 0, 1, ksize=3)
    mag = cv2.magnitude(gx, gy)
    return float(np.percentile(mag, 95))


def frame_metrics(bgr: np.ndarray) -> dict[str, float]:
    spec = compute_radial_spectrum_stats(bgr)
    return {
        "beta": spec["spectral_slope_beta"],
        "hf_ratio": spec["high_freq_energy_ratio"],
        "blockiness": compute_blockiness_strength(bgr),
        "jpeg_grid": compute_jpeg_grid_strength(bgr),
        "noise_sigma": noise_sigma(bgr),
        "grad_p95": gradient_p95(bgr),
        "luma_mean": float(cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).mean()),
    }


def iter_frames(path: Path, want: int) -> list[np.ndarray]:
    cap = cv2.VideoCapture(str(path))
    if not cap.isOpened():
        return []
    total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
    out: list[np.ndarray] = []
    if total <= 0:
        while len(out) < want:
            ok, frame = cap.read()
            if not ok:
                break
            out.append(frame)
    else:
        idxs = np.linspace(0, max(total - 1, 0), num=min(want, total), dtype=int)
        for idx in idxs:
            cap.set(cv2.CAP_PROP_POS_FRAMES, int(idx))
            ok, frame = cap.read()
            if ok:
                out.append(frame)
    cap.release()
    return out


def summarize(vals: list[float]) -> dict[str, float]:
    arr = np.asarray([v for v in vals if math.isfinite(v)], dtype=np.float64)
    if arr.size == 0:
        return {"n": 0, "mean": float("nan"), "std": float("nan"),
                "p5": float("nan"), "p50": float("nan"), "p95": float("nan")}
    return {
        "n": int(arr.size),
        "mean": float(arr.mean()),
        "std": float(arr.std(ddof=1)) if arr.size > 1 else 0.0,
        "p5": float(np.percentile(arr, 5)),
        "p50": float(np.percentile(arr, 50)),
        "p95": float(np.percentile(arr, 95)),
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="目录（递归 *.mp4/*.jpg/*.png）")
    ap.add_argument("--frames-per-video", type=int, default=30)
    ap.add_argument("--out", required=True)
    ap.add_argument("--against", default=None, help="已有真机盒 json；给出则逐个指标判 pass/fail")
    args = ap.parse_args()

    root = Path(args.data).expanduser()
    files = sorted(
        [p for p in root.rglob("*") if p.suffix.lower() in {".mp4", ".mov", ".jpg", ".png"}]
    )
    if not files:
        print(f"no media under {root}", file=sys.stderr)
        return 2

    per_source: dict[str, dict] = {}
    pooled: dict[str, list[float]] = {}
    rows: list[dict] = []

    for path in files:
        if path.suffix.lower() in {".mp4", ".mov"}:
            frames = iter_frames(path, args.frames_per_video)
        else:
            img = cv2.imread(str(path), cv2.IMREAD_COLOR)
            frames = [img] if img is not None else []
        if not frames:
            continue
        ms = [frame_metrics(f) for f in frames]
        src_stats = {k: summarize([m[k] for m in ms]) for k in ms[0]}
        src_stats["shape"] = list(frames[0].shape)
        src_stats["frames"] = len(frames)
        per_source[str(path.relative_to(root))] = src_stats
        for m in ms:
            for k, v in m.items():
                pooled.setdefault(k, []).append(v)
        rows.append({"file": str(path.relative_to(root)), **{k: src_stats[k]["mean"] for k in ms[0]}})

    box = {k: summarize(v) for k, v in pooled.items()}
    result = {
        "data_root": str(root),
        "sources": len(per_source),
        "frames": sum(s["frames"] for s in per_source.values()),
        "box": box,
        "per_source": per_source,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(result, indent=2, ensure_ascii=False))

    print(f"# 真机基线盒 · {root.name} · {result['sources']} 源 / {result['frames']} 帧\n")
    print("| 指标 | mean | std | p5 | p50 | p95 |")
    print("|---|---|---|---|---|---|")
    for k, s in box.items():
        print(f"| {k} | {s['mean']:.4f} | {s['std']:.4f} | {s['p5']:.4f} | {s['p50']:.4f} | {s['p95']:.4f} |")
    print("\n| 源 | hf_ratio | beta | jpeg_grid | noise_sigma | blockiness |")
    print("|---|---|---|---|---|---|")
    for r in rows:
        print(f"| {r['file']} | {r['hf_ratio']:.4f} | {r['beta']:.3f} | "
              f"{r['jpeg_grid']:.3f} | {r['noise_sigma']:.3f} | {r['blockiness']:.3f} |")
    if args.against:
        ref = Path(args.against).expanduser()
        box_ref = json.loads(ref.read_text())["box"]
        print("\n## 对真机盒的判定（候选必须落在 p5..p95 内）\n")
        print("| 指标 | 候选 mean | 真机 p5 | 真机 p95 | 判定 |")
        print("|---|---|---|---|---|")
        for k, s_ref in box_ref.items():
            if k not in box:
                continue
            m = box[k]["mean"]
            ok = s_ref["p5"] <= m <= s_ref["p95"]
            print(f"| {k} | {m:.4f} | {s_ref['p5']:.4f} | {s_ref['p95']:.4f} | {'PASS' if ok else 'FAIL'} |")

    print(f"\njson -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
