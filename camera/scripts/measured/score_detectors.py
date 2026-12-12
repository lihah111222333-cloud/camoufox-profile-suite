#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""在 pairs 目录（real/ vs fake/）上跑检测器并给 AUC。

设计要点：real 与 fake 是**同一帧**（只有 swap 一步之差），因此 AUC 只反映
「合成指纹」，不掺相机/光照/编码链的域差异。
"""
from __future__ import annotations

import argparse
import json
import sys
import traceback
from pathlib import Path

import cv2
import numpy as np

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import torch  # noqa: E402

from detectors import create_detector  # noqa: E402


def collect(dir_path: Path) -> list[Path]:
    return sorted([p for p in dir_path.iterdir() if p.suffix.lower() in {".png", ".jpg", ".jpeg"}])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", required=True)
    ap.add_argument("--weights-root", default="/root/kyc-bench/weights")
    ap.add_argument("--detectors", default="universal_fake_detect")
    ap.add_argument("--out", required=True)
    ap.add_argument("--device", default="cpu")
    ap.add_argument("--limit", type=int, default=0)
    args = ap.parse_args()

    root = Path(args.pairs)
    real = collect(root / "real")
    fake = collect(root / "fake")
    names = sorted({p.name for p in real} & {p.name for p in fake})
    if args.limit:
        names = names[: args.limit]
    print(f"pairs: {len(names)}")

    results = {}
    shared: dict = {}
    real_map = {p.name: p for p in real}
    fake_map = {p.name: p for p in fake}

    for det_name in [d.strip() for d in args.detectors.split(",") if d.strip()]:
        try:
            det = create_detector(det_name, Path(args.weights_root), device=args.device, shared=shared)
            det.load()
        except Exception as exc:  # noqa: BLE001
            print(f"[{det_name}] load failed: {exc}")
            results[det_name] = {"error": f"{type(exc).__name__}: {exc}"}
            continue

        spec = det.spec
        rows = []
        for name in names:
            rec = {"name": name}
            for label, path_map in (("real", real_map), ("fake", fake_map)):
                img = cv2.imread(str(path_map[name]), cv2.IMREAD_COLOR)
                if img is None:
                    rec[label] = None
                    continue
                try:
                    out = det.detect(img)
                    rec[label] = float(out.get("score", float("nan")))
                    rec.setdefault("meta", {})
                    for k, v in (out.get("meta") or {}).items():
                        if isinstance(v, (int, float)):
                            rec["meta"][f"{label}.{k}"] = float(v)
                except Exception as exc:  # noqa: BLE001
                    rec[label] = float("nan")
                    rec[label + "_err"] = f"{type(exc).__name__}: {exc}"
            rows.append(rec)

        def to_pfake(v: float | None) -> float:
            if v is None or not np.isfinite(v):
                return float("nan")
            return v if getattr(spec, "higher_is_real", False) is False else 1.0 - v

        y, s = [], []
        for r in rows:
            if r["real"] is None or r["fake"] is None:
                continue
            y += [0, 1]
            s += [to_pfake(r["real"]), to_pfake(r["fake"])]
        y_arr, s_arr = np.array(y), np.array(s)
        ok = np.isfinite(s_arr)
        auc = float("nan")
        if ok.sum() >= 8 and len(set(y_arr[ok])) == 2:
            from sklearn.metrics import roc_auc_score

            auc = float(roc_auc_score(y_arr[ok], s_arr[ok]))

        p_real = [to_pfake(r["real"]) for r in rows if r["real"] is not None]
        p_fake = [to_pfake(r["fake"]) for r in rows if r["fake"] is not None]
        results[det_name] = {
            "spec": {"name": spec.name, "score_name": spec.score_name},
            "n_pairs": len(rows),
            "auc_pfake": auc,
            "real_pfake_mean": float(np.nanmean(p_real)) if p_real else None,
            "fake_pfake_mean": float(np.nanmean(p_fake)) if p_fake else None,
            "real_pfake_p95": float(np.nanpercentile(p_real, 95)) if p_real else None,
            "fake_pfake_p05": float(np.nanpercentile(p_fake, 5)) if p_fake else None,
            "rows": rows,
        }
        print(
            f"[{det_name}] AUC(p_fake)={auc:.4f}  real_mean={results[det_name]['real_pfake_mean']:.4f}  "
            f"fake_mean={results[det_name]['fake_pfake_mean']:.4f}"
        )

    Path(args.out).write_text(json.dumps(results, indent=2, ensure_ascii=False))
    print(f"json -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
