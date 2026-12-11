#!/usr/bin/env python3
"""独立人脸修复脚本（供 prepare_identity.py 调用，在独立 restore-venv 下运行）。

支持：
  - gfpgan     : GFPGANv1.4（默认，GPU 加速）
  - codeformer : 若本地权重存在则调用，否则返回非零退出码由上游自动回退 none

用法：
  ~/facecam-build/restore-venv/bin/python restore_face.py \
      --in ~/facecam/identity_face.jpg \
      --out ~/facecam/identity_face_restored.jpg \
      --method gfpgan
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import types

import cv2
import numpy as np


def _install_torchvision_compat_shim() -> None:
    """basicsr 1.4.2 依赖已移除的 torchvision.transforms.functional_tensor，运行前补兼容垫片。"""
    try:
        import torchvision.transforms.functional_tensor  # noqa: F401
        return
    except Exception:
        pass
    try:
        from torchvision.transforms import functional as tvf

        mod = types.ModuleType("torchvision.transforms.functional_tensor")
        mod.rgb_to_grayscale = tvf.rgb_to_grayscale
        sys.modules["torchvision.transforms.functional_tensor"] = mod
    except Exception:
        pass


def laplacian_variance(bgr: np.ndarray) -> float:
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def _create_gfpganer(weights_dir: str):
    _install_torchvision_compat_shim()
    import torch
    from gfpgan import GFPGANer

    model_path = os.path.join(weights_dir, "GFPGANv1.4.pth")
    if not os.path.isfile(model_path):
        raise FileNotFoundError(f"缺少 GFPGAN 权重: {model_path}")

    prev_cwd = os.getcwd()
    try:
        os.chdir(weights_dir)
        device = "cuda" if torch.cuda.is_available() else "cpu"
        restorer = GFPGANer(
            model_path=model_path,
            upscale=1,
            arch="clean",
            channel_multiplier=2,
            bg_upsampler=None,
            device=device,
        )
    finally:
        os.chdir(prev_cwd)
    return restorer, device


def _enhance_one_gfpgan(restorer, bgr: np.ndarray, weights_dir: str, weight: float) -> tuple[np.ndarray, int]:
    prev_cwd = os.getcwd()
    try:
        os.chdir(weights_dir)
        _cropped, restored_faces, restored_img = restorer.enhance(
            bgr,
            has_aligned=False,
            only_center_face=True,
            paste_back=True,
            weight=weight,
        )
    finally:
        os.chdir(prev_cwd)
    if restored_img is None or restored_img.size == 0:
        raise RuntimeError("GFPGAN 未返回有效修复图像")
    if restored_img.shape[:2] != bgr.shape[:2]:
        restored_img = cv2.resize(restored_img, (bgr.shape[1], bgr.shape[0]), interpolation=cv2.INTER_LANCZOS4)
    return restored_img, len(restored_faces or [])


def restore_gfpgan(bgr: np.ndarray, weights_dir: str, weight: float) -> tuple[np.ndarray, str, int]:
    restorer, device = _create_gfpganer(weights_dir)
    restored_img, n_faces = _enhance_one_gfpgan(restorer, bgr, weights_dir, weight)
    return restored_img, device, n_faces


def restore_dir_batch(
    in_dir: str,
    out_dir: str | None,
    method: str,
    weights_dir: str,
    weight: float,
    exclude_dirs: set[str],
    quality: int = 95,
) -> dict:
    if method != "gfpgan":
        raise RuntimeError(f"批量目录修复暂仅支持 gfpgan，收到: {method}")

    files: list[tuple[str, str]] = []
    for root, dirs, names in os.walk(in_dir):
        dirs[:] = sorted(d for d in dirs if d not in exclude_dirs)
        for name in sorted(names):
            if not name.lower().endswith((".jpg", ".jpeg", ".png")):
                continue
            src = os.path.join(root, name)
            rel = os.path.relpath(src, in_dir)
            dst = os.path.join(out_dir, rel) if out_dir else src
            files.append((src, dst))

    t_init0 = time.monotonic()
    restorer, device = _create_gfpganer(weights_dir)
    init_s = time.monotonic() - t_init0

    t0 = time.monotonic()
    lap_before_list: list[float] = []
    lap_after_list: list[float] = []
    processed = 0
    fallback_count = 0
    for src, dst in files:
        bgr = cv2.imread(src, cv2.IMREAD_COLOR)
        if bgr is None:
            continue
        lb = laplacian_variance(bgr)
        lap_before_list.append(lb)
        try:
            restored, _n = _enhance_one_gfpgan(restorer, bgr, weights_dir, weight)
        except Exception:
            restored = bgr
            fallback_count += 1
        la = laplacian_variance(restored)
        lap_after_list.append(la)
        dst_parent = os.path.dirname(dst)
        if dst_parent:
            os.makedirs(dst_parent, exist_ok=True)
        tmp_dst = dst + ".tmp.jpg"
        cv2.imwrite(tmp_dst, restored, [int(cv2.IMWRITE_JPEG_QUALITY), quality])
        os.replace(tmp_dst, dst)
        processed += 1
        if processed % 32 == 0 or processed == len(files):
            print(
                f"  [restore_face] {processed}/{len(files)} ({time.monotonic() - t0:.1f}s)",
                file=sys.stderr,
                flush=True,
            )

    infer_s = time.monotonic() - t0
    total_s = init_s + infer_s
    return {
        "ok": True,
        "batch": True,
        "method": method,
        "device": device,
        "in_dir": in_dir,
        "out_dir": out_dir or in_dir,
        "frames_processed": processed,
        "fallback_count": fallback_count,
        "init_s": round(init_s, 3),
        "infer_s": round(infer_s, 3),
        "elapsed_s": round(total_s, 3),
        "per_frame_ms": round((infer_s * 1000.0 / processed), 2) if processed else 0.0,
        "lap_before_mean": round(float(np.mean(lap_before_list)), 3) if lap_before_list else None,
        "lap_after_mean": round(float(np.mean(lap_after_list)), 3) if lap_after_list else None,
    }


def restore_codeformer(bgr: np.ndarray, weights_dir: str, weight: float) -> tuple[np.ndarray, str, int]:
    model_path = os.path.join(weights_dir, "codeformer.pth")
    if not os.path.isfile(model_path):
        raise FileNotFoundError(f"缺少 CodeFormer 权重: {model_path}")
    raise RuntimeError("CodeFormer 推理模块未在此环境装配，请使用 gfpgan 或回退 none")


def main() -> None:
    ap = argparse.ArgumentParser(description="人脸画质修复（GFPGAN / CodeFormer，支持单图或批量目录）")
    ap.add_argument("--in", dest="inp", default=None, help="输入图片路径（单图模式）")
    ap.add_argument("--out", dest="out", default=None, help="输出图片路径（单图模式）")
    ap.add_argument("--in-dir", dest="in_dir", default=None, help="批量目录输入路径（加载一次模型恢复目录下全部帧）")
    ap.add_argument("--out-dir", dest="out_dir", default=None, help="批量目录输出路径（省略则原地替换）")
    ap.add_argument("--exclude", default="", help="批量模式下跳过的子目录名，逗号分隔（如 idle）")
    ap.add_argument("--quality", type=int, default=95, help="输出 JPEG 质量")
    ap.add_argument("--method", choices=["gfpgan", "codeformer"], default="gfpgan")
    ap.add_argument("--weight", type=float, default=0.55, help="GFPGAN 融合权重 (0~1)")
    ap.add_argument("--weights-dir", default=os.path.expanduser("~/facecam-build/restore-weights"))
    args = ap.parse_args()

    if args.in_dir:
        in_dir = os.path.expanduser(args.in_dir)
        out_dir = os.path.expanduser(args.out_dir) if args.out_dir else None
        exclude_dirs = {x.strip() for x in str(args.exclude or "").split(",") if x.strip()}
        if not os.path.isdir(in_dir):
            print(json.dumps({"ok": False, "method": args.method, "error": f"输入目录不存在: {in_dir}"}, ensure_ascii=False))
            raise SystemExit(2)
        try:
            summary = restore_dir_batch(
                in_dir=in_dir,
                out_dir=out_dir,
                method=args.method,
                weights_dir=os.path.expanduser(args.weights_dir),
                weight=args.weight,
                exclude_dirs=exclude_dirs,
                quality=args.quality,
            )
            print(json.dumps(summary, ensure_ascii=False))
            return
        except Exception as exc:
            print(json.dumps({"ok": False, "batch": True, "method": args.method, "error": str(exc)}, ensure_ascii=False))
            raise SystemExit(1)

    if not args.inp or not args.out:
        ap.error("单图模式必须提供 --in 和 --out，或使用批量模式 --in-dir")

    inp_path = os.path.expanduser(args.inp)
    out_path = os.path.expanduser(args.out)
    bgr = cv2.imread(inp_path, cv2.IMREAD_COLOR)
    if bgr is None:
        print(json.dumps({"ok": False, "method": args.method, "error": f"读不出输入图 {inp_path}"}, ensure_ascii=False))
        raise SystemExit(2)

    lap_before = laplacian_variance(bgr)
    t0 = time.monotonic()
    try:
        if args.method == "gfpgan":
            restored, device, n_faces = restore_gfpgan(bgr, os.path.expanduser(args.weights_dir), args.weight)
        else:
            restored, device, n_faces = restore_codeformer(bgr, os.path.expanduser(args.weights_dir), args.weight)
    except Exception as exc:
        print(json.dumps({
            "ok": False,
            "method": args.method,
            "elapsed_s": round(time.monotonic() - t0, 3),
            "lap_before": round(lap_before, 3),
            "error": str(exc),
        }, ensure_ascii=False))
        raise SystemExit(1)

    elapsed_s = time.monotonic() - t0
    lap_after = laplacian_variance(restored)
    psnr = float(cv2.PSNR(bgr, restored))

    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    cv2.imwrite(out_path, restored, [int(cv2.IMWRITE_JPEG_QUALITY), 95])

    print(json.dumps({
        "ok": True,
        "method": args.method,
        "device": device,
        "restored_faces": n_faces,
        "elapsed_s": round(elapsed_s, 3),
        "lap_before": round(lap_before, 3),
        "lap_after": round(lap_after, 3),
        "psnr": round(psnr, 3),
        "shape": [int(restored.shape[1]), int(restored.shape[0])],
        "out": out_path,
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
