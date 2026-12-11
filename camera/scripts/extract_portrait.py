#!/usr/bin/env python3
"""从证件照里定位人像并抠出、高质量放大，供 diffusion pack 管线消费。

人脸尺寸判定：
  - <110px：默认拒绝并输出可执行中文原因（可通过 --allow-small 强制继续以便诊断）
  - 110–159px：继续处理并在 warnings 中给出风险提示
  - >=160px：正常处理

用法：
  python extract_portrait.py --image /path/to/id_card.jpg --out /tmp/portrait.jpg
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

import cv2
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

MIN_FACE_REJECT_PX = 110
MIN_FACE_WARN_PX = 160


def _resolve_scrfd_model(models_dir: str | None = None) -> str | None:
    candidates: list[str] = []
    if models_dir:
        expanded = os.path.expanduser(models_dir)
        if os.path.isfile(expanded):
            candidates.append(expanded)
        else:
            candidates.append(os.path.join(expanded, "det_10g.onnx"))
    candidates.extend([
        os.path.expanduser("~/faceswap/models/det_10g.onnx"),
        os.path.expanduser("~/faceswap-diffusion/weights/det_10g.onnx"),
        os.path.expanduser("~/faceswap-diffusion/weights/buffalo_l/det_10g.onnx"),
        os.path.expanduser("~/facecam-build/detectors/weights/det_10g.onnx"),
    ])
    for cand in candidates:
        if cand and os.path.isfile(cand):
            return cand
    return None


def _detect_with_scrfd(img: np.ndarray, models_dir: str | None = None):
    model_path = _resolve_scrfd_model(models_dir)
    if not model_path:
        return None, []

    from camera.live.models import SCRFDDetector

    def _run(thresh: float) -> list[dict]:
        det = SCRFDDetector(model_path, provider="cpu", input_size=(640, 640), det_thresh=thresh)
        face = det.detect_largest(img)
        if face is None:
            return []
        x1, y1, x2, y2 = [int(round(float(v))) for v in face.bbox[:4]]
        fw, fh = max(0, x2 - x1), max(0, y2 - y1)
        return [{"bbox": [x1, y1, x2, y2], "w": fw, "h": fh, "score": float(face.score)}]

    primary = _run(0.5)
    weak = [] if primary else _run(0.2)
    return primary, weak


def _detect_with_haar(img: np.ndarray):
    cascade_path = os.path.join(cv2.data.haarcascades, "haarcascade_frontalface_default.xml")
    if not os.path.isfile(cascade_path):
        return []
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    gray = cv2.equalizeHist(gray)
    clf = cv2.CascadeClassifier(cascade_path)
    rects = clf.detectMultiScale(gray, scaleFactor=1.08, minNeighbors=4, minSize=(40, 40))
    out = []
    for (x, y, w, h) in rects:
        out.append({"bbox": [int(x), int(y), int(x + w), int(y + h)], "w": int(w), "h": int(h), "score": 0.5})
    out.sort(key=lambda f: f["w"] * f["h"], reverse=True)
    return out


def detect_portrait_faces(img: np.ndarray, models_dir: str | None = None):
    try:
        primary, weak = _detect_with_scrfd(img, models_dir)
        if primary is not None:
            return primary, weak, "scrfd"
    except Exception:
        pass
    return _detect_with_haar(img), [], "haar"


def crop_portrait_region(img: np.ndarray, bbox: list[int], out_size: tuple[int, int]) -> np.ndarray:
    """按证件人像比例抠出人脸及头肩区域，越界用边缘复制自然补齐。"""
    x1, y1, x2, y2 = bbox
    fw = max(1, x2 - x1)
    fh = max(1, y2 - y1)
    cx = (x1 + x2) / 2.0
    top = y1 - 0.55 * fh
    height = 1.95 * fh
    width = height * (out_size[0] / float(out_size[1]))
    left = cx - width / 2.0
    right = left + width
    bottom = top + height

    pad_l = max(0, int(round(-left)))
    pad_t = max(0, int(round(-top)))
    pad_r = max(0, int(round(right - img.shape[1])))
    pad_b = max(0, int(round(bottom - img.shape[0])))
    if any((pad_l, pad_t, pad_r, pad_b)):
        img = cv2.copyMakeBorder(img, pad_t, pad_b, pad_l, pad_r, cv2.BORDER_REPLICATE)
        left += pad_l
        top += pad_t
        right += pad_l
        bottom += pad_t

    crop = img[max(0, int(round(top))):int(round(bottom)), max(0, int(round(left))):int(round(right))]
    if crop.size == 0:
        raise RuntimeError("抠图区域为空")
    return crop


def upscale_portrait(crop: np.ndarray, out_size: tuple[int, int]) -> np.ndarray:
    """多级 Lanczos4 放大 + 轻度去噪与细节锐化，避免一次性倍增出现振铃/模糊。"""
    cur = crop
    target_w, target_h = out_size
    while cur.shape[1] * 2 < target_w and cur.shape[0] * 2 < target_h:
        cur = cv2.resize(cur, (cur.shape[1] * 2, cur.shape[0] * 2), interpolation=cv2.INTER_LANCZOS4)
    resized = cv2.resize(cur, (target_w, target_h), interpolation=cv2.INTER_LANCZOS4)
    denoised = cv2.bilateralFilter(resized, d=5, sigmaColor=18, sigmaSpace=18)
    blur = cv2.GaussianBlur(denoised, (0, 0), sigmaX=1.2)
    sharpened = cv2.addWeighted(denoised, 1.35, blur, -0.35, 0)
    return np.clip(sharpened, 0, 255).astype(np.uint8)


def main() -> None:
    ap = argparse.ArgumentParser(description="从证件照抠出人像并放大")
    ap.add_argument("--image", required=True, help="输入证件照路径")
    ap.add_argument("--out", required=True, help="输出人像路径")
    ap.add_argument("--size", default="960x720", help="输出尺寸 WxH，默认 960x720")
    ap.add_argument("--models-dir", default=os.path.expanduser("~/faceswap/models"), help="含 det_10g.onnx 的模型目录")
    ap.add_argument("--allow-small", action="store_true", help="允许 <110px 人脸仍强行抠图放大（仅调试用）")
    args = ap.parse_args()

    img_path = os.path.expanduser(args.image)
    img = cv2.imread(img_path)
    if img is None:
        err_msg = f"读不出图片 {args.image}"
        print(json.dumps({"ok": False, "face_count": 0, "face_px": 0, "warnings": [], "error": err_msg}, ensure_ascii=False))
        raise SystemExit(2)

    try:
        out_w, out_h = (int(v) for v in args.size.lower().split("x"))
        if out_w <= 0 or out_h <= 0:
            raise ValueError
    except Exception:
        err_msg = f"非法输出尺寸: {args.size}"
        print(json.dumps({"ok": False, "error": err_msg}, ensure_ascii=False))
        raise SystemExit(2)

    faces, weak, backend = detect_portrait_faces(img, args.models_dir)
    if not faces:
        if weak:
            mw, mh = weak[0]["w"], weak[0]["h"]
            err_msg = (
                f"证件上的人像过小或模糊（检测到 {len(weak)} 张低置信候选，最大脸 {mw}×{mh}px）；"
                f"请换更高清的证件照（人像 >=160px），或改用「上传人像」直接传清晰自拍"
            )
            print(json.dumps({
                "ok": False,
                "backend": backend,
                "face_count": 0,
                "weak_count": len(weak),
                "face_px": mw,
                "face_size": [mw, mh],
                "warnings": [],
                "error": err_msg,
            }, ensure_ascii=False))
            raise SystemExit(2)
        err_msg = "证件照中检测到 0 张合格人像（最大脸 0px）；请确认证件正面清晰，或改用「上传人像」直接传清晰自拍"
        print(json.dumps({
            "ok": False,
            "backend": backend,
            "face_count": 0,
            "face_px": 0,
            "face_size": [0, 0],
            "warnings": [],
            "error": err_msg,
        }, ensure_ascii=False))
        raise SystemExit(2)

    top = faces[0]
    bbox = top["bbox"]
    fw, fh = top["w"], top["h"]
    face_px = fw
    warnings: list[str] = []

    if face_px < MIN_FACE_REJECT_PX and not args.allow_small:
        err_msg = (
            f"证件上的人像仅 {face_px}px，放大后会检测失败；"
            f"请换更高清的证件照（人像 >=160px），或改用「上传人像」直接传清晰自拍 / 用「拍摄」现场拍"
        )
        print(json.dumps({
            "ok": False,
            "backend": backend,
            "face_count": len(faces),
            "face_px": face_px,
            "face_size": [fw, fh],
            "bbox": bbox,
            "warnings": [],
            "error": err_msg,
        }, ensure_ascii=False))
        raise SystemExit(2)

    if face_px < MIN_FACE_WARN_PX:
        warnings.append(f"源图人脸仅 {face_px}px（建议 >=160px），放大后可能出现清晰度下降或检测不稳")

    crop = crop_portrait_region(img, bbox, (out_w, out_h))
    portrait = upscale_portrait(crop, (out_w, out_h))
    out_path = os.path.expanduser(args.out)
    out_dir = os.path.dirname(out_path)
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    cv2.imwrite(out_path, portrait, [int(cv2.IMWRITE_JPEG_QUALITY), 95])

    print(json.dumps({
        "ok": True,
        "backend": backend,
        "face_count": len(faces),
        "face_px": face_px,
        "face_size": [fw, fh],
        "bbox": bbox,
        "crop_size": [int(crop.shape[1]), int(crop.shape[0])],
        "out_size": [out_w, out_h],
        "output": out_path,
        "warnings": warnings,
    }, ensure_ascii=False))


if __name__ == "__main__":
    main()
