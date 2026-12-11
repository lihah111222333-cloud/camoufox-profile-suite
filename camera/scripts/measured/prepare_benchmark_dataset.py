#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Offline dataset assembly tool for synthetic face robustness benchmarking.

Builds a deterministic, resolution-normalized (1280x720) evaluation dataset:
  - <root>/data/bona_fide/              Reference real face images (30-60 samples)
  - <root>/data/synthetic/<batch>/      Synthetic evaluation samples (5 frames/action)
  - <root>/data/manifest.csv            id,label,batch,source,w,h,sha256

All non-1280x720 reference photos are converted to 1280x720 via aspect-preserving
face-centered 16:9 cropping and resampling so neither stretching nor letterbox
bars bias perceptual quality (BRISQUE) or frequency-spectrum metrics.
"""
from __future__ import annotations

import argparse
import csv
import glob
import hashlib
import os
import shutil
import sys
from pathlib import Path
from typing import Optional

import cv2
import numpy as np
import onnxruntime as ort


TARGET_W = 1280
TARGET_H = 720
DEFAULT_ACTIONS = ("idle", "left", "right", "turn", "mouth", "blink")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class SCRFDDetector:
    """Minimal deterministic SCRFD-10G ONNX face detector (CPUExecutionProvider)."""

    def __init__(self, onnx_path: Path, input_size: tuple[int, int] = (640, 640)) -> None:
        if not onnx_path.is_file():
            raise FileNotFoundError(f"Face detector ONNX not found: {onnx_path}")
        self.input_size = input_size
        self.sess = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
        self.in_name = self.sess.get_inputs()[0].name

    def detect_primary(self, bgr: np.ndarray, score_thresh: float = 0.35) -> tuple[float, Optional[list[float]]]:
        h, w = bgr.shape[:2]
        in_w, in_h = self.input_size
        im_ratio = float(h) / float(w)
        model_ratio = float(in_h) / float(in_w)
        if im_ratio > model_ratio:
            new_h = in_h
            new_w = max(1, int(round(new_h / im_ratio)))
        else:
            new_w = in_w
            new_h = max(1, int(round(new_w * im_ratio)))
        det_scale = float(new_h) / float(h)
        resized = cv2.resize(bgr, (new_w, new_h), interpolation=cv2.INTER_LINEAR)
        canvas = np.zeros((in_h, in_w, 3), dtype=np.uint8)
        canvas[:new_h, :new_w, :] = resized
        blob = cv2.dnn.blobFromImage(
            canvas, 1.0 / 128.0, (in_w, in_h), (127.5, 127.5, 127.5), swapRB=True
        )
        outs = self.sess.run(None, {self.in_name: blob})

        best_score = 0.0
        best_box: Optional[list[float]] = None
        for idx, stride in enumerate((8, 16, 32)):
            scores = outs[idx].reshape(-1)
            bbox_preds = outs[idx + 3] * stride
            fh, fw = in_h // stride, in_w // stride
            grid = np.stack(np.mgrid[:fh, :fw][::-1], axis=-1).astype(np.float32)
            centers = np.stack([(grid * stride).reshape(-1, 2)] * 2, axis=1).reshape(-1, 2)
            pos = np.where(scores >= score_thresh)[0]
            for p in pos:
                sc = float(scores[p])
                if sc > best_score:
                    best_score = sc
                    cx, cy = centers[p]
                    l, t, r, b = bbox_preds[p]
                    x1 = max(0.0, min(float(w - 1), float((cx - l) / det_scale)))
                    y1 = max(0.0, min(float(h - 1), float((cy - t) / det_scale)))
                    x2 = max(0.0, min(float(w - 1), float((cx + r) / det_scale)))
                    y2 = max(0.0, min(float(h - 1), float((cy + b) / det_scale)))
                    best_box = [x1, y1, x2, y2]
        return best_score, best_box


def normalize_to_720p(
    bgr: np.ndarray,
    face_box: Optional[list[float]],
    target_w: int = TARGET_W,
    target_h: int = TARGET_H,
) -> np.ndarray:
    """Aspect-preserving face-centered 16:9 crop + resample to 1280x720."""
    h, w = bgr.shape[:2]
    if w == target_w and h == target_h:
        return bgr

    target_aspect = float(target_w) / float(target_h)
    src_aspect = float(w) / float(h)

    if face_box is not None:
        fcx = 0.5 * (face_box[0] + face_box[2])
        fcy = 0.5 * (face_box[1] + face_box[3])
    else:
        fcx = 0.5 * w
        fcy = 0.5 * h

    if src_aspect > target_aspect:
        crop_h = h
        crop_w = int(round(h * target_aspect))
        x0 = int(round(fcx - 0.5 * crop_w))
        x0 = max(0, min(w - crop_w, x0))
        y0 = 0
    else:
        crop_w = w
        crop_h = int(round(w / target_aspect))
        y0 = int(round(fcy - 0.5 * crop_h))
        y0 = max(0, min(h - crop_h, y0))
        x0 = 0

    cropped = bgr[y0 : y0 + crop_h, x0 : x0 + crop_w]
    interp = cv2.INTER_AREA if (crop_w >= target_w and crop_h >= target_h) else cv2.INTER_CUBIC
    return cv2.resize(cropped, (target_w, target_h), interpolation=interp)


def main() -> int:
    ap = argparse.ArgumentParser(description="Assemble normalized 1280x720 benchmark dataset and manifest.csv")
    ap.add_argument("--root", default="~/facecam-build/detectors", help="Detector workspace root")
    ap.add_argument("--det-onnx", default=None, help="Path to det_10g.onnx (defaults to <root>/weights/det_10g.onnx)")
    ap.add_argument("--webcam-dir", default="~/facecam-build/detectors/data/_webcam_raw", help="Captured local camera frames")
    ap.add_argument("--node-photos-dir", default="~/facecam-build/LivePortrait/assets/examples/source", help="Node real portrait photos dir")
    ap.add_argument("--node-videos-dir", default="~/facecam-build/LivePortrait/assets/examples/driving", help="Node real driving videos dir")
    ap.add_argument("--extra-photo", action="append", default=["~/facecam/identity.jpg"], help="Extra real photos on node")
    ap.add_argument("--synthetic-src", default="~/facecam/gestures_face", help="Synthetic action sequence directory")
    ap.add_argument("--batch", default="gestures_face", help="Synthetic batch name")
    ap.add_argument("--frames-per-action", type=int, default=5, help="Evenly spaced frames per synthetic action")
    ap.add_argument("--min-face-score", type=float, default=0.40, help="Minimum SCRFD confidence to admit a sample")
    ap.add_argument("--max-bona-fide", type=int, default=60, help="Cap on bona_fide reference images")
    ap.add_argument("--jpeg-quality", type=int, default=95, help="JPEG quality when writing normalized frames")
    args = ap.parse_args()

    root = Path(os.path.expanduser(args.root)).resolve()
    det_onnx = Path(os.path.expanduser(args.det_onnx)) if args.det_onnx else (root / "weights" / "det_10g.onnx")
    detector = SCRFDDetector(det_onnx)

    bf_dir = root / "data" / "bona_fide"
    syn_dir = root / "data" / "synthetic" / args.batch
    if bf_dir.exists():
        shutil.rmtree(bf_dir)
    if syn_dir.exists():
        shutil.rmtree(syn_dir)
    bf_dir.mkdir(parents=True, exist_ok=True)
    syn_dir.mkdir(parents=True, exist_ok=True)

    manifest_rows: list[dict[str, object]] = []
    bf_idx = 0

    def admit_bona_fide(bgr: np.ndarray, source_tag: str, copy_src: Optional[Path] = None) -> bool:
        nonlocal bf_idx
        if bf_idx >= args.max_bona_fide:
            return False
        sc, box = detector.detect_primary(bgr, score_thresh=0.30)
        if sc < args.min_face_score or box is None:
            return False
        norm = normalize_to_720p(bgr, box, TARGET_W, TARGET_H)
        sc_post, box_post = detector.detect_primary(norm, score_thresh=0.30)
        if sc_post < args.min_face_score or box_post is None:
            return False
        bf_idx += 1
        sample_id = f"bf_{bf_idx:03d}"
        out_path = bf_dir / f"{sample_id}.jpg"
        if copy_src is not None and bgr.shape[1] == TARGET_W and bgr.shape[0] == TARGET_H:
            shutil.copy2(copy_src, out_path)
        else:
            cv2.imwrite(str(out_path), norm, [cv2.IMWRITE_JPEG_QUALITY, args.jpeg_quality])
        manifest_rows.append(
            {
                "id": sample_id,
                "label": "bona_fide",
                "batch": "reference_v1",
                "source": source_tag,
                "w": TARGET_W,
                "h": TARGET_H,
                "sha256": sha256_file(out_path),
            }
        )
        return True

    # 1. Local camera frames (up to 30 frames)
    webcam_dir = Path(os.path.expanduser(args.webcam_dir))
    webcam_admitted = 0
    if webcam_dir.is_dir():
        for p in sorted(webcam_dir.glob("*.jpg")):
            im = cv2.imread(str(p))
            if im is None:
                continue
            if admit_bona_fide(im, f"local_camera:{p.name}", copy_src=p):
                webcam_admitted += 1

    # 2. Node real portrait photos (filter by SCRFD face score to exclude non-human assets)
    node_photo_admitted = 0
    photos_dir = Path(os.path.expanduser(args.node_photos_dir))
    if photos_dir.is_dir():
        for p in sorted(photos_dir.glob("*.jpg")):
            im = cv2.imread(str(p))
            if im is None:
                continue
            if admit_bona_fide(im, f"node_photo:{p.name}"):
                node_photo_admitted += 1

    # 3. Node real driving video mid-frames (1 clean frame per real video)
    node_video_admitted = 0
    videos_dir = Path(os.path.expanduser(args.node_videos_dir))
    if videos_dir.is_dir():
        for v in sorted(videos_dir.glob("*.mp4")):
            cap = cv2.VideoCapture(str(v))
            n_frames = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
            mid = max(0, n_frames // 2)
            cap.set(cv2.CAP_PROP_POS_FRAMES, mid)
            ok, frame = cap.read()
            cap.release()
            if not ok or frame is None:
                continue
            if admit_bona_fide(frame, f"node_video:{v.name}#f{mid}"):
                node_video_admitted += 1

    # 4. Extra node real photos
    extra_admitted = 0
    for ep in args.extra_photo:
        p = Path(os.path.expanduser(ep))
        if not p.is_file():
            continue
        im = cv2.imread(str(p))
        if im is None:
            continue
        if admit_bona_fide(im, f"node_extra:{p.name}"):
            extra_admitted += 1

    # 5. Synthetic samples (5 evenly spaced frames per action)
    syn_src = Path(os.path.expanduser(args.synthetic_src))
    syn_count = 0
    for action in DEFAULT_ACTIONS:
        act_dir = syn_src / action
        files = sorted(glob.glob(str(act_dir / "frame_*.jpg")))
        if not files:
            print(f"[warn] Missing synthetic action frames: {act_dir}", file=sys.stderr)
            continue
        idxs = np.linspace(0, len(files) - 1, args.frames_per_action, dtype=int)
        for slot, fi in enumerate(idxs):
            src_path = Path(files[int(fi)])
            im = cv2.imread(str(src_path))
            if im is None:
                continue
            sample_id = f"syn_{action}_{slot:02d}"
            out_path = syn_dir / f"{sample_id}.jpg"
            if im.shape[1] == TARGET_W and im.shape[0] == TARGET_H:
                shutil.copy2(src_path, out_path)
            else:
                _, box = detector.detect_primary(im, score_thresh=0.30)
                norm = normalize_to_720p(im, box, TARGET_W, TARGET_H)
                cv2.imwrite(str(out_path), norm, [cv2.IMWRITE_JPEG_QUALITY, args.jpeg_quality])
            manifest_rows.append(
                {
                    "id": sample_id,
                    "label": "synthetic",
                    "batch": args.batch,
                    "source": f"synthetic_seq:{action}/{src_path.name}",
                    "w": TARGET_W,
                    "h": TARGET_H,
                    "sha256": sha256_file(out_path),
                }
            )
            syn_count += 1

    manifest_path = root / "data" / "manifest.csv"
    with manifest_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["id", "label", "batch", "source", "w", "h", "sha256"])
        writer.writeheader()
        writer.writerows(manifest_rows)

    print(
        f"[ok] Dataset assembled at {root / 'data'}:\n"
        f"  bona_fide : {bf_idx} (local_camera={webcam_admitted}, node_photo={node_photo_admitted}, "
        f"node_video={node_video_admitted}, node_extra={extra_admitted})\n"
        f"  synthetic : {syn_count} (batch={args.batch}, actions={','.join(DEFAULT_ACTIONS)})\n"
        f"  manifest  : {manifest_path} ({len(manifest_rows)} rows, sha256={sha256_file(manifest_path)[:16]})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
