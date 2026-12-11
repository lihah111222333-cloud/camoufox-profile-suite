# -*- coding: utf-8 -*-
"""Unified SCRFD-10G face detection and canonical cropping helpers."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import cv2
import numpy as np
import onnxruntime as ort
from PIL import Image


class SCRFDDetector:
    """Deterministic SCRFD-10G ONNX face detector (CPUExecutionProvider)."""

    def __init__(self, onnx_path: Path, input_size: tuple[int, int] = (640, 640)) -> None:
        if not onnx_path.is_file():
            raise FileNotFoundError(f"SCRFD ONNX missing: {onnx_path}")
        self.input_size = input_size
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 4
        opts.inter_op_num_threads = 1
        self.sess = ort.InferenceSession(str(onnx_path), sess_options=opts, providers=["CPUExecutionProvider"])
        self.in_name = self.sess.get_inputs()[0].name

    def detect_primary(self, bgr: np.ndarray, score_thresh: float = 0.25) -> tuple[float, Optional[list[float]]]:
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


def fallback_center_box(bgr: np.ndarray) -> list[float]:
    h, w = bgr.shape[:2]
    return [w * 0.25, h * 0.15, w * 0.75, h * 0.85]


def get_face_box(bgr: np.ndarray, context: Optional[dict], shared: dict) -> list[float]:
    if context and context.get("face_box") is not None:
        return list(context["face_box"])
    det = shared.get("face_detector")
    if det is not None:
        _, box = det.detect_primary(bgr, score_thresh=0.25)
        if box is not None:
            return box
    return fallback_center_box(bgr)


def crop_minifasnet_patch(
    bgr: np.ndarray,
    box_xyxy: list[float],
    scale: float,
    out_w: int = 80,
    out_h: int = 80,
) -> np.ndarray:
    """Exact replica of Silent-Face-Anti-Spoofing CropImage.crop."""
    src_h, src_w = bgr.shape[:2]
    x = box_xyxy[0]
    y = box_xyxy[1]
    box_w = max(1.0, box_xyxy[2] - box_xyxy[0])
    box_h = max(1.0, box_xyxy[3] - box_xyxy[1])

    eff_scale = min((src_h - 1.0) / box_h, min((src_w - 1.0) / box_w, float(scale)))
    new_w = box_w * eff_scale
    new_h = box_h * eff_scale
    cx = x + 0.5 * box_w
    cy = y + 0.5 * box_h

    x1 = cx - 0.5 * new_w
    y1 = cy - 0.5 * new_h
    x2 = cx + 0.5 * new_w
    y2 = cy + 0.5 * new_h

    if x1 < 0:
        x2 -= x1
        x1 = 0
    if y1 < 0:
        y2 -= y1
        y1 = 0
    if x2 > src_w - 1:
        x1 -= x2 - (src_w - 1)
        x2 = src_w - 1
    if y2 > src_h - 1:
        y1 -= y2 - (src_h - 1)
        y2 = src_h - 1

    ix1 = max(0, int(x1))
    iy1 = max(0, int(y1))
    ix2 = min(src_w - 1, int(x2))
    iy2 = min(src_h - 1, int(y2))
    patch = bgr[iy1 : iy2 + 1, ix1 : ix2 + 1]
    return cv2.resize(patch, (out_w, out_h), interpolation=cv2.INTER_LINEAR)


def crop_square_face_pil(
    bgr: np.ndarray,
    box_xyxy: list[float],
    scale: float = 1.5,
    out_size: int = 224,
) -> Image.Image:
    h, w = bgr.shape[:2]
    bw = max(1.0, box_xyxy[2] - box_xyxy[0])
    bh = max(1.0, box_xyxy[3] - box_xyxy[1])
    side = min(max(bw, bh) * scale, float(min(h, w)))
    cx = 0.5 * (box_xyxy[0] + box_xyxy[2])
    cy = 0.5 * (box_xyxy[1] + box_xyxy[3])
    x0 = int(round(max(0.0, min(w - side, cx - 0.5 * side))))
    y0 = int(round(max(0.0, min(h - side, cy - 0.5 * side))))
    s_int = max(16, int(round(side)))
    crop_rgb = cv2.cvtColor(bgr[y0 : y0 + s_int, x0 : x0 + s_int], cv2.COLOR_BGR2RGB)
    return Image.fromarray(crop_rgb).resize((out_size, out_size), Image.Resampling.BICUBIC)


def extract_native_face_roi(bgr: np.ndarray, box_xyxy: list[float], roi_size: int = 256) -> np.ndarray:
    """Native-resolution square ROI centered on face (zero resampling)."""
    h, w = bgr.shape[:2]
    side = min(roi_size, h, w)
    cx = 0.5 * (box_xyxy[0] + box_xyxy[2])
    cy = 0.5 * (box_xyxy[1] + box_xyxy[3])
    x0 = int(round(max(0.0, min(w - side, cx - 0.5 * side))))
    y0 = int(round(max(0.0, min(h - side, cy - 0.5 * side))))
    return bgr[y0 : y0 + side, x0 : x0 + side]


def extract_center_square(bgr: np.ndarray) -> np.ndarray:
    h, w = bgr.shape[:2]
    side = min(h, w)
    x0 = (w - side) // 2
    y0 = (h - side) // 2
    return bgr[y0 : y0 + side, x0 : x0 + side]
