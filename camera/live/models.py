"""ONNX Runtime wrappers for SCRFD (det_10g), ArcFace (w600k_r50), and INSwapper (inswapper_128)."""
from __future__ import annotations

import os
import threading
from dataclasses import dataclass
from typing import Optional

import cv2
import numpy as np
import onnx
import onnxruntime as ort
from onnx import numpy_helper

ARCFACE_DST_112 = np.array(
    [
        [38.2946, 51.6963],
        [73.5318, 51.5014],
        [56.0252, 71.7366],
        [41.5493, 92.3655],
        [70.7299, 92.2041],
    ],
    dtype=np.float32,
)


def get_arcface_dst(image_size: int) -> np.ndarray:
    """Exact InsightFace face_align destination template."""
    if image_size % 112 == 0:
        ratio = float(image_size) / 112.0
        diff_x = 0.0
    else:
        ratio = float(image_size) / 128.0
        diff_x = 8.0 * ratio
    dst = ARCFACE_DST_112 * ratio
    dst[:, 0] += diff_x
    return dst


def estimate_norm(kps: np.ndarray, image_size: int = 128) -> np.ndarray:
    """Estimate 2x3 similarity transform from 5 facial keypoints to ArcFace template."""
    assert kps.shape == (5, 2), f"expected (5, 2) kps, got {kps.shape}"
    dst = get_arcface_dst(image_size)
    M, _ = cv2.estimateAffinePartial2D(
        kps.astype(np.float32), dst, method=cv2.LMEDS
    )
    if M is None:
        M, _ = cv2.estimateAffinePartial2D(kps.astype(np.float32), dst)
    if M is None:
        raise RuntimeError("Failed to estimate similarity transform from keypoints")
    return M.astype(np.float32)


def build_ort_session(
    model_path: str,
    provider: str = "coreml",
    cpu_threads: int = 4,
    cache_dir: Optional[str] = None,
) -> tuple[ort.InferenceSession, list[str]]:
    """Create an ONNX Runtime InferenceSession with CoreML or CPU execution provider."""
    if not os.path.isfile(model_path):
        raise FileNotFoundError(f"ONNX model not found: {model_path}")

    opts = ort.SessionOptions()
    opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
    opts.intra_op_num_threads = cpu_threads
    opts.inter_op_num_threads = 1
    opts.log_severity_level = 3

    available = ort.get_available_providers()
    providers: list = []
    if provider in ("coreml", "coreml_gpu") and "CoreMLExecutionProvider" in available:
        cm_opts = {
            "ModelFormat": "MLProgram",
            "MLComputeUnits": "CPUAndGPU" if provider == "coreml_gpu" else "ALL",
            "RequireStaticInputShapes": "0",
        }
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)
            cm_opts["ModelCacheDirectory"] = cache_dir
        providers.append(("CoreMLExecutionProvider", cm_opts))
        providers.append("CPUExecutionProvider")
    elif provider == "coreml_nn" and "CoreMLExecutionProvider" in available:
        cm_opts = {
            "ModelFormat": "NeuralNetwork",
            "MLComputeUnits": "ALL",
        }
        if cache_dir:
            os.makedirs(cache_dir, exist_ok=True)
            cm_opts["ModelCacheDirectory"] = cache_dir
        providers.append(("CoreMLExecutionProvider", cm_opts))
        providers.append("CPUExecutionProvider")
    else:
        providers.append("CPUExecutionProvider")

    sess = ort.InferenceSession(model_path, sess_options=opts, providers=providers)
    return sess, sess.get_providers()


@dataclass
class DetectedFace:
    bbox: np.ndarray  # (4,) float32 [x1, y1, x2, y2]
    score: float
    kps: np.ndarray  # (5, 2) float32


class SCRFDDetector:
    """Fast SCRFD (det_10g.onnx) 5-keypoint face detector with optional LK tracking."""

    def __init__(
        self,
        model_path: str,
        provider: str = "coreml",
        input_size: tuple[int, int] = (640, 640),
        det_thresh: float = 0.5,
        nms_thresh: float = 0.4,
        cpu_threads: int = 4,
        cache_dir: Optional[str] = None,
    ) -> None:
        self.sess, self.active_providers = build_ort_session(
            model_path, provider=provider, cpu_threads=cpu_threads, cache_dir=cache_dir
        )
        self.input_name = self.sess.get_inputs()[0].name
        self.output_names = [o.name for o in self.sess.get_outputs()]
        self.input_size = input_size  # (w, h)
        self.det_thresh = det_thresh
        self.nms_thresh = nms_thresh
        self.fmc = 3
        self.feat_stride_fpn = [8, 16, 32]
        self.num_anchors = 2
        self._center_cache: dict[tuple[int, int, int], np.ndarray] = {}

        # Optional Lucas-Kanade tracker state for frame-skipping mode
        self._prev_gray: Optional[np.ndarray] = None
        self._prev_face: Optional[DetectedFace] = None
        self._frames_since_det: int = 0

    def reset_tracker(self) -> None:
        self._prev_gray = None
        self._prev_face = None
        self._frames_since_det = 0

    def _get_anchors(self, height: int, width: int, stride: int) -> np.ndarray:
        key = (height, width, stride)
        anchors = self._center_cache.get(key)
        if anchors is None:
            grid = np.stack(np.mgrid[:height, :width][::-1], axis=-1).astype(np.float32)
            grid = (grid * stride).reshape((-1, 2))
            if self.num_anchors > 1:
                grid = np.stack([grid] * self.num_anchors, axis=1).reshape((-1, 2))
            self._center_cache[key] = grid
            anchors = grid
        return anchors

    @staticmethod
    def _nms(dets: np.ndarray, thresh: float) -> list[int]:
        x1, y1, x2, y2, scores = dets[:, 0], dets[:, 1], dets[:, 2], dets[:, 3], dets[:, 4]
        areas = (x2 - x1 + 1.0) * (y2 - y1 + 1.0)
        order = scores.argsort()[::-1]
        keep: list[int] = []
        while order.size > 0:
            i = int(order[0])
            keep.append(i)
            xx1 = np.maximum(x1[i], x1[order[1:]])
            yy1 = np.maximum(y1[i], y1[order[1:]])
            xx2 = np.minimum(x2[i], x2[order[1:]])
            yy2 = np.minimum(y2[i], y2[order[1:]])
            w = np.maximum(0.0, xx2 - xx1 + 1.0)
            h = np.maximum(0.0, yy2 - yy1 + 1.0)
            inter = w * h
            ovr = inter / (areas[i] + areas[order[1:]] - inter)
            inds = np.where(ovr <= thresh)[0]
            order = order[inds + 1]
        return keep

    def detect_largest(self, img_bgr: np.ndarray) -> Optional[DetectedFace]:
        """Run full SCRFD inference and return the largest/highest-confidence face."""
        in_w, in_h = self.input_size
        h, w = img_bgr.shape[:2]
        im_ratio = float(h) / float(w)
        model_ratio = float(in_h) / float(in_w)
        if im_ratio > model_ratio:
            new_h = in_h
            new_w = max(1, int(new_h / im_ratio))
        else:
            new_w = in_w
            new_h = max(1, int(new_w * im_ratio))
        det_scale = float(new_h) / float(h)

        resized = cv2.resize(img_bgr, (new_w, new_h), interpolation=cv2.INTER_LINEAR)
        det_img = np.zeros((in_h, in_w, 3), dtype=np.uint8)
        det_img[:new_h, :new_w, :] = resized

        blob = cv2.dnn.blobFromImage(
            det_img,
            1.0 / 128.0,
            (in_w, in_h),
            (127.5, 127.5, 127.5),
            swapRB=True,
        )
        net_outs = self.sess.run(self.output_names, {self.input_name: blob})

        scores_list: list[np.ndarray] = []
        bboxes_list: list[np.ndarray] = []
        kpss_list: list[np.ndarray] = []

        for idx, stride in enumerate(self.feat_stride_fpn):
            scores = net_outs[idx].reshape(-1)
            bbox_preds = net_outs[idx + self.fmc] * stride
            kps_preds = net_outs[idx + self.fmc * 2] * stride

            pos_inds = np.where(scores >= self.det_thresh)[0]
            if pos_inds.size == 0:
                continue

            fh = in_h // stride
            fw = in_w // stride
            anchors = self._get_anchors(fh, fw, stride)[pos_inds]
            bp = bbox_preds[pos_inds]
            kp = kps_preds[pos_inds]

            x1 = anchors[:, 0] - bp[:, 0]
            y1 = anchors[:, 1] - bp[:, 1]
            x2 = anchors[:, 0] + bp[:, 2]
            y2 = anchors[:, 1] + bp[:, 3]
            bboxes = np.stack([x1, y1, x2, y2], axis=-1)

            kps = np.empty((pos_inds.size, 5, 2), dtype=np.float32)
            for j in range(5):
                kps[:, j, 0] = anchors[:, 0] + kp[:, j * 2]
                kps[:, j, 1] = anchors[:, 1] + kp[:, j * 2 + 1]

            scores_list.append(scores[pos_inds])
            bboxes_list.append(bboxes)
            kpss_list.append(kps)

        if not scores_list:
            return None

        scores_all = np.concatenate(scores_list, axis=0)
        bboxes_all = np.concatenate(bboxes_list, axis=0) / det_scale
        kpss_all = np.concatenate(kpss_list, axis=0) / det_scale

        pre_det = np.hstack([bboxes_all, scores_all[:, None]]).astype(np.float32)
        keep = self._nms(pre_det, self.nms_thresh)
        if not keep:
            return None

        bboxes_k = bboxes_all[keep]
        scores_k = scores_all[keep]
        kpss_k = kpss_all[keep]

        # Pick largest face by area
        areas = (bboxes_k[:, 2] - bboxes_k[:, 0]) * (bboxes_k[:, 3] - bboxes_k[:, 1])
        best = int(np.argmax(areas))
        return DetectedFace(
            bbox=bboxes_k[best].astype(np.float32),
            score=float(scores_k[best]),
            kps=kpss_k[best].astype(np.float32),
        )

    def detect_or_track(
        self, img_bgr: np.ndarray, detect_interval: int = 1
    ) -> Optional[DetectedFace]:
        """Detect every N frames; track 5 keypoints via Lucas-Kanade optical flow in between."""
        if detect_interval <= 1:
            return self.detect_largest(img_bgr)

        # Downscale grayscale to <= 320px width for fast LK flow
        h, w = img_bgr.shape[:2]
        lk_scale = min(1.0, 320.0 / float(w))
        if lk_scale < 1.0:
            small = cv2.resize(
                img_bgr,
                (int(w * lk_scale), int(h * lk_scale)),
                interpolation=cv2.INTER_LINEAR,
            )
            gray = cv2.cvtColor(small, cv2.COLOR_BGR2GRAY)
        else:
            gray = cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY)

        if (
            self._prev_face is not None
            and self._prev_gray is not None
            and self._prev_gray.shape == gray.shape
            and self._frames_since_det < detect_interval - 1
        ):
            p0 = (self._prev_face.kps * lk_scale).reshape(-1, 1, 2).astype(np.float32)
            p1, st, _err = cv2.calcOpticalFlowPyrLK(
                self._prev_gray,
                gray,
                p0,
                None,
                winSize=(15, 15),
                maxLevel=2,
                criteria=(cv2.TERM_CRITERIA_EPS | cv2.TERM_CRITERIA_COUNT, 10, 0.03),
            )
            if p1 is not None and st is not None and int(st.sum()) == 5:
                new_kps = (p1.reshape(5, 2) / lk_scale).astype(np.float32)
                # Sanity check: inter-ocular distance shouldn't collapse or explode
                old_eye = float(np.linalg.norm(self._prev_face.kps[1] - self._prev_face.kps[0]))
                new_eye = float(np.linalg.norm(new_kps[1] - new_kps[0]))
                if old_eye > 4.0 and 0.75 * old_eye <= new_eye <= 1.33 * old_eye:
                    delta = new_kps.mean(axis=0) - self._prev_face.kps.mean(axis=0)
                    new_bbox = self._prev_face.bbox.copy()
                    new_bbox[0::2] += delta[0]
                    new_bbox[1::2] += delta[1]
                    tracked = DetectedFace(
                        bbox=new_bbox,
                        score=self._prev_face.score,
                        kps=new_kps,
                    )
                    self._prev_gray = gray
                    self._prev_face = tracked
                    self._frames_since_det += 1
                    return tracked

        # Full detection refresh
        face = self.detect_largest(img_bgr)
        self._prev_gray = gray
        self._prev_face = face
        self._frames_since_det = 0
        return face


class AsyncFaceTracker:
    """Runs SCRFD det_10g on a background CPU thread while main thread tracks 5 kps via LK flow.

    Eliminates 10ms+ detector spikes from the critical 33ms/frame GPU swap path while still
    re-anchoring keypoints ~60-90 times/sec to prevent drift.
    """

    def __init__(self, detector: SCRFDDetector, det_interval: int = 3) -> None:
        self.detector = detector
        self.det_interval = max(1, int(det_interval))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._pending_frame: Optional[np.ndarray] = None
        self._pending_seq: int = 0
        self._latest_det_face: Optional[DetectedFace] = None
        self._latest_det_seq: int = 0
        self._latest_det_gray: Optional[np.ndarray] = None
        self._last_consumed_det_seq: int = 0

        self._prev_gray: Optional[np.ndarray] = None
        self._prev_face: Optional[DetectedFace] = None
        self._seq: int = 0
        self._stop = False
        self._thread = threading.Thread(target=self._worker, name="scrfd-worker", daemon=True)
        self._thread.start()

    @staticmethod
    def _to_lk_gray(img_bgr: np.ndarray) -> tuple[np.ndarray, float]:
        h, w = img_bgr.shape[:2]
        lk_scale = min(1.0, 320.0 / float(w))
        if lk_scale < 1.0:
            small = cv2.resize(
                img_bgr,
                (int(w * lk_scale), int(h * lk_scale)),
                interpolation=cv2.INTER_LINEAR,
            )
            return cv2.cvtColor(small, cv2.COLOR_BGR2GRAY), lk_scale
        return cv2.cvtColor(img_bgr, cv2.COLOR_BGR2GRAY), 1.0

    def _worker(self) -> None:
        while True:
            with self._cond:
                while not self._stop and self._pending_frame is None:
                    self._cond.wait(timeout=0.1)
                if self._stop:
                    return
                frame = self._pending_frame
                seq = self._pending_seq
                self._pending_frame = None
            face = self.detector.detect_largest(frame)
            gray, _ = self._to_lk_gray(frame)
            with self._lock:
                self._latest_det_face = face
                self._latest_det_seq = seq
                self._latest_det_gray = gray

    def reset(self) -> None:
        with self._lock:
            self._pending_frame = None
            self._latest_det_face = None
            self._latest_det_seq = 0
            self._latest_det_gray = None
            self._last_consumed_det_seq = 0
        self._prev_gray = None
        self._prev_face = None

    def update(self, img_bgr: np.ndarray) -> Optional[DetectedFace]:
        self._seq += 1
        cur_seq = self._seq
        gray, lk_scale = self._to_lk_gray(img_bgr)

        # Submit frame to background detector only every det_interval frames (or if face was lost)
        should_submit = (self._prev_face is None) or (cur_seq % self.det_interval == 1)
        with self._cond:
            if should_submit:
                self._pending_frame = img_bgr
                self._pending_seq = cur_seq
                self._cond.notify()
            det_face = self._latest_det_face
            det_seq = self._latest_det_seq
            det_gray = self._latest_det_gray

        # Bootstrap synchronously on first frame if no detection has ever arrived
        if det_seq == 0 and self._prev_face is None:
            face = self.detector.detect_largest(img_bgr)
            self._prev_gray = gray
            self._prev_face = face
            return face

        # If a newer background detection arrived, re-anchor from it (warped forward via LK to cur frame)
        if det_seq > self._last_consumed_det_seq:
            self._last_consumed_det_seq = det_seq
            if det_face is None:
                self._prev_gray = gray
                self._prev_face = None
                return None
            base_face = det_face
            base_gray = det_gray if (det_gray is not None and det_gray.shape == gray.shape) else None
        else:
            base_face = self._prev_face
            base_gray = self._prev_gray if (self._prev_gray is not None and self._prev_gray.shape == gray.shape) else None

        if base_face is None:
            self._prev_gray = gray
            self._prev_face = None
            return None

        if base_gray is not None:
            p0 = (base_face.kps * lk_scale).reshape(-1, 1, 2).astype(np.float32)
            p1, st, _err = cv2.calcOpticalFlowPyrLK(
                base_gray,
                gray,
                p0,
                None,
                winSize=(15, 15),
                maxLevel=2,
                criteria=(cv2.TERM_CRITERIA_EPS | cv2.TERM_CRITERIA_COUNT, 10, 0.03),
            )
            if p1 is not None and st is not None and int(st.sum()) == 5:
                new_kps = (p1.reshape(5, 2) / lk_scale).astype(np.float32)
                old_eye = float(np.linalg.norm(base_face.kps[1] - base_face.kps[0]))
                new_eye = float(np.linalg.norm(new_kps[1] - new_kps[0]))
                if old_eye > 4.0 and 0.75 * old_eye <= new_eye <= 1.33 * old_eye:
                    delta = new_kps.mean(axis=0) - base_face.kps.mean(axis=0)
                    new_bbox = base_face.bbox.copy()
                    new_bbox[0::2] += delta[0]
                    new_bbox[1::2] += delta[1]
                    tracked = DetectedFace(bbox=new_bbox, score=base_face.score, kps=new_kps)
                    self._prev_gray = gray
                    self._prev_face = tracked
                    return tracked

        self._prev_gray = gray
        self._prev_face = base_face
        return base_face

    def close(self) -> None:
        with self._cond:
            self._stop = True
            self._cond.notify_all()
        self._thread.join(timeout=1.0)


class ArcFaceEncoder:
    """ArcFace (w600k_r50.onnx) 512-D identity embedding extractor."""

    def __init__(
        self,
        model_path: str,
        provider: str = "cpu",
        cpu_threads: int = 4,
    ) -> None:
        self.sess, self.active_providers = build_ort_session(
            model_path, provider=provider, cpu_threads=cpu_threads
        )
        self.input_name = self.sess.get_inputs()[0].name
        self.output_name = self.sess.get_outputs()[0].name

    def embed(self, img_bgr: np.ndarray, kps: np.ndarray) -> np.ndarray:
        """Align to 112x112 and return L2-normalized 512-D embedding (float32)."""
        M = estimate_norm(kps, image_size=112)
        aligned = cv2.warpAffine(img_bgr, M, (112, 112), borderValue=0.0)
        blob = cv2.dnn.blobFromImage(
            aligned,
            1.0 / 127.5,
            (112, 112),
            (127.5, 127.5, 127.5),
            swapRB=True,
        )
        emb = self.sess.run([self.output_name], {self.input_name: blob})[0].reshape(-1).astype(np.float32)
        norm = float(np.linalg.norm(emb))
        if norm < 1e-8:
            raise RuntimeError("ArcFace produced near-zero embedding")
        return emb / norm


class INSwapper:
    """inswapper_128 (_fp16 or fp32) ONNX wrapper."""

    def __init__(
        self,
        model_path: str,
        provider: str = "coreml",
        cpu_threads: int = 4,
        cache_dir: Optional[str] = None,
    ) -> None:
        # Load emap (512x512) from ONNX graph initializer before ORT session
        model = onnx.load(model_path, load_external_data=False)
        emap = numpy_helper.to_array(model.graph.initializer[-1]).astype(np.float32)
        if emap.shape != (512, 512):
            # Fallback search if last initializer isn't emap
            found = None
            for init in reversed(model.graph.initializer):
                arr = numpy_helper.to_array(init)
                if arr.shape == (512, 512):
                    found = arr.astype(np.float32)
                    break
            if found is None:
                raise RuntimeError(f"Could not locate (512, 512) emap initializer in {model_path}")
            emap = found
        self.emap = emap
        del model

        self.sess, self.active_providers = build_ort_session(
            model_path, provider=provider, cpu_threads=cpu_threads, cache_dir=cache_dir
        )
        inputs = self.sess.get_inputs()
        self.target_input_name = inputs[0].name
        self.source_input_name = inputs[1].name
        self.target_dtype = np.float16 if "float16" in inputs[0].type else np.float32
        self.source_dtype = np.float16 if "float16" in inputs[1].type else np.float32
        self.output_name = self.sess.get_outputs()[0].name
        self.input_size = 128

    def prepare_latent(self, source_normed_emb: np.ndarray) -> np.ndarray:
        """Map L2-normalized ArcFace embedding through emap into INSwapper latent space."""
        latent = source_normed_emb.reshape(1, -1).astype(np.float32) @ self.emap
        latent /= np.linalg.norm(latent) + 1e-8
        return latent.astype(self.source_dtype)

    def swap_aligned(self, aligned_bgr_128: np.ndarray, latent: np.ndarray) -> np.ndarray:
        """Run INSwapper on a 128x128 BGR aligned face and return 128x128 BGR uint8."""
        # BGR -> RGB, [0, 1], NCHW
        rgb = aligned_bgr_128[:, :, ::-1].astype(np.float32) * (1.0 / 255.0)
        blob = np.transpose(rgb, (2, 0, 1))[None, ...].astype(self.target_dtype)
        out = self.sess.run(
            [self.output_name],
            {self.target_input_name: blob, self.source_input_name: latent},
        )[0][0]
        # CHW RGB [0, 1] -> HWC BGR uint8
        out_hwc = np.transpose(out.astype(np.float32), (1, 2, 0))
        out_bgr = np.clip(out_hwc[:, :, ::-1] * 255.0, 0.0, 255.0).astype(np.uint8)
        return out_bgr
