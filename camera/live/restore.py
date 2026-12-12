"""CodeFormer 512x512 ONNX face restorer + context keyframe worker on Apple Silicon CoreML EP.

Contract with camera/live/interp.py and camera/live/features.py:
  aligned_128 -> INSwapper -> swapped_128
  -> CodeFormerRestorer (512x512, ffhq or arcface alignment, dynamic fidelity w)
  -> [optional features.apply_keyframe] -> ROIFlowInterpolator.update_keyframe
  -> blend_swapped_face_512 (512x512 inverse affine paste)

Static shape folding:
  Upstream FP16 CodeFormer ONNX ships with symbolic 'batch' dimensions and Shape-derived
  AdaIN constants that cause CoreML E5RT to reject subgraphs and fall back to CPU (~9s).
  `prepare_static_codeformer_onnx` losslessly folds those fixed-[1,3,512,512] shape
  constants once, enabling CoreML MLProgram ALL (ANE+GPU) at ~70ms/frame on M5 Pro.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import threading
import time
from typing import Any, Callable, Optional

import cv2
import numpy as np
import onnx
from onnx import helper, numpy_helper, shape_inference
import onnxruntime as ort

from camera.live.interp import (
    AsyncKeyframeWorker,
    CANVAS_SIZE,
    FeaturesKeyframeFn,
    KeyframeSnapshot,
    ROIFlowInterpolator,
    RestoreFn,
    _BASE_MASK_128,
)

CODEFORMER_SIZE = 512
DEFAULT_W = 0.85
MIN_W = 0.0
MAX_W = 1.0

# Standard facexlib / CodeFormer FFHQ 512x512 5-point landmark template
FFHQ_DST_512 = np.array(
    [
        [192.98138, 239.94708],
        [318.90277, 240.19360],
        [256.63416, 314.01935],
        [201.26117, 371.41043],
        [313.08905, 371.15118],
    ],
    dtype=np.float32,
)


def file_sha256(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def estimate_ffhq_norm(kps: np.ndarray) -> np.ndarray:
    """Estimate 2x3 similarity transform from full-frame 5 keypoints to FFHQ 512x512 template."""
    pts = np.asarray(kps, dtype=np.float32).reshape(5, 2)
    M, _ = cv2.estimateAffinePartial2D(pts, FFHQ_DST_512, method=cv2.LMEDS)
    if M is None:
        M, _ = cv2.estimateAffinePartial2D(pts, FFHQ_DST_512)
    if M is None:
        raise RuntimeError("Failed to estimate FFHQ similarity transform from keypoints")
    return M.astype(np.float32)


def _compose_affine(M_second: np.ndarray, M_first: np.ndarray) -> np.ndarray:
    """Return 2x3 affine matrix representing M_second(M_first(p))."""
    A = np.vstack([M_first.astype(np.float64), [0.0, 0.0, 1.0]])
    B = np.vstack([M_second.astype(np.float64), [0.0, 0.0, 1.0]])
    return (B @ A)[:2, :].astype(np.float32)


def _has_dynamic_input_batch(model_path: str) -> bool:
    m = onnx.load(model_path, load_external_data=False)
    if not m.graph.input:
        return False
    tt = m.graph.input[0].type.tensor_type
    if not tt.HasField("shape") or len(tt.shape.dim) < 4:
        return True
    return any(d.dim_value <= 0 for d in tt.shape.dim)


def prepare_static_codeformer_onnx(src_path: str, dst_path: str) -> str:
    """Losslessly fold Shape-derived constants for fixed [1, 3, 512, 512] CoreML MLProgram execution."""
    if os.path.isfile(dst_path) and not _has_dynamic_input_batch(dst_path):
        return dst_path

    m = onnx.load(src_path)
    x_vi = m.graph.input[0]
    del x_vi.type.tensor_type.shape.dim[:]
    for v in (1, 3, CODEFORMER_SIZE, CODEFORMER_SIZE):
        x_vi.type.tensor_type.shape.dim.add().dim_value = v

    y_outs = [o for o in m.graph.output if o.name == "y"]
    primary_out = y_outs[0] if y_outs else m.graph.output[0]
    del primary_out.type.tensor_type.shape.dim[:]
    for v in (1, 3, CODEFORMER_SIZE, CODEFORMER_SIZE):
        primary_out.type.tensor_type.shape.dim.add().dim_value = v
    del m.graph.output[:]
    m.graph.output.append(primary_out)

    m = shape_inference.infer_shapes(m)
    vi_types = {
        v.name: v.type.tensor_type.elem_type
        for v in list(m.graph.value_info) + list(m.graph.input) + list(m.graph.output)
    }

    init_names = {i.name for i in m.graph.initializer}
    const_tensors = set(init_names)
    const_nodes: set[int] = set()
    for idx, n in enumerate(m.graph.node):
        if n.op_type in ("Constant", "Shape"):
            const_nodes.add(idx)
            const_tensors.update(n.output)
        elif all((inp == "" or inp in const_tensors) for inp in n.input):
            const_nodes.add(idx)
            const_tensors.update(n.output)

    frontier: set[str] = set()
    for idx, n in enumerate(m.graph.node):
        if idx not in const_nodes:
            for inp in n.input:
                if inp in const_tensors and inp not in init_names:
                    frontier.add(inp)

    if frontier:
        m_probe = onnx.ModelProto()
        m_probe.CopyFrom(m)
        existing_outs = {o.name for o in m_probe.graph.output}
        frontier_list = sorted(frontier)
        for name in frontier_list:
            et = vi_types.get(name, onnx.TensorProto.FLOAT)
            if et == onnx.TensorProto.UNDEFINED:
                et = onnx.TensorProto.INT64
            if name not in existing_outs:
                m_probe.graph.output.append(helper.make_tensor_value_info(name, et, None))

        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_DISABLE_ALL
        opts.intra_op_num_threads = 4
        sess_probe = ort.InferenceSession(
            m_probe.SerializeToString(),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )

        x_in = sess_probe.get_inputs()[0]
        x_dtype = np.float16 if "float16" in x_in.type else np.float32
        feed: dict[str, np.ndarray] = {
            x_in.name: np.zeros((1, 3, CODEFORMER_SIZE, CODEFORMER_SIZE), dtype=x_dtype)
        }
        if len(sess_probe.get_inputs()) > 1:
            w_in = sess_probe.get_inputs()[1]
            w_dtype = (
                np.float64
                if "double" in w_in.type
                else (np.float16 if "float16" in w_in.type else np.float32)
            )
            feed[w_in.name] = np.array(DEFAULT_W, dtype=w_dtype)

        vals = sess_probe.run(frontier_list, feed)
        new_nodes = [n for idx, n in enumerate(m.graph.node) if idx not in const_nodes]
        del m.graph.node[:]
        m.graph.node.extend(new_nodes)

        for name, arr in zip(frontier_list, vals):
            if name not in init_names:
                m.graph.initializer.append(numpy_helper.from_array(np.asarray(arr), name=name))

        used: set[str] = {primary_out.name}
        for n in m.graph.node:
            used.update(n.input)
        kept = [i for i in m.graph.initializer if i.name in used]
        del m.graph.initializer[:]
        m.graph.initializer.extend(kept)

    del m.graph.value_info[:]
    m = shape_inference.infer_shapes(m)

    Path(dst_path).parent.mkdir(parents=True, exist_ok=True)
    tmp_path = f"{dst_path}.tmp"
    onnx.save(m, tmp_path)
    os.replace(tmp_path, dst_path)
    return dst_path


class CodeFormerRestorer:
    """Thread-safe CodeFormer 512x512 ONNX restorer with dynamic fidelity weight `w`."""

    def __init__(
        self,
        model_path: str,
        *,
        fidelity_w: float = DEFAULT_W,
        blend_alpha: float = 1.0,
        align_mode: str = "ffhq",
        detail_sigma: float = 2.5,
        detail_gain: float = 1.50,
        provider: str = "coreml",
        cpu_threads: int = 4,
        cache_dir: Optional[str] = None,
        auto_static: bool = True,
    ) -> None:
        if not os.path.isfile(model_path):
            raise FileNotFoundError(f"CodeFormer ONNX model not found: {model_path}")

        self.source_model_path = model_path
        self.fidelity_w = float(np.clip(fidelity_w, MIN_W, MAX_W))
        self.blend_alpha = float(np.clip(blend_alpha, 0.0, 1.0))
        self.align_mode = align_mode if align_mode in ("ffhq", "arcface") else "arcface"
        self.detail_sigma = float(max(0.0, detail_sigma))
        self.detail_gain = float(max(0.0, detail_gain))
        self.provider = provider
        self.fallback_count: int = 0
        self._lock = threading.Lock()

        resolved_path = model_path
        if auto_static and provider.startswith("coreml") and _has_dynamic_input_batch(model_path):
            p = Path(model_path)
            static_candidate = str(p.with_name(f"{p.stem}_static{p.suffix}"))
            resolved_path = prepare_static_codeformer_onnx(model_path, static_candidate)
        self.model_path = resolved_path

        opts = ort.SessionOptions()
        opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        opts.intra_op_num_threads = max(1, int(cpu_threads))
        opts.inter_op_num_threads = 1
        opts.log_severity_level = 3

        available = ort.get_available_providers()
        providers: list = []
        if provider in ("coreml", "coreml_all", "coreml_gpu") and "CoreMLExecutionProvider" in available:
            cm_opts: dict[str, str] = {
                "ModelFormat": "MLProgram",
                "MLComputeUnits": "CPUAndGPU" if provider == "coreml_gpu" else "ALL",
                "RequireStaticInputShapes": "0",
            }
            if cache_dir:
                tag = file_sha256(resolved_path)[:10]
                cdir = os.path.join(cache_dir, f"codeformer_{cm_opts['MLComputeUnits'].lower()}_{tag}")
                os.makedirs(cdir, exist_ok=True)
                cm_opts["ModelCacheDirectory"] = cdir
            providers.append(("CoreMLExecutionProvider", cm_opts))
            providers.append("CPUExecutionProvider")
        elif provider == "coreml_nn" and "CoreMLExecutionProvider" in available:
            cm_opts = {"ModelFormat": "NeuralNetwork", "MLComputeUnits": "ALL"}
            if cache_dir:
                cdir = os.path.join(cache_dir, "codeformer_nn")
                os.makedirs(cdir, exist_ok=True)
                cm_opts["ModelCacheDirectory"] = cdir
            providers.append(("CoreMLExecutionProvider", cm_opts))
            providers.append("CPUExecutionProvider")
        else:
            providers.append("CPUExecutionProvider")

        self.sess = ort.InferenceSession(resolved_path, sess_options=opts, providers=providers)
        self.active_providers = self.sess.get_providers()

        inputs = self.sess.get_inputs()
        self.x_name = inputs[0].name
        self.x_dtype = np.float16 if "float16" in inputs[0].type else np.float32

        self.w_name: Optional[str] = None
        self.w_dtype = np.float64
        self.w_shape: list[int] = []
        if len(inputs) > 1:
            w_in = inputs[1]
            self.w_name = w_in.name
            if "double" in w_in.type:
                self.w_dtype = np.float64
            elif "float16" in w_in.type:
                self.w_dtype = np.float16
            else:
                self.w_dtype = np.float32
            self.w_shape = [int(d) if isinstance(d, int) and d > 0 else 1 for d in (w_in.shape or [])]
        self.has_w_input: bool = self.w_name is not None

        outs = self.sess.get_outputs()
        y_names = [o.name for o in outs if o.name == "y"]
        self.output_name = y_names[0] if y_names else outs[0].name

    def _make_w_tensor(self, w: float) -> np.ndarray:
        val = float(np.clip(w, MIN_W, MAX_W))
        if not self.w_shape:
            return np.array(val, dtype=self.w_dtype)
        return np.full(self.w_shape, val, dtype=self.w_dtype)

    def warmup(self, runs: int = 2, w: Optional[float] = None) -> list[float]:
        dummy = np.zeros((CODEFORMER_SIZE, CODEFORMER_SIZE, 3), dtype=np.uint8)
        times: list[float] = []
        for _ in range(max(1, int(runs))):
            _, ms = self.restore_aligned_512(dummy, w=w)
            times.append(ms)
        return times

    def restore_aligned_512(
        self,
        face_bgr: np.ndarray,
        *,
        w: Optional[float] = None,
    ) -> tuple[np.ndarray, float]:
        """Run CodeFormer on a 512x512 (or 128x128 upsampled) BGR aligned face."""
        t0 = time.perf_counter_ns()
        if face_bgr.shape[0] != CODEFORMER_SIZE or face_bgr.shape[1] != CODEFORMER_SIZE:
            face_512 = cv2.resize(
                face_bgr, (CODEFORMER_SIZE, CODEFORMER_SIZE), interpolation=cv2.INTER_CUBIC
            )
        else:
            face_512 = face_bgr

        rgb = face_512[:, :, ::-1].astype(np.float32) * (1.0 / 127.5) - 1.0
        blob = np.ascontiguousarray(np.transpose(rgb, (2, 0, 1))[None, ...], dtype=self.x_dtype)

        feed: dict[str, np.ndarray] = {self.x_name: blob}
        if self.w_name is not None:
            feed[self.w_name] = self._make_w_tensor(self.fidelity_w if w is None else w)

        with self._lock:
            out = self.sess.run([self.output_name], feed)[0][0]

        out_hwc = np.transpose(out.astype(np.float32), (1, 2, 0))
        out_bgr = np.clip((out_hwc[:, :, ::-1] + 1.0) * 127.5, 0.0, 255.0).astype(np.uint8)
        if not np.isfinite(out_hwc).all():
            self.fallback_count += 1
            return np.ascontiguousarray(face_512), (time.perf_counter_ns() - t0) / 1e6
        return np.ascontiguousarray(out_bgr), (time.perf_counter_ns() - t0) / 1e6

    def restore_swapped_face(
        self,
        swapped_128: np.ndarray,
        *,
        frame_bgr: Optional[np.ndarray] = None,
        kps: Optional[np.ndarray] = None,
        M_512: Optional[np.ndarray] = None,
        w: Optional[float] = None,
        alpha: Optional[float] = None,
    ) -> tuple[np.ndarray, float]:
        """Restore swapped_128 into canonical ArcFace 512x512 BGR space.

        In 'ffhq' mode (when frame_bgr, kps, M_512 are provided), composites swapped_128
        onto the real FFHQ-aligned 512x512 context crop so CodeFormer sees natural hairline
        and jaw framing, then maps the restored face cleanly back to ArcFace 512x512.
        """
        t0 = time.perf_counter_ns()
        bicubic_512 = cv2.resize(
            swapped_128, (CODEFORMER_SIZE, CODEFORMER_SIZE), interpolation=cv2.INTER_CUBIC
        )
        eff_alpha = self.blend_alpha if alpha is None else float(np.clip(alpha, 0.0, 1.0))

        try:
            if (
                self.align_mode == "ffhq"
                and frame_bgr is not None
                and kps is not None
                and M_512 is not None
            ):
                M_ffhq = estimate_ffhq_norm(kps)
                IM_ffhq = cv2.invertAffineTransform(M_ffhq)
                M_128 = M_512.astype(np.float32) * (128.0 / float(CANVAS_SIZE))
                IM_128 = cv2.invertAffineTransform(M_128)
                M_128_to_ffhq = _compose_affine(M_ffhq, IM_128)
                M_ffhq_to_arc = _compose_affine(M_512, IM_ffhq)

                # Build FFHQ 512 context crop directly without copying full camera frame
                ffhq_bg = cv2.warpAffine(
                    frame_bgr,
                    M_ffhq,
                    (CODEFORMER_SIZE, CODEFORMER_SIZE),
                    flags=cv2.INTER_LINEAR,
                    borderMode=cv2.BORDER_REFLECT_101,
                )
                sw_in_ffhq = cv2.warpAffine(
                    swapped_128,
                    M_128_to_ffhq,
                    (CODEFORMER_SIZE, CODEFORMER_SIZE),
                    flags=cv2.INTER_CUBIC,
                    borderMode=cv2.BORDER_REFLECT_101,
                )
                mask_in_ffhq = cv2.warpAffine(
                    _BASE_MASK_128,
                    M_128_to_ffhq,
                    (CODEFORMER_SIZE, CODEFORMER_SIZE),
                    flags=cv2.INTER_LINEAR,
                    borderMode=cv2.BORDER_CONSTANT,
                    borderValue=0.0,
                )
                inv_mask = cv2.subtract(1.0, mask_in_ffhq)
                ffhq_in = cv2.blendLinear(sw_in_ffhq, ffhq_bg, mask_in_ffhq, inv_mask)

                restored_ffhq, _ = self.restore_aligned_512(ffhq_in, w=w)
                restored_arc = cv2.warpAffine(
                    restored_ffhq,
                    M_ffhq_to_arc,
                    (CANVAS_SIZE, CANVAS_SIZE),
                    flags=cv2.INTER_CUBIC,
                    borderMode=cv2.BORDER_REFLECT_101,
                )
            else:
                restored_arc, _ = self.restore_aligned_512(bicubic_512, w=w)

            # Identity-preserving frequency fusion: keep inswapper low-freq facial geometry
            # while injecting CodeFormer 512 high-frequency detail (lashes, brows, iris, lips).
            if self.detail_sigma > 0.0 and self.detail_gain > 0.0:
                low_base = cv2.GaussianBlur(bicubic_512, (0, 0), self.detail_sigma)
                low_cf = cv2.GaussianBlur(restored_arc, (0, 0), self.detail_sigma)
                # Pure uint8 NEON path: fused = clamp(low_base + gain*(restored - low_cf), 0, 255)
                hf_shift = cv2.addWeighted(
                    restored_arc, self.detail_gain, low_cf, -self.detail_gain, 128.0
                )
                restored_arc = cv2.addWeighted(low_base, 1.0, hf_shift, 1.0, -128.0)

            if eff_alpha < 0.999:
                restored_arc = cv2.addWeighted(
                    restored_arc, eff_alpha, bicubic_512, 1.0 - eff_alpha, 0.0
                )
            return np.ascontiguousarray(restored_arc), (time.perf_counter_ns() - t0) / 1e6
        except Exception:
            self.fallback_count += 1
            return np.ascontiguousarray(bicubic_512), (time.perf_counter_ns() - t0) / 1e6


class ContextKeyframeWorker(AsyncKeyframeWorker):
    """AsyncKeyframeWorker subclass passing full frame + keypoints context to CodeFormerRestorer."""

    def __init__(
        self,
        interpolator: ROIFlowInterpolator,
        swap_128_fn: Callable[[np.ndarray], tuple[np.ndarray, float]],
        *,
        restorer: CodeFormerRestorer,
        restore_fn: Optional[RestoreFn] = None,
        features_keyframe_cb: Optional[FeaturesKeyframeFn] = None,
        on_thread_start: Optional[Callable[[], None]] = None,
    ) -> None:
        self.restorer = restorer
        super().__init__(
            interpolator,
            swap_128_fn,
            restore_fn=restore_fn,
            features_keyframe_cb=features_keyframe_cb,
            on_thread_start=on_thread_start,
        )

    def run_sync(
        self,
        frame_bgr: np.ndarray,
        kps: np.ndarray,
        M_512: np.ndarray,
        frame_idx: int,
        rx_ts_ns: int,
    ) -> tuple[KeyframeSnapshot, dict[str, float]]:
        t0 = time.perf_counter_ns()
        orig_512 = cv2.warpAffine(
            frame_bgr,
            M_512,
            (CANVAS_SIZE, CANVAS_SIZE),
            flags=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REFLECT_101,
        )
        M_128 = M_512 * (128.0 / float(CANVAS_SIZE))
        aligned_128 = cv2.warpAffine(frame_bgr, M_128, (128, 128), borderValue=0.0)

        swapped_128, swap_ms = self._swap_128_fn(aligned_128)

        if self._restore_fn is not None:
            face_512, restore_ms = self._restore_fn(swapped_128)
        else:
            face_512, restore_ms = self.restorer.restore_swapped_face(
                swapped_128,
                frame_bgr=frame_bgr,
                kps=kps,
                M_512=M_512,
            )

        feat_ms = 0.0
        meta: dict[str, Any] = {
            "M_512": M_512,
            "is_interpolated": False,
            "frame_idx": int(frame_idx),
            "restored": True,
            "restore_w": self.restorer.fidelity_w,
        }
        if self._features_keyframe_cb is not None:
            tf0 = time.perf_counter_ns()
            face_512 = self._features_keyframe_cb(face_512, orig_512, kps, meta)
            feat_ms = (time.perf_counter_ns() - tf0) / 1e6

        snap = self.interpolator.update_keyframe(
            face_512=face_512,
            orig_512=orig_512,
            kps=kps,
            M_512=M_512,
            frame_idx=frame_idx,
            timestamp_ns=rx_ts_ns,
            meta=meta,
        )
        total_ms = (time.perf_counter_ns() - t0) / 1e6
        timings = {
            "swap": float(swap_ms),
            "restore": float(restore_ms),
            "features_kf": float(feat_ms),
            "keyframe_total": float(total_ms),
        }
        with self._lock:
            self._last_timings = timings
        return snap, timings
