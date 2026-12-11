#!/usr/bin/env python3
"""Stage A benchmark: 300-frame live webcam face-swap with per-stage timing breakdown.

Usage:
  ~/faceswap/venv/bin/python camera/live/bench.py \
      --source-face /Users/mima0000/Downloads/face.jpg \
      --resolutions 640x480,960x720,1280x720 \
      --frames 300 --provider coreml
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import sys
import threading
import time
from pathlib import Path

import cv2
import numpy as np

# Allow running directly as a script from repo root
REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from camera.live.blend import blend_swapped_face
from camera.live.models import ArcFaceEncoder, AsyncFaceTracker, INSwapper, SCRFDDetector, estimate_norm
from camera.live.transport import DoubleBufferFileWriter, JpegEncoder, ShmBgraWriter


class LatestFrameCamera:
    """Dedicated AVFoundation capture thread keeping only the newest frame + capture timestamp."""

    def __init__(self, device: int, width: int, height: int, fps: int = 30) -> None:
        self.width = width
        self.height = height
        self._cap = open_camera(device, width, height, fps=fps)
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._frame: np.ndarray | None = None
        self._ts_ns: int = 0
        self._seq: int = 0
        self._stop = False
        self._thread = threading.Thread(target=self._loop, name="cam-capture", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while not self._stop:
            ok, f = self._cap.read()
            if not ok or f is None:
                time.sleep(0.002)
                continue
            if f.shape[1] != self.width or f.shape[0] != self.height:
                f = cv2.resize(f, (self.width, self.height), interpolation=cv2.INTER_AREA)
            ts = time.perf_counter_ns()
            with self._cond:
                self._frame = f
                self._ts_ns = ts
                self._seq += 1
                self._cond.notify_all()

    def read_next(self, last_seq: int, timeout: float = 1.0) -> tuple[np.ndarray, int, int]:
        with self._cond:
            self._cond.wait_for(lambda: self._seq > last_seq or self._stop, timeout=timeout)
            if self._frame is None:
                raise RuntimeError("Timed out waiting for camera frame")
            return self._frame, self._ts_ns, self._seq

    def release(self) -> None:
        self._stop = True
        with self._cond:
            self._cond.notify_all()
        self._thread.join(timeout=1.5)
        self._cap.release()


class AsyncVideoWriter:
    """Offloads preview.mp4 H.264 encoding off the live loop so it doesn't stall frame pacing."""

    def __init__(self, path: Path, width: int, height: int, fps: float = 30.0) -> None:
        fourcc = cv2.VideoWriter_fourcc(*"avc1")
        self._vw = cv2.VideoWriter(str(path), fourcc, fps, (width, height))
        if not self._vw.isOpened():
            fourcc = cv2.VideoWriter_fourcc(*"mp4v")
            self._vw = cv2.VideoWriter(str(path), fourcc, fps, (width, height))
        self._q: queue.Queue[np.ndarray | None] = queue.Queue(maxsize=64)
        self._thread = threading.Thread(target=self._loop, name="mp4-writer", daemon=True)
        self._thread.start()

    def _loop(self) -> None:
        while True:
            item = self._q.get()
            if item is None:
                return
            self._vw.write(item)

    def write(self, frame: np.ndarray) -> None:
        try:
            self._q.put_nowait(frame.copy())
        except queue.Full:
            pass

    def release(self) -> None:
        self._q.put(None)
        self._thread.join(timeout=5.0)
        self._vw.release()


def parse_resolutions(spec: str) -> list[tuple[int, int]]:
    out = []
    for part in spec.split(","):
        part = part.strip().lower()
        if not part:
            continue
        w_s, h_s = part.split("x")
        out.append((int(w_s), int(h_s)))
    return out


def pct(arr: list[float], p: float) -> float:
    if not arr:
        return float("nan")
    return float(np.percentile(np.asarray(arr, dtype=np.float64), p))


def mean_ms(arr: list[float]) -> float:
    return float(np.mean(arr)) if arr else float("nan")


def open_camera(device: int, width: int, height: int, fps: int = 30) -> cv2.VideoCapture:
    cap = cv2.VideoCapture(device, cv2.CAP_AVFOUNDATION)
    if not cap.isOpened():
        raise RuntimeError(f"Failed to open webcam device={device} via AVFoundation (TCC denied?)")
    cap.set(cv2.CAP_PROP_FRAME_WIDTH, width)
    cap.set(cv2.CAP_PROP_FRAME_HEIGHT, height)
    cap.set(cv2.CAP_PROP_FPS, fps)
    cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
    return cap


def run_single_resolution(
    *,
    width: int,
    height: int,
    frames: int,
    warmup: int,
    device: int,
    detector: SCRFDDetector,
    swapper: INSwapper,
    latent: np.ndarray,
    det_interval: int,
    async_det: bool,
    transport_mode: str,
    jpeg_quality: int,
    hf_weight: float,
    hf_sigma: float,
    unsharp: float,
    out_dir: Path,
    write_preview: bool,
    save_sample_frames: bool,
) -> dict:
    cam = LatestFrameCamera(device, width, height, fps=30)
    tracker = AsyncFaceTracker(detector) if async_det else None
    detector.reset_tracker()

    last_seq = 0
    # Warmup camera auto-exposure & CoreML/ORT graph caches
    for _ in range(warmup):
        f, _ts, last_seq = cam.read_next(last_seq)
        face = tracker.update(f) if tracker is not None else detector.detect_or_track(f, detect_interval=det_interval)
        if face is not None:
            M = estimate_norm(face.kps, 128)
            aligned = cv2.warpAffine(f, M, (128, 128), borderValue=0.0)
            swapped = swapper.swap_aligned(aligned, latent)
            _ = blend_swapped_face(f, swapped, M, hf_weight=hf_weight, hf_sigma=hf_sigma, unsharp_amount=unsharp)

    encoder = JpegEncoder(quality=jpeg_quality)
    shm_writer = None
    file_writer = None
    if transport_mode == "shm":
        shm_writer = ShmBgraWriter(str(out_dir / f"live_{width}x{height}.shm"), width, height)
    else:
        file_writer = DoubleBufferFileWriter(str(out_dir / f"live_{width}x{height}.jpg"))

    vw = None
    preview_path = None
    if write_preview:
        preview_path = out_dir / f"preview_{width}x{height}.mp4"
        vw = AsyncVideoWriter(preview_path, width, height, fps=30.0)

    t_cap: list[float] = []
    t_det: list[float] = []
    t_swap: list[float] = []
    t_blend: list[float] = []
    t_enc: list[float] = []
    t_trans: list[float] = []
    t_e2e: list[float] = []  # true glass-to-transport latency (t_done - t_frame_captured)
    t_loop: list[float] = []
    payload_sizes: list[int] = []
    face_hits = 0
    dropped_cam_frames = 0
    saved_sample = False

    t_wall_start = time.perf_counter()

    for idx in range(frames):
        ns0 = time.perf_counter_ns()
        raw, cap_ts_ns, seq = cam.read_next(last_seq)
        if seq > last_seq + 1:
            dropped_cam_frames += (seq - last_seq - 1)
        last_seq = seq
        ns1 = time.perf_counter_ns()

        face = tracker.update(raw) if tracker is not None else detector.detect_or_track(raw, detect_interval=det_interval)
        if face is not None:
            face_hits += 1
            M = estimate_norm(face.kps, 128)
            aligned = cv2.warpAffine(raw, M, (128, 128), borderValue=0.0)
            ns2 = time.perf_counter_ns()

            swapped = swapper.swap_aligned(aligned, latent)
            ns3 = time.perf_counter_ns()

            if save_sample_frames and not saved_sample and idx >= frames // 3:
                orig_copy = raw.copy()
                out_frame = blend_swapped_face(
                    raw,
                    swapped,
                    M,
                    hf_weight=hf_weight,
                    hf_sigma=hf_sigma,
                    unsharp_amount=unsharp,
                    in_place=False,
                )
                cv2.imwrite(str(out_dir / f"sample_orig_{width}x{height}.png"), orig_copy)
                cv2.imwrite(str(out_dir / f"sample_swap_{width}x{height}.png"), out_frame)
                saved_sample = True
            else:
                out_frame = blend_swapped_face(
                    raw,
                    swapped,
                    M,
                    hf_weight=hf_weight,
                    hf_sigma=hf_sigma,
                    unsharp_amount=unsharp,
                    in_place=False,
                )
            ns4 = time.perf_counter_ns()
        else:
            ns2 = time.perf_counter_ns()
            ns3 = ns2
            out_frame = raw
            ns4 = ns2

        if transport_mode == "shm":
            ns5 = ns4
            nbytes = shm_writer.write_bgr(out_frame)
            ns6 = time.perf_counter_ns()
        else:
            jpg = encoder.encode(out_frame)
            ns5 = time.perf_counter_ns()
            nbytes = file_writer.write(jpg)
            ns6 = time.perf_counter_ns()

        if vw is not None:
            vw.write(out_frame)

        c_ms = (ns1 - cap_ts_ns) / 1e6  # handoff latency after AVFoundation frame arrival
        d_ms = (ns2 - ns1) / 1e6
        s_ms = (ns3 - ns2) / 1e6
        b_ms = (ns4 - ns3) / 1e6
        e_ms = (ns5 - ns4) / 1e6
        tr_ms = (ns6 - ns5) / 1e6
        e2e_ms = (ns6 - cap_ts_ns) / 1e6  # true capture-ready -> transport-done latency
        loop_ms = (ns6 - ns0) / 1e6

        t_cap.append(c_ms)
        t_det.append(d_ms)
        t_swap.append(s_ms)
        t_blend.append(b_ms)
        t_enc.append(e_ms)
        t_trans.append(tr_ms)
        t_e2e.append(e2e_ms)
        t_loop.append(loop_ms)
        payload_sizes.append(nbytes)

    wall_s = time.perf_counter() - t_wall_start
    cam.release()
    if tracker is not None:
        tracker.close()
    if vw is not None:
        vw.release()
    if shm_writer is not None:
        shm_writer.close()

    n_done = len(t_e2e)
    fps_wall = n_done / wall_s if wall_s > 0 else 0.0
    mean_e2e = mean_ms(t_e2e)
    max_compute_fps = 1000.0 / mean_e2e if mean_e2e > 0 else 0.0

    def stage_stat(arr: list[float]) -> dict:
        m = mean_ms(arr)
        return {
            "mean_ms": round(m, 3),
            "p50_ms": round(pct(arr, 50), 3),
            "p95_ms": round(pct(arr, 95), 3),
            "pct_e2e": round(100.0 * m / mean_e2e, 1) if mean_e2e > 0 else 0.0,
        }

    return {
        "resolution": f"{width}x{height}",
        "frames": n_done,
        "face_detected_frames": face_hits,
        "dropped_cam_frames": dropped_cam_frames,
        "wall_s": round(wall_s, 3),
        "steady_fps": round(fps_wall, 2),
        "compute_max_fps": round(max_compute_fps, 2),
        "e2e_p50_ms": round(pct(t_e2e, 50), 2),
        "e2e_p95_ms": round(pct(t_e2e, 95), 2),
        "e2e_p99_ms": round(pct(t_e2e, 99), 2),
        "loop_p50_ms": round(pct(t_loop, 50), 2),
        "loop_p95_ms": round(pct(t_loop, 95), 2),
        "payload_kb_mean": round(float(np.mean(payload_sizes)) / 1024.0, 1) if payload_sizes else 0.0,
        "encoder_backend": encoder.backend if transport_mode == "jpeg" else "shm_bgra",
        "preview_path": str(preview_path) if preview_path else None,
        "stages": {
            "capture": stage_stat(t_cap),
            "detect_align": stage_stat(t_det),
            "swap": stage_stat(t_swap),
            "blend": stage_stat(t_blend),
            "encode": stage_stat(t_enc),
            "transport": stage_stat(t_trans),
        },
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-face", default="/Users/mima0000/Downloads/face.jpg")
    ap.add_argument("--models-dir", default=os.path.expanduser("~/faceswap/models"))
    ap.add_argument("--resolutions", default="640x480,960x720,1280x720")
    ap.add_argument("--frames", type=int, default=300)
    ap.add_argument("--warmup", type=int, default=20)
    ap.add_argument("--device", type=int, default=0)
    ap.add_argument("--provider", choices=["coreml", "coreml_gpu", "coreml_nn", "cpu"], default="coreml_gpu")
    ap.add_argument("--det-provider", choices=["coreml", "coreml_gpu", "coreml_nn", "cpu"], default=None)
    ap.add_argument("--det-size", type=int, default=640)
    ap.add_argument("--det-interval", type=int, default=1)
    ap.add_argument("--async-det", action="store_true")
    ap.add_argument("--cpu-threads", type=int, default=4)
    ap.add_argument("--transport", choices=["jpeg", "shm"], default="jpeg")
    ap.add_argument("--jpeg-quality", type=int, default=85)
    ap.add_argument("--hf-weight", type=float, default=0.35)
    ap.add_argument("--hf-sigma", type=float, default=2.0)
    ap.add_argument("--unsharp", type=float, default=0.0)
    ap.add_argument("--out-dir", default="/tmp/faceswap_bench")
    ap.add_argument("--write-preview", action="store_true")
    ap.add_argument("--save-samples", action="store_true")
    args = ap.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    models_dir = Path(args.models_dir)
    cache_dir = str(Path(os.path.expanduser("~/faceswap/coreml_cache")))

    det_prov = args.det_provider or args.provider
    det_path = str(models_dir / "det_10g.onnx")
    rec_path = str(models_dir / "w600k_r50.onnx")
    swap_path = str(models_dir / "inswapper_128_fp16.onnx")

    print(f"[init] det={det_prov}({args.det_size}) swap={args.provider} det_interval={args.det_interval} transport={args.transport}")
    detector = SCRFDDetector(
        det_path,
        provider=det_prov,
        input_size=(args.det_size, args.det_size),
        cpu_threads=args.cpu_threads,
        cache_dir=cache_dir,
    )
    arcface = ArcFaceEncoder(rec_path, provider="cpu", cpu_threads=args.cpu_threads)
    swapper = INSwapper(
        swap_path,
        provider=args.provider,
        cpu_threads=args.cpu_threads,
        cache_dir=cache_dir,
    )
    print(f"[providers] det={detector.active_providers} swap={swapper.active_providers}")

    src_img = cv2.imread(args.source_face)
    if src_img is None:
        sys.exit(f"[err] Cannot read source face image: {args.source_face}")
    src_face = detector.detect_largest(src_img)
    if src_face is None:
        sys.exit(f"[err] No face detected in source image: {args.source_face}")
    src_emb = arcface.embed(src_img, src_face.kps)
    latent = swapper.prepare_latent(src_emb)
    print(f"[source] {args.source_face} score={src_face.score:.3f} emb_norm={float(np.linalg.norm(src_emb)):.4f}")

    results = []
    for w, h in parse_resolutions(args.resolutions):
        print(f"\n[run] {w}x{h} x {args.frames} frames ...")
        res = run_single_resolution(
            width=w,
            height=h,
            frames=args.frames,
            warmup=args.warmup,
            device=args.device,
            detector=detector,
            swapper=swapper,
            latent=latent,
            det_interval=args.det_interval,
            async_det=args.async_det,
            transport_mode=args.transport,
            jpeg_quality=args.jpeg_quality,
            hf_weight=args.hf_weight,
            hf_sigma=args.hf_sigma,
            unsharp=args.unsharp,
            out_dir=out_dir,
            write_preview=args.write_preview,
            save_sample_frames=args.save_samples,
        )
        results.append(res)
        st = res["stages"]
        print(
            f"  FPS={res['steady_fps']} (compute_max={res['compute_max_fps']}) "
            f"face_hits={res['face_detected_frames']}/{res['frames']} dropped={res['dropped_cam_frames']} "
            f"e2e p50/p95={res['e2e_p50_ms']}/{res['e2e_p95_ms']}ms "
            f"loop p50/p95={res['loop_p50_ms']}/{res['loop_p95_ms']}ms "
            f"payload={res['payload_kb_mean']}KB"
        )
        for k in ("capture", "detect_align", "swap", "blend", "encode", "transport"):
            s = st[k]
            print(
                f"    {k:13s}: mean={s['mean_ms']:6.2f}ms  p95={s['p95_ms']:6.2f}ms  "
                f"e2e%={s['pct_e2e']:5.1f}%"
            )

    summary = {
        "config": vars(args),
        "det_providers": detector.active_providers,
        "swap_providers": swapper.active_providers,
        "results": results,
    }
    report_path = out_dir / "bench_report.json"
    report_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(f"\n[saved] {report_path}")


if __name__ == "__main__":
    main()
