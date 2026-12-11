#!/usr/bin/env python3
"""Guided 9-segment action recorder backed by CamCapture.app (TCP 127.0.0.1:18766).

Reuses the already TCC-authorized CamCapture.app loopback stream without touching
AVFoundation directly (no macOS camera permission prompt).

Captures 9 segments aligned to the existing pack schema:
  - idle  : ~2.0s @ 30fps -> 16 frames (ping-pong closed loop)
  - blink, down, left, mouth, nod, right, turn, up:
            ~2.5s @ 30fps -> 32 uniformly sampled frames each

Output layout:
  ~/faceswap/recordings/<batch>/
    idle/frame_0000.jpg .. frame_0015.jpg
    blink/frame_0000.jpg .. frame_0031.jpg
    ... (8 actions total)
    raw/<segment>.mp4   (original H.264 1280x720@30fps clips)
    meta.json           (per-segment start/end timestamps, frame counts, mp4 paths, loop seam metric)
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Optional
from urllib.parse import urlparse

import cv2
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from camera.live.diffusion_metrics import (
    ACTION_MIN_ADJ_COS,
    IDLE_MAX_FRAME_DIFF,
    IDLE_MIN_ADJ_COS,
    compute_interframe_metrics,
    compute_segment_embedding_continuity,
)
from camera.live.transport import JpegEncoder

DEFAULT_BRIDGE_URL = "tcp://127.0.0.1:18766"
DEFAULT_OUT_ROOT = os.path.expanduser("~/faceswap/recordings")
REQUIRED_ACTIONS = ("blink", "down", "left", "mouth", "nod", "right", "turn", "up")
ALL_SEGMENTS = ("idle", *REQUIRED_ACTIONS)

EXPECTED_IDLE_FRAMES = 16
EXPECTED_ACTION_FRAMES = 32
DEFAULT_WIDTH = 1280
DEFAULT_HEIGHT = 720
DEFAULT_FPS = 30

SEGMENT_PROMPTS = {
    "idle": "自然正视镜头，保持轻微呼吸/静止（2秒，生成闭合循环）",
    "blink": "正视镜头自然眨眼 1-2 次",
    "down": "缓慢低头再抬回正中",
    "left": "缓慢向左转头再转回正中",
    "mouth": "自然张嘴再闭合（像说“啊”）",
    "nod": "自然点头 1-2 次再回正中",
    "right": "缓慢向右转头再转回正中",
    "turn": "先左后右小幅转头再回正中",
    "up": "缓慢抬头再低回正中",
}


def utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def parse_tcp_endpoint(url: str) -> tuple[str, int]:
    parsed = urlparse(url)
    if parsed.scheme != "tcp" or not parsed.hostname or not parsed.port:
        raise ValueError(f"Expected tcp://HOST:PORT, got: {url}")
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError(f"Only loopback TCP endpoints are allowed, got: {parsed.hostname}")
    return parsed.hostname, int(parsed.port)


def recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


class TcpFrameStream:
    """Continuously drains CamCapture TCP frames in a background thread.

    Supports recording mode (appending every incoming frame while armed) while
    discarding frames between segments so the socket buffer never goes stale.
    """

    def __init__(self, url: str, timeout_s: float = 5.0) -> None:
        self.url = url
        self.host, self.port = parse_tcp_endpoint(url)
        self.timeout_s = timeout_s
        self._sock: Optional[socket.socket] = None
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._recording = False
        self._buffer: list[tuple[float, bytes]] = []
        self._latest: Optional[tuple[int, float, bytes]] = None
        self._seq = 0
        self._error: Optional[str] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(self.timeout_s)
        sock.connect((self.host, self.port))
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._sock = sock
        self._thread = threading.Thread(target=self._loop, name="CamCaptureReader", daemon=True)
        self._thread.start()
        if not self._ready.wait(timeout=self.timeout_s):
            self.stop()
            raise RuntimeError(f"Timed out waiting for first frame from {self.url}: {self._error or 'no data'}")

    def _loop(self) -> None:
        assert self._sock is not None
        try:
            while not self._stop.is_set():
                hdr = recv_exact(self._sock, 4)
                if not hdr or len(hdr) != 4:
                    self._error = "EOF reading frame header"
                    break
                (length,) = struct.unpack(">I", hdr)
                if length <= 2 or length > 16 * 1024 * 1024:
                    self._error = f"Invalid frame length: {length}"
                    break
                payload = recv_exact(self._sock, length)
                if not payload or len(payload) != length or payload[:2] != b"\xff\xd8":
                    self._error = "Invalid JPEG payload"
                    break
                ts = time.monotonic()
                with self._lock:
                    self._seq += 1
                    self._latest = (self._seq, ts, payload)
                    if self._recording:
                        self._buffer.append((ts, payload))
                self._ready.set()
        except Exception as exc:
            if not self._stop.is_set():
                self._error = str(exc)
        finally:
            self._ready.set()

    def latest_frame(self) -> Optional[tuple[int, float, bytes]]:
        with self._lock:
            return self._latest

    def record_segment(self, duration_s: float, min_frames: int) -> list[tuple[float, bytes]]:
        with self._lock:
            self._buffer = []
            self._recording = True
        t_end = time.monotonic() + duration_s
        while True:
            now = time.monotonic()
            with self._lock:
                n = len(self._buffer)
                err = self._error
            if err and now >= t_end:
                break
            if now >= t_end and n >= min_frames:
                break
            if now >= t_end + 3.0:
                break
            time.sleep(0.01)
        with self._lock:
            self._recording = False
            frames = list(self._buffer)
            self._buffer = []
        return frames

    def stop(self) -> None:
        self._stop.set()
        if self._sock is not None:
            try:
                self._sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)


def select_idle_closed_loop_indices(total: int, target: int = EXPECTED_IDLE_FRAMES) -> list[int]:
    """Select `target` frame indices forming a smooth ping-pong closed loop.

    For target=16: forward 9 indices [0..8] + mirrored interior [7..1] = 16 frames,
    so index 15 -> index 0 is a single step with zero loop seam jump.
    """
    if total <= 0:
        raise ValueError("No raw frames captured for idle")
    half = target // 2 + 1  # 9 for target=16
    fwd = np.linspace(0, total - 1, num=half).round().astype(int).tolist()
    bwd = list(reversed(fwd[1:-1]))
    seq = fwd + bwd
    if len(seq) != target:
        seq = (seq + [fwd[0]])[:target]
    return seq


def select_uniform_indices(total: int, target: int = EXPECTED_ACTION_FRAMES) -> list[int]:
    if total <= 0:
        raise ValueError("No raw frames captured for action")
    return np.linspace(0, total - 1, num=target).round().astype(int).tolist()


def decode_and_fit(jpg_bytes: bytes, encoder: JpegEncoder, width: int, height: int) -> np.ndarray:
    img = encoder.decode(jpg_bytes)
    if img is None:
        raise RuntimeError("Failed to decode JPEG frame")
    if img.shape[1] != width or img.shape[0] != height:
        img = cv2.resize(img, (width, height), interpolation=cv2.INTER_AREA)
    return img


def write_mp4_ffmpeg(
    frames_bgr: list[np.ndarray],
    out_path: Path,
    width: int,
    height: int,
    fps: int,
) -> dict:
    """Encode raw segment frames into an H.264 yuv420p MP4 via ffmpeg (fallback cv2)."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    ffmpeg_bin = shutil.which("ffmpeg")
    if ffmpeg_bin:
        cmd = [
            ffmpeg_bin,
            "-y",
            "-loglevel", "error",
            "-f", "rawvideo",
            "-pix_fmt", "bgr24",
            "-s", f"{width}x{height}",
            "-r", str(fps),
            "-i", "-",
            "-c:v", "libx264",
            "-preset", "veryfast",
            "-crf", "18",
            "-pix_fmt", "yuv420p",
            "-movflags", "+faststart",
            str(out_path),
        ]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdin is not None
        try:
            for img in frames_bgr:
                proc.stdin.write(img.tobytes())
        finally:
            proc.stdin.close()
        stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        rc = proc.wait()
        if rc == 0 and out_path.is_file() and out_path.stat().st_size > 0:
            return {"encoder": "ffmpeg-libx264", "bytes": out_path.stat().st_size}
        raise RuntimeError(f"ffmpeg failed (rc={rc}): {stderr}")

    fourcc = cv2.VideoWriter_fourcc(*"avc1")
    writer = cv2.VideoWriter(str(out_path), fourcc, float(fps), (width, height))
    if not writer.isOpened():
        fourcc = cv2.VideoWriter_fourcc(*"mp4v")
        writer = cv2.VideoWriter(str(out_path), fourcc, float(fps), (width, height))
    for img in frames_bgr:
        writer.write(img)
    writer.release()
    return {"encoder": "opencv", "bytes": out_path.stat().st_size}


def verify_batch(batch_dir: Path, expected_w: int, expected_h: int) -> dict:
    """Verify all 9 directories exist with exact counts (16 + 8x32) and valid JPEGs."""
    counts: dict[str, int] = {}
    errors: list[str] = []
    for seg in ALL_SEGMENTS:
        expected = EXPECTED_IDLE_FRAMES if seg == "idle" else EXPECTED_ACTION_FRAMES
        seg_dir = batch_dir / seg
        if not seg_dir.is_dir():
            counts[seg] = 0
            errors.append(f"missing dir: {seg}")
            continue
        jpgs = sorted(seg_dir.glob("*.jpg"))
        counts[seg] = len(jpgs)
        if len(jpgs) != expected:
            errors.append(f"{seg}: got {len(jpgs)} frames, expected {expected}")
        for fp in jpgs:
            im = cv2.imread(str(fp), cv2.IMREAD_COLOR)
            if im is None or im.shape[1] != expected_w or im.shape[0] != expected_h:
                errors.append(f"bad frame {fp.name}: shape={None if im is None else im.shape}")
                break
    return {
        "ok": len(errors) == 0,
        "totalFrames": sum(counts.values()),
        "counts": counts,
        "errors": errors,
    }


def evaluate_recording_quality_gate(
    batch_dir: Path,
    segments: list[str],
    *,
    idle_min_cos: float = IDLE_MIN_ADJ_COS,
    idle_max_frame_diff: float = IDLE_MAX_FRAME_DIFF,
    action_min_cos: float = ACTION_MIN_ADJ_COS,
    embedder=None,
    models_dir: Optional[str] = None,
) -> dict:
    """Evaluate adjacent-frame face embedding cosine & frame diff per segment.

    - idle   : min_adj_cos >= idle_min_cos (0.95) AND max_frame_diff <= idle_max_frame_diff (1.5)
    - action : min_adj_cos >= action_min_cos (0.97)
    Returns per-segment details including exact failing frame pairs and redo recommendations.
    """
    per_seg: dict[str, dict] = {}
    failed_segments: list[str] = []
    for seg in segments:
        seg_dir = batch_dir / seg
        jpgs = sorted(seg_dir.glob("*.jpg"))
        frames = [cv2.imread(str(fp), cv2.IMREAD_COLOR) for fp in jpgs]
        frames = [im for im in frames if im is not None]
        if len(frames) < 2:
            per_seg[seg] = {"passed": False, "reason": f"insufficient frames ({len(frames)})", "failingPairs": []}
            failed_segments.append(seg)
            continue
        is_idle = seg == "idle"
        thr_cos = idle_min_cos if is_idle else action_min_cos
        emb_res = compute_segment_embedding_continuity(
            frames,
            min_adj_cos=thr_cos,
            embedder=embedder,
            models_dir=models_dir,
        )
        if_res = compute_interframe_metrics(frames)
        reasons: list[str] = []
        if not emb_res["passed"]:
            for fp_item in emb_res["failingPairs"]:
                p0, p1 = fp_item["pair"]
                reasons.append(f"frame {p0:04d}->{p1:04d}: cos={fp_item['cos']} < {thr_cos}")
        if is_idle and if_res["interFrameFullMax"] > idle_max_frame_diff:
            wp = if_res.get("worstFullPair")
            reasons.append(
                f"frame {wp[0]:04d}->{wp[1]:04d}: frameDiff={if_res['interFrameFullMax']:.2f} > {idle_max_frame_diff}"
                if wp
                else f"maxFrameDiff={if_res['interFrameFullMax']:.2f} > {idle_max_frame_diff}"
            )
        seg_pass = len(reasons) == 0
        if not seg_pass:
            failed_segments.append(seg)
        per_seg[seg] = {
            "passed": seg_pass,
            "frames": len(frames),
            "thresholdCos": thr_cos,
            "thresholdMaxFrameDiff": idle_max_frame_diff if is_idle else None,
            "minAdjCos": emb_res["minAdjCos"],
            "p50AdjCos": emb_res["p50AdjCos"],
            "meanAdjCos": emb_res["meanAdjCos"],
            "worstCosPair": emb_res["worstPair"],
            "failingCosPairs": emb_res["failingPairs"],
            "interFrameFullMean": if_res["interFrameFullMean"],
            "interFrameFullMax": if_res["interFrameFullMax"],
            "worstDiffPair": if_res["worstFullPair"],
            "reasons": reasons,
        }
    return {
        "ok": len(failed_segments) == 0,
        "thresholds": {
            "idleMinAdjCos": idle_min_cos,
            "idleMaxFrameDiff": idle_max_frame_diff,
            "actionMinAdjCos": action_min_cos,
        },
        "failedSegments": failed_segments,
        "segments": per_seg,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Record 9-segment guided actions from CamCapture.app TCP stream.")
    ap.add_argument("--frames-from", default=DEFAULT_BRIDGE_URL, help="CamCapture TCP endpoint (default tcp://127.0.0.1:18766)")
    ap.add_argument("--out-root", default=DEFAULT_OUT_ROOT, help="Recordings root dir (default ~/faceswap/recordings)")
    ap.add_argument("--batch", default=None, help="Batch name (default UTC timestamp YYYYMMDD-HHMMSS)")
    ap.add_argument("--width", type=int, default=DEFAULT_WIDTH)
    ap.add_argument("--height", type=int, default=DEFAULT_HEIGHT)
    ap.add_argument("--fps", type=int, default=DEFAULT_FPS)
    ap.add_argument("--idle-sec", type=float, default=2.0, help="Recording duration for idle segment (s)")
    ap.add_argument("--action-sec", type=float, default=2.5, help="Recording duration for each action segment (s)")
    ap.add_argument("--countdown", type=float, default=2.0, help="Countdown seconds before each segment")
    ap.add_argument("--jpeg-quality", type=int, default=92)
    ap.add_argument("--wait-enter", action="store_true", help="Wait for Enter before each segment (interactive mode)")
    ap.add_argument("--voice", action="store_true", help="Use macOS `say` to announce each segment and countdown")
    ap.add_argument("--segments", default=",".join(ALL_SEGMENTS), help="Comma-separated segments to record")
    ap.add_argument("--redo", default=None, help="Re-record only specified segment(s) in an existing --batch (e.g. --redo idle)")
    ap.add_argument("--check-only", action="store_true", help="Run quality gate on an existing --batch without recording")
    ap.add_argument("--skip-quality-gate", action="store_true", help="Skip post-recording ArcFace cosine / frame-diff quality gate")
    ap.add_argument("--idle-min-cos", type=float, default=IDLE_MIN_ADJ_COS)
    ap.add_argument("--idle-max-diff", type=float, default=IDLE_MAX_FRAME_DIFF)
    ap.add_argument("--action-min-cos", type=float, default=ACTION_MIN_ADJ_COS)
    ap.add_argument("--models-dir", default="~/faceswap/models", help="Local ONNX models dir for ArcFace quality gate")
    ap.add_argument("--auto-diffusion", action="store_true", help="After --redo passes quality gate, incrementally regenerate only those segments on GB10 and atomically swap into --pack-dir")
    ap.add_argument("--source-face", default=None, help="Target identity image for --auto-diffusion")
    ap.add_argument("--pack-dir", default=None, help="Live diffusion pack dir (e.g. /tmp/facecam/<profile>/packs/diffusion) for --auto-diffusion")
    ap.add_argument("--profile", default="default", help="Profile ID for --auto-diffusion")
    args = ap.parse_args()

    if args.redo:
        segments = [s.strip() for s in args.redo.split(",") if s.strip()]
    else:
        segments = [s.strip() for s in args.segments.split(",") if s.strip()]
    for seg in segments:
        if seg not in ALL_SEGMENTS:
            print(f"[ERROR] Unknown segment: {seg}. Allowed: {ALL_SEGMENTS}", file=sys.stderr)
            return 2

    batch_name = args.batch or datetime.now().strftime("%Y%m%d-%H%M%S")
    batch_dir = Path(os.path.expanduser(args.out_root)) / batch_name
    raw_dir = batch_dir / "raw"
    meta_path = batch_dir / "meta.json"
    existing_meta = {}
    if meta_path.is_file():
        try:
            existing_meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            existing_meta = {}

    if args.check_only:
        gate = evaluate_recording_quality_gate(
            batch_dir,
            segments,
            idle_min_cos=args.idle_min_cos,
            idle_max_frame_diff=args.idle_max_diff,
            action_min_cos=args.action_min_cos,
            models_dir=args.models_dir,
        )
        print(json.dumps(gate, ensure_ascii=False, indent=2), flush=True)
        for seg, info in gate["segments"].items():
            if not info.get("passed"):
                print(f"[QUALITY FAIL] {seg}: {'; '.join(info.get('reasons', []))} -> 请重录: --batch {batch_name} --redo {seg}", file=sys.stderr)
        return 0 if gate["ok"] else 1

    batch_dir.mkdir(parents=True, exist_ok=True)
    raw_dir.mkdir(parents=True, exist_ok=True)

    encoder = JpegEncoder(quality=args.jpeg_quality)
    stream = TcpFrameStream(args.frames_from)
    print(f"[record] 连接 CamCapture: {args.frames_from}（复用现有 TCC 授权）", flush=True)
    stream.start()

    session_t0_mono = time.monotonic()
    session_started_at = utc_iso()
    meta_segments: dict[str, dict] = dict(existing_meta.get("segments") or {}) if args.redo else {}

    try:
        latest = stream.latest_frame()
        assert latest is not None
        probe_img = decode_and_fit(latest[2], encoder, args.width, args.height)
        print(
            f"[record] 收到首帧 seq={latest[0]} 目标规格={args.width}x{args.height}@{args.fps}fps "
            f"batch={batch_dir}",
            flush=True,
        )
        del probe_img

        for idx, seg in enumerate(segments, start=1):
            is_idle = seg == "idle"
            target_n = EXPECTED_IDLE_FRAMES if is_idle else EXPECTED_ACTION_FRAMES
            dur_s = args.idle_sec if is_idle else args.action_sec
            prompt = SEGMENT_PROMPTS.get(seg, seg)

            print(f"\n[{idx}/{len(segments)}] 动作 `{seg}`（目标 {target_n} 帧 / 录制 {dur_s:.1f}s）：{prompt}", flush=True)
            if args.voice and shutil.which("say"):
                subprocess.Popen(["say", f"下一段，{prompt}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            if args.wait_enter:
                input("  准备好后按 Enter 开始倒计时...")

            cd = max(0.0, float(args.countdown))
            if cd > 0:
                whole = int(cd)
                rem = cd - whole
                for sec in range(whole, 0, -1):
                    print(f"  倒计时 {sec}...", flush=True)
                    time.sleep(1.0)
                if rem > 0.01:
                    time.sleep(rem)

            print(f"  ● 录制中 ({seg}, {dur_s:.1f}s)...", flush=True)
            if args.voice and shutil.which("say"):
                subprocess.Popen(["say", "开始"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            seg_started_at = utc_iso()
            seg_t0 = time.monotonic()
            raw_frames = stream.record_segment(duration_s=dur_s, min_frames=max(target_n, int(dur_s * args.fps * 0.6)))
            seg_t1 = time.monotonic()
            seg_ended_at = utc_iso()
            actual_dur = seg_t1 - seg_t0

            if len(raw_frames) < 4:
                raise RuntimeError(f"Segment {seg} captured only {len(raw_frames)} frames from {args.frames_from}")

            decoded_raw = [decode_and_fit(jpg, encoder, args.width, args.height) for _, jpg in raw_frames]
            if is_idle:
                chosen_idx = select_idle_closed_loop_indices(len(decoded_raw), target_n)
            else:
                chosen_idx = select_uniform_indices(len(decoded_raw), target_n)

            seg_dir = batch_dir / seg
            seg_dir.mkdir(parents=True, exist_ok=True)
            for old in seg_dir.glob("*.jpg"):
                old.unlink()

            saved_paths: list[str] = []
            sampled_bgr: list[np.ndarray] = []
            for out_i, raw_i in enumerate(chosen_idx):
                img = decoded_raw[raw_i]
                sampled_bgr.append(img)
                out_fp = seg_dir / f"frame_{out_i:04d}.jpg"
                out_fp.write_bytes(encoder.encode(img))
                saved_paths.append(str(out_fp))

            mp4_path = raw_dir / f"{seg}.mp4"
            mp4_info = write_mp4_ffmpeg(decoded_raw, mp4_path, args.width, args.height, args.fps)

            seam_mae = float(np.mean(np.abs(sampled_bgr[0].astype(np.float32) - sampled_bgr[-1].astype(np.float32))))
            actual_fps = len(raw_frames) / actual_dur if actual_dur > 0 else 0.0
            meta_segments[seg] = {
                "startedAt": seg_started_at,
                "endedAt": seg_ended_at,
                "offsetFromSessionStartSec": round(seg_t0 - session_t0_mono, 3),
                "durationSec": round(actual_dur, 3),
                "rawFrames": len(raw_frames),
                "sampledFrames": len(saved_paths),
                "actualFps": round(actual_fps, 2),
                "closedLoop": is_idle,
                "seamMae": round(seam_mae, 3),
                "sampledIndices": chosen_idx,
                "firstFrame": saved_paths[0],
                "mp4": str(mp4_path),
                "mp4Bytes": mp4_info["bytes"],
                "mp4Encoder": mp4_info["encoder"],
            }
            print(
                f"  ✓ 完成 {seg}: 原始 {len(raw_frames)} 帧 ({actual_fps:.1f} fps, {actual_dur:.2f}s) "
                f"-> 抽样 {len(saved_paths)} 帧, mp4={mp4_info['bytes'] // 1024}KB, seamMAE={seam_mae:.2f}",
                flush=True,
            )
    finally:
        stream.stop()

    total_elapsed = round(time.monotonic() - session_t0_mono, 3)
    verification = verify_batch(batch_dir, args.width, args.height)
    quality_gate = None
    if not args.skip_quality_gate:
        try:
            quality_gate = evaluate_recording_quality_gate(
                batch_dir,
                segments,
                idle_min_cos=args.idle_min_cos,
                idle_max_frame_diff=args.idle_max_diff,
                action_min_cos=args.action_min_cos,
                models_dir=args.models_dir,
            )
        except Exception as exc:
            quality_gate = {"ok": False, "error": str(exc), "failedSegments": segments, "segments": {}}

    meta = {
        "batch": batch_name,
        "batchDir": str(batch_dir),
        "bridgeUrl": args.frames_from,
        "startedAt": existing_meta.get("startedAt") if args.redo else session_started_at,
        "finishedAt": utc_iso(),
        "totalElapsedSec": total_elapsed,
        "spec": {
            "width": args.width,
            "height": args.height,
            "fps": args.fps,
            "idleFrames": EXPECTED_IDLE_FRAMES,
            "actionFrames": EXPECTED_ACTION_FRAMES,
            "jpegQuality": args.jpeg_quality,
        },
        "segments": meta_segments,
        "verification": verification,
        "qualityGate": quality_gate,
    }
    meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")

    print(f"\n[record] 全部完成！总耗时 {total_elapsed:.2f}s | 校验 ok={verification['ok']} | 总帧数={verification['totalFrames']}")
    print(f"[record] meta.json: {meta_path}", flush=True)
    if quality_gate is not None:
        print(f"[record] 质量门禁 ok={quality_gate.get('ok')} failed={quality_gate.get('failedSegments', [])}", flush=True)
        for seg, info in (quality_gate.get("segments") or {}).items():
            status_tag = "PASS" if info.get("passed") else "FAIL"
            print(
                f"  [{status_tag}] {seg:>6}: minAdjCos={info.get('minAdjCos')} (thr={info.get('thresholdCos')}) "
                f"maxFrameDiff={info.get('interFrameFullMax')} worstCosPair={info.get('worstCosPair')}",
                flush=True,
            )
            if not info.get("passed"):
                print(
                    f"         ⚠ 不达标详情: {'; '.join(info.get('reasons', []))} -> 请重录: "
                    f"python camera/live/record_actions.py --batch {batch_name} --redo {seg}",
                    flush=True,
                )

    if not verification["ok"]:
        print(f"[record] 校验失败: {verification['errors']}", file=sys.stderr)
        return 1
    if quality_gate is not None and not quality_gate.get("ok"):
        return 3

    if args.auto_diffusion:
        if not args.source_face or not args.pack_dir:
            print("[ERROR] --auto-diffusion requires --source-face and --pack-dir", file=sys.stderr)
            return 2
        from camera.live.diffusion_swap import regenerate_segments_and_swap

        print(f"[record] 触发增量 diffusion 重生成并原子替换段落: {segments}", flush=True)
        swap_res = regenerate_segments_and_swap(
            batch_dir,
            args.source_face,
            args.pack_dir,
            segments,
            profile=args.profile,
            size_str=f"{args.width}x{args.height}",
        )
        print(json.dumps(swap_res, ensure_ascii=False, indent=2), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
