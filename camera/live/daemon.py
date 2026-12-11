#!/usr/bin/env python3
"""Local M5 Pro 30fps live face-swap daemon serving JPEG q85 frames over 127.0.0.1.

Input modes:
  --frames-from tcp://127.0.0.1:18766  (DEFAULT) Receive [4B BE len][JPEG] from CamCapture.app
                                       (standalone signed macOS app holding TCC permission)
  --device 0                           Direct AVFoundation fallback (only when host has TCC)
  --no-camera                          Swap-only HTTP server (POST /swap)

Probing:
  --probe-permission                   Check CamCapture TCP stream (or --probe-direct for AVFoundation)
                                         exit 0 -> {"ok": true, ...}
                                         exit 3 -> {"ok": false, "code": "...", "message": "..."}

Endpoints (loopback only, default 127.0.0.1:18765):
  GET  /health      -> JSON status (fps, e2e p50/p95, per-stage breakdown, captureMode, seq)
  GET  /frame.jpg   -> latest JPEG q85 frame
  GET  /stream.bin  -> persistent binary stream: [uint32 seq_le][uint32 len_le][jpeg_bytes]
  GET  /stream.mjpg -> multipart/x-mixed-replace MJPEG stream for UI preview
  POST /swap        -> single-frame swap: JPEG body -> swapped JPEG q85 response
"""
from __future__ import annotations

import argparse
from collections import deque
import ctypes
import http.server
import json
import os
import re
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import cv2
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from camera.live.bench import LatestFrameCamera
from camera.live.blend import blend_swapped_face
from camera.live.models import ArcFaceEncoder, AsyncFaceTracker, INSwapper, SCRFDDetector, estimate_norm
from camera.live.transport import JpegEncoder

EXIT_TCC_DENIED = 3
DEFAULT_BRIDGE_URL = "tcp://127.0.0.1:18766"
CAMCAPTURE_APP_PATH = os.path.expanduser("~/Library/Application Support/Camoufox/capture/CamCapture.app")
_APP_RE = re.compile(r"/([^/]+)\.app(?:/|$)")
_HELPER_APPS = {"Python", "python", "python3"}
QOS_CLASS_USER_INTERACTIVE = 0x21


def set_macos_qos_user_interactive() -> bool:
    """Promote current thread to QOS_CLASS_USER_INTERACTIVE so macOS keeps it on P-cores."""
    try:
        lib = ctypes.cdll.LoadLibrary("/usr/lib/libSystem.B.dylib")
        fn = lib.pthread_set_qos_class_self_np
        fn.argtypes = [ctypes.c_uint, ctypes.c_int]
        fn.restype = ctypes.c_int
        return fn(QOS_CLASS_USER_INTERACTIVE, 0) == 0
    except Exception:
        return False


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


def probe_camcapture_tcp(bridge_url: str = DEFAULT_BRIDGE_URL, timeout_s: float = 2.0) -> tuple[int, dict]:
    """Verify CamCapture.app is running on TCP endpoint and delivers a valid JPEG frame."""
    try:
        host, port = parse_tcp_endpoint(bridge_url)
    except ValueError as e:
        return EXIT_TCC_DENIED, {"ok": False, "code": "BAD_ENDPOINT", "message": str(e)}

    t0 = time.perf_counter()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    try:
        sock.connect((host, port))
        hdr = recv_exact(sock, 4)
        if not hdr or len(hdr) != 4:
            raise OSError("CamCapture closed connection before frame header")
        (frame_len,) = struct.unpack(">I", hdr)
        if frame_len <= 2 or frame_len > 8 * 1024 * 1024:
            raise OSError(f"Invalid frame length from CamCapture: {frame_len}")
        payload = recv_exact(sock, frame_len)
        if not payload or len(payload) != frame_len or payload[:2] != b"\xff\xd8":
            raise OSError("Invalid JPEG payload from CamCapture")
        arr = np.frombuffer(payload, dtype=np.uint8)
        img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        if img is None:
            raise OSError("Failed to decode JPEG frame from CamCapture")
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return 0, {
            "ok": True,
            "source": "camcapture",
            "endpoint": bridge_url,
            "device": "CamCapture (com.camoufoxstudio.capture)",
            "width": int(img.shape[1]),
            "height": int(img.shape[0]),
            "frameBytes": frame_len,
            "latencyMs": elapsed_ms,
        }
    except Exception as e:
        msg = (
            f"CamCapture 未运行或未获摄像头权限（{bridge_url} 连接失败：{e}）："
            f"请先运行 camera/live/start_live.sh（或 open -a \"{CAMCAPTURE_APP_PATH}\"），"
            f"首次弹窗请点「允许」；如曾误拒请到 系统设置 → 隐私与安全性 → 摄像头 勾选 CamCapture"
        )
        return EXIT_TCC_DENIED, {
            "ok": False,
            "code": "CAMCAPTURE_UNAVAILABLE",
            "source": "camcapture",
            "endpoint": bridge_url,
            "detail": str(e),
            "message": msg,
        }
    finally:
        try:
            sock.close()
        except Exception:
            pass


def detect_host_app(override: Optional[str] = None) -> str:
    if override and override.strip():
        return override.strip()
    env_host = os.environ.get("FACESWAP_HOST_APP", "").strip()
    if env_host:
        return env_host
    pid = os.getpid()
    found_apps: list[str] = []
    fallback_comm = "Terminal"
    try:
        for _ in range(20):
            out = subprocess.check_output(
                ["ps", "-o", "ppid=,comm=", "-p", str(pid)],
                text=True,
                stderr=subprocess.DEVNULL,
            ).strip()
            if not out:
                break
            parts = out.split(None, 1)
            ppid = int(parts[0])
            comm = parts[1].strip() if len(parts) > 1 else ""
            m = _APP_RE.search(comm)
            if m:
                app_name = m.group(1)
                if app_name not in _HELPER_APPS:
                    found_apps.append(app_name)
            elif comm and os.path.basename(comm) not in ("zsh", "bash", "sh", "python", "python3"):
                fallback_comm = os.path.basename(comm)
            if ppid <= 1 or ppid == pid:
                break
            pid = ppid
    except Exception:
        pass
    return found_apps[-1] if found_apps else fallback_comm


def query_macos_camera_tcc() -> tuple[Optional[int], str, Optional[str]]:
    status_names = {0: "NotDetermined", 1: "Restricted", 2: "Denied", 3: "Authorized"}
    try:
        objc = ctypes.cdll.LoadLibrary("/usr/lib/libobjc.A.dylib")
        ctypes.cdll.LoadLibrary("/System/Library/Frameworks/AVFoundation.framework/AVFoundation")
        ctypes.cdll.LoadLibrary("/System/Library/Frameworks/Foundation.framework/Foundation")

        objc.objc_getClass.restype = ctypes.c_void_p
        objc.objc_getClass.argtypes = [ctypes.c_char_p]
        objc.sel_registerName.restype = ctypes.c_void_p
        objc.sel_registerName.argtypes = [ctypes.c_char_p]

        msg_id_cstr = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p)(
            ("objc_msgSend", objc)
        )
        msg_long_id = ctypes.CFUNCTYPE(ctypes.c_long, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
            ("objc_msgSend", objc)
        )
        msg_id_id = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
            ("objc_msgSend", objc)
        )
        msg_id = ctypes.CFUNCTYPE(ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))
        msg_cstr = ctypes.CFUNCTYPE(ctypes.c_char_p, ctypes.c_void_p, ctypes.c_void_p)(("objc_msgSend", objc))

        NSString = objc.objc_getClass(b"NSString")
        AVCaptureDevice = objc.objc_getClass(b"AVCaptureDevice")
        ns_vide = msg_id_cstr(NSString, objc.sel_registerName(b"stringWithUTF8String:"), b"vide")
        st = int(msg_long_id(AVCaptureDevice, objc.sel_registerName(b"authorizationStatusForMediaType:"), ns_vide))

        dev_name = None
        dev = msg_id_id(AVCaptureDevice, objc.sel_registerName(b"defaultDeviceWithMediaType:"), ns_vide)
        if dev:
            ns_name = msg_id(dev, objc.sel_registerName(b"localizedName"))
            if ns_name:
                raw_name = msg_cstr(ns_name, objc.sel_registerName(b"UTF8String"))
                if raw_name:
                    dev_name = raw_name.decode("utf-8", errors="replace")
        return st, status_names.get(st, f"Unknown({st})"), dev_name
    except Exception:
        return None, "Unknown", None


def probe_direct_camera_permission(device: int = 0, host_override: Optional[str] = None, timeout_s: float = 1.0) -> tuple[int, dict]:
    host_app = detect_host_app(host_override)
    tcc_code, tcc_name, dev_name = query_macos_camera_tcc()
    denied_msg = (
        f"摄像头权限被拒：请到 系统设置 → 隐私与安全性 → 摄像头 中勾选 '{host_app}'"
        f"（当前宿主：{host_app}），或改用 CamCapture 独立采集器（camera/live/start_live.sh）"
    )
    if tcc_code in (1, 2):
        return EXIT_TCC_DENIED, {
            "ok": False,
            "code": "TCC_DENIED",
            "tccStatus": tcc_name,
            "hostApp": host_app,
            "message": denied_msg,
        }
    cap = cv2.VideoCapture(device, cv2.CAP_AVFOUNDATION)
    try:
        if not cap.isOpened():
            return EXIT_TCC_DENIED, {
                "ok": False,
                "code": "TCC_DENIED",
                "tccStatus": tcc_name,
                "hostApp": host_app,
                "message": denied_msg,
            }
        deadline = time.monotonic() + max(0.2, float(timeout_s))
        got_shape = None
        while time.monotonic() < deadline:
            ok, frame = cap.read()
            if ok and frame is not None and frame.size > 0:
                got_shape = frame.shape
                break
            time.sleep(0.05)
        if got_shape is None:
            return EXIT_TCC_DENIED, {
                "ok": False,
                "code": "TCC_DENIED",
                "tccStatus": tcc_name,
                "hostApp": host_app,
                "message": denied_msg,
            }
        return 0, {
            "ok": True,
            "source": "direct",
            "device": dev_name or f"AVFoundation:{device}",
            "width": int(got_shape[1]),
            "height": int(got_shape[0]),
            "tccStatus": tcc_name,
            "hostApp": host_app,
        }
    finally:
        try:
            cap.release()
        except Exception:
            pass


class TcpBridgeReceiver:
    """Background receiver reading [4B BE len][JPEG] from CamCapture.app and decoding off-path (drop-oldest)."""

    def __init__(
        self,
        bridge_url: str,
        encoder: Optional[JpegEncoder] = None,
        target_size: Optional[tuple[int, int]] = None,
    ) -> None:
        self.bridge_url = bridge_url
        self.host, self.port = parse_tcp_endpoint(bridge_url)
        self._encoder = encoder or JpegEncoder(85)
        self._target_size = target_size
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._latest_bgr: Optional[np.ndarray] = None
        self._rx_ts_ns: int = 0
        self._decode_ms: float = 0.0
        self._seq: int = 0
        self._connected: bool = False
        self._last_error: Optional[str] = None
        self._stop = False
        self._sock: Optional[socket.socket] = None
        self._thread = threading.Thread(target=self._loop, name="camcapture-rx", daemon=True)
        self._thread.start()

    @property
    def connected(self) -> bool:
        with self._lock:
            return self._connected

    @property
    def last_error(self) -> Optional[str]:
        with self._lock:
            return self._last_error

    def _loop(self) -> None:
        set_macos_qos_user_interactive()
        while not self._stop:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(3.0)
            try:
                sock.connect((self.host, self.port))
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                with self._lock:
                    self._sock = sock
                    self._connected = True
                    self._last_error = None
                print(f"[live-daemon] connected to CamCapture {self.bridge_url}", flush=True)

                while not self._stop:
                    hdr = recv_exact(sock, 4)
                    if not hdr:
                        raise ConnectionError("CamCapture stream EOF")
                    (frame_len,) = struct.unpack(">I", hdr)
                    if frame_len == 0 or frame_len > 8 * 1024 * 1024:
                        raise ValueError(f"Invalid CamCapture frame length: {frame_len}")
                    payload = recv_exact(sock, frame_len)
                    if not payload:
                        raise ConnectionError("CamCapture truncated frame")
                    ts = time.perf_counter_ns()
                    bgr = self._encoder.decode(payload)
                    if bgr is None:
                        continue
                    if self._target_size is not None:
                        tw, th = self._target_size
                        if bgr.shape[1] != tw or bgr.shape[0] != th:
                            bgr = cv2.resize(bgr, (tw, th), interpolation=cv2.INTER_AREA)
                    dec_ms = (time.perf_counter_ns() - ts) / 1e6
                    with self._cond:
                        self._latest_bgr = bgr
                        self._rx_ts_ns = ts
                        self._decode_ms = dec_ms
                        self._seq += 1
                        self._cond.notify_all()
            except Exception as e:
                if not self._stop:
                    with self._lock:
                        self._connected = False
                        self._last_error = str(e)
                    print(f"[live-daemon] CamCapture disconnected ({self.bridge_url}): {e}; retrying...", flush=True)
                    time.sleep(0.5)
            finally:
                with self._lock:
                    self._sock = None
                    self._connected = False
                try:
                    sock.close()
                except Exception:
                    pass

    def wait_next(self, last_seq: int, timeout: float = 1.0) -> tuple[Optional[np.ndarray], int, float, int]:
        with self._cond:
            self._cond.wait_for(lambda: self._seq > last_seq or self._stop, timeout=timeout)
            return self._latest_bgr, self._rx_ts_ns, self._decode_ms, self._seq

    def close(self) -> None:
        self._stop = True
        with self._cond:
            sock = self._sock
            self._cond.notify_all()
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        self._thread.join(timeout=1.5)


class LiveFrameHub:
    """Thread-safe latest-frame broadcaster (zero buffering, drop-oldest semantics)."""

    def __init__(
        self,
        width: int,
        height: int,
        fps: int,
        source_face: str,
        capture_mode: str = "camcapture",
        bridge_url: Optional[str] = None,
    ) -> None:
        self.width = width
        self.height = height
        self.fps = fps
        self.source_face = source_face
        self.capture_mode = capture_mode
        self.bridge_url = bridge_url
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._seq: int = 0
        self._jpeg: bytes = b""
        self._ts_ms: int = 0
        self._face_detected: bool = False
        self._stopped: bool = False
        self._clients: int = 0
        self._latencies: list[float] = []
        self._frame_times: list[float] = []
        self._face_hits: deque[int] = deque(maxlen=300)
        self._stage_samples: dict[str, list[float]] = {
            "bridge": [],
            "detect_align": [],
            "swap": [],
            "blend": [],
            "encode": [],
            "transport": [],
        }

    def publish(
        self,
        jpeg: bytes,
        face_detected: bool,
        e2e_ms: float,
        stages: Optional[dict[str, float]] = None,
    ) -> int:
        now_s = time.perf_counter()
        with self._cond:
            self._seq += 1
            self._jpeg = jpeg
            self._ts_ms = int(time.time() * 1000)
            self._face_detected = face_detected
            self._face_hits.append(1 if face_detected else 0)
            if e2e_ms > 0:
                self._latencies.append(e2e_ms)
                if len(self._latencies) > 120:
                    self._latencies.pop(0)
            self._frame_times.append(now_s)
            if len(self._frame_times) > 90:
                self._frame_times.pop(0)
            if stages:
                for k, v in stages.items():
                    if k in self._stage_samples:
                        arr = self._stage_samples[k]
                        arr.append(v)
                        if len(arr) > 120:
                            arr.pop(0)
            seq = self._seq
            self._cond.notify_all()
        return seq

    def wait_next(self, last_seq: int, timeout: float = 1.0) -> tuple[int, bytes, bool]:
        with self._cond:
            self._cond.wait_for(lambda: self._seq > last_seq or self._stopped, timeout=timeout)
            return self._seq, self._jpeg, self._stopped

    def latest(self) -> tuple[int, bytes]:
        with self._lock:
            return self._seq, self._jpeg

    def add_client(self, delta: int) -> None:
        with self._lock:
            self._clients = max(0, self._clients + delta)

    def stop(self) -> None:
        with self._cond:
            self._stopped = True
            self._cond.notify_all()

    def stats(self, bridge_connected: Optional[bool] = None) -> dict:
        with self._lock:
            fps = 0.0
            if len(self._frame_times) >= 2:
                dt = self._frame_times[-1] - self._frame_times[0]
                if dt > 0:
                    fps = (len(self._frame_times) - 1) / dt
            p50 = float(np.percentile(self._latencies, 50)) if self._latencies else 0.0
            p95 = float(np.percentile(self._latencies, 95)) if self._latencies else 0.0
            stage_ms = {
                k: round(float(np.mean(v)), 2) if v else 0.0
                for k, v in self._stage_samples.items()
            }
            out = {
                "ok": not self._stopped,
                "running": not self._stopped,
                "mode": "live",
                "captureMode": self.capture_mode,
                "bridgeUrl": self.bridge_url,
                "width": self.width,
                "height": self.height,
                "targetFps": self.fps,
                "measuredFps": round(fps, 2),
                "e2eP50Ms": round(p50, 2),
                "e2eP95Ms": round(p95, 2),
                "stageMs": stage_ms,
                "seq": self._seq,
                "jpegBytes": len(self._jpeg),
                "faceDetected": self._face_detected,
                "faceDetectRate": round(sum(self._face_hits) / len(self._face_hits), 4) if self._face_hits else 0.0,
                "faceDetectWindow": len(self._face_hits),
                "clients": self._clients,
                "sourceFace": self.source_face,
                "tsMs": self._ts_ms,
                "pid": os.getpid(),
            }
            if bridge_connected is not None:
                out["bridgeConnected"] = bridge_connected
            return out


class SwapEngine:
    """Thread-safe single-frame swap engine with per-stage timing."""

    def __init__(
        self,
        detector: SCRFDDetector,
        swapper: INSwapper,
        latent: np.ndarray,
        encoder: JpegEncoder,
        hf_weight: float,
        hf_sigma: float,
        det_interval: int = 3,
    ) -> None:
        self.tracker = AsyncFaceTracker(detector, det_interval=det_interval)
        self.swapper = swapper
        self.latent = latent
        self.encoder = encoder
        self.hf_weight = hf_weight
        self.hf_sigma = hf_sigma
        self._lock = threading.Lock()

    def infer_swap_only(self, bgr: np.ndarray) -> tuple[Optional[np.ndarray], Optional[np.ndarray], bool, float, float]:
        """Run detect/track + CoreML GPU swap only (allows blend+encode to overlap on CPU thread)."""
        with self._lock:
            ns0 = time.perf_counter_ns()
            face = self.tracker.update(bgr)
            if face is None:
                ns1 = time.perf_counter_ns()
                return None, None, False, (ns1 - ns0) / 1e6, 0.0
            M = estimate_norm(face.kps, 128)
            al = cv2.warpAffine(bgr, M, (128, 128), borderValue=0.0)
            ns1 = time.perf_counter_ns()
            sw = self.swapper.swap_aligned(al, self.latent)
            ns2 = time.perf_counter_ns()
            return sw, M, True, (ns1 - ns0) / 1e6, (ns2 - ns1) / 1e6

    def swap_bgr_timed(self, bgr: np.ndarray) -> tuple[np.ndarray, bool, dict[str, float]]:
        sw, M, hit, det_ms, swap_ms = self.infer_swap_only(bgr)
        if not hit or sw is None or M is None:
            return bgr, False, {"detect_align": det_ms, "swap": 0.0, "blend": 0.0}
        ns0 = time.perf_counter_ns()
        out = blend_swapped_face(
            bgr,
            sw,
            M,
            hf_weight=self.hf_weight,
            hf_sigma=self.hf_sigma,
            in_place=True,
        )
        blend_ms = (time.perf_counter_ns() - ns0) / 1e6
        return out, True, {"detect_align": det_ms, "swap": swap_ms, "blend": blend_ms}


class PostProcessWorker:
    """Single-slot background CPU worker overlapping blend + JPEG encode with next frame's GPU swap."""

    def __init__(self, hub: LiveFrameHub, encoder: JpegEncoder, hf_weight: float, hf_sigma: float) -> None:
        self.hub = hub
        self.encoder = encoder
        self.hf_weight = hf_weight
        self.hf_sigma = hf_sigma
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._item = None
        self._stop = False
        self._thread = threading.Thread(target=self._loop, name="post-blend-enc", daemon=True)
        self._thread.start()

    def submit(self, item: tuple) -> None:
        with self._cond:
            self._item = item
            self._cond.notify()

    def _loop(self) -> None:
        set_macos_qos_user_interactive()
        while True:
            with self._cond:
                while not self._stop and self._item is None:
                    self._cond.wait(timeout=0.1)
                if self._stop:
                    return
                item = self._item
                self._item = None
            bgr, sw, M, hit, rx_ts_ns, bridge_ms, det_ms, swap_ms = item
            try:
                ns0 = time.perf_counter_ns()
                if hit and sw is not None and M is not None:
                    out = blend_swapped_face(
                        bgr,
                        sw,
                        M,
                        hf_weight=self.hf_weight,
                        hf_sigma=self.hf_sigma,
                        in_place=True,
                    )
                else:
                    out = bgr
                ns1 = time.perf_counter_ns()
                out_jpg = self.encoder.encode(out)
                ns2 = time.perf_counter_ns()
                e2e_ms = (ns2 - rx_ts_ns) / 1e6
                st = {
                    "bridge": bridge_ms,
                    "detect_align": det_ms,
                    "swap": swap_ms,
                    "blend": (ns1 - ns0) / 1e6 if hit else 0.0,
                    "encode": (ns2 - ns1) / 1e6,
                    "transport": 0.0,
                }
                t_pub0 = time.perf_counter_ns()
                self.hub.publish(out_jpg, hit, e2e_ms, st)
                st["transport"] = (time.perf_counter_ns() - t_pub0) / 1e6
            except Exception as e:
                print(f"[live-daemon] post-process error: {e}", flush=True)

    def close(self) -> None:
        with self._cond:
            self._stop = True
            self._cond.notify_all()
        self._thread.join(timeout=1.5)

    def swap_jpeg_timed(
        self, jpeg_bytes: bytes, target_size: Optional[tuple[int, int]] = None
    ) -> tuple[bytes, bool, float, dict[str, float]]:
        ns0 = time.perf_counter_ns()
        bgr = self.encoder.decode(jpeg_bytes)
        if bgr is None:
            raise ValueError("Invalid JPEG frame payload")
        if target_size is not None:
            tw, th = target_size
            if bgr.shape[1] != tw or bgr.shape[0] != th:
                bgr = cv2.resize(bgr, (tw, th), interpolation=cv2.INTER_AREA)
        ns1 = time.perf_counter_ns()
        out_bgr, hit, st = self.swap_bgr_timed(bgr)
        ns2 = time.perf_counter_ns()
        out_jpg = self.encoder.encode(out_bgr)
        ns3 = time.perf_counter_ns()
        st["bridge"] = (ns1 - ns0) / 1e6
        st["encode"] = (ns3 - ns2) / 1e6
        total_ms = (ns3 - ns0) / 1e6
        return out_jpg, hit, total_ms, st

    def close(self) -> None:
        self.tracker.close()


class ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def make_handler(hub: LiveFrameHub, engine: SwapEngine, rx_ref: list[Optional[TcpBridgeReceiver]]):
    class LiveHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args) -> None:
            pass

        def do_POST(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/swap":
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                    if n <= 0 or n > 8 * 1024 * 1024:
                        self.send_response(400)
                        self.send_header("Content-Length", "0")
                        self.end_headers()
                        return
                    raw = self.rfile.read(n)
                    out_jpg, hit, swap_ms, st = engine.swap_jpeg_timed(raw)
                    t_pub0 = time.perf_counter_ns()
                    seq = hub.publish(out_jpg, hit, swap_ms, st)
                    st["transport"] = (time.perf_counter_ns() - t_pub0) / 1e6
                    self.send_response(200)
                    self.send_header("Content-Type", "image/jpeg")
                    self.send_header("Content-Length", str(len(out_jpg)))
                    self.send_header("X-Frame-Seq", str(seq))
                    self.send_header("X-Swap-Ms", f"{swap_ms:.2f}")
                    self.send_header("X-Face-Detected", "1" if hit else "0")
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(out_jpg)
                except Exception as e:
                    err = json.dumps({"ok": False, "error": str(e)}).encode("utf-8")
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(err)))
                    self.end_headers()
                    self.wfile.write(err)
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/health":
                rx = rx_ref[0]
                body = json.dumps(hub.stats(bridge_connected=rx.connected if rx else None)).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/frame.jpg":
                seq, jpg = hub.latest()
                if not jpg:
                    self.send_response(503)
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(jpg)))
                self.send_header("X-Frame-Seq", str(seq))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(jpg)
                return

            if path == "/stream.bin":
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                hub.add_client(1)
                last_seq = 0
                try:
                    while True:
                        seq, jpg, stopped = hub.wait_next(last_seq, timeout=1.0)
                        if stopped:
                            break
                        if seq <= last_seq or not jpg:
                            continue
                        last_seq = seq
                        hdr = struct.pack("<II", seq & 0xFFFFFFFF, len(jpg))
                        self.wfile.write(hdr)
                        self.wfile.write(jpg)
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    hub.add_client(-1)
                return

            if path == "/stream.mjpg":
                boundary = "frame"
                self.send_response(200)
                self.send_header("Content-Type", f"multipart/x-mixed-replace; boundary={boundary}")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Connection", "close")
                self.end_headers()
                hub.add_client(1)
                last_seq = 0
                try:
                    while True:
                        seq, jpg, stopped = hub.wait_next(last_seq, timeout=1.0)
                        if stopped:
                            break
                        if seq <= last_seq or not jpg:
                            continue
                        last_seq = seq
                        part = (
                            f"--{boundary}\r\n"
                            f"Content-Type: image/jpeg\r\n"
                            f"Content-Length: {len(jpg)}\r\n\r\n"
                        ).encode("ascii")
                        self.wfile.write(part)
                        self.wfile.write(jpg)
                        self.wfile.write(b"\r\n")
                        self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError, OSError):
                    pass
                finally:
                    hub.add_client(-1)
                return

            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return LiveHandler


def main() -> None:
    ap = argparse.ArgumentParser(description="M5 Pro 30fps live face-swap HTTP daemon")
    ap.add_argument(
        "--frames-from",
        default=DEFAULT_BRIDGE_URL,
        help="TCP CamCapture input stream (default: tcp://127.0.0.1:18766)",
    )
    ap.add_argument(
        "--device",
        type=int,
        default=None,
        help="Direct AVFoundation webcam index fallback (overrides --frames-from)",
    )
    ap.add_argument("--no-camera", action="store_true", help="Swap-only HTTP server (POST /swap)")
    ap.add_argument(
        "--probe-permission",
        action="store_true",
        help="Verify CamCapture TCP stream delivers frames (exit 0 ok / exit 3 unavailable)",
    )
    ap.add_argument("--probe-direct", action="store_true", help="Probe direct AVFoundation TCC permission")
    ap.add_argument("--host-app", default=None, help="Override detected host .app name for direct probe")
    ap.add_argument("--source-face", default="/Users/mima0000/Downloads/face.jpg")
    ap.add_argument("--models-dir", default=os.path.expanduser("~/faceswap/models"))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18765)
    ap.add_argument("--width", type=int, default=1280)
    ap.add_argument("--height", type=int, default=720)
    ap.add_argument("--fps", type=int, default=30)
    ap.add_argument("--jpeg-quality", type=int, default=85)
    ap.add_argument("--hf-weight", type=float, default=0.60)
    ap.add_argument("--hf-sigma", type=float, default=2.0)
    ap.add_argument("--det-size", type=int, default=320)
    ap.add_argument("--det-interval", type=int, default=3)
    ap.add_argument("--cpu-threads", type=int, default=2)
    ap.add_argument("--pid-file", default=None)
    args = ap.parse_args()

    qos_ok = set_macos_qos_user_interactive()

    if args.probe_direct:
        code, payload = probe_direct_camera_permission(
            device=0 if args.device is None else args.device,
            host_override=args.host_app,
            timeout_s=1.0,
        )
        print(json.dumps(payload, ensure_ascii=False), flush=True)
        sys.exit(code)

    if args.probe_permission:
        if args.device is not None:
            code, payload = probe_direct_camera_permission(
                device=args.device, host_override=args.host_app, timeout_s=1.0
            )
        else:
            code, payload = probe_camcapture_tcp(args.frames_from, timeout_s=2.0)
        print(json.dumps(payload, ensure_ascii=False), flush=True)
        sys.exit(code)

    use_direct = args.device is not None and not args.no_camera
    use_bridge = not args.no_camera and not use_direct

    if use_bridge:
        code, probe_res = probe_camcapture_tcp(args.frames_from, timeout_s=2.0)
        if code != 0:
            print(json.dumps(probe_res, ensure_ascii=False), file=sys.stderr, flush=True)
            sys.exit(code)
    elif use_direct:
        code, probe_res = probe_direct_camera_permission(
            device=args.device, host_override=args.host_app, timeout_s=1.0
        )
        if code != 0:
            print(json.dumps(probe_res, ensure_ascii=False), file=sys.stderr, flush=True)
            sys.exit(code)

    models_dir = Path(args.models_dir)
    cache_dir = os.path.expanduser("~/faceswap/coreml_cache")
    capture_mode = "swap-only" if args.no_camera else ("direct-camera" if use_direct else "camcapture")

    print(
        f"[live-daemon] init captureMode={capture_mode} {args.width}x{args.height}@{args.fps} "
        f"port={args.port} source={args.source_face} hf={args.hf_weight} "
        f"det_interval={args.det_interval} cpu_threads={args.cpu_threads} qos_ui={qos_ok}",
        flush=True,
    )
    detector = SCRFDDetector(
        str(models_dir / "det_10g.onnx"),
        provider="cpu",
        input_size=(args.det_size, args.det_size),
        cpu_threads=args.cpu_threads,
    )
    arcface = ArcFaceEncoder(
        str(models_dir / "w600k_r50.onnx"),
        provider="cpu",
        cpu_threads=args.cpu_threads,
    )
    swapper = INSwapper(
        str(models_dir / "inswapper_128_fp16.onnx"),
        provider="coreml_gpu",
        cpu_threads=args.cpu_threads,
        cache_dir=cache_dir,
    )

    src_img = cv2.imread(args.source_face)
    if src_img is None:
        sys.exit(f"[live-daemon] cannot read source face: {args.source_face}")
    src_face = detector.detect_largest(src_img)
    if src_face is None:
        sys.exit(f"[live-daemon] no face detected in source face: {args.source_face}")
    src_emb = arcface.embed(src_img, src_face.kps)
    latent = swapper.prepare_latent(src_emb)
    print(f"[live-daemon] source face ready score={src_face.score:.3f}", flush=True)

    _dummy = np.zeros((128, 128, 3), dtype=np.uint8)
    for _ in range(3):
        swapper.swap_aligned(_dummy, latent)

    hub = LiveFrameHub(
        args.width,
        args.height,
        args.fps,
        args.source_face,
        capture_mode=capture_mode,
        bridge_url=args.frames_from if use_bridge else None,
    )
    encoder = JpegEncoder(quality=args.jpeg_quality)
    engine = SwapEngine(
        detector,
        swapper,
        latent,
        encoder,
        args.hf_weight,
        args.hf_sigma,
        det_interval=args.det_interval,
    )
    rx_ref: list[Optional[TcpBridgeReceiver]] = [None]

    server = ThreadedHTTPServer((args.host, args.port), make_handler(hub, engine, rx_ref))
    srv_thread = threading.Thread(target=server.serve_forever, name="live-http", daemon=True)
    srv_thread.start()
    print(
        f"[live-daemon] HTTP listening on http://{args.host}:{args.port} "
        f"(captureMode={capture_mode}, encoder={encoder.backend})",
        flush=True,
    )

    if args.pid_file:
        Path(args.pid_file).parent.mkdir(parents=True, exist_ok=True)
        Path(args.pid_file).write_text(str(os.getpid()), encoding="utf-8")

    stop_event = threading.Event()

    def _handle_sig(_signum, _frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_sig)
    signal.signal(signal.SIGINT, _handle_sig)

    cam: Optional[LatestFrameCamera] = None
    rx: Optional[TcpBridgeReceiver] = None
    post_worker: Optional[PostProcessWorker] = None
    try:
        if args.no_camera:
            print("[live-daemon] swap-only ready (POST /swap)", flush=True)
            while not stop_event.is_set():
                stop_event.wait(timeout=0.5)
        elif use_bridge:
            rx = TcpBridgeReceiver(
                args.frames_from,
                encoder=encoder,
                target_size=(args.width, args.height),
            )
            rx_ref[0] = rx
            post_worker = PostProcessWorker(hub, encoder, args.hf_weight, args.hf_sigma)
            last_seq = 0
            print(f"[live-daemon] consuming CamCapture stream from {args.frames_from} (3-stage pipelined)", flush=True)
            while not stop_event.is_set():
                bgr, rx_ts_ns, bridge_ms, seq = rx.wait_next(last_seq, timeout=1.0)
                if seq == last_seq or bgr is None:
                    continue
                last_seq = seq
                try:
                    sw, M, hit, det_ms, swap_ms = engine.infer_swap_only(bgr)
                    post_worker.submit((bgr, sw, M, hit, rx_ts_ns, bridge_ms, det_ms, swap_ms))
                except Exception as e:
                    print(f"[live-daemon] frame swap error: {e}", flush=True)
        else:
            cam = LatestFrameCamera(args.device, args.width, args.height, fps=args.fps)
            post_worker = PostProcessWorker(hub, encoder, args.hf_weight, args.hf_sigma)
            last_seq = 0
            while not stop_event.is_set():
                raw, cap_ts_ns, seq = cam.read_next(last_seq, timeout=1.0)
                if seq == last_seq:
                    continue
                last_seq = seq
                sw, M, hit, det_ms, swap_ms = engine.infer_swap_only(raw)
                post_worker.submit((raw.copy(), sw, M, hit, cap_ts_ns, 0.0, det_ms, swap_ms))
    finally:
        print("[live-daemon] shutting down...", flush=True)
        hub.stop()
        if post_worker is not None:
            post_worker.close()
        engine.close()
        if rx is not None:
            rx.close()
        if cam is not None:
            cam.release()
        server.shutdown()
        server.server_close()
        if args.pid_file and os.path.exists(args.pid_file):
            try:
                os.remove(args.pid_file)
            except OSError:
                pass


if __name__ == "__main__":
    main()
