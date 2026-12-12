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
from camera.live.blend import blend_swapped_face, estimate_bg_target_spectrum
from camera.live.instance_guard import (
    CodeFingerprintWatcher,
    InstanceAlreadyRunningError,
    SingleInstanceLock,
    build_status_report,
    compute_code_fingerprint,
    default_lock_path,
    iso_now_local,
    query_http_health,
)
from camera.live.interp import (
    AsyncKeyframeWorker,
    CANVAS_SIZE,
    FeaturesFrameFn,
    FeaturesKeyframeFn,
    InterpConfig,
    ROIFlowInterpolator,
    RestoreFn,
    _BASE_MASK_512,
    blend_swapped_face_512,
)
from camera.live.models import ArcFaceEncoder, AsyncFaceTracker, INSwapper, SCRFDDetector, estimate_norm
from camera.live.restore import CodeFormerRestorer, ContextKeyframeWorker, _compose_affine
from camera.live.transport import JpegEncoder, ShmBgraReader

EXIT_TCC_DENIED = 3
EXIT_INSTANCE_EXISTS = 2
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


def is_shm_endpoint(url: str) -> bool:
    return isinstance(url, str) and url.startswith("shm://")


def parse_shm_path(url: str) -> str:
    if not is_shm_endpoint(url):
        raise ValueError(f"Expected shm:///path/to/ring.shm, got: {url}")
    path = url[len("shm://") :]
    if not path or not path.startswith("/"):
        raise ValueError(f"SHM path must be absolute: {url}")
    return path


def probe_camcapture_shm(bridge_url: str, timeout_s: float = 2.0) -> tuple[int, dict]:
    """Verify CamCapture SHM BGRA ring exists and delivers a valid raw frame."""
    try:
        shm_path = parse_shm_path(bridge_url)
    except ValueError as e:
        return EXIT_TCC_DENIED, {"ok": False, "code": "BAD_ENDPOINT", "message": str(e)}

    t0 = time.perf_counter()
    reader: Optional[ShmBgraReader] = None
    try:
        deadline = time.monotonic() + max(0.2, float(timeout_s))
        while time.monotonic() < deadline:
            try:
                if reader is None:
                    reader = ShmBgraReader(shm_path)
                got = reader.read_latest_bgr(last_seq=0)
                if got is not None:
                    img, seq, _ts = got
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
                    return 0, {
                        "ok": True,
                        "source": "camcapture-shm",
                        "endpoint": bridge_url,
                        "device": "CamCapture SHM (BGRA)",
                        "width": int(img.shape[1]),
                        "height": int(img.shape[0]),
                        "frameBytes": int(reader.frame_bytes),
                        "seq": int(seq),
                        "latencyMs": elapsed_ms,
                    }
            except FileNotFoundError:
                pass
            time.sleep(0.01)
        raise TimeoutError(f"No frame received from SHM ring within {timeout_s}s")
    except Exception as e:
        return EXIT_TCC_DENIED, {
            "ok": False,
            "code": "CAMCAPTURE_SHM_UNAVAILABLE",
            "source": "camcapture-shm",
            "endpoint": bridge_url,
            "detail": str(e),
            "message": f"CamCapture SHM 不可用（{bridge_url}：{e}）",
        }
    finally:
        if reader is not None:
            reader.close()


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
        if frame_len <= 2 or frame_len > 16 * 1024 * 1024:
            raise OSError(f"Invalid frame length from CamCapture: {frame_len}")
        payload = recv_exact(sock, frame_len)
        if not payload or len(payload) != frame_len:
            raise OSError("Invalid payload from CamCapture")
        if payload[:4] == b"BGRA":
            img = JpegEncoder(100).decode(payload)
        elif payload[:2] == b"\xff\xd8":
            arr = np.frombuffer(payload, dtype=np.uint8)
            img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
        else:
            raise OSError("Invalid JPEG/BGRA payload from CamCapture")
        if img is None:
            raise OSError("Failed to decode frame from CamCapture")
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
                    if frame_len == 0 or frame_len > 16 * 1024 * 1024:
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


class ShmBridgeReceiver:
    """Zero-encode receiver polling ShmBgraWriter's triple-buffered LFCM mmap BGRA ring."""

    def __init__(
        self,
        bridge_url: str,
        target_size: Optional[tuple[int, int]] = None,
        poll_interval_s: float = 0.001,
    ) -> None:
        self.bridge_url = bridge_url
        self.shm_path = parse_shm_path(bridge_url)
        self._target_size = target_size
        self._poll_interval_s = max(0.0005, float(poll_interval_s))
        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._latest_bgr: Optional[np.ndarray] = None
        self._rx_ts_ns: int = 0
        self._decode_ms: float = 0.0
        self._seq: int = 0
        self._connected: bool = False
        self._last_error: Optional[str] = None
        self._stop = False
        self._thread = threading.Thread(target=self._loop, name="camcapture-shm-rx", daemon=True)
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
        reader: Optional[ShmBgraReader] = None
        last_shm_seq = 0
        while not self._stop:
            try:
                if reader is None:
                    reader = ShmBgraReader(self.shm_path)
                    last_shm_seq = 0
                    with self._lock:
                        self._connected = True
                        self._last_error = None
                    print(
                        f"[live-daemon] attached to CamCapture SHM {self.shm_path} "
                        f"({reader.width}x{reader.height} slots={reader.slots})",
                        flush=True,
                    )
                t0 = time.perf_counter_ns()
                got = reader.read_latest_bgr(last_seq=last_shm_seq)
                if got is None:
                    time.sleep(self._poll_interval_s)
                    continue
                bgr, shm_seq, _writer_ts = got
                last_shm_seq = shm_seq
                if self._target_size is not None:
                    tw, th = self._target_size
                    if bgr.shape[1] != tw or bgr.shape[0] != th:
                        bgr = cv2.resize(bgr, (tw, th), interpolation=cv2.INTER_AREA)
                copy_ms = (time.perf_counter_ns() - t0) / 1e6
                with self._cond:
                    self._latest_bgr = bgr
                    self._rx_ts_ns = t0
                    self._decode_ms = copy_ms
                    self._seq += 1
                    self._cond.notify_all()
            except Exception as e:
                if reader is not None:
                    reader.close()
                    reader = None
                if not self._stop:
                    with self._lock:
                        self._connected = False
                        self._last_error = str(e)
                    time.sleep(0.25)
        if reader is not None:
            reader.close()

    def wait_next(self, last_seq: int, timeout: float = 1.0) -> tuple[Optional[np.ndarray], int, float, int]:
        with self._cond:
            self._cond.wait_for(lambda: self._seq > last_seq or self._stop, timeout=timeout)
            return self._latest_bgr, self._rx_ts_ns, self._decode_ms, self._seq

    def close(self) -> None:
        self._stop = True
        with self._cond:
            self._cond.notify_all()
        self._thread.join(timeout=1.5)


class CutpointDumper:
    """Opt-in lossless PNG dumper for synchronized P1 (post-decode) and P2 (pre-encode) frames."""

    def __init__(self, out_dir: str, max_frames: int = 15) -> None:
        self.out_dir = Path(out_dir)
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.max_frames = max(0, int(max_frames))
        self._lock = threading.Lock()
        self._p1_saved = 0
        self._p2_saved = 0

    def dump_p1(self, seq: int, bgr: np.ndarray) -> None:
        with self._lock:
            if self._p1_saved >= self.max_frames:
                return
            self._p1_saved += 1
        cv2.imwrite(str(self.out_dir / f"p1_seq{seq:06d}.png"), bgr)

    def dump_p2(self, seq: int, bgr: np.ndarray) -> None:
        with self._lock:
            if self._p2_saved >= self.max_frames:
                return
            self._p2_saved += 1
        cv2.imwrite(str(self.out_dir / f"p2_seq{seq:06d}.png"), bgr)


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
        started_at: Optional[str] = None,
        started_at_epoch: Optional[float] = None,
        fp_watcher: Optional[CodeFingerprintWatcher] = None,
        lock_file: Optional[str] = None,
    ) -> None:
        self.width = width
        self.height = height
        self.fps = fps
        self.source_face = source_face
        self.capture_mode = capture_mode
        self.bridge_url = bridge_url
        self.started_at = started_at or iso_now_local()
        self.started_at_epoch = float(started_at_epoch) if started_at_epoch is not None else time.time()
        self._fp_watcher = fp_watcher
        self.lock_file = lock_file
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
            "restore": [],
            "features_kf": [],
            "features_frame": [],
            "interp": [],
            "blend": [],
            "encode": [],
            "transport": [],
        }
        self._interp_stats: dict[str, object] = {
            "enabled": False,
            "baseStride": 1,
            "activeStride": 1,
            "fbErrP95": 0.0,
            "occRatio": 0.0,
            "forceKeyframes": 0,
        }
        self._restore_stats: dict[str, object] = {
            "enabled": False,
            "backend": "none",
            "w": 0.0,
            "alpha": 1.0,
            "align": "ffhq",
            "hasWInput": False,
            "provider": None,
            "fallbacks": 0,
        }
        self._features_stats: dict[str, object] = {
            "enabled": False,
            "flags": [],
            "keyframesProcessed": 0,
            "framesApplied": 0,
            "fallbacks": 0,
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

    def update_interp_stats(self, stats: dict[str, object]) -> None:
        with self._lock:
            self._interp_stats.update(stats)

    def update_restore_stats(self, stats: dict[str, object]) -> None:
        with self._lock:
            self._restore_stats.update(stats)

    def update_features_stats(self, stats: dict[str, object]) -> None:
        with self._lock:
            self._features_stats.update(stats)

    def stats(self, bridge_connected: Optional[bool] = None) -> dict:
        fp_info: dict[str, object] = {}
        if self._fp_watcher is not None:
            fp_info = self._fp_watcher.check_now(force_rehash=False)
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
                "interp": dict(self._interp_stats),
                "restore": dict(self._restore_stats),
                "features": dict(self._features_stats),
                "tsMs": self._ts_ms,
                "pid": os.getpid(),
                "startedAt": self.started_at,
                "uptimeSec": round(max(0.0, time.time() - self.started_at_epoch), 2),
                "lockFile": self.lock_file,
            }
            if fp_info:
                out.update(fp_info)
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
        deblock_hf_source: bool = True,
        spectral_calib: bool = True,
    ) -> None:
        self.tracker = AsyncFaceTracker(detector, det_interval=det_interval)
        self.swapper = swapper
        self.latent = latent
        self.encoder = encoder
        self.hf_weight = hf_weight
        self.hf_sigma = hf_sigma
        self.deblock_hf_source = bool(deblock_hf_source)
        self.spectral_calib = bool(spectral_calib)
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
            deblock_hf_source=self.deblock_hf_source,
            spectral_calib=self.spectral_calib,
            in_place=True,
        )
        blend_ms = (time.perf_counter_ns() - ns0) / 1e6
        return out, True, {"detect_align": det_ms, "swap": swap_ms, "blend": blend_ms}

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


class PostProcessWorker:
    """Single-slot background CPU worker overlapping blend + JPEG encode with next frame's GPU swap."""

    def __init__(
        self,
        hub: LiveFrameHub,
        encoder: JpegEncoder,
        hf_weight: float,
        hf_sigma: float,
        deblock_hf_source: bool = True,
        spectral_calib: bool = True,
        dumper: Optional[CutpointDumper] = None,
    ) -> None:
        self.hub = hub
        self.encoder = encoder
        self.hf_weight = hf_weight
        self.hf_sigma = hf_sigma
        self.deblock_hf_source = bool(deblock_hf_source)
        self.spectral_calib = bool(spectral_calib)
        self.dumper = dumper
        self._bg_target_cache: Optional[tuple[float, float, float]] = None
        self._bg_target_seq: int = -100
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
            bgr, sw, M, hit, rx_ts_ns, bridge_ms, det_ms, swap_ms, frame_seq = item
            try:
                if self.dumper is not None:
                    self.dumper.dump_p1(frame_seq, bgr)
                ns0 = time.perf_counter_ns()
                if hit and sw is not None and M is not None:
                    bg_t = self._bg_target_cache
                    if self.spectral_calib and (bg_t is None or (frame_seq - self._bg_target_seq) >= 10):
                        H, W = bgr.shape[:2]
                        bg_t = estimate_bg_target_spectrum(bgr, (W // 3, H // 4, (2 * W) // 3, (3 * H) // 4))
                        self._bg_target_cache = bg_t
                        self._bg_target_seq = frame_seq
                    out = blend_swapped_face(
                        bgr,
                        sw,
                        M,
                        hf_weight=self.hf_weight,
                        hf_sigma=self.hf_sigma,
                        deblock_hf_source=self.deblock_hf_source,
                        spectral_calib=self.spectral_calib,
                        bg_target=bg_t,
                        in_place=True,
                    )
                else:
                    out = bgr
                ns1 = time.perf_counter_ns()
                if self.dumper is not None:
                    self.dumper.dump_p2(frame_seq, out)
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


class AsyncFeaturesAdapter:
    """Bridges camera.live.features.FeatureRestorer into async keyframe + 30fps frame hooks.

    - Keyframe hook (`features_keyframe_cb`, 10-15fps async): runs FaceParser + 106-pt landmarks
      + TPS canonical feature synthesis on the raw unswapped camera frame and atomically publishes
      a canonical head feature cache `(pre_canon, comp_alpha, portrait_sil)`. Never overwrites
      the CodeFormer-restored `face_512` with misaligned TPS pixels.
    - 30fps main loop (`apply_pre_frame` + `frame_cb`): warps only the tight cached canonical
      ROI onto `bgr` via OpenCV NEON `warpAffine` + `blendLinear` (~1.2ms, zero ONNX) before
      `blend_swapped_face_512`, then strictly clamps outside `portrait_sil` back to `orig_bgr`
      inside `features_frame_cb` (bit-exact background, zero halo bleed).
    """

    def __init__(self, feature_restorer: object) -> None:
        from camera.live.features import (
            _build_exclude_mask,
            estimate_head_transform,
            transform_points,
        )

        self.restorer = feature_restorer
        self._build_exclude_mask = _build_exclude_mask
        self._estimate_head_transform = estimate_head_transform
        self._transform_points = transform_points
        self._ctx_lock = threading.Lock()
        self._kf_contexts: dict[int, tuple[np.ndarray, np.ndarray]] = {}
        self._cache_lock = threading.Lock()
        self._cache: Optional[dict[str, object]] = None
        self._last_sil_roi: Optional[tuple[int, int, int, int, np.ndarray]] = None
        self.keyframes_processed: int = 0
        self.frames_applied: int = 0
        self.fallbacks: int = 0
        self.last_frame_ms: float = 0.0

    @property
    def enabled_flags(self) -> list[str]:
        return sorted(getattr(self.restorer, "enabled_features", set()))

    @property
    def has_skin(self) -> bool:
        # Post-blend AsyncFeaturesAdapter does not pre-rewrite inner-face skin before blend_swapped_face_512,
        # so blend_swapped_face_512 keeps its fast lighting/color match on the inner 512 face (eliminates
        # forehead-to-hairline brightness jumps while keeping DIS optical flow 100% uncorrupted).
        return False

    def stash_keyframe_context(self, frame_idx: int, raw_bgr: np.ndarray, bbox: np.ndarray) -> None:
        with self._ctx_lock:
            self._kf_contexts[int(frame_idx)] = (raw_bgr, bbox.astype(np.float32).copy())
            if len(self._kf_contexts) > 6:
                for old_k in sorted(self._kf_contexts.keys())[:-4]:
                    self._kf_contexts.pop(old_k, None)

    def reset(self) -> None:
        with self._cache_lock:
            self._cache = None
        self._last_sil_roi = None
        try:
            self.restorer.reset_temporal()
        except Exception:
            pass

    def _compute_canonical_cache(
        self, raw_bgr: np.ndarray, kps: np.ndarray, bbox: np.ndarray, frame_idx: int
    ) -> Optional[dict[str, object]]:
        restorer = self.restorer
        en = restorer.enabled_features
        if not en:
            return None
        sz = int(getattr(restorer, "work_size", restorer.source.canonical_size))
        M_head = self._estimate_head_transform(kps, sz)
        lmk_raw = restorer.lmk_detector.detect(raw_bgr, bbox)
        lmk_canon = restorer._smooth_landmarks(self._transform_points(lmk_raw, M_head))
        tgt_canon = cv2.warpAffine(
            raw_bgr,
            M_head,
            (sz, sz),
            flags=cv2.INTER_LINEAR,
            borderMode=cv2.BORDER_REPLICATE,
        )
        tgt_parse, p_hair_tgt, p_skin_tgt = restorer.parser.parse_with_probs(tgt_canon)
        p_eye_brow_tgt = getattr(restorer.parser, "_last_p_eye_brow", None)
        tgt_exclude = self._build_exclude_mask(tgt_parse, lmk_canon)
        pre_canon, comp_m, portrait_sil, _warped_masks, _applied_masks = (
            restorer._apply_canonical_features(
                tgt_canon,
                tgt_parse,
                tgt_exclude,
                lmk_canon,
                p_hair_tgt=p_hair_tgt,
                p_skin_tgt=p_skin_tgt,
                p_eye_brow_tgt=p_eye_brow_tgt,
                live_async_mode=True,
            )
        )
        p_hair_eff = getattr(restorer, "_last_p_hair_eff", None)
        if p_hair_eff is None:
            p_hair_eff = p_hair_tgt
        hair_core = getattr(restorer, "_last_hair_core", None)
        if hair_core is None:
            hair_core = np.zeros((sz, sz), dtype=bool)
        sil_edge = getattr(restorer, "_last_sil_edge", None)
        if sil_edge is None:
            sil_edge = portrait_sil.astype(np.float32)
        periorb_hard = getattr(restorer, "_last_periorb_hard", None)
        periorb_soft = getattr(restorer, "_last_periorb_soft", None)

        edge = max(3, int(round((int(restorer.feather_px) + 2) * (float(sz) / 512.0))))
        cm = np.clip(comp_m, 0.0, 1.0).copy()
        cm[:edge, :] *= np.linspace(0.0, 1.0, edge, dtype=np.float32)[:, None]
        cm[-edge:, :] *= np.linspace(1.0, 0.0, edge, dtype=np.float32)[:, None]
        cm[:, :edge] *= np.linspace(0.0, 1.0, edge, dtype=np.float32)[None, :]
        cm[:, -edge:] *= np.linspace(1.0, 0.0, edge, dtype=np.float32)[None, :]
        cm = restorer._smooth_mask("comp", cm)
        if periorb_soft is not None:
            cm *= (1.0 - periorb_soft)
        if periorb_hard is not None:
            cm[periorb_hard] = 0.0
        cm[~portrait_sil] = 0.0
        cm[hair_core] = 0.0

        ys, xs = np.where((cm > 0.01) | portrait_sil)
        if xs.size >= 8:
            corners = np.array(
                [
                    [float(xs.min()), float(ys.min()), 1.0],
                    [float(xs.max()), float(ys.min()), 1.0],
                    [float(xs.max()), float(ys.max()), 1.0],
                    [float(xs.min()), float(ys.max()), 1.0],
                ],
                dtype=np.float32,
            )
        else:
            corners = None

        # Pack 4-ch uint8 canonical masks for fast single-warp post-blend compositing in frame_cb:
        #   ch0: hair_post_alpha — curved hairline & hair-boundary modulation p_hair_eff
        #        (strictly 0 on eyes/eyelids/eye-bags/brows/inner face so CodeFormer 512 eyes & identity stay untouched)
        #   ch1: reserved (same as ch0)
        #   ch2: keep_orig_canon — hard bit-exact original guard (~portrait_sil | hair_core)
        #   ch3: outer_sil_keep — tight 1.5px@256 (=3px@512) inward outer-BG rim taper (zero halo, zero cheek bite)
        keep_orig_canon = (~portrait_sil) | hair_core
        outer_sil_keep = np.clip(1.0 - sil_edge, 0.0, 1.0).astype(np.float32)
        if periorb_hard is not None:
            outer_sil_keep[periorb_hard] = 0.0
        outer_sil_keep[keep_orig_canon] = 1.0

        # Curved hairline modulation ONLY along real PARSE_SKIN <-> PARSE_HAIR contour (strictly 0 on forehead skin & eyes)
        hair_post_alpha = np.clip(p_hair_eff, 0.0, 1.0).astype(np.float32)
        if periorb_soft is not None:
            hair_post_alpha *= (1.0 - periorb_soft)
        if periorb_hard is not None:
            hair_post_alpha[periorb_hard] = 0.0
        hair_post_alpha[keep_orig_canon] = 0.0

        packed_masks = np.empty((sz, sz, 4), dtype=np.uint8)
        packed_masks[:, :, 0] = np.clip(np.rint(hair_post_alpha * 255.0), 0.0, 255.0).astype(np.uint8)
        packed_masks[:, :, 1] = packed_masks[:, :, 0]
        packed_masks[:, :, 2] = keep_orig_canon.astype(np.uint8) * 255
        packed_masks[:, :, 3] = np.clip(np.rint(outer_sil_keep * 255.0), 0.0, 255.0).astype(np.uint8)

        return {
            "size": sz,
            "pre_canon": np.ascontiguousarray(pre_canon),
            "packed_masks": np.ascontiguousarray(packed_masks),
            "corners": corners,
            "frame_idx": frame_idx,
        }

    def prime_cache(self, raw_bgr: np.ndarray, kps: np.ndarray, bbox: np.ndarray, frame_idx: int) -> bool:
        """One-time synchronous bootstrap so frame #1 is already feature-conditioned."""
        try:
            entry = self._compute_canonical_cache(raw_bgr, kps, bbox, frame_idx)
            if entry is not None:
                with self._cache_lock:
                    self._cache = entry
                    self.keyframes_processed += 1
                return True
        except Exception:
            with self._cache_lock:
                self.fallbacks += 1
        return False

    def keyframe_cb(
        self,
        face_512: np.ndarray,
        orig_512: np.ndarray,
        kps: np.ndarray,
        meta: dict[str, object],
    ) -> np.ndarray:
        fidx = int(meta.get("frame_idx", -1))
        with self._ctx_lock:
            ctx = self._kf_contexts.pop(fidx, None)
        if ctx is None:
            return face_512
        raw_bgr, bbox = ctx
        try:
            entry = self._compute_canonical_cache(raw_bgr, kps, bbox, fidx)
            if entry is not None:
                with self._cache_lock:
                    self._cache = entry
                    self.keyframes_processed += 1
                meta["features_applied"] = True
        except Exception:
            with self._cache_lock:
                self.fallbacks += 1
        return face_512

    def apply_pre_frame(self, frame_bgr: np.ndarray, kps: np.ndarray) -> tuple[np.ndarray, float]:
        """Pass-through pre-hook: keeps live camera frame 100% pure for inswapper, CodeFormer 512, and DIS flow.

        Preventing stale async 256x256 pre_canon writes inside the inner 512 face box eliminates DIS optical-flow
        fbErrP95 explosions (28.9 -> ~0.1) and eye/eyelid/brow smearing. All curved hairline compositing, outer-rim
        feathering, and bit-exact BG/hair_core restoration run cleanly in frame_cb after blend_swapped_face_512.
        """
        self._last_sil_roi = None
        return frame_bgr, 0.0

    def frame_cb(
        self,
        comp_bgr: np.ndarray,
        orig_bgr: np.ndarray,
        kps: np.ndarray,
        occ_mask_512: np.ndarray,
        meta: dict[str, object],
    ) -> np.ndarray:
        """Fast 30fps post-blend hook (~1.5-2.5ms, zero ONNX, single 4-ch mask warp):
        1) Blends curved hairline warp + outer-only features (strictly zero on eyes/eyelids/eye-bags/brows/inner face).
        2) Smoothly feathers outer cheek/jaw silhouette rim into orig_bgr strictly inside portrait_sil.
        3) Restores 100% bit-exact orig_bgr everywhere outside portrait_sil (zero halo) AND inside hair_core_guard.
        """
        t0 = time.perf_counter_ns()
        with self._cache_lock:
            cache = self._cache
        if cache is None or cache.get("corners") is None:
            self.last_frame_ms = (time.perf_counter_ns() - t0) / 1e6
            return comp_bgr
        try:
            sz = int(cache["size"])
            pre_canon = cache["pre_canon"]
            packed_masks = cache["packed_masks"]
            corners = cache["corners"]

            H, W = comp_bgr.shape[:2]
            M_head = self._estimate_head_transform(kps, sz)
            IM_head = cv2.invertAffineTransform(M_head)
            pts = corners @ IM_head.T
            pad = 4
            x0 = max(0, int(np.floor(pts[:, 0].min())) - pad)
            y0 = max(0, int(np.floor(pts[:, 1].min())) - pad)
            x1 = min(W, int(np.ceil(pts[:, 0].max())) + pad)
            y1 = min(H, int(np.ceil(pts[:, 1].max())) + pad)
            rw, rh = x1 - x0, y1 - y0
            if rw >= 16 and rh >= 16:
                IM_roi = IM_head.copy()
                IM_roi[0, 2] -= float(x0)
                IM_roi[1, 2] -= float(y0)
                comp_roi = comp_bgr[y0:y1, x0:x1]
                orig_roi = orig_bgr[y0:y1, x0:x1]

                wp = cv2.warpAffine(
                    packed_masks,
                    IM_roi,
                    (rw, rh),
                    flags=cv2.INTER_LINEAR,
                    borderMode=cv2.BORDER_CONSTANT,
                    borderValue=(0, 0, 255, 255),
                )
                keep_orig_u8 = cv2.threshold(wp[:, :, 2], 127, 255, cv2.THRESH_BINARY)[1]

                # 1) Curved hairline modulation ONLY on tight upper hairline strip (zero overlap with eyes/brows/inner face)
                post_u8 = wp[:, :, 0]
                hair_rows = np.flatnonzero(np.any(post_u8 > 2, axis=1))
                if hair_rows.size > 0:
                    hy0 = int(hair_rows[0])
                    hy1 = int(hair_rows[-1]) + 1
                    IM_h = IM_roi.copy()
                    IM_h[1, 2] -= float(hy0)
                    warped_pre_h = cv2.warpAffine(
                        pre_canon,
                        IM_h,
                        (rw, hy1 - hy0),
                        flags=cv2.INTER_LINEAR,
                        borderMode=cv2.BORDER_REFLECT_101,
                    )
                    post_f = post_u8[hy0:hy1].astype(np.float32) * (1.0 / 255.0)
                    post_f[keep_orig_u8[hy0:hy1] > 0] = 0.0
                    comp_h = comp_roi[hy0:hy1]
                    comp_h[:] = cv2.blendLinear(warped_pre_h, comp_h, post_f, cv2.subtract(1.0, post_f))

                # 2) Tight inward outer-silhouette rim taper (eliminates cheek/jaw halo without biting into identity)
                outer_keep_f = wp[:, :, 3].astype(np.float32) * (1.0 / 255.0)
                comp_roi[:] = cv2.blendLinear(orig_roi, comp_roi, outer_keep_f, cv2.subtract(1.0, outer_keep_f))

                # 3) Hard bit-exact orig_bgr restore outside portrait_sil AND inside hair_core_guard
                cv2.copyTo(orig_roi, keep_orig_u8, comp_roi)

                with self._cache_lock:
                    self.frames_applied += 1
        except Exception:
            with self._cache_lock:
                self.fallbacks += 1
        self.last_frame_ms = (time.perf_counter_ns() - t0) / 1e6
        return comp_bgr

    def stats(self) -> dict[str, object]:
        with self._cache_lock:
            return {
                "enabled": True,
                "flags": self.enabled_flags,
                "keyframesProcessed": self.keyframes_processed,
                "framesApplied": self.frames_applied,
                "fallbacks": self.fallbacks,
            }


class InterpolatedPipelineRunner:
    """Decoupled 10-15fps heavy keyframe worker + 30fps ROI DIS interpolation output runner.

    Integration hooks (without importing camera.live.features):
      - keyframe chain: swap(128) -> restore_fn(512) -> features_keyframe_cb -> interp keyframe cache
      - output chain:   interp.synthesize(512) -> blend_swapped_face_512 -> features_frame_cb -> encode
    """

    def __init__(
        self,
        engine: SwapEngine,
        hub: LiveFrameHub,
        encoder: JpegEncoder,
        *,
        interp_cfg: InterpConfig,
        hf_weight: float,
        hf_sigma: float,
        unsharp_amount: float = 0.0,
        restorer: Optional[CodeFormerRestorer] = None,
        restore_fn: Optional[RestoreFn] = None,
        features_adapter: Optional[AsyncFeaturesAdapter] = None,
        features_keyframe_cb: Optional[FeaturesKeyframeFn] = None,
        features_frame_cb: Optional[FeaturesFrameFn] = None,
    ) -> None:
        self.engine = engine
        self.hub = hub
        self.encoder = encoder
        self.hf_weight = hf_weight
        self.hf_sigma = hf_sigma
        self.unsharp_amount = float(unsharp_amount)
        self.restorer = restorer
        self._features_adapter = features_adapter
        eff_kf_cb = features_keyframe_cb or (features_adapter.keyframe_cb if features_adapter is not None else None)
        eff_frame_cb = features_frame_cb or (features_adapter.frame_cb if features_adapter is not None else None)
        self._features_frame_cb = eff_frame_cb
        self._blend_color_match = not (features_adapter is not None and features_adapter.has_skin)
        self.interpolator = ROIFlowInterpolator(interp_cfg)

        def _swap_128(aligned_128: np.ndarray) -> tuple[np.ndarray, float]:
            t0 = time.perf_counter_ns()
            with engine._lock:
                sw = engine.swapper.swap_aligned(aligned_128, engine.latent)
            return sw, (time.perf_counter_ns() - t0) / 1e6

        if restorer is not None:
            self.kf_worker: AsyncKeyframeWorker = ContextKeyframeWorker(
                self.interpolator,
                _swap_128,
                restorer=restorer,
                restore_fn=restore_fn,
                features_keyframe_cb=eff_kf_cb,
                on_thread_start=set_macos_qos_user_interactive,
            )
            hub.update_restore_stats(
                {
                    "enabled": True,
                    "backend": "codeformer",
                    "w": restorer.fidelity_w,
                    "alpha": restorer.blend_alpha,
                    "align": restorer.align_mode,
                    "hasWInput": restorer.has_w_input,
                    "provider": restorer.active_providers[0] if restorer.active_providers else restorer.provider,
                    "fallbacks": restorer.fallback_count,
                }
            )
        else:
            self.kf_worker = AsyncKeyframeWorker(
                self.interpolator,
                _swap_128,
                restore_fn=restore_fn,
                features_keyframe_cb=eff_kf_cb,
                on_thread_start=set_macos_qos_user_interactive,
            )
        if features_adapter is not None:
            hub.update_features_stats(features_adapter.stats())
        self._frame_idx: int = 0
        self._last_submit_idx: int = -10**9
        self._force_kf_count: int = 0
        self._no_face_streak: int = 0
        self._kf_ms_ema: float = 0.0
        self._auto_tier: bool = (restorer is not None) or (eff_kf_cb is not None)
        hub.update_interp_stats(
            {
                "enabled": True,
                "baseStride": interp_cfg.base_stride,
                "activeStride": interp_cfg.base_stride,
            }
        )

    def process_frame(self, bgr: np.ndarray, rx_ts_ns: int, bridge_ms: float) -> None:
        self._frame_idx += 1
        fidx = self._frame_idx

        t_trk0 = time.perf_counter_ns()
        face = self.engine.tracker.update(bgr)
        track_ms = (time.perf_counter_ns() - t_trk0) / 1e6

        if face is None:
            self._no_face_streak += 1
            if self._no_face_streak >= 6:
                self.interpolator.reset()
                if self._features_adapter is not None:
                    self._features_adapter.reset()
            t_enc0 = time.perf_counter_ns()
            out_jpg = self.encoder.encode(bgr)
            enc_ms = (time.perf_counter_ns() - t_enc0) / 1e6
            e2e_ms = (time.perf_counter_ns() - rx_ts_ns) / 1e6
            self.hub.publish(
                out_jpg,
                False,
                e2e_ms,
                {
                    "bridge": bridge_ms,
                    "detect_align": track_ms,
                    "swap": 0.0,
                    "restore": 0.0,
                    "features_kf": 0.0,
                    "features_frame": 0.0,
                    "interp": 0.0,
                    "blend": 0.0,
                    "encode": enc_ms,
                    "transport": 0.0,
                },
            )
            return

        self._no_face_streak = 0
        M_512 = estimate_norm(face.kps, CANVAS_SIZE)
        kf = self.interpolator.get_keyframe()

        orig_copy = bgr.copy() if (self._features_adapter is not None or self._features_frame_cb is not None) else None
        feat_pre_ms = 0.0
        if self._features_adapter is not None:
            if kf is None and self._features_adapter.keyframes_processed == 0 and orig_copy is not None:
                self._features_adapter.prime_cache(orig_copy, face.kps, face.bbox, fidx)
            bgr, feat_pre_ms = self._features_adapter.apply_pre_frame(bgr, face.kps)

        if kf is None:
            kf, _ = self.kf_worker.run_sync(bgr, face.kps, M_512, fidx, rx_ts_ns)
            self._last_submit_idx = fidx
            interp_res = self.interpolator.synthesize(
                bgr, face.kps, M_512, keyframe=kf, is_keyframe_exact=True
            )
        else:
            stride = self.interpolator.active_stride
            if (fidx - self._last_submit_idx) >= stride and not self.kf_worker.busy:
                if self._features_adapter is not None and orig_copy is not None:
                    self._features_adapter.stash_keyframe_context(fidx, orig_copy.copy(), face.bbox)
                if self.kf_worker.submit(bgr.copy(), face.kps, M_512, fidx, rx_ts_ns):
                    self._last_submit_idx = fidx
            kf = self.interpolator.get_keyframe() or kf
            exact = kf.frame_idx == fidx
            interp_res = self.interpolator.synthesize(
                bgr, face.kps, M_512, keyframe=kf, is_keyframe_exact=exact
            )
            if interp_res.force_keyframe:
                self._force_kf_count += 1
                if self._features_adapter is not None and orig_copy is not None:
                    self._features_adapter.stash_keyframe_context(fidx, orig_copy.copy(), face.bbox)
                if self.kf_worker.submit(bgr.copy(), face.kps, M_512, fidx, rx_ts_ns, force=True):
                    self._last_submit_idx = fidx

        t_bl0 = time.perf_counter_ns()
        out = blend_swapped_face_512(
            bgr,
            interp_res.face_512,
            M_512,
            color_match=self._blend_color_match,
            hf_weight=self.hf_weight,
            hf_sigma=self.hf_sigma,
            unsharp_amount=self.unsharp_amount,
            in_place=True,
        )
        blend_ms = (time.perf_counter_ns() - t_bl0) / 1e6
        feat_frame_ms = feat_pre_ms
        if self._features_frame_cb is not None and orig_copy is not None:
            t_ff0 = time.perf_counter_ns()
            out = self._features_frame_cb(
                out, orig_copy, face.kps, interp_res.occ_mask_512, interp_res.meta
            )
            feat_frame_ms += (time.perf_counter_ns() - t_ff0) / 1e6

        t_enc0 = time.perf_counter_ns()
        out_jpg = self.encoder.encode(out)
        enc_ms = (time.perf_counter_ns() - t_enc0) / 1e6
        e2e_ms = (time.perf_counter_ns() - rx_ts_ns) / 1e6

        kf_t = self.kf_worker.last_timings()
        kf_total = kf_t["keyframe_total"]
        if kf_total > 0.0:
            self._kf_ms_ema = kf_total if self._kf_ms_ema <= 0.0 else (0.8 * self._kf_ms_ema + 0.2 * kf_total)
            if self._auto_tier:
                cur_base = self.interpolator.cfg.base_stride
                if self._kf_ms_ema > 58.0 and cur_base < 3:
                    self.interpolator.set_base_stride(3)
                elif self._kf_ms_ema < 42.0 and cur_base > 2:
                    self.interpolator.set_base_stride(2)
        st = {
            "bridge": bridge_ms,
            "detect_align": track_ms,
            "swap": kf_t["swap"],
            "restore": kf_t["restore"],
            "features_kf": kf_t.get("features_kf", 0.0),
            "features_frame": feat_frame_ms,
            "interp": interp_res.interp_ms,
            "blend": blend_ms,
            "encode": enc_ms,
            "transport": 0.0,
        }
        t_pub0 = time.perf_counter_ns()
        self.hub.publish(out_jpg, True, e2e_ms, st)
        st["transport"] = (time.perf_counter_ns() - t_pub0) / 1e6
        self.hub.update_interp_stats(
            {
                "enabled": True,
                "baseStride": self.interpolator.cfg.base_stride,
                "activeStride": interp_res.active_stride,
                "keyframeMsEma": round(self._kf_ms_ema, 2),
                "fbErrP95": round(interp_res.fb_err_p95, 3),
                "occRatio": round(interp_res.occ_ratio, 4),
                "forceKeyframes": self._force_kf_count,
            }
        )
        if self.restorer is not None:
            self.hub.update_restore_stats({"fallbacks": self.restorer.fallback_count})
        if self._features_adapter is not None:
            self.hub.update_features_stats(self._features_adapter.stats())

    def close(self) -> None:
        self.kf_worker.close()
        self.interpolator.close()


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
        help="CamCapture input stream: tcp://127.0.0.1:18766 or shm:///tmp/facecam/camcapture.shm",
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
    ap.add_argument("--jpeg-quality", type=int, default=98)
    ap.add_argument(
        "--jpeg-subsample",
        choices=("auto", "444", "422", "420"),
        default="auto",
        help="Output JPEG chroma subsampling (auto: 444 when quality>=95 else 420)",
    )
    ap.add_argument(
        "--fast-dct",
        action="store_true",
        help="Use libjpeg-turbo FASTDCT/FASTUPSAMPLE (off by default to avoid 8x8 DCT grid)",
    )
    ap.add_argument("--hf-weight", type=float, default=0.40)
    ap.add_argument("--hf-sigma", type=float, default=2.0)
    ap.add_argument(
        "--no-hf-deblock",
        action="store_true",
        help="Disable 8x8 boundary deblocking on source ROI before HF residual extraction",
    )
    ap.add_argument(
        "--no-spectral-calib",
        action="store_true",
        help="Disable ROI radial-spectrum power-law roll-off & micro-texture calibration",
    )
    ap.add_argument(
        "--dump-cutpoints-dir",
        default=None,
        help="Optional directory to dump lossless P1 (post-decode) and P2 (pre-encode) PNG cutpoints",
    )
    ap.add_argument("--dump-cutpoints-count", type=int, default=15)
    ap.add_argument("--det-size", type=int, default=320)
    ap.add_argument("--det-interval", type=int, default=3)
    ap.add_argument("--cpu-threads", type=int, default=2)
    ap.add_argument(
        "--interp-stride",
        type=int,
        default=1,
        help="Keyframe stride for ROI DIS interpolation (1=off, 2=15fps->30fps, 3=10fps->30fps)",
    )
    ap.add_argument("--fb-thresh", type=float, default=2.0, help="DIS FB-consistency fallback threshold (px)")
    ap.add_argument("--occ-trigger", type=float, default=0.15, help="ROI occlusion ratio to force keyframe")
    ap.add_argument(
        "--restore",
        choices=("none", "codeformer"),
        default="codeformer",
        help="512x512 async keyframe face detail restorer (default: codeformer)",
    )
    ap.add_argument(
        "--features",
        default="all",
        help="Identity feature restoration flags: all, none, or comma-separated hair,beard,brow,glasses,shape,skin (default: all)",
    )
    ap.add_argument(
        "--features-feather-px",
        type=int,
        default=5,
        help="Inward silhouette feather width (px) for feature restoration (default: 5)",
    )
    ap.add_argument(
        "--features-parser-provider",
        choices=("coreml_nn", "coreml", "cpu"),
        default="coreml_nn",
        help="ONNX Runtime execution provider for BiSeNet FaceParser",
    )
    ap.add_argument(
        "--restore-model",
        default=None,
        help="Path to CodeFormer ONNX model (default: <models-dir>/codeformer_fp16.onnx)",
    )
    ap.add_argument("--restore-w", type=float, default=0.85, help="CodeFormer fidelity weight w in [0, 1]")
    ap.add_argument(
        "--restore-alpha",
        type=float,
        default=1.0,
        help="Post-restore linear blend weight with bicubic 512 swapped face in [0, 1]",
    )
    ap.add_argument(
        "--restore-align",
        choices=("ffhq", "arcface"),
        default="ffhq",
        help="512 alignment space for CodeFormer input/output (ffhq or arcface)",
    )
    ap.add_argument(
        "--restore-detail-sigma",
        type=float,
        default=2.5,
        help="Gaussian sigma (px on 512 canvas) for identity-preserving HF detail fusion (0 disables)",
    )
    ap.add_argument(
        "--restore-detail-gain",
        type=float,
        default=1.75,
        help="High-frequency detail injection gain from CodeFormer 512 output (default: 1.75)",
    )
    ap.add_argument(
        "--restore-unsharp",
        type=float,
        default=0.80,
        help="Pre-warp 512x512 unsharp amount compensating downscale gradient attenuation (default: 0.80)",
    )
    ap.add_argument(
        "--restore-provider",
        choices=("coreml_gpu", "coreml", "coreml_nn", "cpu"),
        default="coreml",
        help="ONNX Runtime execution provider for CodeFormer",
    )
    ap.add_argument("--pid-file", default=None)
    ap.add_argument(
        "--lock-file",
        default=None,
        help="Single-instance flock path (default: ~/.cache/camoufox-live/daemon-<port>.lock)",
    )
    ap.add_argument(
        "--replace",
        action="store_true",
        help="Terminate existing daemon holding lock/port (SIGTERM) and take over",
    )
    ap.add_argument(
        "--code-fingerprint",
        action="store_true",
        help="Print current disk code fingerprint JSON for watched camera/live/*.py files and exit",
    )
    ap.add_argument(
        "--status",
        action="store_true",
        help="Print running daemon status (PID, startedAt, fingerprints, stageMs, disk match) and exit",
    )
    args = ap.parse_args()

    if args.code_fingerprint:
        snap = compute_code_fingerprint(REPO_ROOT)
        print(json.dumps(snap.to_dict(), ensure_ascii=False, indent=2), flush=True)
        sys.exit(0)

    if args.status:
        lock_override = Path(args.lock_file) if args.lock_file else None
        code, report = build_status_report(
            host=args.host,
            port=args.port,
            repo_root=REPO_ROOT,
            lock_path=lock_override,
        )
        print(json.dumps(report, ensure_ascii=False, indent=2), flush=True)
        sys.exit(code)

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
        elif is_shm_endpoint(args.frames_from):
            code, payload = probe_camcapture_shm(args.frames_from, timeout_s=2.0)
        else:
            code, payload = probe_camcapture_tcp(args.frames_from, timeout_s=2.0)
        print(json.dumps(payload, ensure_ascii=False), flush=True)
        sys.exit(code)

    lock_path = Path(args.lock_file) if args.lock_file else default_lock_path(args.port)
    boot_fp_snap = compute_code_fingerprint(REPO_ROOT)
    started_at = iso_now_local()
    started_at_epoch = time.time()
    instance_lock = SingleInstanceLock(lock_path, host=args.host, port=args.port)
    try:
        instance_lock.acquire(
            code_fingerprint=boot_fp_snap.fingerprint,
            started_at=started_at,
            started_at_epoch=started_at_epoch,
            replace=bool(args.replace),
        )
    except InstanceAlreadyRunningError as exc:
        print(f"[live-daemon] ERROR: {exc}", file=sys.stderr, flush=True)
        print(
            json.dumps(
                {
                    "ok": False,
                    "code": "INSTANCE_ALREADY_RUNNING",
                    "lockFile": str(lock_path),
                    "existing": exc.existing,
                    "message": str(exc),
                },
                ensure_ascii=False,
            ),
            file=sys.stderr,
            flush=True,
        )
        sys.exit(EXIT_INSTANCE_EXISTS)

    # Secondary safety net: fail fast before loading models if target HTTP port is already bound
    _port_probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        _port_probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        _port_probe.bind((args.host, args.port))
    except OSError as exc:
        existing_health = query_http_health(args.host, args.port, timeout_s=1.0)
        instance_lock.release()
        err_payload = {
            "ok": False,
            "code": "PORT_ALREADY_IN_USE",
            "host": args.host,
            "port": args.port,
            "error": str(exc),
            "existing": (
                {
                    "pid": existing_health.get("pid"),
                    "startedAt": existing_health.get("startedAt"),
                    "codeFingerprint": existing_health.get("bootCodeFingerprint"),
                }
                if existing_health
                else None
            ),
            "message": f"端口 {args.host}:{args.port} 已被占用（{exc}）；如需接管请传 --replace",
        }
        print(f"[live-daemon] ERROR: {err_payload['message']}", file=sys.stderr, flush=True)
        print(json.dumps(err_payload, ensure_ascii=False), file=sys.stderr, flush=True)
        sys.exit(EXIT_INSTANCE_EXISTS)
    finally:
        try:
            _port_probe.close()
        except OSError:
            pass

    def _on_code_change(info: dict[str, object]) -> None:
        print(
            f"[live-daemon] 代码已变更，请重启 "
            f"(changedFiles={info.get('changedFiles')}, reason={info.get('codeChangeReason')}, "
            f"boot={str(info.get('bootCodeFingerprint', ''))[:12]}, "
            f"disk={str(info.get('diskCodeFingerprint', ''))[:12]})",
            flush=True,
        )

    fp_watcher = CodeFingerprintWatcher(
        REPO_ROOT,
        boot_snapshot=boot_fp_snap,
        poll_interval_s=1.5,
        on_change=_on_code_change,
    )
    fp_watcher.start()

    try:
        use_direct = args.device is not None and not args.no_camera
        use_bridge = not args.no_camera and not use_direct

        if use_bridge:
            if is_shm_endpoint(args.frames_from):
                code, probe_res = probe_camcapture_shm(args.frames_from, timeout_s=2.0)
            else:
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
    except SystemExit:
        fp_watcher.stop()
        instance_lock.release()
        raise

    models_dir = Path(args.models_dir)
    cache_dir = os.path.expanduser("~/faceswap/coreml_cache")
    capture_mode = "swap-only" if args.no_camera else ("direct-camera" if use_direct else "camcapture")

    print(
        f"[live-daemon] init captureMode={capture_mode} {args.width}x{args.height}@{args.fps} "
        f"port={args.port} source={args.source_face} hf={args.hf_weight} "
        f"det_interval={args.det_interval} cpu_threads={args.cpu_threads} qos_ui={qos_ok} "
        f"fp={boot_fp_snap.fingerprint[:12]} lock={lock_path}",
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

    restorer: Optional[CodeFormerRestorer] = None
    if args.restore == "codeformer" and not args.no_camera:
        restore_model_path = args.restore_model or str(models_dir / "codeformer_fp16.onnx")
        restorer = CodeFormerRestorer(
            restore_model_path,
            fidelity_w=args.restore_w,
            blend_alpha=args.restore_alpha,
            align_mode=args.restore_align,
            detail_sigma=args.restore_detail_sigma,
            detail_gain=args.restore_detail_gain,
            provider=args.restore_provider,
            cpu_threads=args.cpu_threads,
            cache_dir=cache_dir,
        )
        warm_ms = restorer.warmup(2)
        print(
            f"[live-daemon] restore=codeformer ready model={restore_model_path} "
            f"providers={restorer.active_providers} has_w={restorer.has_w_input} "
            f"w={restorer.fidelity_w:.2f} alpha={restorer.blend_alpha:.2f} "
            f"align={restorer.align_mode} warmup_ms={[round(x, 1) for x in warm_ms]}",
            flush=True,
        )

    features_adapter: Optional[AsyncFeaturesAdapter] = None
    if not args.no_camera:
        from camera.live.features import (
            FaceParser,
            FeatureRestorer,
            Landmark106Detector,
            ensure_static_bisenet,
            extract_source_profile,
            parse_feature_flags,
        )

        enabled_feat_flags = parse_feature_flags(args.features)
        if enabled_feat_flags:
            t_feat_init = time.perf_counter()
            bisenet_static = ensure_static_bisenet(
                str(models_dir / "bisenet_resnet18.onnx"),
                str(models_dir / "bisenet_resnet18_static.onnx"),
            )
            face_parser = FaceParser(
                bisenet_static,
                provider=args.features_parser_provider,
                cpu_threads=args.cpu_threads,
                cache_dir=cache_dir,
            )
            lmk_det = Landmark106Detector(
                str(models_dir / "2d106det.onnx"),
                provider="cpu",
                cpu_threads=args.cpu_threads,
            )
            src_profile = extract_source_profile(
                src_img, src_face, face_parser, lmk_det, source_path=args.source_face
            )
            feat_restorer = FeatureRestorer(
                face_parser,
                lmk_det,
                src_profile,
                features=enabled_feat_flags,
                feather_px=args.features_feather_px,
            )
            features_adapter = AsyncFeaturesAdapter(feat_restorer)
            print(
                f"[live-daemon] features ready flags={sorted(enabled_feat_flags)} "
                f"parser_provider={args.features_parser_provider} "
                f"init_ms={(time.perf_counter() - t_feat_init) * 1000.0:.1f}",
                flush=True,
            )

    hub = LiveFrameHub(
        args.width,
        args.height,
        args.fps,
        args.source_face,
        capture_mode=capture_mode,
        bridge_url=args.frames_from if use_bridge else None,
        started_at=started_at,
        started_at_epoch=started_at_epoch,
        fp_watcher=fp_watcher,
        lock_file=str(lock_path),
    )
    encoder = JpegEncoder(
        quality=args.jpeg_quality,
        subsample=args.jpeg_subsample,
        accurate=not args.fast_dct,
    )
    engine = SwapEngine(
        detector,
        swapper,
        latent,
        encoder,
        args.hf_weight,
        args.hf_sigma,
        det_interval=args.det_interval,
        deblock_hf_source=not args.no_hf_deblock,
        spectral_calib=not args.no_spectral_calib,
    )
    dumper = CutpointDumper(args.dump_cutpoints_dir, max_frames=args.dump_cutpoints_count) if args.dump_cutpoints_dir else None
    rx_ref: list[Optional[object]] = [None]

    server = ThreadedHTTPServer((args.host, args.port), make_handler(hub, engine, rx_ref))
    srv_thread = threading.Thread(target=server.serve_forever, name="live-http", daemon=True)
    srv_thread.start()
    print(
        f"[live-daemon] HTTP listening on http://{args.host}:{args.port} "
        f"(captureMode={capture_mode}, encoder={encoder.backend} "
        f"q={encoder.quality} samp={encoder.subsample} accurate={encoder.accurate})",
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
    rx: Optional[object] = None
    post_worker: Optional[PostProcessWorker] = None
    interp_runner: Optional[InterpolatedPipelineRunner] = None
    eff_interp_stride = int(args.interp_stride)
    if (restorer is not None or features_adapter is not None) and eff_interp_stride < 2:
        eff_interp_stride = 3
        print(
            f"[live-daemon] restore/features auto-enabled async keyframe interp_stride={eff_interp_stride}",
            flush=True,
        )
    use_interp = eff_interp_stride >= 2
    interp_cfg = InterpConfig(
        base_stride=max(1, eff_interp_stride),
        fb_thresh_px=float(args.fb_thresh),
        occ_ratio_trigger=float(args.occ_trigger),
    )
    try:
        if args.no_camera:
            print("[live-daemon] swap-only ready (POST /swap)", flush=True)
            while not stop_event.is_set():
                stop_event.wait(timeout=0.5)
        elif use_bridge:
            if is_shm_endpoint(args.frames_from):
                rx = ShmBridgeReceiver(
                    args.frames_from,
                    target_size=(args.width, args.height),
                )
            else:
                rx = TcpBridgeReceiver(
                    args.frames_from,
                    encoder=encoder,
                    target_size=(args.width, args.height),
                )
            rx_ref[0] = rx
            if use_interp:
                interp_runner = InterpolatedPipelineRunner(
                    engine,
                    hub,
                    encoder,
                    interp_cfg=interp_cfg,
                    hf_weight=args.hf_weight,
                    hf_sigma=args.hf_sigma,
                    unsharp_amount=args.restore_unsharp if restorer is not None else 0.0,
                    restorer=restorer,
                    features_adapter=features_adapter,
                )
            else:
                post_worker = PostProcessWorker(
                    hub,
                    encoder,
                    args.hf_weight,
                    args.hf_sigma,
                    deblock_hf_source=not args.no_hf_deblock,
                    spectral_calib=not args.no_spectral_calib,
                    dumper=dumper,
                )
            last_seq = 0
            mode_tag = f"interp stride={interp_cfg.base_stride}" if use_interp else "3-stage pipelined"
            print(f"[live-daemon] consuming CamCapture stream from {args.frames_from} ({mode_tag})", flush=True)
            while not stop_event.is_set():
                bgr, rx_ts_ns, bridge_ms, seq = rx.wait_next(last_seq, timeout=1.0)
                if seq == last_seq or bgr is None:
                    continue
                last_seq = seq
                try:
                    if interp_runner is not None:
                        interp_runner.process_frame(bgr, rx_ts_ns, bridge_ms)
                    else:
                        sw, M, hit, det_ms, swap_ms = engine.infer_swap_only(bgr)
                        post_worker.submit((bgr, sw, M, hit, rx_ts_ns, bridge_ms, det_ms, swap_ms, seq))
                except Exception as e:
                    print(f"[live-daemon] frame swap error: {e}", flush=True)
        else:
            cam = LatestFrameCamera(args.device, args.width, args.height, fps=args.fps)
            if use_interp:
                interp_runner = InterpolatedPipelineRunner(
                    engine,
                    hub,
                    encoder,
                    interp_cfg=interp_cfg,
                    hf_weight=args.hf_weight,
                    hf_sigma=args.hf_sigma,
                    unsharp_amount=args.restore_unsharp if restorer is not None else 0.0,
                    restorer=restorer,
                    features_adapter=features_adapter,
                )
            else:
                post_worker = PostProcessWorker(
                    hub,
                    encoder,
                    args.hf_weight,
                    args.hf_sigma,
                    deblock_hf_source=not args.no_hf_deblock,
                    spectral_calib=not args.no_spectral_calib,
                    dumper=dumper,
                )
            last_seq = 0
            while not stop_event.is_set():
                raw, cap_ts_ns, seq = cam.read_next(last_seq, timeout=1.0)
                if seq == last_seq:
                    continue
                last_seq = seq
                if interp_runner is not None:
                    interp_runner.process_frame(raw.copy(), cap_ts_ns, 0.0)
                else:
                    sw, M, hit, det_ms, swap_ms = engine.infer_swap_only(raw)
                    post_worker.submit((raw.copy(), sw, M, hit, cap_ts_ns, 0.0, det_ms, swap_ms, seq))
    finally:
        print("[live-daemon] shutting down...", flush=True)
        hub.stop()
        if interp_runner is not None:
            interp_runner.close()
        if post_worker is not None:
            post_worker.close()
        engine.close()
        if rx is not None:
            rx.close()
        if cam is not None:
            cam.release()
        server.shutdown()
        server.server_close()
        fp_watcher.stop()
        instance_lock.release()
        if args.pid_file and os.path.exists(args.pid_file):
            try:
                os.remove(args.pid_file)
            except OSError:
                pass


if __name__ == "__main__":
    main()
