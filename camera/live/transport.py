"""Frame encoders (libjpeg-turbo NEON) and low-latency local transports (JPEG + shared-memory BGRA)."""
from __future__ import annotations

import mmap
import os
import struct
import time
from typing import Optional

import cv2
import numpy as np

try:
    from turbojpeg import (
        TJFLAG_FASTDCT,
        TJFLAG_FASTUPSAMPLE,
        TJPF_BGR,
        TJSAMP_420,
        TJSAMP_422,
        TJSAMP_444,
        TurboJPEG,
    )

    _LIB_CANDIDATES = (
        "/opt/homebrew/lib/libturbojpeg.dylib",
        "/opt/homebrew/opt/jpeg-turbo/lib/libturbojpeg.dylib",
        "/usr/local/lib/libturbojpeg.dylib",
    )
    _TURBO_PATH = next((p for p in _LIB_CANDIDATES if os.path.exists(p)), None)
    _TJ = TurboJPEG(_TURBO_PATH) if _TURBO_PATH else TurboJPEG()
except Exception:
    _TJ = None
    TJPF_BGR = None
    TJSAMP_420 = None
    TJSAMP_422 = None
    TJSAMP_444 = None
    TJFLAG_FASTDCT = 0
    TJFLAG_FASTUPSAMPLE = 0

RAW_BGRA_MAGIC = b"BGRA"
RAW_BGRA_HEADER_FMT = ">4sHH"
RAW_BGRA_HEADER_SIZE = struct.calcsize(RAW_BGRA_HEADER_FMT)


def _resolve_subsample_name(quality: int, subsample: Optional[str]) -> str:
    if subsample is None or str(subsample).lower() == "auto":
        return "444" if int(quality) >= 95 else "420"
    name = str(subsample).lower()
    if name not in ("444", "422", "420"):
        raise ValueError(f"Unsupported JPEG subsample: {subsample}")
    return name


class JpegEncoder:
    """Fast JPEG encoder backed by libjpeg-turbo (NEON on arm64), falling back to OpenCV."""

    def __init__(
        self,
        quality: int = 98,
        subsample: Optional[str] = None,
        accurate: bool = True,
    ) -> None:
        self.quality = int(max(1, min(100, quality)))
        self.subsample = _resolve_subsample_name(self.quality, subsample)
        self.accurate = bool(accurate)
        self.backend = "libjpeg-turbo" if _TJ is not None else "opencv"
        self._tj_samp = {
            "444": TJSAMP_444,
            "422": TJSAMP_422,
            "420": TJSAMP_420,
        }[self.subsample]

    def encode(self, bgr: np.ndarray) -> bytes:
        if _TJ is not None:
            flags = 0 if self.accurate else TJFLAG_FASTDCT
            return _TJ.encode(
                bgr,
                quality=self.quality,
                pixel_format=TJPF_BGR,
                jpeg_subsample=self._tj_samp,
                flags=flags,
            )
        params = [int(cv2.IMWRITE_JPEG_QUALITY), self.quality]
        if self.subsample == "444" and hasattr(cv2, "IMWRITE_JPEG_SAMPLING_FACTOR_444"):
            params.extend([int(cv2.IMWRITE_JPEG_SAMPLING_FACTOR), int(cv2.IMWRITE_JPEG_SAMPLING_FACTOR_444)])
        ok, buf = cv2.imencode(".jpg", bgr, params)
        if not ok:
            raise RuntimeError("cv2.imencode failed")
        return buf.tobytes()

    def decode(self, payload: bytes) -> Optional[np.ndarray]:
        if not payload:
            return None
        if len(payload) >= RAW_BGRA_HEADER_SIZE and payload[:4] == RAW_BGRA_MAGIC:
            _, w, h = struct.unpack(RAW_BGRA_HEADER_FMT, payload[:RAW_BGRA_HEADER_SIZE])
            expected = int(w) * int(h) * 4
            if w > 0 and h > 0 and len(payload) == RAW_BGRA_HEADER_SIZE + expected:
                bgra = np.frombuffer(payload, dtype=np.uint8, offset=RAW_BGRA_HEADER_SIZE).reshape((h, w, 4))
                return cv2.cvtColor(bgra, cv2.COLOR_BGRA2BGR)
            return None
        if _TJ is not None:
            try:
                flags = 0 if self.accurate else (TJFLAG_FASTDCT | TJFLAG_FASTUPSAMPLE)
                return _TJ.decode(
                    payload,
                    pixel_format=TJPF_BGR,
                    flags=flags,
                )
            except Exception:
                pass
        arr = np.frombuffer(payload, dtype=np.uint8)
        return cv2.imdecode(arr, cv2.IMREAD_COLOR)


# Shared-memory BGRA triple-buffer layout (tear-free via active_slot + seq)
# Header (64 bytes, little-endian):
#   0..4   magic ("LFCM")
#   4..8   version (1)
#   8..12  width
#   12..16 height
#   16..20 stride (width * 4)
#   20..24 slot_count (3)
#   24..28 active_slot (0..2)
#   28..32 format (1=BGRA, 2=RGBA)
#   32..40 seq (uint64, monotonic)
#   40..48 ts_ns (uint64)
#   48..64 reserved
SHM_MAGIC = b"LFCM"
SHM_HEADER_SIZE = 64
SHM_HEADER_FMT = "<4sIIIIIIIQQ16x"


class ShmBgraWriter:
    """Triple-buffered mmap BGRA ring buffer for zero-encode local IPC."""

    def __init__(self, path: str, width: int, height: int, slots: int = 3) -> None:
        self.path = path
        self.width = int(width)
        self.height = int(height)
        self.stride = self.width * 4
        self.frame_bytes = self.stride * self.height
        self.slots = int(slots)
        self.total_bytes = SHM_HEADER_SIZE + self.frame_bytes * self.slots
        self.seq = 0

        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_TRUNC, 0o644)
        os.ftruncate(self._fd, self.total_bytes)
        self._mm = mmap.mmap(self._fd, self.total_bytes, access=mmap.ACCESS_WRITE)
        self._views = [
            np.frombuffer(
                self._mm,
                dtype=np.uint8,
                count=self.frame_bytes,
                offset=SHM_HEADER_SIZE + i * self.frame_bytes,
            ).reshape((self.height, self.width, 4))
            for i in range(self.slots)
        ]
        self._write_header(active_slot=0, seq=0, ts_ns=0)

    def _write_header(self, active_slot: int, seq: int, ts_ns: int) -> None:
        hdr = struct.pack(
            SHM_HEADER_FMT,
            SHM_MAGIC,
            1,
            self.width,
            self.height,
            self.stride,
            self.slots,
            active_slot,
            1,  # BGRA
            seq,
            ts_ns,
        )
        self._mm[0:SHM_HEADER_SIZE] = hdr

    def write_bgr(self, bgr: np.ndarray) -> int:
        next_slot = (self.seq) % self.slots
        # Direct cvtColor into mmap slot buffer (zero extra full-frame allocation)
        cv2.cvtColor(bgr, cv2.COLOR_BGR2BGRA, dst=self._views[next_slot])
        self.seq += 1
        self._write_header(active_slot=next_slot, seq=self.seq, ts_ns=time.time_ns())
        return self.frame_bytes

    def close(self) -> None:
        self._views = []
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


class ShmBgraReader:
    """Tear-free reader for ShmBgraWriter's triple-buffered LFCM mmap BGRA/RGBA ring buffer."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._fd = -1
        self._mm: Optional[mmap.mmap] = None
        self.width = 0
        self.height = 0
        self.stride = 0
        self.slots = 0
        self.fmt = 1
        self.frame_bytes = 0
        self.total_bytes = 0
        self._views: list[np.ndarray] = []
        self._open()

    def _open(self) -> None:
        if not os.path.exists(self.path):
            raise FileNotFoundError(f"SHM frame ring not found: {self.path}")
        size = os.path.getsize(self.path)
        if size < SHM_HEADER_SIZE:
            raise ValueError(f"SHM file too small ({size}B): {self.path}")
        fd = os.open(self.path, os.O_RDONLY)
        try:
            hdr_raw = os.pread(fd, SHM_HEADER_SIZE, 0)
            magic, ver, w, h, stride, slots, _active, fmt, _seq, _ts = struct.unpack(SHM_HEADER_FMT, hdr_raw)
            if magic != SHM_MAGIC or ver != 1:
                raise ValueError(f"Invalid SHM header magic/version: {magic!r} v{ver}")
            if w <= 0 or h <= 0 or stride < w * 4 or slots < 2 or fmt not in (1, 2):
                raise ValueError(f"Invalid SHM geometry: {w}x{h} stride={stride} slots={slots} fmt={fmt}")
            frame_bytes = stride * h
            total_bytes = SHM_HEADER_SIZE + frame_bytes * slots
            if size < total_bytes:
                raise ValueError(f"SHM truncated: {size} < {total_bytes}")
            mm = mmap.mmap(fd, total_bytes, access=mmap.ACCESS_READ)
        except Exception:
            os.close(fd)
            raise
        self._fd = fd
        self._mm = mm
        self.width = int(w)
        self.height = int(h)
        self.stride = int(stride)
        self.slots = int(slots)
        self.fmt = int(fmt)
        self.frame_bytes = int(frame_bytes)
        self.total_bytes = int(total_bytes)
        self._views = [
            np.frombuffer(
                self._mm,
                dtype=np.uint8,
                count=self.frame_bytes,
                offset=SHM_HEADER_SIZE + i * self.frame_bytes,
            ).reshape((self.height, self.stride))
            for i in range(self.slots)
        ]

    def read_header(self) -> tuple[int, int, int]:
        """Return (active_slot, seq, ts_ns)."""
        if self._mm is None:
            raise RuntimeError("ShmBgraReader is closed")
        _m, _v, _w, _h, _st, _sl, active, _fmt, seq, ts_ns = struct.unpack(
            SHM_HEADER_FMT, self._mm[0:SHM_HEADER_SIZE]
        )
        return int(active), int(seq), int(ts_ns)

    def read_latest_bgr(self, last_seq: int = 0, max_retries: int = 4) -> Optional[tuple[np.ndarray, int, int]]:
        """Read latest frame if seq > last_seq. Returns (bgr, seq, ts_ns) or None."""
        if self._mm is None:
            return None
        for _ in range(max_retries):
            active1, seq1, ts1 = self.read_header()
            if seq1 == 0 or seq1 <= last_seq:
                return None
            if active1 < 0 or active1 >= self.slots:
                continue
            slot_2d = self._views[active1][:, : self.width * 4].reshape((self.height, self.width, 4))
            code = cv2.COLOR_BGRA2BGR if self.fmt == 1 else cv2.COLOR_RGBA2BGR
            bgr = cv2.cvtColor(slot_2d, code)
            _active2, seq2, _ts2 = self.read_header()
            # Ensure writer did not lap our slot during copy
            if seq2 == seq1 or (seq2 - seq1) < self.slots:
                return bgr, seq1, ts1
        return None

    def close(self) -> None:
        self._views = []
        if self._mm is not None:
            self._mm.close()
            self._mm = None
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


class DoubleBufferFileWriter:
    """Atomic double-buffered JPEG file writer (/tmp/facecam/<profile>/live.jpg)."""

    def __init__(self, path: str) -> None:
        self.path = path
        self.tmp_path = f"{path}.tmp"
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)

    def write(self, payload: bytes) -> int:
        with open(self.tmp_path, "wb") as f:
            f.write(payload)
        os.replace(self.tmp_path, self.path)
        return len(payload)
