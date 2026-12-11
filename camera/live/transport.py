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
    from turbojpeg import TJFLAG_FASTDCT, TJFLAG_FASTUPSAMPLE, TJPF_BGR, TJSAMP_420, TurboJPEG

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
    TJFLAG_FASTDCT = 0
    TJFLAG_FASTUPSAMPLE = 0


class JpegEncoder:
    """Fast JPEG encoder backed by libjpeg-turbo (NEON on arm64), falling back to OpenCV."""

    def __init__(self, quality: int = 85) -> None:
        self.quality = int(quality)
        self.backend = "libjpeg-turbo" if _TJ is not None else "opencv"

    def encode(self, bgr: np.ndarray) -> bytes:
        if _TJ is not None:
            return _TJ.encode(
                bgr,
                quality=self.quality,
                pixel_format=TJPF_BGR,
                jpeg_subsample=TJSAMP_420,
                flags=TJFLAG_FASTDCT,
            )
        ok, buf = cv2.imencode(".jpg", bgr, [int(cv2.IMWRITE_JPEG_QUALITY), self.quality])
        if not ok:
            raise RuntimeError("cv2.imencode failed")
        return buf.tobytes()

    def decode(self, payload: bytes) -> Optional[np.ndarray]:
        if not payload:
            return None
        if _TJ is not None:
            try:
                return _TJ.decode(
                    payload,
                    pixel_format=TJPF_BGR,
                    flags=TJFLAG_FASTDCT | TJFLAG_FASTUPSAMPLE,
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
