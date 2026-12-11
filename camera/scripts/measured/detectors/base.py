# -*- coding: utf-8 -*-
"""Base abstractions for offline robustness benchmark detector adapters."""
from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

import numpy as np


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass(frozen=True)
class WeightSpec:
    """Provenance record for a single local weight file."""

    key: str
    rel_path: str
    source_url: str


@dataclass(frozen=True)
class DetectorSpec:
    """Static metadata describing a registered benchmark detector."""

    name: str
    category: str  # "pad" | "synthetic" | "quality" | "forensic"
    description: str
    score_name: str
    higher_is_real: Optional[bool]  # True: higher => bona_fide; False: higher => synthetic; None: statistical
    weights: tuple[WeightSpec, ...] = field(default_factory=tuple)


class BaseDetector(ABC):
    """Unified detector adapter interface.

    Every detector exposes:
      detect(img, context=None) -> {"score": float, "label": str, "meta": dict}
    """

    spec: DetectorSpec

    def __init__(self, weights_root: Path, device: str = "cpu", shared: Optional[dict[str, Any]] = None) -> None:
        self.weights_root = Path(weights_root)
        self.device = device
        self.shared = shared if shared is not None else {}

    def inspect_weights(self) -> list[dict[str, Any]]:
        records: list[dict[str, Any]] = []
        for ws in self.spec.weights:
            full_path = self.weights_root / ws.rel_path
            if full_path.is_file() and full_path.stat().st_size > 0:
                h = sha256_file(full_path)
                records.append(
                    {
                        "key": ws.key,
                        "rel_path": ws.rel_path,
                        "full_path": str(full_path),
                        "source_url": ws.source_url,
                        "size_bytes": int(full_path.stat().st_size),
                        "sha256": h,
                        "sha256_16": h[:16],
                        "present": True,
                    }
                )
            else:
                records.append(
                    {
                        "key": ws.key,
                        "rel_path": ws.rel_path,
                        "full_path": str(full_path),
                        "source_url": ws.source_url,
                        "size_bytes": 0,
                        "sha256": "",
                        "sha256_16": "MISSING",
                        "present": False,
                    }
                )
        return records

    @abstractmethod
    def load(self) -> None:
        """Load offline weights into memory. Raise RuntimeError/FileNotFoundError on failure."""

    @abstractmethod
    def detect(self, img: np.ndarray, context: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        """Run inference on a single BGR uint8 image.

        Returns:
            {"score": float, "label": str, "meta": dict[str, Any]}
        """
