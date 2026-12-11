# -*- coding: utf-8 -*-
"""Central registry for offline benchmark detector adapters."""
from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Optional, Type

from .base import BaseDetector, DetectorSpec


REGISTRY: "OrderedDict[str, Type[BaseDetector]]" = OrderedDict()


def register_detector(cls: Type[BaseDetector]) -> Type[BaseDetector]:
    """Class decorator registering a BaseDetector subclass by spec.name."""
    spec = getattr(cls, "spec", None)
    if not isinstance(spec, DetectorSpec):
        raise TypeError(f"{cls.__name__} must define class attribute 'spec: DetectorSpec'")
    if spec.name in REGISTRY:
        raise ValueError(f"Duplicate detector registration: {spec.name}")
    REGISTRY[spec.name] = cls
    return cls


def list_detectors() -> list[DetectorSpec]:
    return [cls.spec for cls in REGISTRY.values()]


def create_detector(
    name: str,
    weights_root: Path,
    device: str = "cpu",
    shared: Optional[dict[str, Any]] = None,
) -> BaseDetector:
    if name not in REGISTRY:
        raise KeyError(f"Unknown detector: {name}. Registered: {list(REGISTRY.keys())}")
    return REGISTRY[name](weights_root=weights_root, device=device, shared=shared)
