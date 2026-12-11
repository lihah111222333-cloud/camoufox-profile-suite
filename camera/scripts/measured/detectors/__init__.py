# -*- coding: utf-8 -*-
"""Modular offline detector suite for synthetic face dataset QA benchmarking."""
from .base import BaseDetector, DetectorSpec, WeightSpec
from .registry import REGISTRY, register_detector, list_detectors, create_detector

# Register all built-in adapters on package import
from . import pad_adapters  # noqa: F401
from . import synthetic_adapters  # noqa: F401
from . import forensic_adapters  # noqa: F401

__all__ = [
    "BaseDetector",
    "DetectorSpec",
    "WeightSpec",
    "REGISTRY",
    "register_detector",
    "list_detectors",
    "create_detector",
]
