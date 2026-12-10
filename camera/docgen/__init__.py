"""camera.docgen —— 合成证件渲染与 MRZ 自检。

只处理 SPECIMEN 占位数据（``JOHN DOE`` / ``UTO``），不携带任何真实个人信息。

子模块按需加载（PEP 562），因此 ``python -m camera.docgen.mrz --selftest``
不会因为包初始化而提前 import 同一模块。::

    from camera.docgen import DocSpec, generate, validate
"""

from __future__ import annotations

import importlib

__all__ = [
    "DocSpec",
    "DocSpecError",
    "ValidationReport",
    "load_spec",
    "checksum",
    "generate",
    "parse",
    "validate",
]

__version__ = "0.1.0"

_SCHEMA_EXPORTS = {"DocSpec", "DocSpecError", "ValidationReport", "load_spec"}
_MRZ_EXPORTS = {"checksum", "generate", "parse", "validate"}


def __getattr__(name: str):
    if name in _SCHEMA_EXPORTS:
        module = importlib.import_module(f"{__name__}.schema")
    elif name in _MRZ_EXPORTS:
        module = importlib.import_module(f"{__name__}.mrz")
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    return getattr(module, name)


def __dir__() -> list[str]:
    return sorted(__all__)
