"""OCR 回读校验：把渲染出的图重新读一遍，跟 :class:`DocSpec` 对账。

依赖是可选的：``pytesseract`` + 系统 ``tesseract``。任一缺失时脚本**不报错**，
输出 ``status=skipped`` 并说明原因（本机默认就是这条路径，不装系统级依赖）。

可跑时做两件事：

1. 裁出底部 MRZ 区域 → 灰度/放大/二值化 → OCR → 按行宽（44/30）提取候选行
   → :func:`camera.docgen.mrz.validate` 判定结构是否自洽；
2. 把 MRZ 解析出的字段与 DocSpec 逐项比对，给出命中率。
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import numpy as np
from PIL import Image, ImageOps

try:  # `python -m camera.docgen.ocr_check` / 直接跑脚本
    from .mrz import parse as mrz_parse
    from .mrz import validate as mrz_validate
    from .mrz import validate_detailed as mrz_validate_detailed
    from .schema import DocSpec, load_spec
except ImportError:  # pragma: no cover
    from mrz import parse as mrz_parse  # type: ignore[no-redef]
    from mrz import validate as mrz_validate  # type: ignore[no-redef]
    from mrz import validate_detailed as mrz_validate_detailed  # type: ignore[no-redef]
    from schema import DocSpec, load_spec  # type: ignore[no-redef]

try:
    import pytesseract  # type: ignore
except Exception as exc:  # pragma: no cover - 可选依赖
    pytesseract = None
    _IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
else:
    _IMPORT_ERROR = ""

try:
    import cv2  # type: ignore
except Exception:  # pragma: no cover
    cv2 = None

CLEAN_RE = re.compile(r"[^A-Z0-9<]")


# ------------------------------------------------------------------ 可用性
def tesseract_status() -> tuple[bool, str]:
    """返回 (是否可用, 说明)。"""
    if pytesseract is None:
        return False, f"pytesseract 未安装（{_IMPORT_ERROR}）"
    exe = shutil.which("tesseract")
    if not exe:
        configured = getattr(pytesseract.pytesseract, "tesseract_cmd", "tesseract")
        if not Path(configured).is_file():
            return False, "PATH 中找不到 tesseract 可执行文件（未安装系统级依赖）"
        exe = configured
    try:
        version = pytesseract.get_tesseract_version()
    except Exception as exc:  # pragma: no cover - 二进制存在但不可执行
        return False, f"tesseract 无法启动：{type(exc).__name__}: {exc}"
    return True, f"tesseract {version} @ {exe}"


# ------------------------------------------------------------------ 预处理
def mrz_crop_fraction(spec: DocSpec) -> float:
    """MRZ 区域大致占比：TD1 三行更高，TD3 两行略矮。"""
    return 0.24 if spec.mrz_format == "TD1" else 0.20


def _prepare_mrz_crop(img: Image.Image, fraction: float) -> Image.Image:
    w, h = img.size
    box = (0, int(h * (1 - fraction)), w, h)
    crop = img.crop(box).convert("L")
    scale = max(1.0, 1400.0 / max(crop.width, 1))
    crop = crop.resize((int(crop.width * scale), int(crop.height * scale)), Image.LANCZOS)
    crop = ImageOps.autocontrast(crop)
    if cv2 is not None:
        arr = np.asarray(crop)
        arr = cv2.adaptiveThreshold(
            arr, 255, cv2.ADAPTIVE_THRESH_GAUSSIAN_C, cv2.THRESH_BINARY, 31, 12
        )
        return Image.fromarray(arr)
    return crop.point(lambda v: 0 if v < 140 else 255)


def _ocr(img: Image.Image, lang: str = "eng") -> str:
    assert pytesseract is not None
    config = "--oem 3 --psm 6 -c tessedit_char_whitelist=ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<"
    return pytesseract.image_to_string(img, lang=lang, config=config)


def _candidate_lines(text: str, width: int) -> list[str]:
    """从 OCR 文本里挑出接近目标行宽的候选行。"""
    cleaned = [CLEAN_RE.sub("", line.upper().replace(" ", "")) for line in text.splitlines()]
    lines = [ln for ln in cleaned if abs(len(ln) - width) <= 2]
    if lines:
        return [ln[:width].ljust(width, "<") if len(ln) >= width else ln for ln in lines]
    # 退化：把所有字符合并后按宽度硬切
    joined = "".join(cleaned)
    return [joined[i:i + width] for i in range(0, len(joined) - width + 1, width)][:4]


def _norm(value: str) -> str:
    return re.sub(r"[^A-Z0-9]", "", (value or "").upper())


# ------------------------------------------------------------------ 主流程
def check(spec: DocSpec, image_path: str | Path, lang: str = "eng") -> dict[str, Any]:
    """返回结构化结果；tesseract 不可用时 status=skipped。"""
    result: dict[str, Any] = {
        "image": str(image_path),
        "spec": spec.doc_type,
        "mrz_format": spec.mrz_format,
        "expected": {
            "number": spec.number,
            "surname": spec.surname,
            "given_names": spec.given_names,
            "dob": spec.dob,
            "expiry": spec.expiry,
            "sex": spec.sex,
            "country": spec.country,
        },
    }
    ok, reason = tesseract_status()
    if not ok:
        result.update(status="skipped", reason=reason, field_matches=[], score=None)
        return result

    result["tesseract"] = reason
    img = Image.open(image_path).convert("RGB")
    crop = _prepare_mrz_crop(img, mrz_crop_fraction(spec))
    text = _ocr(crop, lang=lang)
    width = 44 if spec.mrz_format == "TD3" else 30
    lines = _candidate_lines(text, width)
    mrz_text = "\n".join(lines)
    result["ocr_mrz"] = mrz_text
    result["ocr_lines"] = lines

    parsed: dict[str, str] = {}
    errors: list[str] = []
    if len(lines) >= (2 if width == 44 else 3):
        candidate = "\n".join(lines[: 2 if width == 44 else 3])
        result["mrz_valid"] = mrz_validate(candidate)
        if not result["mrz_valid"]:
            errors = mrz_validate_detailed(candidate)
        try:
            parsed = mrz_parse(candidate)
        except Exception as exc:  # pragma: no cover
            errors.append(f"解析失败: {exc}")
    else:
        result["mrz_valid"] = False
        errors.append(f"未提取到足够行数（需要 {2 if width == 44 else 3} 行 × {width} 字符）")

    result["mrz_errors"] = errors
    checks = [
        ("number", spec.number, parsed.get("number", "")),
        ("surname", spec.surname, parsed.get("surname", "")),
        ("given_names", spec.given_names, parsed.get("given_names", "")),
        ("dob", spec.dob, parsed.get("dob", "")),
        ("expiry", spec.expiry, parsed.get("expiry", "")),
        ("sex", spec.sex, parsed.get("sex", "")),
        ("country", spec.country, parsed.get("issuing_country", "")),
    ]
    matches = [
        {"field": name, "expected": exp, "got": got, "ok": _norm(exp) == _norm(got)}
        for name, exp, got in checks
    ]
    result["field_matches"] = matches
    result["score"] = round(sum(m["ok"] for m in matches) / len(matches), 3)
    result["status"] = "ok" if all(m["ok"] for m in matches) and result["mrz_valid"] else "mismatch"
    return result


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="OCR 回读合成证件图并核对字段")
    p.add_argument("--image", default="/tmp/doc.png")
    p.add_argument("--spec", default="demo")
    p.add_argument("--lang", default="eng")
    p.add_argument("--json", action="store_true")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    spec = load_spec(args.spec)
    result = check(spec, args.image, args.lang)
    if args.json:
        print(json.dumps(result, ensure_ascii=False, indent=2))
    elif result["status"] == "skipped":
        print(f"[ocr_check] SKIPPED: {result['reason']}")
        print("[ocr_check] 说明：不安装系统级 tesseract，本项按设计跳过；渲染与 MRZ 自检不受影响。")
    else:
        print(f"[ocr_check] status={result['status']} score={result['score']} mrz_valid={result['mrz_valid']}")
        for m in result["field_matches"]:
            flag = "OK " if m["ok"] else "MISMATCH"
            print(f"  {flag} {m['field']}: expected={m['expected']!r} got={m['got']!r}")
        if result.get("mrz_errors"):
            print("  mrz_errors:", "; ".join(result["mrz_errors"]))
        print("[ocr_check] OCR MRZ:")
        for line in result["ocr_mrz"].splitlines():
            print(f"  {line}")
    return 0 if result["status"] in ("ok", "skipped") else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
