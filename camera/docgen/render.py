"""把 :class:`DocSpec` 渲染成合成证件图（纯 PIL/numpy 绘制，不引用任何真实证件素材）。

产物
----
* 身份证 ID-1 比例：1000×630（85.60×53.98 mm ≈ 1.586）；
* 护照资料页：1250×880（125×88 mm ≈ 1.42）。

绘制内容全部为程序生成：渐变底版、国徽占位圆、字段排版、
右侧人像（``portrait_path`` 为空时画占位剪影）、底部 MRZ 条、水印与网纹。

退化档位（给 OCR 鲁棒性测试用）
------------------------------
``none`` / ``mild`` / ``moderate`` / ``severe``，依次叠加：

1. **透视**：四角随机抖动 + 四点变换（优先 OpenCV，缺失时 numpy 求单应 + PIL 变换）；
2. **光照**：径向亮度梯度（模拟侧光/顶光）；
3. **噪声/摩尔纹**：高斯噪声 + 正弦栅格叠加，严重档再加轻微失焦。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
from functools import lru_cache
from pathlib import Path

import numpy as np
from PIL import Image, ImageDraw, ImageFilter, ImageFont, ImageOps

try:  # `python -m camera.docgen.render` / `python camera/docgen/render.py`
    from .mrz import generate as mrz_generate
    from .schema import DocSpec, Layout, load_spec
except ImportError:  # pragma: no cover
    from mrz import generate as mrz_generate  # type: ignore[no-redef]
    from schema import DocSpec, Layout, load_spec  # type: ignore[no-redef]

try:
    import cv2  # type: ignore
except Exception:  # pragma: no cover - 可选依赖
    cv2 = None

DEGRADE_TIERS: dict[str, dict[str, float]] = {
    "none": {"perspective": 0.0, "light": 0.0, "noise": 0.0, "moire": 0.0, "blur": 0.0},
    "mild": {"perspective": 6.0, "light": 0.10, "noise": 2.0, "moire": 0.012, "blur": 0.0},
    "moderate": {"perspective": 15.0, "light": 0.20, "noise": 5.0, "moire": 0.026, "blur": 0.0},
    "severe": {"perspective": 28.0, "light": 0.34, "noise": 10.0, "moire": 0.042, "blur": 0.7},
}

FONT_CANDIDATES: dict[str, tuple[str, ...]] = {
    "sans": (
        "/System/Library/Fonts/Helvetica.ttc",
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    ),
    "sans_bold": (
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
        "/System/Library/Fonts/Helvetica.ttc",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
    "mono": (
        "/System/Library/Fonts/Menlo.ttc",
        "/System/Library/Fonts/Supplemental/Courier New.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    ),
}

INK = (24, 28, 34)
MUTED = (92, 100, 112)
PAPER = (246, 244, 236)
SPECIMEN_RED = (176, 42, 42)


# ------------------------------------------------------------------ 字体
@lru_cache(maxsize=64)
def _font(size: int, family: str = "sans") -> ImageFont.FreeTypeFont:
    for path in FONT_CANDIDATES.get(family, FONT_CANDIDATES["sans"]):
        if Path(path).is_file():
            try:
                return ImageFont.truetype(path, size)
            except OSError:  # pragma: no cover
                continue
    try:  # Pillow >= 10.1
        return ImageFont.load_default(size=size)
    except TypeError:  # pragma: no cover
        return ImageFont.load_default()


def _fit_mono(text: str, max_width: int, start: int, family: str = "mono") -> ImageFont.FreeTypeFont:
    """在 max_width 内找到能容纳 text 的最大等宽字号。"""
    size = start
    while size > 8:
        font = _font(size, family)
        if font.getlength(text) <= max_width:
            return font
        size -= 1
    return _font(8, family)


# ------------------------------------------------------------------ 底版
def _lerp_color(a: tuple[int, int, int], b: tuple[int, int, int], t: float) -> tuple[int, int, int]:
    return tuple(int(round(a[i] + (b[i] - a[i]) * t)) for i in range(3))  # type: ignore[return-value]


def _gradient(size: tuple[int, int], top: tuple[int, int, int], bottom: tuple[int, int, int]) -> Image.Image:
    w, h = size
    t = np.linspace(0.0, 1.0, h, dtype=np.float32)[:, None]
    top_a = np.array(top, dtype=np.float32)
    bot_a = np.array(bottom, dtype=np.float32)
    rows = top_a + (bot_a - top_a) * t
    arr = np.repeat(rows[:, None, :], w, axis=1)
    return Image.fromarray(arr.clip(0, 255).astype(np.uint8), "RGB")


def _vignette(img: Image.Image, strength: float = 0.18) -> Image.Image:
    w, h = img.size
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    nx = (xx / max(w - 1, 1)) * 2 - 1
    ny = (yy / max(h - 1, 1)) * 2 - 1
    r = np.sqrt(nx**2 + ny**2) / math.sqrt(2)
    factor = (1 - strength * r**2)[..., None]
    arr = np.asarray(img, dtype=np.float32) * factor
    return Image.fromarray(arr.clip(0, 255).astype(np.uint8), "RGB")


def _guilloche(size: tuple[int, int], color: tuple[int, int, int], alpha: int = 26) -> Image.Image:
    """正弦网纹（低透明度叠加层）。"""
    w, h = size
    layer = Image.new("RGBA", size, (0, 0, 0, 0))
    draw = ImageDraw.Draw(layer)
    for phase in (0, math.pi / 3, 2 * math.pi / 3):
        pts = []
        for x in range(0, w, 6):
            y = h / 2 + math.sin(x / 46.0 + phase) * h * 0.42
            pts.append((x, y))
        draw.line(pts, fill=(*color, alpha), width=1)
    return layer


def _emblem(draw: ImageDraw.ImageDraw, cx: int, cy: int, r: int, accent: tuple[int, int, int]) -> None:
    """国徽占位：双环 + 五角星 + 国码，不是任何真实徽记。"""
    draw.ellipse((cx - r, cy - r, cx + r, cy + r), outline=(255, 255, 255, 220), width=max(2, r // 18))
    draw.ellipse(
        (cx - int(r * 0.82), cy - int(r * 0.82), cx + int(r * 0.82), cy + int(r * 0.82)),
        outline=(255, 255, 255, 150),
        width=max(1, r // 26),
    )
    star: list[tuple[float, float]] = []
    for i in range(10):
        rr = r * 0.52 if i % 2 == 0 else r * 0.22
        ang = -math.pi / 2 + i * math.pi / 5
        star.append((cx + rr * math.cos(ang), cy + rr * math.sin(ang)))
    draw.polygon(star, fill=(255, 255, 255, 235))
    f = _font(max(10, r // 3), "sans_bold")
    draw.text((cx, cy + int(r * 1.18)), "UTO", font=f, fill=(255, 255, 255, 220), anchor="mm")


def _watermark(size: tuple[int, int], text: str = "SPECIMEN") -> Image.Image:
    w, h = size
    layer = Image.new("RGBA", size, (0, 0, 0, 0))
    font = _font(int(h * 0.17), "sans_bold")
    tmp = Image.new("RGBA", (w, h), (0, 0, 0, 0))
    d = ImageDraw.Draw(tmp)
    d.text((w // 2, h // 2), text, font=font, fill=(*SPECIMEN_RED, 30), anchor="mm")
    tmp = tmp.rotate(18, resample=Image.BICUBIC, center=(w // 2, h // 2))
    layer.alpha_composite(tmp)
    return layer


# ------------------------------------------------------------------ 人像
def _placeholder_portrait(size: tuple[int, int]) -> Image.Image:
    """占位剪影：渐变背景 + 头/颈/肩几何体，明确不是真人照片。"""
    w, h = size
    bg = _gradient(size, (208, 214, 222), (146, 156, 170)).convert("RGBA")
    layer = Image.new("RGBA", size, (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)

    shoulder = (74, 82, 98, 255)
    neck = (166, 172, 182, 255)
    skin = (192, 198, 206, 255)
    hair = (104, 110, 122, 255)

    # 肩部：一个压扁的椭圆从底部顶出画面
    d.ellipse((int(-w * 0.18), int(h * 0.64), int(w * 1.18), int(h * 1.75)), fill=shoulder)
    # 颈部（先画，被头部压住上缘）
    d.rectangle((int(w * 0.43), int(h * 0.40), int(w * 0.57), int(h * 0.70)), fill=neck)
    # 头部
    head_r = int(w * 0.22)
    hx, hy = w // 2, int(h * 0.30)
    d.ellipse((hx - head_r, hy - head_r, hx + head_r, hy + head_r), fill=skin)
    # 头发：上半圆
    d.pieslice((hx - head_r, hy - head_r, hx + head_r, hy + head_r), 180, 360, fill=hair)
    # 衣领
    d.polygon(
        [
            (hx - int(w * 0.13), int(h * 0.66)),
            (hx, int(h * 0.86)),
            (hx + int(w * 0.13), int(h * 0.66)),
        ],
        fill=(58, 66, 82, 255),
    )
    out = Image.alpha_composite(bg, layer).convert("RGB")
    ImageDraw.Draw(out).text(
        (w // 2, h - 12), "PHOTO PLACEHOLDER", font=_font(11, "sans"), fill=(214, 219, 226), anchor="mm"
    )
    return out


def _portrait(spec: DocSpec, size: tuple[int, int]) -> Image.Image:
    path = Path(spec.portrait_path) if spec.portrait_path else None
    if path and path.is_file():
        with Image.open(path) as im:
            return ImageOps.fit(im.convert("RGB"), size, method=Image.LANCZOS)
    return _placeholder_portrait(size)


# ------------------------------------------------------------------ 字段
def _field(draw: ImageDraw.ImageDraw, x: int, y: int, label: str, value: str,
           value_size: int, label_size: int = 14, max_width: int | None = None) -> None:
    draw.text((x, y), label.upper(), font=_font(label_size, "sans_bold"), fill=MUTED)
    font = _font(value_size, "sans_bold")
    if max_width:
        while value_size > 10 and font.getlength(value) > max_width:
            value_size -= 1
            font = _font(value_size, "sans_bold")
    draw.text((x, y + label_size + 6), value, font=font, fill=INK)


def _mrz_strip(img: Image.Image, mrz: str, top: int, height: int, margin: int,
               bg: tuple[int, int, int] = (255, 255, 255)) -> None:
    """底部 MRZ 条：白底 + 等宽字体逐行左对齐，保证 2/3 行都不溢出。"""
    w = img.width
    layer = Image.new("RGBA", img.size, (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    d.rectangle((margin, top, w - margin, top + height), fill=(*bg, 236),
                outline=(150, 156, 166, 255), width=2)
    lines = mrz.split("\n")
    avail_w = w - 2 * margin - 48
    avail_h = height - 18
    start = min(46, int(avail_h / (len(lines) * 1.28)))
    font = _fit_mono(max(lines, key=len), avail_w, start=start)
    while font.size > 8 and len(lines) * font.size * 1.28 > avail_h:
        font = _font(font.size - 1, "mono")
    line_h = int(font.size * 1.28)
    block = line_h * len(lines)
    y0 = top + (height - block) // 2
    for i, line in enumerate(lines):
        d.text((margin + 24, y0 + i * line_h + line_h // 2), line, font=font,
               fill=(16, 18, 22), anchor="lm")
    if img.mode == "RGBA":
        img.alpha_composite(layer)
    else:  # pragma: no cover - 当前调用方都传 RGBA
        img.paste(Image.alpha_composite(img.convert("RGBA"), layer).convert("RGB"))


def _microprint(draw: ImageDraw.ImageDraw, w: int, y: int, margin: int) -> None:
    text = ("SPECIMEN·" * 40)[:165]
    draw.text((margin, y), text, font=_font(7, "mono"), fill=(120, 126, 136))


# ------------------------------------------------------------------ 版式
def _render_id1(spec: DocSpec, layout: Layout) -> Image.Image:
    w, h = layout.width, layout.height
    accent = layout.accent
    img = _gradient((w, h), _lerp_color(accent, (255, 255, 255), 0.86), PAPER).convert("RGBA")
    img.alpha_composite(_guilloche((w, h), accent, 30))
    d = ImageDraw.Draw(img)

    # 顶部色带
    d.rectangle((0, 0, w, 76), fill=(*accent, 255))
    title = {
        "id_card": "SPECIMEN IDENTITY CARD",
        "driver_license": "SPECIMEN DRIVING LICENCE",
    }.get(spec.doc_type, "SPECIMEN DOCUMENT")
    d.text((56, 26), f"UTOPIA  ·  {title}", font=_font(26, "sans_bold"), fill=(255, 255, 255))
    d.text((w - 56, 30), spec.number, font=_font(22, "mono"), fill=(255, 255, 255), anchor="ra")

    # 国徽占位
    _emblem(d, 108, 148, 46, accent)

    # 人像
    pw, ph = 230, 330
    px, py = w - pw - 44, 104
    portrait = _portrait(spec, (pw, ph))
    mask = Image.new("L", (pw, ph), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, pw - 1, ph - 1), radius=14, fill=255)
    img.paste(portrait, (px, py), mask)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((px, py, px + pw, py + ph), radius=14, outline=(*accent, 255), width=3)
    d.text((px + pw // 2, py + ph + 18), "SPECIMEN", font=_font(16, "sans_bold"), fill=SPECIMEN_RED, anchor="mm")

    # 字段两列
    col1, col2 = 56, 372
    rows = (196, 268, 340, 412)
    _field(d, col1, rows[0], "Surname", spec.surname, 27, max_width=270)
    _field(d, col1, rows[1], "Given names", spec.given_names, 27, max_width=270)
    _field(d, col1, rows[2], "Date of birth", spec.dob, 22)
    _field(d, col1, rows[3], "Nationality", spec.country, 22)
    _field(d, col2, rows[0], "Document No.", spec.number, 22)
    _field(d, col2, rows[1], "Date of issue", spec.issue, 22)
    _field(d, col2, rows[2], "Date of expiry", spec.expiry, 22)
    _field(d, col2, rows[3], "Sex", spec.sex, 22)

    # 底部 MRZ
    if spec.mrz_format:
        _microprint(d, w, 478, 56)
        mrz = mrz_generate(spec)
        _mrz_strip(img, mrz, top=494, height=114, margin=36)

    img.alpha_composite(_watermark((w, h)))
    return img.convert("RGB")


def _render_passport(spec: DocSpec, layout: Layout) -> Image.Image:
    w, h = layout.width, layout.height
    accent = layout.accent
    img = _gradient((w, h), _lerp_color(accent, (255, 255, 255), 0.80), PAPER).convert("RGBA")
    img.alpha_composite(_guilloche((w, h), accent, 26))
    d = ImageDraw.Draw(img)

    d.rectangle((0, 0, w, 104), fill=(*accent, 255))
    d.text((72, 24), "UTOPIA", font=_font(38, "sans_bold"), fill=(255, 255, 255))
    d.text((74, 68), "SPECIMEN PASSPORT · DATA PAGE", font=_font(17, "sans"), fill=(230, 236, 240))
    d.text((w - 72, 34), "P<UTO", font=_font(24, "mono"), fill=(255, 255, 255), anchor="ra")
    d.text((w - 72, 68), "NON TRAVEL DOCUMENT", font=_font(14, "sans"), fill=(230, 236, 240), anchor="ra")

    _emblem(d, 118, 210, 54, accent)

    pw, ph = 292, 430
    px, py = w - pw - 70, 150
    portrait = _portrait(spec, (pw, ph))
    mask = Image.new("L", (pw, ph), 0)
    ImageDraw.Draw(mask).rounded_rectangle((0, 0, pw - 1, ph - 1), radius=10, fill=255)
    img.paste(portrait, (px, py), mask)
    d = ImageDraw.Draw(img)
    d.rounded_rectangle((px, py, px + pw, py + ph), radius=10, outline=(*accent, 255), width=3)
    d.text((px + pw // 2, py + ph + 22), "SPECIMEN", font=_font(18, "sans_bold"), fill=SPECIMEN_RED, anchor="mm")

    col1, col2 = 78, 560
    rows = (320, 400, 480, 560)
    _field(d, col1, rows[0], "Surname", spec.surname, 30, max_width=380)
    _field(d, col1, rows[1], "Given names", spec.given_names, 30, max_width=380)
    _field(d, col1, rows[2], "Date of birth", spec.dob, 24)
    _field(d, col1, rows[3], "Nationality", spec.country, 24)
    _field(d, col2, rows[0], "Passport No.", spec.number, 24)
    _field(d, col2, rows[1], "Date of issue", spec.issue, 24)
    _field(d, col2, rows[2], "Date of expiry", spec.expiry, 24)
    _field(d, col2, rows[3], "Sex", spec.sex, 24)

    if spec.mrz_format:
        _microprint(d, w, 668, 78)
        mrz = mrz_generate(spec)
        _mrz_strip(img, mrz, top=682, height=166, margin=56)

    img.alpha_composite(_watermark((w, h)))
    return img.convert("RGB")


def draw(spec: DocSpec, layout: Layout | None = None) -> Image.Image:
    """按版式绘制，返回 RGB 图。"""
    layout = layout or spec.layout_spec
    if layout.doc_type == "passport":
        return _render_passport(spec, layout)
    return _render_id1(spec, layout)


# ------------------------------------------------------------------ 退化
def _homography(src: np.ndarray, dst: np.ndarray) -> np.ndarray:
    """四点 → 3×3 单应矩阵（DLT，8×8 线性方程）。"""
    a: list[list[float]] = []
    b: list[float] = []
    for (x, y), (u, v) in zip(src, dst):
        a.append([x, y, 1, 0, 0, 0, -u * x, -u * y])
        b.append(u)
        a.append([0, 0, 0, x, y, 1, -v * x, -v * y])
        b.append(v)
    h = np.linalg.solve(np.array(a, dtype=np.float64), np.array(b, dtype=np.float64))
    return np.append(h, 1.0).reshape(3, 3)


def _perspective(img: Image.Image, amp: float, rng: np.random.Generator) -> Image.Image:
    if amp <= 0:
        return img
    w, h = img.size
    src = np.float32([[0, 0], [w - 1, 0], [w - 1, h - 1], [0, h - 1]])
    jitter = rng.uniform(-amp, amp, size=(4, 2)).astype(np.float32)
    dst = src + jitter
    if cv2 is not None:
        m = cv2.getPerspectiveTransform(src, dst)
        arr = np.asarray(img)[:, :, ::-1]
        out = cv2.warpPerspective(
            arr, m, (w, h), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE
        )
        return Image.fromarray(out[:, :, ::-1])
    # 无 OpenCV：numpy 求单应，再交给 PIL 做逆映射
    hom = _homography(src.astype(np.float64), dst.astype(np.float64))
    inv = np.linalg.inv(hom)
    coeffs = (inv / inv[2, 2]).ravel()[:8]
    return img.transform(img.size, Image.PERSPECTIVE, tuple(coeffs), resample=Image.BICUBIC)


def _lighting(arr: np.ndarray, strength: float, rng: np.random.Generator) -> np.ndarray:
    if strength <= 0:
        return arr
    h, w = arr.shape[:2]
    cx, cy = rng.uniform(0.2, 0.8), rng.uniform(0.15, 0.6)
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    nx, ny = xx / w, yy / h
    dist = np.sqrt((nx - cx) ** 2 + (ny - cy) ** 2) / 1.2
    factor = 1.0 - strength * np.clip(dist, 0, 1) ** 1.4
    return arr * factor[..., None]


def _moire(arr: np.ndarray, strength: float, rng: np.random.Generator) -> np.ndarray:
    if strength <= 0:
        return arr
    h, w = arr.shape[:2]
    yy, xx = np.mgrid[0:h, 0:w].astype(np.float32)
    ang = rng.uniform(0.4, 1.2)
    freq = rng.uniform(0.28, 0.46)
    grating = np.sin((xx * math.cos(ang) + yy * math.sin(ang)) * freq)
    return arr + grating[..., None] * (strength * 255.0)


def degrade(img: Image.Image, tier: str = "none", seed: int = 7) -> Image.Image:
    """按档位叠加拍摄退化，返回 RGB 图。"""
    if tier not in DEGRADE_TIERS:
        raise ValueError(f"未知档位 {tier!r}，可选 {sorted(DEGRADE_TIERS)}")
    cfg = DEGRADE_TIERS[tier]
    if tier == "none":
        return img.convert("RGB")
    rng = np.random.default_rng(seed)

    out = _perspective(img, cfg["perspective"], rng)
    arr = np.asarray(out, dtype=np.float32)
    arr = _lighting(arr, cfg["light"], rng)
    arr = _moire(arr, cfg["moire"], rng)
    if cfg["noise"] > 0:
        arr = arr + rng.normal(0, cfg["noise"], arr.shape)
    out = Image.fromarray(arr.clip(0, 255).astype(np.uint8), "RGB")
    if cfg["blur"] > 0:
        out = out.filter(ImageFilter.GaussianBlur(cfg["blur"]))
    return out


# ------------------------------------------------------------------ 入口
def render(
    spec: DocSpec,
    out: str | Path,
    tier: str = "none",
    seed: int = 7,
    *,
    validate_spec: bool = True,
) -> dict[str, object]:
    """渲染 + 退化 + 落盘，返回摘要字典。"""
    if validate_spec:
        spec.validate().raise_if_invalid()
    layout = spec.layout_spec
    base = draw(spec, layout)
    final = degrade(base, tier, seed)
    out_path = Path(out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    final.save(out_path, format="PNG", optimize=True)
    raw = out_path.read_bytes()
    return {
        "out": str(out_path),
        "spec": spec.doc_type,
        "layout": layout.template_id,
        "size": f"{final.width}x{final.height}",
        "degrade": tier,
        "seed": seed,
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest()[:16],
        "mrz": mrz_generate(spec) if spec.mrz_format else "",
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="渲染合成 SPECIMEN 证件图（无真人数据）")
    p.add_argument("--spec", default="demo", help="demo / demo_passport / demo_dl / JSON 路径")
    p.add_argument("--out", default="/tmp/doc.png", help="输出 PNG 路径")
    p.add_argument("--degrade", default="none", choices=[*DEGRADE_TIERS, "all"], help="拍摄退化档位")
    p.add_argument("--seed", type=int, default=7, help="退化随机种子")
    p.add_argument("--json", action="store_true", help="只输出 JSON 摘要")
    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    spec = load_spec(args.spec)
    tiers = list(DEGRADE_TIERS) if args.degrade == "all" else [args.degrade]
    results = []
    for tier in tiers:
        out = Path(args.out)
        if len(tiers) > 1:
            out = out.with_name(f"{out.stem}_{tier}{out.suffix or '.png'}")
        summary = render(spec, out, tier=tier, seed=args.seed)
        results.append(summary)
        if not args.json:
            print(
                f"[render] spec={args.spec} doc_type={summary['spec']} layout={summary['layout']} "
                f"size={summary['size']} degrade={tier} out={summary['out']} "
                f"bytes={summary['bytes']} sha256={summary['sha256']}"
            )
    if not args.json:
        print("[render] mrz:")
        for line in str(results[0]["mrz"]).split("\n"):
            print(f"  {line}")
    else:
        print(json.dumps(results, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
