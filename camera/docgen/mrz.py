"""ICAO 9303 MRZ 生成与校验（TD3 护照 2×44 / TD1 身份证 3×30）。

算法
----
校验位 = Σ value(char_i) × weight_i  mod 10，权重按 **7-3-1** 循环；
字符值：``0-9`` → 0-9，``A-Z`` → 10-35，``<`` → 0。

* TD3（护照）第 2 行：证件号(9)+校验、国籍(3)、生日(6)+校验、性别(1)、
  有效期(6)+校验、个人号(14)+校验、复合校验；
* TD1（身份证件）第 1 行：类型(2)+签发国(3)+证件号(9)+校验+可选项(15)；
  第 2 行：生日(6)+校验+性别+有效期(6)+校验+国籍(3)+可选项(11)+复合校验；
  第 3 行：姓名(30)；
* 复合校验覆盖：证件号+其校验、生日+其校验、有效期+其校验，
  TD3 再加个人号+其校验，TD1 再加两段可选项。

本模块自带两组 ICAO 9303 官方样本（虚构人物 ERIKSSON / ANNA MARIA）
作为回归向量，以及针对生成结果的三个断言（见 ``--selftest``）。
"""

from __future__ import annotations

import re
import sys
import unicodedata
from datetime import date
from typing import Iterable

try:  # 支持 `python -m camera.docgen.mrz` 与 `python camera/docgen/mrz.py`
    from .schema import DocSpec
except ImportError:  # pragma: no cover
    from schema import DocSpec  # type: ignore[no-redef]

WEIGHTS: tuple[int, int, int] = (7, 3, 1)
FILLER = "<"
ALLOWED = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789<")

TD3_WIDTH = 44
TD1_WIDTH = 30

#: ICAO 9303 官方 TD3 样本（Utopia / ERIKSSON，纯虚构）。
ICAO_TD3_SPECIMEN = "\n".join(
    [
        "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<",
        "L898902C36UTO7408122F1204159ZE184226B<<<<<10",
    ]
)

#: ICAO 9303 官方 TD1 样本（Utopia / ERIKSSON，纯虚构）。
ICAO_TD1_SPECIMEN = "\n".join(
    [
        "I<UTOD231458907<<<<<<<<<<<<<<<",
        "7408122F1204159UTO<<<<<<<<<<<6",
        "ERIKSSON<<ANNA<MARIA<<<<<<<<<<",
    ]
)


class MRZError(ValueError):
    """无法生成/解析 MRZ 时抛出。"""


# ---------------------------------------------------------------- 基础算法
def char_value(ch: str) -> int:
    """ICAO 9303 字符值：数字→自身，A-Z→10-35，``<``→0。"""
    if "0" <= ch <= "9":
        return ord(ch) - ord("0")
    if "A" <= ch <= "Z":
        return ord(ch) - ord("A") + 10
    if ch == FILLER:
        return 0
    raise MRZError(f"MRZ 非法字符 {ch!r}（只允许 A-Z 0-9 <）")


def checksum(s: str) -> int:
    """ICAO 9303 加权 7-3-1 校验位。"""
    if not s:
        raise MRZError("checksum() 不接受空串")
    total = 0
    for i, ch in enumerate(s):
        total += char_value(ch) * WEIGHTS[i % 3]
    return total % 10


def transliterate(text: str) -> str:
    """姓名转写：去重音 → 大写 → 只保留 A-Z0-9，分隔符变 ``<``。"""
    decomposed = unicodedata.normalize("NFKD", text)
    out: list[str] = []
    for ch in decomposed:
        if "A" <= ch <= "Z" or "0" <= ch <= "9":
            out.append(ch)
        elif ch in " -'’.":
            out.append(FILLER)
    return "".join(out)


def _tokens(text: str) -> list[str]:
    parts = re.split(r"[\s\-'’.]+", text.strip())
    return [transliterate(p).strip(FILLER) for p in parts if p.strip()]


def name_field(surname: str, given_names: str, width: int) -> str:
    """``SURNAME<<GIVEN<NAMES`` 形式，右侧补 ``<`` 到固定宽度。"""
    sur = FILLER.join(t for t in _tokens(surname) if t)
    giv = FILLER.join(t for t in _tokens(given_names) if t)
    if not sur and not giv:
        raise MRZError("姓名为空，无法生成 MRZ")
    body = f"{sur}<<{giv}" if giv else f"{sur}<<" if sur else giv
    return body[:width].ljust(width, FILLER)


def _pad_number(number: str, width: int = 9) -> str:
    if not re.fullmatch(r"[A-Z0-9]{1,9}", number):
        raise MRZError(f"证件号 {number!r} 必须是 1-9 位大写字母/数字")
    return number.ljust(width, FILLER)


def sex_code(spec: DocSpec) -> str:
    return {"M": "M", "F": "F", "X": FILLER}[spec.sex]


def _yymmdd(spec: DocSpec, key: str) -> str:
    return spec.date(key).strftime("%y%m%d")  # type: ignore[arg-type]


# ------------------------------------------------------------------- TD3
def build_td3(spec: DocSpec) -> str:
    """护照 TD3：2 行 × 44 字符。"""
    if spec.doc_type != "passport":
        raise MRZError(f"TD3 只用于 passport，收到 {spec.doc_type}")
    if len(spec.country) != 3 or not spec.country.isalpha():
        raise MRZError(f"签发国需为 3 位字母，收到 {spec.country!r}")

    number = _pad_number(spec.number)
    nat = spec.country
    dob = _yymmdd(spec, "dob")
    exp = _yymmdd(spec, "expiry")
    personal = FILLER * 14

    line1 = f"P<{spec.country}{name_field(spec.surname, spec.given_names, 39)}"
    num_cd = checksum(number)
    dob_cd = checksum(dob)
    exp_cd = checksum(exp)
    per_cd = checksum(personal)
    composite = checksum(
        f"{number}{num_cd}{dob}{dob_cd}{exp}{exp_cd}{personal}{per_cd}"
    )
    line2 = (
        f"{number}{num_cd}{nat}{dob}{dob_cd}{sex_code(spec)}"
        f"{exp}{exp_cd}{personal}{per_cd}{composite}"
    )
    _assert_width(line1, TD3_WIDTH, "TD3 line1")
    _assert_width(line2, TD3_WIDTH, "TD3 line2")
    return f"{line1}\n{line2}"


# ------------------------------------------------------------------- TD1
def _td1_doc_code(spec: DocSpec) -> str:
    return "I<" if spec.doc_type == "id_card" else "ID"


def build_td1(spec: DocSpec) -> str:
    """身份证 / 驾照 TD1：3 行 × 30 字符。"""
    if spec.doc_type not in ("id_card", "driver_license"):
        raise MRZError(f"TD1 只用于 id_card / driver_license，收到 {spec.doc_type}")

    number = _pad_number(spec.number)
    nat = spec.country
    dob = _yymmdd(spec, "dob")
    exp = _yymmdd(spec, "expiry")
    optional1 = FILLER * 15
    optional2 = FILLER * 11

    num_cd = checksum(number)
    line1 = f"{_td1_doc_code(spec)}{spec.country}{number}{num_cd}{optional1}"
    dob_cd = checksum(dob)
    exp_cd = checksum(exp)
    composite = checksum(
        f"{number}{num_cd}{dob}{dob_cd}{exp}{exp_cd}{optional1}{optional2}"
    )
    line2 = f"{dob}{dob_cd}{sex_code(spec)}{exp}{exp_cd}{nat}{optional2}{composite}"
    line3 = name_field(spec.surname, spec.given_names, TD1_WIDTH)
    for i, line in enumerate((line1, line2, line3), 1):
        _assert_width(line, TD1_WIDTH, f"TD1 line{i}")
    return "\n".join((line1, line2, line3))


def _assert_width(line: str, width: int, label: str) -> None:
    if len(line) != width:
        raise MRZError(f"{label} 长度 {len(line)} != {width}: {line!r}")


def generate(spec: DocSpec) -> str:
    """按 ``spec.mrz_format`` 生成 MRZ 文本（行间用 ``\\n``）。"""
    fmt = spec.mrz_format or spec.layout_spec.mrz
    if fmt == "TD3":
        return build_td3(spec)
    if fmt == "TD1":
        return build_td1(spec)
    raise MRZError(f"未知 MRZ 格式 {fmt!r}")


# ----------------------------------------------------------------- 校验
def _lines(mrz: str) -> list[str]:
    if not isinstance(mrz, str):
        raise MRZError("MRZ 必须是字符串")
    lines = [ln.rstrip("\r") for ln in mrz.strip("\r\n").split("\n")]
    return lines


def validate_detailed(mrz: str) -> list[str]:
    """返回全部错误；空列表 = 通过。"""
    errors: list[str] = []
    try:
        lines = _lines(mrz)
    except MRZError as exc:
        return [str(exc)]

    if not lines:
        return ["MRZ 为空"]
    bad_chars = sorted({c for line in lines for c in line if c not in ALLOWED})
    if bad_chars:
        return [f"非法字符: {bad_chars}"]

    widths = {len(line) for line in lines}
    if len(lines) == 2 and widths == {TD3_WIDTH}:
        return _validate_td3(lines)
    if len(lines) == 3 and widths == {TD1_WIDTH}:
        return _validate_td1(lines)
    errors.append(f"无法识别的 MRZ 结构: {len(lines)} 行, 行宽 {sorted(widths)}")
    return errors


def _check_digit(errors: list[str], label: str, field: str, actual: str) -> None:
    expected = str(checksum(field))
    if actual != expected:
        errors.append(f"{label} 校验位错误: 实际 {actual!r}, 应为 {expected}")


def _validate_td3(lines: list[str]) -> list[str]:
    errors: list[str] = []
    l1, l2 = lines
    if l1[0] != "P":
        errors.append(f"TD3 第 1 行首字符应为 P，实际 {l1[0]!r}")
    if not l2[:9].replace(FILLER, "").isalnum():
        errors.append("TD3 证件号字段含非法字符")
    _check_digit(errors, "证件号", l2[0:9], l2[9])
    _check_digit(errors, "出生日期", l2[13:19], l2[19])
    _check_digit(errors, "有效期", l2[21:27], l2[27])
    _check_digit(errors, "个人号", l2[28:42], l2[42])
    composite_field = l2[0:10] + l2[13:20] + l2[21:28] + l2[28:43]
    _check_digit(errors, "复合", composite_field, l2[43])
    if l2[20] not in ("M", "F", FILLER):
        errors.append(f"TD3 性别位非法: {l2[20]!r}")
    return errors


def _validate_td1(lines: list[str]) -> list[str]:
    errors: list[str] = []
    l1, l2, _l3 = lines
    _check_digit(errors, "证件号", l1[5:14], l1[14])
    _check_digit(errors, "出生日期", l2[0:6], l2[6])
    _check_digit(errors, "有效期", l2[8:14], l2[14])
    composite_field = l1[5:15] + l2[0:7] + l2[8:15] + l1[15:30] + l2[18:29]
    _check_digit(errors, "复合", composite_field, l2[29])
    if l2[7] not in ("M", "F", FILLER):
        errors.append(f"TD1 性别位非法: {l2[7]!r}")
    if l1[0] not in ("I", "A", "C"):
        errors.append(f"TD1 第 1 行首字符非法: {l1[0]!r}")
    return errors


def validate(mrz: str) -> bool:
    """MRZ 是否完全自洽（结构 + 全部校验位 + 复合校验）。"""
    return not validate_detailed(mrz)


# ----------------------------------------------------------------- 解析
def _expand_year(yy: str, today: date | None = None) -> int:
    """YY → 19YY/20YY：未来超过 10 年的视作 19xx。"""
    today = today or date.today()
    y = int(yy)
    return 1900 + y if y > today.year % 100 + 10 else 2000 + y


def _split_names(field: str) -> tuple[str, str]:
    body = field.rstrip(FILLER)
    if "<<" not in body:
        return body.replace(FILLER, " ").strip(), ""
    sur, giv = body.split("<<", 1)
    return sur.replace(FILLER, " ").strip(), giv.replace(FILLER, " ").strip()


def _fmt_date(yymmdd: str) -> str:
    if not re.fullmatch(r"\d{6}", yymmdd):
        return yymmdd
    yy, mm, dd = yymmdd[:2], yymmdd[2:4], yymmdd[4:6]
    return f"{_expand_year(yy):04d}-{mm}-{dd}"


def parse(mrz: str) -> dict[str, str]:
    """把合法 MRZ 拆成字段字典（不校验，先调 ``validate``）。"""
    lines = _lines(mrz)
    if len(lines) == 2 and len(lines[0]) == TD3_WIDTH:
        l1, l2 = lines
        surname, given = _split_names(l1[5:])
        return {
            "format": "TD3",
            "issuing_country": l1[2:5],
            "surname": surname,
            "given_names": given,
            "number": l2[0:9].replace(FILLER, ""),
            "nationality": l2[10:13],
            "dob": _fmt_date(l2[13:19]),
            "sex": l2[20],
            "expiry": _fmt_date(l2[21:27]),
            "personal_number": l2[28:42].replace(FILLER, ""),
        }
    if len(lines) == 3 and len(lines[0]) == TD1_WIDTH:
        l1, l2, l3 = lines
        surname, given = _split_names(l3)
        return {
            "format": "TD1",
            "issuing_country": l1[2:5],
            "surname": surname,
            "given_names": given,
            "number": l1[5:14].replace(FILLER, ""),
            "nationality": l2[15:18],
            "dob": _fmt_date(l2[0:6]),
            "sex": l2[7],
            "expiry": _fmt_date(l2[8:14]),
            "optional1": l1[15:30].replace(FILLER, ""),
            "optional2": l2[18:29].replace(FILLER, ""),
        }
    raise MRZError(f"无法解析的 MRZ 结构（{len(lines)} 行）")


# --------------------------------------------------------------- 自检
def selftest(verbose: bool = True) -> dict[str, bool]:
    """生成 → 自校验 → 三处故意篡改，返回每步结果。"""
    spec = DocSpec.demo("passport")
    mrz = generate(spec)
    results: dict[str, bool] = {}

    results["assert1_generated_td3_valid"] = validate(mrz) is True
    if verbose:
        print(f"[assert 1] 生成 TD3 通过 validate() -> {validate(mrz)}（期望 True）")

    lines = mrz.split("\n")
    tampered_num = "\n".join(
        [lines[0], ("M" if lines[1][0] == "L" else "L") + lines[1][1:]]
    )
    results["assert2_tampered_number_invalid"] = validate(tampered_num) is False
    if verbose:
        print(f"[assert 2] 篡改证件号首字符 -> {validate(tampered_num)}（期望 False）")

    exp_digit = "0" if lines[1][27] != "0" else "1"
    tampered_exp = "\n".join([lines[0], lines[1][:27] + exp_digit + lines[1][28:]])
    results["assert3_tampered_expiry_invalid"] = validate(tampered_exp) is False
    if verbose:
        print(f"[assert 3] 篡改有效期校验位 -> {validate(tampered_exp)}（期望 False）")

    if verbose:
        print(f"[icao-vector] TD3 官方样本 -> {validate(ICAO_TD3_SPECIMEN)}（期望 True）")
        print(f"[icao-vector] TD1 官方样本 -> {validate(ICAO_TD1_SPECIMEN)}（期望 True）")
        td1 = generate(DocSpec.demo("id_card"))
        print(f"[extra] 生成 TD1 通过 validate() -> {validate(td1)}（期望 True）")
        print("\n", mrz, sep="")

    ok = all(results.values()) and validate(ICAO_TD3_SPECIMEN) and validate(ICAO_TD1_SPECIMEN)
    if verbose:
        print(f"[selftest] {'PASS' if ok else 'FAIL'}（{sum(results.values())}/3 断言 + 2 组官方向量）")
    return results


def _main(argv: Iterable[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--selftest" in argv or not argv:
        return 0 if all(selftest().values()) else 1
    print("用法: python -m camera.docgen.mrz --selftest", file=sys.stderr)
    return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(_main())
