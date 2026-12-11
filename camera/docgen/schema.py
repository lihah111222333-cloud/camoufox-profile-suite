"""证件数据模型（DocSpec）与字段一致性校验。

本模块只描述**合成样本**（SPECIMEN）所需的字段，不承载任何真实个人信息。
所有取值在 demo 构造函数中均为占位符：``JOHN DOE`` / ``UT0000001`` / ``UTO``。

设计要点
--------
* :class:`DocSpec` 是唯一的数据源，``render`` 与 ``mrz`` 都从它派生内容；
* :meth:`DocSpec.validate` 返回结构化报告（errors / warnings），
  渲染前强制 ``raise_if_invalid()``，避免"能出图但字段互相矛盾"的样本；
* 国家代码 → 姓名大小写规则表 ``COUNTRY_RULES``，未知国家直接报错，
  防止把未经定义的排版/大小写习惯带进样本；
* 版式表 ``LAYOUTS`` 绑定 doc_type / MRZ 格式 / 画布尺寸，
  保证 ``mrz_format`` 与 ``doc_type`` 组合合法。
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import Any, Literal

DocType = Literal["id_card", "passport", "driver_license"]
MrzFormat = Literal["TD1", "TD3"]
Sex = Literal["M", "F", "X"]

DOC_TYPES: tuple[str, ...] = ("id_card", "passport", "driver_license")
MRZ_FORMATS: tuple[str, ...] = ("TD1", "TD3")

#: 证件号：大写字母 + 数字，5~9 位（MRZ 的 number 字段上限为 9）。
NUMBER_RE = re.compile(r"^[A-Z0-9]{5,9}$")
#: 姓名允许的字符：拉丁大写、空格、连字符、撇号（渲染后再转写进 MRZ）。
NAME_RE = re.compile(r"^[A-Z][A-Z '\-]*$")


class DocSpecError(ValueError):
    """字段不一致时抛出。"""


@dataclass(frozen=True)
class CountryRule:
    """单个国家/地区的样本规则。"""

    code: str
    name: str
    #: ``upper`` = 证件上姓名全大写；``title`` = 首字母大写（Title Case）。
    name_case: Literal["upper", "title"] = "upper"
    #: 该国家样本默认使用的 MRZ 格式。
    default_mrz: MrzFormat = "TD1"
    #: 是否为纯合成国家（非真实 ISO 3166 政区）。
    synthetic: bool = False


#: ``UTO`` 是 ICAO 9303 规范里长期使用的虚构样本国代码（Utopia），
#: 用它可以保证示例数据不指向任何真实国家的真实证件。
COUNTRY_RULES: dict[str, CountryRule] = {
    "UTO": CountryRule("UTO", "Utopia (ICAO specimen)", "upper", "TD3", synthetic=True),
    "USA": CountryRule("USA", "United States", "upper", "TD3"),
    "GBR": CountryRule("GBR", "United Kingdom", "upper", "TD3"),
    "DEU": CountryRule("DEU", "Germany", "upper", "TD3"),
    "FRA": CountryRule("FRA", "France", "upper", "TD3"),
    "SGP": CountryRule("SGP", "Singapore", "upper", "TD3"),
    "CHN": CountryRule("CHN", "China", "title", "TD1"),
    "JPN": CountryRule("JPN", "Japan", "title", "TD1"),
    "KOR": CountryRule("KOR", "Korea", "title", "TD1"),
}


@dataclass(frozen=True)
class Layout:
    """版式模板：决定画布尺寸、允许的证件类型与 MRZ 条。"""

    template_id: str
    doc_type: DocType
    width: int
    height: int
    mrz: MrzFormat
    accent: tuple[int, int, int]
    #: 是否强制要求 MRZ（None 格式在 requires_mrz=True 的版式里是错误）。
    requires_mrz: bool = True


#: 只有这里注册过的 template_id 才能渲染，避免出现"尺寸/版式随意组合"。
LAYOUTS: dict[str, Layout] = {
    "id1_utopia": Layout("id1_utopia", "id_card", 1000, 630, "TD1", (27, 52, 88)),
    "passport_page_utopia": Layout(
        "passport_page_utopia", "passport", 1250, 880, "TD3", (20, 58, 66)
    ),
    "dl_utopia": Layout("dl_utopia", "driver_license", 1000, 630, "TD1", (74, 44, 20)),
}


@dataclass(frozen=True)
class ValidationIssue:
    """单条校验结果。"""

    field: str
    message: str
    severity: Literal["error", "warning"] = "error"

    def __str__(self) -> str:  # pragma: no cover - 仅用于打印
        return f"[{self.severity}] {self.field}: {self.message}"


@dataclass
class ValidationReport:
    """校验报告：errors 阻断渲染，warnings 仅提示。"""

    issues: list[ValidationIssue] = field(default_factory=list)

    @property
    def errors(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.severity == "error"]

    @property
    def warnings(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.severity == "warning"]

    @property
    def ok(self) -> bool:
        return not self.errors

    def add(self, field_name: str, message: str, severity: str = "error") -> None:
        self.issues.append(ValidationIssue(field_name, message, severity))  # type: ignore[arg-type]

    def raise_if_invalid(self) -> "ValidationReport":
        if not self.ok:
            detail = "; ".join(str(i) for i in self.errors)
            raise DocSpecError(f"DocSpec 校验失败: {detail}")
        return self

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "errors": [i.__dict__ for i in self.errors],
            "warnings": [i.__dict__ for i in self.warnings],
        }

    def summary(self) -> str:
        if self.ok and not self.warnings:
            return "OK (0 error, 0 warning)"
        parts = [f"errors={len(self.errors)}", f"warnings={len(self.warnings)}"]
        parts += [str(i) for i in self.errors]
        return " | ".join(parts)


@dataclass(frozen=True)
class DocSpec:
    """一份合成证件样本的完整描述。"""

    country: str
    doc_type: DocType
    number: str
    surname: str
    given_names: str
    sex: Sex
    dob: str  # ISO 8601: YYYY-MM-DD
    expiry: str
    issue: str
    mrz_format: MrzFormat | None
    layout: str
    portrait_path: str = ""

    # ------------------------------------------------------------------ 派生
    @property
    def layout_spec(self) -> Layout:
        return LAYOUTS[self.layout]

    @property
    def full_name(self) -> str:
        return f"{self.surname.upper()}, {self.given_names.upper()}".strip(", ")

    def date(self, name: Literal["dob", "issue", "expiry"]) -> date:
        return date.fromisoformat(getattr(self, name))

    def mrz_dates(self) -> dict[str, str]:
        """MRZ 的 YYMMDD 形式（世纪窗口由 mrz 模块统一处理）。"""
        return {
            k: self.date(k).strftime("%y%m%d")  # type: ignore[arg-type]
            for k in ("dob", "issue", "expiry")
        }

    def as_dict(self) -> dict[str, Any]:
        return {
            "country": self.country,
            "doc_type": self.doc_type,
            "number": self.number,
            "surname": self.surname,
            "given_names": self.given_names,
            "sex": self.sex,
            "dob": self.dob,
            "expiry": self.expiry,
            "issue": self.issue,
            "mrz_format": self.mrz_format,
            "layout": self.layout,
            "portrait_path": self.portrait_path,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DocSpec":
        unknown = set(data) - {f for f in cls.__dataclass_fields__}
        if unknown:
            raise DocSpecError(f"未知字段: {sorted(unknown)}")
        return cls(**data)

    # ------------------------------------------------------------------ 校验
    def validate(self, today: date | None = None) -> ValidationReport:
        """字段一致性校验（不会抛异常，返回结构化报告）。"""
        report = ValidationReport()
        today = today or date.today()

        # 1) 国家 / 证件类型 / 版式
        rule = COUNTRY_RULES.get(self.country)
        if rule is None:
            report.add("country", f"未注册的国家代码 {self.country!r}（在 COUNTRY_RULES 中补充后才可渲染）")
        if self.doc_type not in DOC_TYPES:
            report.add("doc_type", f"非法证件类型 {self.doc_type!r}")
        layout = LAYOUTS.get(self.layout)
        if layout is None:
            report.add("layout", f"未注册版式 {self.layout!r}")
        else:
            if layout.doc_type != self.doc_type:
                report.add("layout", f"版式 {self.layout} 属于 {layout.doc_type}，与 {self.doc_type} 不符")
            if layout.requires_mrz and self.mrz_format is None:
                report.add("mrz_format", f"版式 {self.layout} 要求 MRZ，不能为 None")
            if self.mrz_format is not None and self.mrz_format != layout.mrz:
                report.add("mrz_format", f"版式 {self.layout} 期望 {layout.mrz}，收到 {self.mrz_format}")
        if self.mrz_format is not None and self.mrz_format not in MRZ_FORMATS:
            report.add("mrz_format", f"非法 MRZ 格式 {self.mrz_format!r}")

        # 2) 证件号
        if not NUMBER_RE.match(self.number or ""):
            report.add("number", f"证件号 {self.number!r} 需为 5-9 位大写字母/数字")

        # 3) 姓名大小写规则（按国家）
        for field_name in ("surname", "given_names"):
            value = getattr(self, field_name)
            if not value:
                report.add(field_name, "不能为空")
                continue
            if not NAME_RE.match(value):
                report.add(
                    field_name,
                    f"{value!r} 只允许拉丁字母、空格、连字符、撇号，且首字母大写",
                )
                continue
            if rule is not None:
                expected = "全大写" if rule.name_case == "upper" else "Title Case"
                if rule.name_case == "upper" and value != value.upper():
                    report.add(field_name, f"{self.country} 姓名字段需{expected}，收到 {value!r}")
                if rule.name_case == "title" and value != value.title():
                    report.add(field_name, f"{self.country} 姓名字段需{expected}，收到 {value!r}")

        # 4) 性别
        if self.sex not in ("M", "F", "X"):
            report.add("sex", f"sex 必须是 M/F/X，收到 {self.sex!r}")

        # 5) 日期：格式 / 先后顺序 / 有效期
        parsed: dict[str, date] = {}
        for name in ("dob", "issue", "expiry"):
            raw = getattr(self, name)
            try:
                parsed[name] = date.fromisoformat(raw)
            except (TypeError, ValueError):
                report.add(name, f"{raw!r} 不是合法 ISO 日期（YYYY-MM-DD）")
        if len(parsed) == 3:
            if not (parsed["dob"] < parsed["issue"] < parsed["expiry"]):
                report.add(
                    "dates",
                    f"需满足 dob({parsed['dob']}) < issue({parsed['issue']}) < expiry({parsed['expiry']})",
                )
            if parsed["expiry"] <= today:
                report.add("expiry", f"证件已过期：expiry={parsed['expiry']} <= today={today}")
            if parsed["issue"] > today:
                report.add("issue", f"签发日期在未来：issue={parsed['issue']} > today={today}")
            age_days = (parsed["issue"] - parsed["dob"]).days
            if age_days < 0:
                report.add("dob", "出生日期晚于签发日期")
            elif age_days > 120 * 366:
                report.add("dob", "出生日期过于久远（>120 年）", severity="warning")

        # 6) 人像路径：不得指向真实人像库
        if self.portrait_path:
            p = Path(self.portrait_path)
            try:
                resolved = p.resolve()
            except OSError:  # pragma: no cover - 极端路径
                resolved = p
            if resolved.name == "sources.json" or "inject" in resolved.parts:
                report.add("portrait_path", "禁止引用 camera/inject 下的真实人像（sources.json）")
            elif not resolved.is_file():
                report.add("portrait_path", f"人像文件不存在：{p}", severity="warning")

        return report

    # ------------------------------------------------------------------ 构造
    @classmethod
    def demo(cls, kind: str = "id_card", today: date | None = None) -> "DocSpec":
        """返回纯占位符样本，日期相对今天生成，保证 ``expiry > today`` 恒成立。"""
        today = today or date.today()
        issue = today.replace(year=today.year - 1)
        expiry = today.replace(year=today.year + 9)
        base = dict(
            country="UTO",
            surname="DOE",
            given_names="JOHN",
            sex="M",
            dob="1990-01-01",
            issue=issue.isoformat(),
            expiry=expiry.isoformat(),
            portrait_path="",
        )
        if kind in ("id_card", "id1"):
            return cls(doc_type="id_card", number="UT0000001", mrz_format="TD1",
                       layout="id1_utopia", **base)  # type: ignore[arg-type]
        if kind in ("passport", "td3"):
            return cls(doc_type="passport", number="UT0000002", mrz_format="TD3",
                       layout="passport_page_utopia", **base)  # type: ignore[arg-type]
        if kind in ("driver_license", "dl"):
            return cls(doc_type="driver_license", number="UT0000003", mrz_format="TD1",
                       layout="dl_utopia", **base)  # type: ignore[arg-type]
        raise DocSpecError(f"未知 demo 类型 {kind!r}（可选 id_card / passport / driver_license）")


def load_spec(spec: str | Path | None) -> DocSpec:
    """``demo`` / ``demo_id`` / ``demo_passport`` / ``demo_dl`` 或 JSON 文件路径。"""
    name = (spec or "demo").strip()
    if name in ("demo", "demo_id", "demo-id"):
        return DocSpec.demo("id_card")
    if name in ("demo_passport", "demo-passport", "passport"):
        return DocSpec.demo("passport")
    if name in ("demo_dl", "demo-dl", "driver_license", "dl"):
        return DocSpec.demo("driver_license")
    path = Path(name)
    if not path.is_file():
        raise DocSpecError(f"无法识别的 spec={name!r}（用 demo 或一个 JSON 文件路径）")
    import json

    return DocSpec.from_dict(json.loads(path.read_text(encoding="utf-8")))


def _selftest() -> None:
    """快速自检：合法 demo 通过、四类不一致分别报错。"""
    good = DocSpec.demo("id_card")
    assert good.validate().ok, good.validate().as_dict()

    # 过期证件
    bad = DocSpec.demo("id_card")
    bad = DocSpec(**{**bad.as_dict(), "expiry": "2000-01-01"})
    assert not bad.validate().ok

    # 姓名大小写与 UTO 规则不符
    bad2 = DocSpec(**{**good.as_dict(), "surname": "Doe"})
    assert not bad2.validate().ok

    # 护照版式 + TD1 格式
    bad3 = DocSpec(**{**good.as_dict(), "doc_type": "passport"})
    report = bad3.validate()
    assert not report.ok and any(i.field == "layout" for i in report.errors)

    # 禁止引用真实人像库
    bad4 = DocSpec(**{**good.as_dict(), "portrait_path": "camera/inject/sources.json"})
    assert any(i.field == "portrait_path" for i in bad4.validate().errors)

    print("[schema selftest] demo 通过 4 项负例校验：", good.validate().summary())


if __name__ == "__main__":  # pragma: no cover
    _selftest()
