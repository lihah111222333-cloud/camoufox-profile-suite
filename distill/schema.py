"""轨迹蒸馏数据格式：校验、读写与公共工具。

设计目标：
  * 纯标准库（Python 3.10+），可直接被 collector/judge/build_dataset 复用；
  * `validate()` 只返回人类可读的错误列表，不做隐式修复（修复归 collector）；
  * `iter_jsonl()` 容忍脏行，默认跳过并计数，不因一行坏数据中断整条流水线。

对外 API：
    validate(record)              -> list[str]
    iter_jsonl(path, ...)         -> Iterator[dict]
    load_jsonl(path, ...)         -> list[dict]
    write_jsonl(path, records)    -> int
    make_record(...)              -> dict
    record_text(record)           -> str        # 去重/打分的扁平文本
    is_valid(record)              -> bool
"""

from __future__ import annotations

import json
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

SCHEMA_VERSION = "1.0"

REQUIRED_FIELDS: Tuple[str, ...] = (
    "id",
    "domain",
    "difficulty",
    "messages",
    "tools",
    "meta",
)
#: 允许出现但非必填的顶层字段（其余未知字段视为格式错误，避免静默串味）
OPTIONAL_FIELDS: Tuple[str, ...] = (
    "reasoning",
    "source",
    "tags",
    "verify",
    "scores",
    "schema_version",
)
ALLOWED_FIELDS: Tuple[str, ...] = REQUIRED_FIELDS + OPTIONAL_FIELDS

ROLES: Tuple[str, ...] = ("user", "assistant", "tool")
ROLE_ALIASES: Dict[str, str] = {
    # user
    "user": "user",
    "human": "user",
    "question": "user",
    "q": "user",
    "prompt": "user",
    "you": "user",
    "system": "user",  # system 折进 user，SFT 模板里统一前置
    "developer": "user",
    # assistant
    "assistant": "assistant",
    "ai": "assistant",
    "bot": "assistant",
    "gpt": "assistant",
    "model": "assistant",
    "answer": "assistant",
    "a": "assistant",
    "completion": "assistant",
    "response": "assistant",
    # tool
    "tool": "tool",
    "function": "tool",
    "tool_result": "tool",
    "observation": "tool",
    "function_result": "tool",
    "ipython": "tool",
    "bash": "tool",
}

DIFFICULTY_MIN, DIFFICULTY_MAX = 1, 5
SCORE_MIN, SCORE_MAX = 1, 5

MAX_ID_LEN = 160
MAX_DOMAIN_LEN = 64
MAX_MESSAGES = 512
MAX_REASONING_CHARS = 200_000

_TS_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}"
    r"(?:[T ]\d{2}:\d{2}(?::\d{2}(?:\.\d{1,9})?)?)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?$"
)


# --------------------------------------------------------------------------- #
# 时间
# --------------------------------------------------------------------------- #
def utc_now_iso() -> str:
    """秒级 UTC ISO8601，带 Z 后缀，便于 JSONL 排序与 diff。"""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ts(value: Any) -> Optional[datetime]:
    """尽力解析 ISO8601；纯日期、空格分隔、Z 后缀都接受。失败返回 None。"""
    if not isinstance(value, str) or not _TS_RE.match(value.strip()):
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


# --------------------------------------------------------------------------- #
# 内容归一（collector 与 judge 共用）
# --------------------------------------------------------------------------- #
def content_to_text(value: Any) -> str:
    """把 content 的各种形态压成字符串。

    支持：str / list[dict|str]（OpenAI content blocks）/ dict（取 text|content|
    value|result）/ None。
    """
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    if isinstance(value, dict):
        for key in ("text", "content", "value", "result", "output"):
            if key in value:
                return content_to_text(value[key])
        return json.dumps(value, ensure_ascii=False, sort_keys=True)
    if isinstance(value, (list, tuple)):
        parts: List[str] = []
        for item in value:
            if isinstance(item, dict) and item.get("type") in (
                "text",
                "input_text",
                "output_text",
            ):
                parts.append(content_to_text(item.get("text", "")))
            else:
                parts.append(content_to_text(item))
        return "\n".join(p for p in parts if p)
    return str(value)


# --------------------------------------------------------------------------- #
# 记录构造
# --------------------------------------------------------------------------- #
def make_record(
    *,
    rec_id: str,
    domain: str,
    difficulty: int,
    messages: Sequence[Dict[str, Any]],
    reasoning: Optional[str] = None,
    tools: Optional[Sequence[Dict[str, Any]]] = None,
    model: str = "unknown",
    ts: Optional[str] = None,
    verified: bool = False,
    source: Optional[str] = None,
) -> Dict[str, Any]:
    """构造一条符合 schema 的记录（不做校验，collector 负责填默认值）。"""
    record: Dict[str, Any] = {
        "id": rec_id,
        "domain": domain,
        "difficulty": int(difficulty),
        "messages": [dict(m) for m in messages],
        "tools": [dict(t) for t in (tools or [])],
        "meta": {
            "model": model or "unknown",
            "ts": ts or utc_now_iso(),
            "verified": bool(verified),
        },
        "schema_version": SCHEMA_VERSION,
    }
    if reasoning:
        record["reasoning"] = reasoning
    if source:
        record["source"] = source
    return record


def assistant_text(record: Dict[str, Any]) -> str:
    return "\n".join(
        content_to_text(m.get("content"))
        for m in record.get("messages") or []
        if isinstance(m, dict) and m.get("role") == "assistant"
    )


def user_text(record: Dict[str, Any]) -> str:
    return "\n".join(
        content_to_text(m.get("content"))
        for m in record.get("messages") or []
        if isinstance(m, dict) and m.get("role") == "user"
    )


def tool_text(record: Dict[str, Any]) -> str:
    parts: List[str] = []
    for tool in record.get("tools") or []:
        if not isinstance(tool, dict):
            continue
        name = tool.get("name") or ""
        result = content_to_text(tool.get("result"))
        if name or result:
            parts.append("%s: %s" % (name, result))
    parts.extend(
        content_to_text(m.get("content"))
        for m in record.get("messages") or []
        if isinstance(m, dict) and m.get("role") == "tool"
    )
    return "\n".join(parts)


def record_text(record: Dict[str, Any]) -> str:
    """去重与打分用的扁平文本：user + assistant + reasoning + tool 结果。"""
    chunks = [
        user_text(record),
        assistant_text(record),
        content_to_text(record.get("reasoning")),
        tool_text(record),
    ]
    return "\n".join(c for c in chunks if c)


# --------------------------------------------------------------------------- #
# 校验
# --------------------------------------------------------------------------- #
def _validate_message(idx: int, msg: Any, errors: List[str]) -> None:
    where = "messages[%d]" % idx
    if not isinstance(msg, dict):
        errors.append("%s 必须是对象，实际 %s" % (where, type(msg).__name__))
        return
    unknown = set(msg) - {"role", "content", "name", "tool_call_id"}
    if unknown:
        errors.append("%s 含未知字段 %s" % (where, sorted(unknown)))
    role = msg.get("role")
    if role not in ROLES:
        errors.append("%s.role=%r 不在 %s 中" % (where, role, list(ROLES)))
    if "content" not in msg:
        errors.append("%s 缺少 content" % where)
    elif not isinstance(msg.get("content"), str):
        errors.append(
            "%s.content 必须是字符串（collector 负责归一）" % where
        )


def _validate_tool(idx: int, tool: Any, errors: List[str]) -> None:
    where = "tools[%d]" % idx
    if not isinstance(tool, dict):
        errors.append("%s 必须是对象，实际 %s" % (where, type(tool).__name__))
        return
    unknown = set(tool) - {"name", "args", "result"}
    if unknown:
        errors.append("%s 含未知字段 %s" % (where, sorted(unknown)))
    name = tool.get("name")
    if not isinstance(name, str) or not name.strip():
        errors.append("%s.name 必须是非空字符串" % where)
    if "args" not in tool:
        errors.append("%s 缺少 args（无参数时写 {}）" % where)
    elif not isinstance(tool.get("args"), (dict, list, str, int, float, bool, type(None))):
        errors.append("%s.args 类型非法：%s" % (where, type(tool.get("args")).__name__))
    if "result" not in tool:
        errors.append("%s 缺少 result（无结果时写 null）" % where)
    elif tool.get("result") is not None and not isinstance(tool.get("result"), str):
        errors.append("%s.result 必须是字符串或 null" % where)


def validate(record: Any) -> List[str]:
    """返回错误列表；空列表表示合法。顺序稳定，便于 diff。"""
    errors: List[str] = []
    if not isinstance(record, dict):
        return ["记录必须是 JSON 对象，实际 %s" % type(record).__name__]

    missing = [f for f in REQUIRED_FIELDS if f not in record]
    if missing:
        errors.append("缺少必填字段 %s" % missing)
    unknown = [k for k in record if k not in ALLOWED_FIELDS]
    if unknown:
        errors.append("未知顶层字段 %s（允许：%s）" % (sorted(unknown), list(ALLOWED_FIELDS)))

    rec_id = record.get("id")
    if "id" in record:
        if not isinstance(rec_id, str) or not rec_id.strip():
            errors.append("id 必须是非空字符串")
        elif len(rec_id) > MAX_ID_LEN:
            errors.append("id 长度 %d 超过 %d" % (len(rec_id), MAX_ID_LEN))
        elif any(ch.isspace() for ch in rec_id):
            errors.append("id 不应包含空白字符：%r" % rec_id)

    domain = record.get("domain")
    if "domain" in record:
        if not isinstance(domain, str) or not domain.strip():
            errors.append("domain 必须是非空字符串")
        elif len(domain) > MAX_DOMAIN_LEN:
            errors.append("domain 长度超过 %d" % MAX_DOMAIN_LEN)

    if "difficulty" in record:
        diff = record.get("difficulty")
        if isinstance(diff, bool) or not isinstance(diff, int):
            errors.append("difficulty 必须是整数 1-5，实际 %r" % (diff,))
        elif not DIFFICULTY_MIN <= diff <= DIFFICULTY_MAX:
            errors.append(
                "difficulty=%d 超出 [%d,%d]" % (diff, DIFFICULTY_MIN, DIFFICULTY_MAX)
            )

    messages = record.get("messages")
    if "messages" in record:
        if not isinstance(messages, list):
            errors.append("messages 必须是数组")
        elif not messages:
            errors.append("messages 不能为空")
        elif len(messages) > MAX_MESSAGES:
            errors.append("messages 条数 %d 超过上限 %d" % (len(messages), MAX_MESSAGES))
        else:
            for idx, msg in enumerate(messages):
                _validate_message(idx, msg, errors)
            roles = {m.get("role") for m in messages if isinstance(m, dict)}
            if "user" not in roles:
                errors.append("messages 缺少 user 消息")
            if "assistant" not in roles:
                errors.append("messages 缺少 assistant 消息")
            if all(
                isinstance(m, dict) and not content_to_text(m.get("content")).strip()
                for m in messages
            ):
                errors.append("messages 全部内容为空")

    tools = record.get("tools")
    if "tools" in record:
        if not isinstance(tools, list):
            errors.append("tools 必须是数组（无工具调用写 []）")
        else:
            for idx, tool in enumerate(tools):
                _validate_tool(idx, tool, errors)

    if "reasoning" in record:
        reasoning = record.get("reasoning")
        if not isinstance(reasoning, str):
            errors.append("reasoning 必须是字符串")
        elif len(reasoning) > MAX_REASONING_CHARS:
            errors.append("reasoning 长度超过 %d" % MAX_REASONING_CHARS)

    if "verify" in record:
        verify = record.get("verify")
        if not isinstance(verify, dict):
            errors.append("verify 必须是对象")
        else:
            kind = verify.get("kind")
            if kind not in ("python", "pytest", "auto"):
                errors.append("verify.kind 必须是 python|pytest|auto，实际 %r" % (kind,))
            if kind in ("python", "pytest", "auto") and not isinstance(
                verify.get("code"), str
            ):
                errors.append("verify.code 必须是字符串（源码或 pytest 用例）")

    meta = record.get("meta")
    if "meta" in record:
        if not isinstance(meta, dict):
            errors.append("meta 必须是对象")
        else:
            for key in ("model", "ts", "verified"):
                if key not in meta:
                    errors.append("meta 缺少 %s" % key)
            if "model" in meta and (
                not isinstance(meta.get("model"), str) or not meta.get("model").strip()
            ):
                errors.append("meta.model 必须是非空字符串")
            if "ts" in meta:
                if not isinstance(meta.get("ts"), str):
                    errors.append("meta.ts 必须是 ISO8601 字符串")
                elif parse_ts(meta["ts"]) is None:
                    errors.append("meta.ts=%r 不是合法 ISO8601" % (meta["ts"],))
            if "verified" in meta and not isinstance(meta.get("verified"), bool):
                errors.append("meta.verified 必须是布尔值")

    if "scores" in record:
        scores = record.get("scores")
        if not isinstance(scores, (dict, list)):
            errors.append("scores 必须是对象或数组")

    return errors


def is_valid(record: Any) -> bool:
    return not validate(record)


# --------------------------------------------------------------------------- #
# JSONL 读写
# --------------------------------------------------------------------------- #
def iter_jsonl(
    path: str,
    *,
    skip_invalid: bool = True,
    errors: Optional[Dict[str, Any]] = None,
) -> Iterator[Dict[str, Any]]:
    """逐行读 JSONL，产出 dict。

    skip_invalid=True（默认）时跳过坏行并把计数写进 ``errors``：
        errors = {"bad_lines": N, "samples": ["line 12: ...", ...]}
    skip_invalid=False 时遇到坏行直接抛 ValueError（带行号）。
    """
    if errors is not None:
        errors.setdefault("bad_lines", 0)
        errors.setdefault("samples", [])
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for lineno, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception as exc:  # noqa: BLE001 - 脏行容忍
                if not skip_invalid:
                    raise ValueError("%s:%d JSON 解析失败: %s" % (path, lineno, exc))
                if errors is not None:
                    errors["bad_lines"] += 1
                    if len(errors["samples"]) < 20:
                        errors["samples"].append("line %d: json error %s" % (lineno, exc))
                continue
            if not isinstance(obj, dict):
                if not skip_invalid:
                    raise ValueError("%s:%d 不是 JSON 对象" % (path, lineno))
                if errors is not None:
                    errors["bad_lines"] += 1
                    if len(errors["samples"]) < 20:
                        errors["samples"].append(
                            "line %d: expected object, got %s"
                            % (lineno, type(obj).__name__)
                        )
                continue
            yield obj


def load_jsonl(
    path: str,
    *,
    skip_invalid: bool = True,
    errors: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    return list(iter_jsonl(path, skip_invalid=skip_invalid, errors=errors))


def write_jsonl(path: str, records: Iterable[Dict[str, Any]]) -> int:
    """写出 JSONL，返回条数。ensure_ascii=False 且字段顺序稳定。"""
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    count = 0
    with open(path, "w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record, ensure_ascii=False, sort_keys=False))
            handle.write("\n")
            count += 1
    return count


def write_json(path: str, payload: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, ensure_ascii=False, indent=2, sort_keys=False)
        handle.write("\n")


def dumps(record: Dict[str, Any]) -> str:
    return json.dumps(record, ensure_ascii=False, sort_keys=False)


def print_json(payload: Any, stream=None) -> None:
    stream = stream or sys.stdout
    json.dump(payload, stream, ensure_ascii=False, indent=2, sort_keys=False)
    stream.write("\n")
