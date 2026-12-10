"""轨迹采集与归一：把多种原始形态压成 schema v1.0 的 JSONL。

支持三类输入（自动按扩展名/内容分发）：
  1. 纯 prompt/response 对：``*.jsonl`` / ``*.json`` / ``*.csv``；
  2. 带工具调用的会话导出：含 ``messages|conversation|history|turns`` 的 JSONL/JSON；
  3. 本仓库的 markdown 会话记录：``*.md``，宽松解析 `## User` / `**Assistant:**` /
     `> user:` 等标记，失败就跳过并计入 ``skip_reasons``。

CLI::

    python -m distill.collector --src distill/data/synth --out traces.jsonl --stats

设计约束：纯标准库、确定性（按路径排序 + 稳定 id）、任何单文件失败不影响整体。
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import re
import sys
import time
from typing import Any, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import schema
from .schema import (
    ROLE_ALIASES,
    content_to_text,
    make_record,
    utc_now_iso,
    validate,
    write_json,
    write_jsonl,
)

# --------------------------------------------------------------------------- #
# 字段别名（采集时按小写匹配）
# --------------------------------------------------------------------------- #
PROMPT_KEYS = (
    "prompt",
    "question",
    "instruction",
    "input",
    "query",
    "user",
    "q",
    "ask",
    "request",
)
RESPONSE_KEYS = (
    "response",
    "answer",
    "output",
    "completion",
    "assistant",
    "a",
    "reply",
    "result",
    "chosen",
    "response_text",
)
ID_KEYS = ("id", "uid", "trace_id", "sample_id", "name", "key")
DOMAIN_KEYS = ("domain", "category", "topic", "task", "skill", "subject")
DIFFICULTY_KEYS = ("difficulty", "level", "diff", "hardness", "complexity")
MODEL_KEYS = ("model", "model_name", "model_id", "source_model")
TS_KEYS = ("ts", "timestamp", "created_at", "created", "time", "date")
REASONING_KEYS = ("reasoning", "thinking", "thought", "chain_of_thought", "cot", "scratchpad")
MSG_KEYS = ("messages", "conversation", "history", "turns", "dialogue", "transcript")
TOOL_KEYS = ("tools", "tool_calls", "function_calls", "tool_invocations", "tool_uses")

TEXT_EXTS = (".jsonl", ".ndjson", ".json", ".csv", ".md", ".markdown")
FENCE_RE = re.compile(r"^\s*(```+|~~~+)\s*([\w:./+-]*)\s*$")
HEADING_RE = re.compile(r"^#{1,6}\s+(.*)$")
ROLE_WORD_RE = re.compile(
    r"^(user|human|assistant|ai|system|tool|question|answer)\s*(?:[:：]\s*(.*))?$",
    re.IGNORECASE,
)
FRONT_MATTER_KEY_RE = re.compile(r"^([A-Za-z_][\w-]*)\s*[:：]\s*(.*)$")


class Skip(Exception):
    """该文件/该条记录无法归一，携带原因码。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail


# --------------------------------------------------------------------------- #
# 小工具
# --------------------------------------------------------------------------- #
def _pick(row: Dict[str, Any], keys: Sequence[str]) -> Optional[Any]:
    lowered = {str(k).strip().lower(): v for k, v in row.items()}
    for key in keys:
        if key in lowered:
            value = lowered[key]
            if isinstance(value, str) and not value.strip():
                continue
            if value is None:
                continue
            return value
    return None


def _slug(text: Any, limit: int = 64) -> str:
    raw = str(text or "").strip()
    raw = re.sub(r"\s+", "-", raw)
    raw = re.sub(r"[^\w.:+-]", "", raw, flags=re.UNICODE)
    return raw[:limit] or "rec"


def coerce_difficulty(value: Any, default: int = 3) -> int:
    """'3' / '3.0' / 'L3' / 'hard' 都尽量映射到 1-5；失败用 default。"""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return min(schema.DIFFICULTY_MAX, max(schema.DIFFICULTY_MIN, value))
    if isinstance(value, float):
        return min(schema.DIFFICULTY_MAX, max(schema.DIFFICULTY_MIN, int(round(value))))
    text = str(value or "").strip().lower()
    if not text:
        return default
    if text in ("hard", "hardest", "very hard", "困难", "难", "高"):
        return 5
    if text in ("medium-hard", "较难"):
        return 4
    if text in ("medium", "normal", "medium easy", "中等", "中"):
        return 3
    if text in ("easy", "简单", "易", "低"):
        return 1
    match = re.search(r"([1-5])(?:\.\d+)?", text)
    if match:
        return int(match.group(1))
    return default


def coerce_ts(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    if schema.parse_ts(value) is None:
        return None
    return value.strip()


def _msg_role(msg: Any) -> Optional[str]:
    if not isinstance(msg, dict):
        return None
    raw_role = msg.get("role") or msg.get("from") or msg.get("speaker") or ""
    return ROLE_ALIASES.get(str(raw_role).strip().lower())


def normalize_roles_with_raw(messages: Iterable[Any]) -> List[Tuple[Dict[str, Any], Dict[str, Any]]]:
    """返回 [(原始消息, 归一后消息)]，两者一一对应，便于回填 tool_calls。"""
    out: List[Tuple[Dict[str, Any], Dict[str, Any]]] = []
    for msg in messages or []:
        role = _msg_role(msg)
        if role is None:
            continue
        content = msg.get("content")
        if content is None:
            content = msg.get("text") or msg.get("value")
        item: Dict[str, Any] = {"role": role, "content": content_to_text(content).strip("\n")}
        if msg.get("name"):
            item["name"] = str(msg["name"])
        if msg.get("tool_call_id"):
            item["tool_call_id"] = str(msg["tool_call_id"])
        out.append((msg, item))
    return out


def normalize_roles(messages: Iterable[Any]) -> List[Dict[str, Any]]:
    """角色归一 + content 压平；无法识别角色的消息丢弃（由调用方计数）。"""
    return [normalized for _, normalized in normalize_roles_with_raw(messages)]


def normalize_tools(raw_tools: Any, messages: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """统一成 ``{name, args, result}``；兼容 OpenAI ``function:{name,arguments}``。"""
    tools: List[Dict[str, Any]] = []
    pending: Dict[str, int] = {}
    for entry in raw_tools or []:
        if not isinstance(entry, dict):
            continue
        func = entry.get("function") if isinstance(entry.get("function"), dict) else entry
        name = func.get("name") or entry.get("tool_name") or entry.get("tool")
        args = func.get("arguments", func.get("args", entry.get("input")))
        if isinstance(args, str):
            text = args.strip()
            if text.startswith("{") or text.startswith("["):
                try:
                    args = json.loads(text)
                except Exception:  # noqa: BLE001
                    pass
        if args is None:
            args = {}
        result = entry.get("result", entry.get("output", func.get("result")))
        if result is None and messages:
            call_id = str(entry.get("id") or entry.get("tool_call_id") or "")
            if call_id and call_id in pending:
                idx = pending[call_id]
                result = messages[idx].get("content")
        if not name:
            continue
        tools.append(
            {
                "name": str(name),
                "args": args,
                "result": content_to_text(result) if result is not None else None,
            }
        )
        call_id = str(entry.get("id") or entry.get("tool_call_id") or "")
        if call_id:
            pending[call_id] = len(tools) - 1
    return tools


def tools_from_messages(messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """从 tool 消息里兜底抽工具名（导出里常见 ``{"role":"tool","content":...}``）。"""
    tools: List[Dict[str, Any]] = []
    for msg in messages:
        if msg.get("role") != "tool":
            continue
        tools.append(
            {
                "name": msg.get("name") or "tool",
                "args": {},
                "result": msg.get("content") or None,
            }
        )
    return tools


# --------------------------------------------------------------------------- #
# 输入形态 1：prompt/response 对
# --------------------------------------------------------------------------- #
def normalize_pair(
    row: Dict[str, Any],
    *,
    src: str,
    index: int,
    defaults: Dict[str, Any],
) -> Dict[str, Any]:
    """一行 prompt/response → record；缺字段抛 Skip。"""
    if not isinstance(row, dict):
        raise Skip("pair:not_object")
    if any(k in row for k in MSG_KEYS):
        return normalize_session(row, src=src, index=index, defaults=defaults)

    prompt = _pick(row, PROMPT_KEYS)
    response = _pick(row, RESPONSE_KEYS)
    if prompt is None or response is None:
        raise Skip("pair:missing_prompt_or_response")

    prompt_text = content_to_text(prompt).strip()
    response_text = content_to_text(response).strip()
    if not prompt_text or not response_text:
        raise Skip("pair:empty_side")

    rec_id = _pick(row, ID_KEYS) or "%s-%04d" % (_slug(src, 40), index)
    domain = str(_pick(row, DOMAIN_KEYS) or defaults["domain"]).strip() or defaults["domain"]
    reasoning = _pick(row, REASONING_KEYS)
    record = make_record(
        rec_id=_slug(rec_id, schema.MAX_ID_LEN).strip("-") or "rec-%04d" % index,
        domain=_slug(domain, schema.MAX_DOMAIN_LEN),
        difficulty=coerce_difficulty(_pick(row, DIFFICULTY_KEYS), defaults["difficulty"]),
        messages=[
            {"role": "user", "content": prompt_text},
            {"role": "assistant", "content": response_text},
        ],
        reasoning=content_to_text(reasoning).strip() or None,
        tools=normalize_tools(_pick(row, TOOL_KEYS)),
        model=str(_pick(row, MODEL_KEYS) or defaults["model"]),
        ts=coerce_ts(_pick(row, TS_KEYS)) or defaults["ts"],
        verified=bool(row.get("verified", False)),
        source=src,
    )
    _carry_optional(row, record)
    return record


def _carry_optional(row: Dict[str, Any], record: Dict[str, Any]) -> None:
    """透传 verify / tags（collector 不改语义，只搬）。"""
    if isinstance(row.get("verify"), dict):
        record["verify"] = row["verify"]
    if isinstance(row.get("tags"), list):
        record["tags"] = [str(t) for t in row["tags"]][:32]
    if isinstance(row.get("scores"), dict):
        record["scores"] = row["scores"]


# --------------------------------------------------------------------------- #
# 输入形态 2：带工具调用的会话导出
# --------------------------------------------------------------------------- #
def normalize_session(
    row: Dict[str, Any],
    *,
    src: str,
    index: int,
    defaults: Dict[str, Any],
) -> Dict[str, Any]:
    msgs_raw: Optional[Any] = None
    for key in MSG_KEYS:
        if isinstance(row.get(key), list):
            msgs_raw = row[key]
            break
    if msgs_raw is None:
        raise Skip("session:no_messages")

    messages = normalize_roles(msgs_raw)
    if len(messages) < 2:
        raise Skip("session:too_few_messages")

    # 抽 assistant 消息内的 tool_calls，并把结果回填成 tool 消息
    inline_tools: List[Dict[str, Any]] = []
    rebuilt: List[Dict[str, Any]] = []
    already_has_tool = any(m.get("role") == "tool" for m in messages)
    for raw_msg, msg in normalize_roles_with_raw(msgs_raw):
        calls = raw_msg.get("tool_calls")
        rebuilt.append(msg)
        if isinstance(calls, list) and calls:
            call_tools = normalize_tools(calls)
            inline_tools.extend(call_tools)
            if not already_has_tool:
                for call in call_tools:
                    rebuilt.append(
                        {
                            "role": "tool",
                            "content": "%s -> %s"
                            % (
                                call["name"],
                                call["result"] if call["result"] is not None else "(no result)",
                            ),
                        }
                    )
    messages = rebuilt

    declared = _pick(row, TOOL_KEYS)
    tools = normalize_tools(declared) if isinstance(declared, list) else []
    if not tools:
        tools = inline_tools or tools_from_messages(messages)

    if not any(m["role"] == "assistant" for m in messages):
        raise Skip("session:no_assistant")
    if not any(m["role"] == "user" for m in messages):
        raise Skip("session:no_user")

    rec_id = _pick(row, ID_KEYS) or "session-%s-%04d" % (_slug(src, 30), index)
    domain = str(_pick(row, DOMAIN_KEYS) or defaults["domain"]).strip() or defaults["domain"]
    reasoning = _pick(row, REASONING_KEYS)
    record = make_record(
        rec_id=_slug(rec_id, schema.MAX_ID_LEN).strip("-") or "rec-%04d" % index,
        domain=_slug(domain, schema.MAX_DOMAIN_LEN),
        difficulty=coerce_difficulty(_pick(row, DIFFICULTY_KEYS), defaults["difficulty"]),
        messages=messages,
        reasoning=content_to_text(reasoning).strip() or None,
        tools=tools,
        model=str(_pick(row, MODEL_KEYS) or defaults["model"]),
        ts=coerce_ts(_pick(row, TS_KEYS)) or defaults["ts"],
        verified=bool(row.get("verified", False)),
        source=src,
    )
    _carry_optional(row, record)
    return record


# --------------------------------------------------------------------------- #
# 输入形态 3：markdown 会话记录（宽松解析）
# --------------------------------------------------------------------------- #
def _split_front_matter(lines: List[str]) -> Tuple[Dict[str, str], List[str], int]:
    idx = 0
    while idx < len(lines) and not lines[idx].strip():
        idx += 1
    if idx >= len(lines) or lines[idx].strip() != "---":
        return {}, lines, 0
    meta: Dict[str, str] = {}
    cursor = idx + 1
    while cursor < len(lines) and lines[cursor].strip() != "---":
        match = FRONT_MATTER_KEY_RE.match(lines[cursor].strip())
        if match:
            meta[match.group(1).lower()] = match.group(2).strip().strip("\"'")
        cursor += 1
    if cursor >= len(lines):
        raise Skip("md:unclosed_front_matter")
    return meta, lines[cursor + 1 :], cursor + 1


def _strip_emphasis(text: str) -> str:
    out = text.strip()
    for _ in range(2):
        if len(out) > 4 and out.startswith("**") and out.endswith("**"):
            out = out[2:-2].strip()
        elif len(out) > 4 and out.startswith("__") and out.endswith("__"):
            out = out[2:-2].strip()
        elif len(out) > 2 and out.startswith("*") and out.endswith("*"):
            out = out[1:-1].strip()
        else:
            break
    return out


def _role_marker(line: str) -> Optional[Tuple[str, str]]:
    """识别 ``## User`` / ``**Assistant:** 内容`` / ``> user: 内容`` 等角色标记行。"""
    probe = line.strip()
    if not probe or probe.startswith("|"):
        return None
    if probe.startswith(">"):
        probe = probe[1:].strip()
    heading = HEADING_RE.match(probe)
    if heading:
        probe = heading.group(1).strip()
    # 形如 `**User:** 正文` / `__Assistant__: 正文`
    bold = re.match(r"^(?:\*\*|__)\s*(.+?)\s*(?:\*\*|__)\s*[:：]?\s*(.*)$", probe)
    if bold:
        inner = bold.group(1).strip().rstrip(":： ")
        role = ROLE_ALIASES.get(inner.lower())
        if role is not None:
            return role, bold.group(2).strip()
    probe = _strip_emphasis(probe)
    if probe.endswith((":：",)):
        probe = probe.rstrip(":： ")
    if not probe:
        return None
    match = ROLE_WORD_RE.match(probe)
    if not match:
        # 形如 "User: 帮我写个函数" 的宽匹配（冒号后直接正文）
        wide = re.match(r"^(user|human|assistant|ai|system|tool|question|answer)\s*[:：]\s*(.+)$", probe, re.IGNORECASE)
        if not wide:
            return None
        role = ROLE_ALIASES.get(wide.group(1).lower(), "user")
        return role, wide.group(2).strip()
    role = ROLE_ALIASES.get(match.group(1).lower(), "user")
    rest = (match.group(2) or "").strip()
    return role, rest


def parse_markdown(path: str) -> Dict[str, Any]:
    """返回 {messages, reasoning, tools, front_matter}；不合法抛 Skip。"""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        text = handle.read()
    if not text.strip():
        raise Skip("md:empty_file")
    lines = text.splitlines()
    front, body, _ = _split_front_matter(lines)

    messages: List[Dict[str, Any]] = []
    reasoning_parts: List[str] = []
    tools: List[Dict[str, Any]] = []
    current_role: Optional[str] = None
    buffer: List[str] = []
    fence: Optional[str] = None
    fence_info = ""
    fence_body: List[str] = []
    fence_open = ""

    def flush() -> None:
        nonlocal buffer
        if current_role is None:
            buffer = []
            return
        content = "\n".join(buffer).strip("\n")
        if content.strip():
            messages.append({"role": current_role, "content": content.strip()})
        buffer = []

    for line in body:
        fence_match = FENCE_RE.match(line)
        if fence is not None:
            # 在围栏内部：只有遇到同类且不短的围栏才算闭合
            if fence_match and fence_match.group(1)[0] == fence[0] and len(fence_match.group(1)) >= len(fence):
                joined = "\n".join(fence_body)
                if fence_info in ("tool", "tool_call") or fence_info.startswith("tool:"):
                    name = fence_info.split(":", 1)[1] if ":" in fence_info else "tool"
                    try:
                        payload = json.loads(joined) if joined.strip() else {}
                    except Exception:  # noqa: BLE001
                        payload = None
                    if isinstance(payload, dict):
                        tools.append(
                            {
                                "name": str(payload.get("name") or name),
                                "args": payload.get("args", payload.get("arguments", {})) or {},
                                "result": content_to_text(payload.get("result"))
                                if payload.get("result") is not None
                                else None,
                            }
                        )
                elif fence_info in ("reasoning", "think", "thinking"):
                    if joined.strip():
                        reasoning_parts.append(joined.strip())
                else:
                    # 普通代码块：还原成 ```lang\n...\n``` 塞回消息正文
                    buffer.append(fence_open)
                    buffer.extend(fence_body)
                    buffer.append(line)
                fence = None
                fence_info = ""
                fence_body = []
                fence_open = ""
                continue
            fence_body.append(line)
            continue
        if fence_match:
            fence = fence_match.group(1)
            fence_info = (fence_match.group(2) or "").lower()
            fence_body = []
            fence_open = line
            continue
        marker = _role_marker(line)
        if marker is not None:
            role, inline = marker
            flush()
            current_role = role
            if inline:
                buffer.append(inline)
            continue
        buffer.append(line)
    if fence is not None:  # 文件末尾未闭合：按普通代码块处理，不丢内容
        buffer.append(fence_open)
        buffer.extend(fence_body)
    flush()

    if not messages:
        raise Skip("md:no_role_markers")
    if not any(m["role"] == "assistant" for m in messages):
        raise Skip("md:single_role")
    if not any(m["role"] == "user" for m in messages):
        raise Skip("md:no_user_role")
    return {
        "messages": messages,
        "reasoning": "\n\n".join(reasoning_parts),
        "tools": tools,
        "front_matter": front,
    }


def normalize_markdown(
    path: str, *, index: int, defaults: Dict[str, Any]
) -> Dict[str, Any]:
    parsed = parse_markdown(path)
    front = parsed["front_matter"]
    stem = os.path.splitext(os.path.basename(path))[0]
    rec_id = front.get("id") or "md-%s" % _slug(stem, 48)
    record = make_record(
        rec_id=_slug(rec_id, schema.MAX_ID_LEN).strip("-"),
        domain=_slug(front.get("domain", defaults["domain"]), schema.MAX_DOMAIN_LEN),
        difficulty=coerce_difficulty(front.get("difficulty"), defaults["difficulty"]),
        messages=parsed["messages"],
        reasoning=parsed["reasoning"].strip() or None,
        tools=parsed["tools"],
        model=str(front.get("model") or defaults["model"]),
        ts=coerce_ts(front.get("ts")) or defaults["ts"],
        verified=str(front.get("verified", "")).lower() in ("1", "true", "yes"),
        source=os.path.basename(path),
    )
    if isinstance(front.get("tags"), str):
        record["tags"] = [t.strip() for t in front["tags"].split(",") if t.strip()]
    return record


# --------------------------------------------------------------------------- #
# 文件级分发
# --------------------------------------------------------------------------- #
def iter_files(src: str, exts: Sequence[str]) -> List[str]:
    if os.path.isfile(src):
        return [src]
    found: List[str] = []
    for root, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if not d.startswith("."))
        for name in sorted(files):
            if name.startswith("."):
                continue
            if os.path.splitext(name)[1].lower() in exts:
                found.append(os.path.join(root, name))
    return sorted(found)


def collect_from_file(
    path: str,
    *,
    defaults: Dict[str, Any],
    exts: Sequence[str] = TEXT_EXTS,
) -> List[Dict[str, Any]]:
    ext = os.path.splitext(path)[1].lower()
    rel = os.path.relpath(path, defaults["root"]) if defaults.get("root") else os.path.basename(path)
    records: List[Dict[str, Any]] = []

    if ext in (".md", ".markdown"):
        records.append(normalize_markdown(path, index=0, defaults=defaults))
        return records

    if ext == ".csv":
        with open(path, "r", encoding="utf-8", errors="replace", newline="") as handle:
            reader = csv.DictReader(handle)
            if not reader.fieldnames:
                raise Skip("csv:no_header")
            lowered = {str(f).strip().lower() for f in reader.fieldnames}
            if not (lowered & set(PROMPT_KEYS)) or not (lowered & set(RESPONSE_KEYS)):
                raise Skip("csv:no_prompt_response_columns", str(reader.fieldnames))
            for idx, row in enumerate(reader, start=1):
                try:
                    records.append(
                        normalize_pair(row, src="%s#L%d" % (rel, idx), index=idx, defaults=defaults)
                    )
                except Skip:
                    continue
        if not records:
            raise Skip("csv:no_valid_rows")
        return records

    rows: List[Dict[str, Any]] = []
    if ext in (".jsonl", ".ndjson"):
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for idx, line in enumerate(handle, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    obj = json.loads(line)
                except Exception:  # noqa: BLE001
                    continue
                if isinstance(obj, dict):
                    obj.setdefault("__line__", idx)
                    rows.append(obj)
    elif ext == ".json":
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            payload = json.load(handle)
        if isinstance(payload, dict):
            for key in MSG_KEYS:
                if isinstance(payload.get(key), list):
                    payload = [payload]
                    break
            else:
                payload = [payload] if payload else []
        if not isinstance(payload, list):
            raise Skip("json:not_array_or_object")
        for idx, obj in enumerate(payload, start=1):
            if isinstance(obj, dict):
                obj.setdefault("__line__", idx)
                rows.append(obj)
    else:
        raise Skip("unsupported_ext")

    if not rows:
        raise Skip("json:no_rows")

    for idx, row in enumerate(rows, start=1):
        lineno = int(row.get("__line__", idx))
        src_ref = "%s#L%d" % (rel, lineno)
        try:
            if any(k in row for k in MSG_KEYS):
                records.append(normalize_session(row, src=src_ref, index=idx, defaults=defaults))
            else:
                records.append(normalize_pair(row, src=src_ref, index=idx, defaults=defaults))
        except Skip:
            continue
    if not records:
        raise Skip("json:no_valid_rows")
    return records


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #
def derive_fmt(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    return {
        ".jsonl": "jsonl",
        ".ndjson": "jsonl",
        ".json": "json",
        ".csv": "csv",
        ".md": "markdown",
        ".markdown": "markdown",
    }.get(ext, ext or "unknown")


def collect(
    src: str,
    *,
    default_domain: str = "general",
    default_difficulty: int = 3,
    default_model: str = "unknown",
    exts: Sequence[str] = TEXT_EXTS,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    started = time.time()
    defaults = {
        "domain": default_domain,
        "difficulty": int(default_difficulty),
        "model": default_model,
        "ts": utc_now_iso(),
        "root": src if os.path.isdir(src) else os.path.dirname(os.path.abspath(src)),
    }
    files = iter_files(src, exts)
    stats: Dict[str, Any] = {
        "src": os.path.abspath(src),
        "files_seen": len(files),
        "files_parsed": 0,
        "files_failed": 0,
        "failed_files": [],
        "records_raw": 0,
        "records_out": 0,
        "skipped": 0,
        "skip_reasons": {},
        "by_format": {},
        "by_domain": {},
        "by_difficulty": {},
        "id_collisions": 0,
        "messages_total": 0,
        "chars_total": 0,
        "tools_total": 0,
        "invalid_after_normalize": 0,
        "invalid_samples": [],
    }

    def bump(bucket: Dict[str, int], key: Any) -> None:
        bucket[str(key)] = bucket.get(str(key), 0) + 1

    def skip(reason: str) -> None:
        stats["skipped"] += 1
        stats["skip_reasons"][reason] = stats["skip_reasons"].get(reason, 0) + 1

    records: List[Dict[str, Any]] = []
    seen_ids: Dict[str, int] = {}

    for path in files:
        fmt = derive_fmt(path)
        entry = stats["by_format"].setdefault(fmt, {"files": 0, "records": 0, "skipped": 0})
        entry["files"] += 1
        try:
            got = collect_from_file(path, defaults=defaults, exts=exts)
        except Skip as exc:
            stats["files_failed"] += 1
            stats["failed_files"].append({"path": os.path.basename(path), "reason": exc.reason})
            skip(exc.reason)
            entry["skipped"] += 1
            continue
        except Exception as exc:  # noqa: BLE001 - 单文件失败不拖垮整批
            stats["files_failed"] += 1
            stats["failed_files"].append(
                {"path": os.path.basename(path), "reason": "exception:%s" % type(exc).__name__}
            )
            skip("exception:%s" % type(exc).__name__)
            entry["skipped"] += 1
            continue

        stats["files_parsed"] += 1
        for record in got:
            stats["records_raw"] += 1
            errs = validate(record)
            if errs:
                stats["invalid_after_normalize"] += 1
                if len(stats["invalid_samples"]) < 10:
                    stats["invalid_samples"].append({"id": record.get("id"), "errors": errs[:4]})
                skip("schema:" + errs[0].split(" ")[0])
                entry["skipped"] += 1
                continue
            base_id = record["id"]
            if base_id in seen_ids:
                seen_ids[base_id] += 1
                stats["id_collisions"] += 1
                record["id"] = "%s-%d" % (base_id, seen_ids[base_id])
            else:
                seen_ids[base_id] = 1
            records.append(record)
            entry["records"] += 1
            bump(stats["by_domain"], record["domain"])
            bump(stats["by_difficulty"], record["difficulty"])
            stats["messages_total"] += len(record["messages"])
            stats["chars_total"] += sum(len(m["content"]) for m in record["messages"])
            stats["tools_total"] += len(record["tools"])

    records.sort(key=lambda r: (r["domain"], r["id"]))
    stats["records_out"] = len(records)
    stats["elapsed_ms"] = int((time.time() - started) * 1000)
    if stats["records_raw"]:
        stats["skip_rate"] = round(stats["skipped"] / stats["records_raw"], 4)
    return records, stats


def _fmt_stats_table(stats: Dict[str, Any]) -> str:
    lines = [
        "collector: %d files (%d ok / %d failed) -> %d records"
        % (stats["files_seen"], stats["files_parsed"], stats["files_failed"], stats["records_out"]),
        "  skipped=%d  id_collisions=%d  messages=%d  chars=%d  tools=%d"
        % (
            stats["skipped"],
            stats["id_collisions"],
            stats["messages_total"],
            stats["chars_total"],
            stats["tools_total"],
        ),
    ]
    if stats["by_format"]:
        lines.append("  by_format:")
        for fmt in sorted(stats["by_format"]):
            entry = stats["by_format"][fmt]
            lines.append(
                "    %-9s files=%-2d records=%-3d skipped=%d"
                % (fmt, entry["files"], entry["records"], entry["skipped"])
            )
    if stats["by_domain"]:
        lines.append("  by_domain: " + json.dumps(stats["by_domain"], ensure_ascii=False, sort_keys=True))
    if stats["by_difficulty"]:
        lines.append("  by_difficulty: " + json.dumps(stats["by_difficulty"], ensure_ascii=False, sort_keys=True))
    if stats["skip_reasons"]:
        lines.append("  skip_reasons: " + json.dumps(stats["skip_reasons"], ensure_ascii=False, sort_keys=True))
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m distill.collector",
        description="把 prompt/response 对、工具会话导出、markdown 会话记录归一到 schema v1.0 JSONL",
    )
    parser.add_argument("--src", required=True, help="输入文件或目录（递归扫描）")
    parser.add_argument("--out", required=True, help="输出 JSONL 路径")
    parser.add_argument("--stats", action="store_true", help="打印统计并写入 --stats-out")
    parser.add_argument("--stats-out", default=None, help="统计 JSON 落盘路径")
    parser.add_argument("--default-domain", default="general")
    parser.add_argument("--default-difficulty", type=int, default=3, choices=[1, 2, 3, 4, 5])
    parser.add_argument("--default-model", default="unknown")
    parser.add_argument("--exts", default=",".join(TEXT_EXTS), help="逗号分隔的扩展名白名单")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    exts = tuple(e.strip() for e in args.exts.split(",") if e.strip())
    if not os.path.exists(args.src):
        sys.stderr.write("src 不存在: %s\n" % args.src)
        return 2
    records, stats = collect(
        args.src,
        default_domain=args.default_domain,
        default_difficulty=args.default_difficulty,
        default_model=args.default_model,
        exts=exts,
    )
    stats["out"] = os.path.abspath(args.out)
    written = write_jsonl(args.out, records)
    stats["written"] = written
    if args.stats_out:
        write_json(args.stats_out, stats)
    if args.stats:
        print(_fmt_stats_table(stats))
        print(json.dumps(stats, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if written else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
