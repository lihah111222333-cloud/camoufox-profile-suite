"""rubric 打分器：确定性打分（Heuristic / Verifiable）+ LLM 打分接口预留。

统一评分口径（三项各 1-5，total 为 1-5 的加权分）::

    total = round(0.5*correctness + 0.3*reasoning + 0.2*completeness, 2)

`score(record) -> {"correctness": int, "reasoning": int, "completeness": int, "total": float}`

* `HeuristicJudge`：纯规则，可复现，用于批量预筛与冷启动；
* `VerifiableJudge`：在 Heuristic 基础上真跑代码（`python -I -c` / `pytest`），
  通过 → correctness=5 且 total +0.5（上限 5.0）；失败/超时 → correctness=1、**total=0.0**；
* `LLMJudge`：抽象类，只定义 provider/model/timeout/retry 与请求-解析契约，**不发请求**。

CLI::

    python -m distill.judge --in traces.jsonl --out scores.jsonl --judge both --stats
"""

from __future__ import annotations

import abc
import argparse
import importlib.util
import json
import math
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import schema
from .schema import assistant_text, content_to_text, record_text, tool_text, user_text, write_json, write_jsonl

SCORE_MIN, SCORE_MAX = 1, 5
W_CORRECTNESS = 0.5
W_REASONING = 0.3
W_COMPLETENESS = 0.2
VERIFIED_BONUS = 0.5
REQUIRED_SCORE_KEYS = ("correctness", "reasoning", "completeness", "total")

# --------------------------------------------------------------------------- #
# 词表（中英混排，覆盖常见轨迹用语）
# --------------------------------------------------------------------------- #
VERIFY_TERMS = (
    "验证",
    "校验",
    "自测",
    "测试通过",
    "已运行",
    "运行结果",
    "实测",
    "断言",
    "复现",
    "exit code 0",
    "exit_code=0",
    "测试全部通过",
    "通过",
    "assert",
    "pytest",
    "unittest",
    "verified",
    "passes",
    "passed",
    "unit test",
    "ran successfully",
    "output:",
)
HEDGE_STRONG_TERMS = (
    "不确定",
    "没验证",
    "未验证",
    "没有验证",
    "无法确认",
    "可能吧",
    "大概",
    "也许",
    "或许",
    "应该是",
    "猜测",
    "probably not",
    "not sure",
    "i think",
    "unverified",
    "not tested",
    "cannot confirm",
)
#: 弱模糊词：只有在「没有任何验证证据」时才扣分，避免误伤「等可能」这类术语
HEDGE_WEAK_TERMS = (
    "可能是",
    "可能会",
    "有可能",
    "probably",
    "maybe",
    "might be",
)
HEDGE_TERMS = HEDGE_STRONG_TERMS + HEDGE_WEAK_TERMS
CAUSAL_TERMS = (
    "因为",
    "所以",
    "因此",
    "由于",
    "导致",
    "从而",
    "于是",
    "原因",
    "because",
    "therefore",
    "thus",
    "hence",
    "so that",
    "as a result",
    "which means",
)
CONCLUSION_TERMS = (
    "结论",
    "总结",
    "综上",
    "总而言之",
    "小结",
    "最终",
    "in summary",
    "to summarize",
    "conclusion",
    "overall",
    "final answer",
    "key takeaway",
)
STEP_RE = re.compile(r"^\s{0,3}(\d+[.)、]|第[一二三四五六七八九十]+步|step\s*\d+)\s*", re.IGNORECASE)
BULLET_RE = re.compile(r"^\s{0,3}[-*+•]\s+\S")
HEADING_RE = re.compile(r"^\s{0,3}#{1,6}\s+\S")
TABLE_RE = re.compile(r"^\s*\|.*\|\s*$")
CODE_FENCE_RE = re.compile(r"```([\w:./+-]*)\n(.*?)```", re.DOTALL)


# --------------------------------------------------------------------------- #
# 公共
# --------------------------------------------------------------------------- #
def clamp_axis(value: float) -> int:
    """四舍五入到 1-5（half-up，不用 banker's rounding，避免 2.5→2 的反直觉）。"""
    return int(min(SCORE_MAX, max(SCORE_MIN, math.floor(round(float(value), 6) + 0.5))))


def combine_total(correctness: int, reasoning: int, completeness: int) -> float:
    total = (
        W_CORRECTNESS * correctness + W_REASONING * reasoning + W_COMPLETENESS * completeness
    )
    return round(min(5.0, max(0.0, total)), 2)


def _count_terms(text: str, terms: Sequence[str]) -> int:
    lowered = (text or "").lower()
    return sum(1 for term in terms if term in lowered)


def count_code_blocks(text: str) -> int:
    return len(CODE_FENCE_RE.findall(text or ""))


def extract_first_python_block(record: Dict[str, Any]) -> Optional[str]:
    """从 assistant 文本里取第一个 python 代码块（用于 auto 校验）。"""
    for match in CODE_FENCE_RE.finditer(assistant_text(record)):
        info, body = match.group(1).strip().lower(), match.group(2)
        if info in ("", "python", "py", "python3") and body.strip():
            return body
    return None


def structural_features(record: Dict[str, Any]) -> Dict[str, Any]:
    """长度/结构/推理/验证信号，HeuristicJudge 与对比脚本共用。"""
    answer = assistant_text(record)
    question = user_text(record)
    tools = record.get("tools") or []
    tool_results = [
        t for t in tools if isinstance(t, dict) and content_to_text(t.get("result")).strip()
    ]
    reasoning_text = content_to_text(record.get("reasoning"))
    lines = answer.splitlines()
    return {
        "answer_chars": len(answer.strip()),
        "question_chars": len(question.strip()),
        "code_blocks": count_code_blocks(answer),
        "has_code": count_code_blocks(answer) > 0,
        "steps": sum(1 for line in lines if STEP_RE.match(line)),
        "bullets": sum(1 for line in lines if BULLET_RE.match(line)),
        "headings": sum(1 for line in lines if HEADING_RE.match(line)),
        "table_rows": sum(1 for line in lines if TABLE_RE.match(line)),
        "verify_terms": _count_terms(answer, VERIFY_TERMS),
        "hedges": _count_terms(answer, HEDGE_STRONG_TERMS),
        "hedges_strong": _count_terms(answer, HEDGE_STRONG_TERMS),
        "hedges_weak": _count_terms(answer, HEDGE_WEAK_TERMS),
        "causal": _count_terms(answer, CAUSAL_TERMS),
        "conclusion": _count_terms(answer, CONCLUSION_TERMS),
        "reasoning_chars": len(reasoning_text.strip()),
        "tools": len(tools),
        "tool_results": len(tool_results),
        "verified": bool((record.get("meta") or {}).get("verified")),
        "ends_clean": answer.strip().endswith(
            tuple("。.!?！？`)>】」\"'") + ("etc.", "。")
        ),
    }


def _finalize(
    correctness: float,
    reasoning: float,
    completeness: float,
    *,
    judge_name: str,
    notes: Optional[List[str]] = None,
    extra: Optional[Dict[str, Any]] = None,
    explain: bool = False,
) -> Dict[str, Any]:
    c, r, comp = clamp_axis(correctness), clamp_axis(reasoning), clamp_axis(completeness)
    result: Dict[str, Any] = {
        "correctness": c,
        "reasoning": r,
        "completeness": comp,
        "total": combine_total(c, r, comp),
    }
    if explain:
        result["notes"] = notes or []
        result["judge"] = judge_name
    if extra:
        result.update(extra)
    return result


# --------------------------------------------------------------------------- #
# 接口
# --------------------------------------------------------------------------- #
class Judge(abc.ABC):
    """rubric 打分器接口。子类只需实现 ``score``（并可复用 ``_finalize``）。"""

    name = "Judge"

    @abc.abstractmethod
    def score(self, record: Dict[str, Any]) -> Dict[str, Any]:
        """返回至少包含 REQUIRED_SCORE_KEYS 的 dict。"""

    def score_many(
        self, records: Iterable[Dict[str, Any]], *, explain: bool = False
    ) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for record in records:
            payload = self.score(record)
            payload.setdefault("id", record.get("id"))
            payload["judge"] = payload.get("judge", self.name)
            if not explain:
                payload.pop("notes", None)
            out.append(payload)
        return out


# --------------------------------------------------------------------------- #
# 规则打分器
# --------------------------------------------------------------------------- #
class HeuristicJudge(Judge):
    """确定性规则打分：长度 / 结构 / 推理步骤 / 代码块 / 验证语句 / 模糊词。

    阈值全部写在下面的规则表里，改规则等于改分数，便于回归对比。
    """

    name = "HeuristicJudge"

    def score(self, record: Dict[str, Any]) -> Dict[str, Any]:
        f = structural_features(record)
        notes: List[str] = []

        # ---- correctness ----
        c = 2.0
        notes.append("base=2.0")
        if f["has_code"]:
            c += 0.5
            notes.append("+0.5 有代码块")
        if f["tool_results"]:
            c += 0.5
            notes.append("+0.5 工具结果非空")
        if f["verify_terms"]:
            c += 0.7
            notes.append("+0.7 有验证性语句(%d)" % f["verify_terms"])
        if f["verified"]:
            c += 0.4
            notes.append("+0.4 meta.verified=true")
        if f["answer_chars"] >= 200:
            c += 0.4
            notes.append("+0.4 回答≥200字符")
        if f["hedges_strong"]:
            penalty = min(1.2, 0.8 * f["hedges_strong"])
            c -= penalty
            notes.append("-%.1f 强模糊表述(%d)" % (penalty, f["hedges_strong"]))
        if f["hedges_weak"] and not (f["verify_terms"] or f["has_code"] or f["tool_results"]):
            c -= 0.3
            notes.append("-0.3 弱模糊表述且无验证证据")

        # ---- reasoning ----
        r = 1.5
        if f["reasoning_chars"] >= 40:
            r += 1.0
            notes.append("r+1.0 显式 reasoning≥40")
        if f["steps"] >= 2:
            r += 0.6
            notes.append("r+0.6 分步≥2")
        if f["steps"] >= 3:
            r += 0.4
            notes.append("r+0.4 分步≥3")
        if f["causal"] >= 2:
            r += 0.6
            notes.append("r+0.6 因果连接词≥2")
        if f["bullets"] >= 3:
            r += 0.5
            notes.append("r+0.5 要点≥3")
        if f["has_code"]:
            r += 0.4
            notes.append("r+0.4 含代码")
        if f["answer_chars"] < 80:
            r -= 0.5
            notes.append("r-0.5 回答过短")

        # ---- completeness ----
        comp = 1.5
        if f["answer_chars"] >= 120:
            comp += 0.5
        if f["answer_chars"] >= 400:
            comp += 0.5
        if f["answer_chars"] >= 1200:
            comp += 0.5
        structures = sum(
            1
            for hit in (
                f["bullets"] >= 2,
                f["steps"] >= 2,
                f["headings"] >= 1,
                f["has_code"],
                f["table_rows"] >= 2,
            )
            if hit
        )
        if structures >= 3:
            comp += 0.6
            notes.append("c+0.6 结构≥3种")
        if f["conclusion"]:
            comp += 0.5
            notes.append("c+0.5 有结论段")
        if f["tool_results"]:
            comp += 0.4
        if f["ends_clean"]:
            comp += 0.3
        if f["answer_chars"] == 0:
            comp = 1.0
            notes.append("c=1 空回答")

        return _finalize(
            c, r, comp, judge_name=self.name, notes=notes, explain=True
        )


# --------------------------------------------------------------------------- #
# 可验证打分器
# --------------------------------------------------------------------------- #
MINI_PYTEST_RUNNER = '''\
import importlib.util, sys, traceback
spec = importlib.util.spec_from_file_location("case_under_test", sys.argv[1])
module = importlib.util.module_from_spec(spec)
sys.modules["case_under_test"] = module
spec.loader.exec_module(module)
tests = sorted(n for n in dir(module) if n.startswith("test_") and callable(getattr(module, n)))
if not tests:
    print("mini-pytest: no test_* found", file=sys.stderr)
    sys.exit(2)
failures = []
for name in tests:
    try:
        getattr(module, name)()
    except Exception:
        failures.append((name, traceback.format_exc(limit=3)))
for name, tb in failures:
    print("FAILED %s" % name, file=sys.stderr)
    print(tb, file=sys.stderr)
print("mini-pytest: %d passed, %d failed" % (len(tests) - len(failures), len(failures)))
sys.exit(1 if failures else 0)
'''


def _clean_env(tmpdir: str) -> Dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": tmpdir,
        "TMPDIR": tmpdir,
        "PYTHONIOENCODING": "utf-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "LANG": os.environ.get("LANG", "C.UTF-8"),
    }
    return env


def _tail(text: Optional[str], limit: int = 400) -> str:
    if not text:
        return ""
    text = text.strip()
    return text[-limit:]


def run_python_snippet(
    code: str, *, timeout: float = 10.0, cwd: Optional[str] = None
) -> Dict[str, Any]:
    """在临时目录里 `python -I -c CODE`，返回 {status, detail, runner, elapsed_ms}。"""
    started = time.time()
    with tempfile.TemporaryDirectory(prefix="distill-verify-") as tmp:
        workdir = cwd or tmp
        try:
            proc = subprocess.run(
                [sys.executable, "-I", "-c", code],
                cwd=workdir,
                env=_clean_env(tmp),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            status = "pass" if proc.returncode == 0 else "fail"
            detail = _tail(proc.stderr) or _tail(proc.stdout) or "exit_code=%d" % proc.returncode
        except subprocess.TimeoutExpired:
            status, detail = "timeout", "timeout after %.1fs" % timeout
        except Exception as exc:  # noqa: BLE001
            status, detail = "error", "%s: %s" % (type(exc).__name__, exc)
    return {
        "status": status,
        "detail": detail,
        "runner": "python -I -c",
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def run_pytest_case(code: str, *, timeout: float = 20.0) -> Dict[str, Any]:
    """跑一段 pytest 用例：有 pytest 用它，没有则用内置 mini-runner。"""
    started = time.time()
    has_pytest = importlib.util.find_spec("pytest") is not None
    with tempfile.TemporaryDirectory(prefix="distill-pytest-") as tmp:
        case_path = os.path.join(tmp, "test_case.py")
        with open(case_path, "w", encoding="utf-8") as handle:
            handle.write(code)
        try:
            if has_pytest:
                cmd = [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "--no-header",
                    "-p",
                    "no:cacheprovider",
                    "test_case.py",
                ]
                runner = "pytest"
            else:
                runner_path = os.path.join(tmp, "_mini_pytest.py")
                with open(runner_path, "w", encoding="utf-8") as handle:
                    handle.write(MINI_PYTEST_RUNNER)
                cmd = [sys.executable, runner_path, case_path]
                runner = "mini-pytest"
            proc = subprocess.run(
                cmd,
                cwd=tmp,
                env=_clean_env(tmp),
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            passed = proc.returncode == 0
            status = "pass" if passed else "fail"
            detail = _tail(proc.stdout) or _tail(proc.stderr) or "exit_code=%d" % proc.returncode
            if not passed:
                detail = "%s | %s" % (_tail(proc.stdout, 200), _tail(proc.stderr, 200))
        except subprocess.TimeoutExpired:
            status, runner, detail = "timeout", runner, "timeout after %.1fs" % timeout
        except Exception as exc:  # noqa: BLE001
            status, runner, detail = "error", "mini-pytest", "%s: %s" % (type(exc).__name__, exc)
    return {
        "status": status,
        "detail": detail,
        "runner": runner,
        "elapsed_ms": int((time.time() - started) * 1000),
    }


def run_verification(spec: Dict[str, Any], *, timeout: float = 10.0) -> Dict[str, Any]:
    kind = str(spec.get("kind") or "auto")
    code = spec.get("code")
    if not isinstance(code, str) or not code.strip():
        return {"status": "skip", "detail": "verify.code 为空", "runner": "none", "elapsed_ms": 0}
    if kind == "pytest":
        return run_pytest_case(code, timeout=max(timeout, 20.0))
    # python / auto 都按脚本跑：auto 的代码块可能只有函数定义，补一个空跑守卫
    return run_python_snippet(code, timeout=timeout)


class VerifiableJudge(Judge):
    """代码类轨迹真跑一次；通过加分，失败/超时把 total 清零。"""

    name = "VerifiableJudge"

    def __init__(
        self,
        base: Optional[Judge] = None,
        *,
        timeout: float = 10.0,
        auto_exec: bool = False,
        explain: bool = True,
    ) -> None:
        self.base = base or HeuristicJudge()
        self.timeout = float(timeout)
        self.auto_exec = bool(auto_exec)
        self.explain = bool(explain)

    def score(self, record: Dict[str, Any]) -> Dict[str, Any]:
        base_scores = self.base.score(record)
        spec = record.get("verify") if isinstance(record.get("verify"), dict) else None
        derived_from = "record.verify"
        if spec is None and self.auto_exec:
            code = extract_first_python_block(record)
            if code:
                spec = {"kind": "python", "code": code}
                derived_from = "auto:first-python-block"

        if spec is None:
            return {
                "correctness": base_scores["correctness"],
                "reasoning": base_scores["reasoning"],
                "completeness": base_scores["completeness"],
                "total": base_scores["total"],
                "verified": False,
                "verify_status": "skip",
                "verify_detail": "无 verify 规格且未启用 auto-exec，沿用 Heuristic 分",
                "judge": self.name,
            }

        outcome = run_verification(spec, timeout=self.timeout)
        status = outcome["status"]
        if status == "pass":
            correctness = SCORE_MAX
            total = round(min(5.0, base_scores["total"] + VERIFIED_BONUS), 2)
            reasoning = base_scores["reasoning"]
            completeness = base_scores["completeness"]
        elif status in ("fail", "timeout", "error"):
            correctness = SCORE_MIN
            reasoning, completeness = base_scores["reasoning"], base_scores["completeness"]
            total = 0.0
        else:  # skip
            correctness = base_scores["correctness"]
            reasoning, completeness = base_scores["reasoning"], base_scores["completeness"]
            total = base_scores["total"]

        result = {
            "correctness": correctness,
            "reasoning": reasoning,
            "completeness": completeness,
            "total": total,
            "verified": status == "pass",
            "verify_status": status,
            "verify_runner": outcome["runner"],
            "verify_detail": outcome["detail"][:400],
            "verify_ms": outcome["elapsed_ms"],
            "verify_source": derived_from,
            "judge": self.name,
        }
        return result


# --------------------------------------------------------------------------- #
# LLM 打分器（接口预留，不发请求）
# --------------------------------------------------------------------------- #
class LLMJudge(Judge):
    """LLM-as-judge 抽象：定义契约，不实现网络调用。

    接入方式（子类要做的事）::

        class MyQwenJudge(LLMJudge):
            provider = "dashscope"
            model = "qwen3-32b"
            endpoint = "https://[PROVIDER_HOST]/v1/chat/completions"
            def _call(self, request):          # 唯一必须实现的方法
                import json, urllib.request
                req = urllib.request.Request(
                    self.endpoint,
                    data=json.dumps(request).encode(),
                    headers={"Authorization": "Bearer " + os.environ["DISTILL_JUDGE_KEY"],
                             "Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    return json.loads(resp.read())["choices"][0]["message"]["content"]

    约定：
      * ``timeout`` 单次请求秒数，``retries`` 只对 429/5xx/超时重试，指数退避
        ``backoff * 2**attempt`` 并加 ±20% 抖动；
      * ``temperature=0.0``、``response_format={"type":"json_object"}`` 让输出可解析；
      * 返回必须是 §schema 规定的四个键，``parse_response`` 会做区间校验，
        解析失败抛 ``JudgeResponseError``，由调用方决定是否回退 Heuristic。
    """

    name = "LLMJudge"
    provider = "PROVIDER"
    model = "MODEL"
    endpoint = "https://[PROVIDER_HOST]/v1/completions"

    RUBRIC_PROMPT = (
        "你是轨迹数据质检员。按 rubric 给下面这条 agent 轨迹打分，只输出 JSON。\n"
        "rubric:\n"
        "  correctness 1-5: 结论是否正确、是否有验证证据\n"
        "  reasoning 1-5: 是否有可复用的推理步骤（不是流水账）\n"
        "  completeness 1-5: 是否覆盖题意、边界与最终产物\n"
        "输出格式: {\"correctness\":int,\"reasoning\":int,\"completeness\":int,\"why\":str}\n"
        "轨迹:\n<trace>\n%s\n</trace>"
    )

    def __init__(
        self,
        provider: Optional[str] = None,
        model: Optional[str] = None,
        *,
        timeout: float = 30.0,
        retries: int = 3,
        temperature: float = 0.0,
        max_tokens: int = 512,
        backoff: float = 2.0,
    ) -> None:
        self.provider = provider or self.provider
        self.model = model or self.model
        self.timeout = float(timeout)
        self.retries = int(retries)
        self.temperature = float(temperature)
        self.max_tokens = int(max_tokens)
        self.backoff = float(backoff)
        self.calls = 0

    # ---- 契约 ----
    def build_prompt(self, record: Dict[str, Any], *, max_chars: int = 6000) -> str:
        trace = record_text(record)
        if len(trace) > max_chars:
            trace = trace[:max_chars] + "\n...[truncated]"
        return self.RUBRIC_PROMPT % trace

    def build_request(self, record: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "model": self.model,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {
                    "role": "system",
                    "content": "只输出 JSON，四个键：correctness / reasoning / completeness / why。",
                },
                {"role": "user", "content": self.build_prompt(record)},
            ],
        }

    def parse_response(self, text: str) -> Dict[str, Any]:
        match = re.search(r"\{.*\}", text or "", re.DOTALL)
        if not match:
            raise JudgeResponseError("响应里没有 JSON 对象")
        try:
            payload = json.loads(match.group(0))
        except Exception as exc:  # noqa: BLE001
            raise JudgeResponseError("JSON 解析失败: %s" % exc)
        scores: Dict[str, Any] = {}
        for key in ("correctness", "reasoning", "completeness"):
            if key not in payload:
                raise JudgeResponseError("缺少 %s" % key)
            value = payload[key]
            if isinstance(value, bool) or not isinstance(value, (int, float)):
                raise JudgeResponseError("%s 不是数字: %r" % (key, value))
            value = int(round(float(value)))
            if not SCORE_MIN <= value <= SCORE_MAX:
                raise JudgeResponseError("%s=%r 超出 1-5" % (key, value))
            scores[key] = value
        scores["total"] = combine_total(
            scores["correctness"], scores["reasoning"], scores["completeness"]
        )
        if isinstance(payload.get("why"), str):
            scores["why"] = payload["why"][:500]
        return scores

    def _call(self, request: Dict[str, Any]) -> str:  # pragma: no cover - 抽象
        raise NotImplementedError(
            "LLMJudge 未实现 _call：请子类用 urllib/requests 发 %s 请求（timeout=%s, retries=%d）"
            % (self.endpoint, self.timeout, self.retries)
        )

    def score(self, record: Dict[str, Any]) -> Dict[str, Any]:
        last_error: Optional[Exception] = None
        for attempt in range(max(1, self.retries)):
            try:
                self.calls += 1
                raw = self._call(self.build_request(record))
                scores = self.parse_response(raw)
                scores["judge"] = "%s:%s" % (self.provider, self.model)
                scores["attempts"] = attempt + 1
                return scores
            except JudgeResponseError as exc:
                last_error = exc
                break  # 解析错误重试也没用
            except Exception as exc:  # noqa: BLE001 - 网络类错误按退避重试
                last_error = exc
                if attempt + 1 < self.retries:
                    time.sleep(self.backoff * (2 ** attempt))
        raise JudgeResponseError("LLM 打分失败: %s" % last_error)


class JudgeResponseError(RuntimeError):
    """LLM 响应不可解析或不可用时抛出。"""


class MockLLMJudge(LLMJudge):
    """离线自测用：不发请求，返回固定 JSON，验证 parse/重试链路。"""

    name = "MockLLMJudge"
    provider = "mock"
    model = "mock-1"

    def __init__(self, canned: Optional[str] = None, **kwargs: Any) -> None:
        super().__init__(**kwargs)
        self.canned = canned or '{"correctness":4,"reasoning":3,"completeness":4,"why":"mock"}'

    def _call(self, request: Dict[str, Any]) -> str:
        return self.canned


# --------------------------------------------------------------------------- #
# 批量与统计
# --------------------------------------------------------------------------- #
def build_judge(kind: str, *, timeout: float = 10.0, auto_exec: bool = False) -> Judge:
    if kind == "heuristic":
        return HeuristicJudge()
    if kind == "verifiable":
        return VerifiableJudge(timeout=timeout, auto_exec=auto_exec)
    if kind == "mock-llm":
        return MockLLMJudge()
    raise SystemExit("未知 judge: %s（可选 heuristic | verifiable | mock-llm）" % kind)


def score_records(
    records: Sequence[Dict[str, Any]], judge: Judge, *, explain: bool = False
) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for record in records:
        payload = judge.score(record)
        row = {"id": record.get("id"), "judge": payload.get("judge", judge.name)}
        for key in REQUIRED_SCORE_KEYS:
            row[key] = payload[key]
        for key in ("verified", "verify_status", "verify_runner", "verify_detail", "verify_source"):
            if key in payload:
                row[key] = payload[key]
        if explain and payload.get("notes"):
            row["notes"] = payload["notes"]
        rows.append(row)
    return rows


def summarize_scores(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    if not rows:
        return {"count": 0}
    totals = [float(r["total"]) for r in rows]
    hist: Dict[str, int] = {}
    for value in totals:
        bucket = int(value) if value >= 1 else 0
        key = "0.0" if value == 0 else ("%.0f-%.0f" % (bucket, bucket + 1) if bucket < 5 else "5.0")
        hist[key] = hist.get(key, 0) + 1
    axes: Dict[str, Dict[str, float]] = {}
    for key in ("correctness", "reasoning", "completeness"):
        values = [float(r[key]) for r in rows]
        axes[key] = {
            "mean": round(statistics.fmean(values), 3),
            "median": round(statistics.median(values), 3),
        }
    status_counts: Dict[str, int] = {}
    for row in rows:
        status = row.get("verify_status")
        if status:
            status_counts[status] = status_counts.get(status, 0) + 1
    return {
        "count": len(rows),
        "total_mean": round(statistics.fmean(totals), 3),
        "total_median": round(statistics.median(totals), 3),
        "total_min": round(min(totals), 2),
        "total_max": round(max(totals), 2),
        "zero_count": sum(1 for t in totals if t == 0.0),
        "total_hist": dict(sorted(hist.items())),
        "axis": axes,
        "verify_status": status_counts,
        "judges": sorted({r.get("judge", "") for r in rows}),
    }


def format_summary(summary: Dict[str, Any], title: str = "judge") -> str:
    if not summary.get("count"):
        return "%s: 0 records" % title
    return (
        "%s: n=%d mean=%.3f median=%.3f min=%.2f max=%.2f zeros=%d\n"
        "  total_hist: %s\n  axis_means: %s\n  verify: %s"
        % (
            title,
            summary["count"],
            summary["total_mean"],
            summary["total_median"],
            summary["total_min"],
            summary["total_max"],
            summary["zero_count"],
            json.dumps(summary["total_hist"], ensure_ascii=False, sort_keys=True),
            json.dumps({k: v["mean"] for k, v in summary["axis"].items()}, sort_keys=True),
            json.dumps(summary.get("verify_status", {}), sort_keys=True),
        )
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m distill.judge", description="rubric 打分（heuristic / verifiable）"
    )
    parser.add_argument("--in", dest="inp", required=True)
    parser.add_argument("--out", required=True, help="scores.jsonl")
    parser.add_argument("--judge", choices=["heuristic", "verifiable", "both", "mock-llm"], default="heuristic")
    parser.add_argument("--timeout", type=float, default=10.0, help="单次校验超时秒数")
    parser.add_argument("--auto-exec", action="store_true", help="无 verify 规格时自动跑第一个 python 代码块")
    parser.add_argument("--explain", action="store_true", help="把命中规则写进 scores.jsonl")
    parser.add_argument("--limit", type=int, default=0)
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--stats-out", default=None)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    records = schema.load_jsonl(args.inp)
    if args.limit > 0:
        records = records[: args.limit]
    if not records:
        sys.stderr.write("输入为空: %s\n" % args.inp)
        return 2

    kinds = ["heuristic", "verifiable"] if args.judge == "both" else [args.judge]
    all_rows: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {"input": len(records), "by_judge": {}}
    started = time.time()
    for kind in kinds:
        judge = build_judge(kind, timeout=args.timeout, auto_exec=args.auto_exec)
        rows = score_records(records, judge, explain=args.explain)
        all_rows.extend(rows)
        summary["by_judge"][judge.name] = summarize_scores(rows)
        if args.stats:
            print(format_summary(summary["by_judge"][judge.name], judge.name))
            print()
    summary["elapsed_ms"] = int((time.time() - started) * 1000)
    summary["out"] = os.path.abspath(args.out)
    written = write_jsonl(args.out, all_rows)
    summary["written"] = written
    if args.stats_out:
        write_json(args.stats_out, summary)
    if args.stats:
        print(json.dumps(summary, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
