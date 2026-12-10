"""双模型输出对比 + bootstrap 置信区间（纯 python，无 scipy）。

输入：两个目录，各含同题同序的 JSONL（一行一题，字段 ``id`` + ``answer``，
可选 ``question/prompt``、``reasoning``、``tools``、``verify``）。

输出：``eval_report.json``（逐题分 + 汇总）与 markdown 对比表（stdout / --md）。

统计口径：
  * 逐题用 rubric 打分（默认 HeuristicJudge，可选 VerifiableJudge 真跑 code）；
  * Δ = total(A) - total(B)，Δ>0 记 A 胜；
  * 平均 Δ 的置信区间：percentile bootstrap（默认 5000 次，固定 seed 可复现）；
  * p 值：成对 sign-flip permutation test（H0：Δ 关于 0 对称），与 bootstrap CI 互补。

CLI::

    python -m distill.eval_harness --a distill/data/evals/model_a \\
        --b distill/data/evals/model_b --out eval_report.json --md eval_report.md
"""

from __future__ import annotations

import argparse
import glob
import json
import math
import os
import random
import statistics
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import schema
from .judge import HeuristicJudge, Judge, VerifiableJudge, build_judge
from .schema import content_to_text, write_json

EPS = 1e-9
ANSWER_KEYS = ("answer", "response", "output", "completion", "assistant", "chosen")
QUESTION_KEYS = ("question", "prompt", "instruction", "input", "query", "user")


# --------------------------------------------------------------------------- #
# 载入
# --------------------------------------------------------------------------- #
def load_dir(path: str) -> List[Dict[str, Any]]:
    """读取目录下所有 JSONL（按文件名排序），保持文件内顺序。"""
    files = sorted(glob.glob(os.path.join(path, "*.jsonl")))
    if not files and os.path.isfile(path):
        files = [path]
    items: List[Dict[str, Any]] = []
    for file_path in files:
        for row in schema.iter_jsonl(file_path):
            items.append(row)
    return items


def _pick(row: Dict[str, Any], keys: Sequence[str]) -> Optional[Any]:
    for key in keys:
        if key in row and row[key] not in (None, ""):
            return row[key]
    return None


def item_to_record(item: Dict[str, Any], label: str) -> Dict[str, Any]:
    """把一条模型输出转成 schema 记录，交给统一的 judge 打分。"""
    item_id = str(item.get("id") or "unknown")
    answer = content_to_text(_pick(item, ANSWER_KEYS)).strip()
    question = content_to_text(_pick(item, QUESTION_KEYS)).strip()
    record = schema.make_record(
        rec_id="%s-%s" % (label, item_id),
        domain=str(item.get("domain") or "general"),
        difficulty=int(item.get("difficulty") or 3),
        messages=[
            {"role": "user", "content": question or "(question not provided)"},
            {"role": "assistant", "content": answer},
        ],
        reasoning=content_to_text(item.get("reasoning")) or None,
        tools=item.get("tools") if isinstance(item.get("tools"), list) else [],
        model=str(item.get("model") or label),
        verified=bool(item.get("verified", False)),
        source="eval:%s" % label,
    )
    if isinstance(item.get("verify"), dict):
        record["verify"] = item["verify"]
    return record


def check_alignment(
    a_items: Sequence[Dict[str, Any]], b_items: Sequence[Dict[str, Any]], *, align_by_id: bool
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], List[str]]:
    """同题同序校验；align_by_id=True 时按 id 重排 B 再校验。"""
    problems: List[str] = []
    a_ids = [str(x.get("id")) for x in a_items]
    b_ids = [str(x.get("id")) for x in b_items]
    if align_by_id:
        index_b = {str(item.get("id")): item for item in b_items}
        missing = [i for i in a_ids if i not in index_b]
        extra = [i for i in b_ids if i not in set(a_ids)]
        if missing:
            problems.append("B 缺少 %d 题：%s" % (len(missing), missing[:8]))
        if extra:
            problems.append("B 多出 %d 题：%s" % (len(extra), extra[:8]))
        ordered = [index_b[i] for i in a_ids if i in index_b]
        return list(a_items[: len(ordered)]), ordered, problems
    if len(a_ids) != len(b_ids):
        problems.append("题数不一致：A=%d B=%d" % (len(a_ids), len(b_ids)))
    for idx, (ida, idb) in enumerate(zip(a_ids, b_ids)):
        if ida != idb:
            problems.append("第 %d 题 id 不一致：A=%s B=%s" % (idx + 1, ida, idb))
            if len(problems) >= 5:
                break
    return list(a_items), list(b_items), problems


# --------------------------------------------------------------------------- #
# 统计
# --------------------------------------------------------------------------- #
def percentile(sorted_values: Sequence[float], q: float) -> float:
    """线性插值分位数，q ∈ [0,1]。"""
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return float(sorted_values[0])
    pos = q * (len(sorted_values) - 1)
    low = int(math.floor(pos))
    high = min(low + 1, len(sorted_values) - 1)
    frac = pos - low
    return float(sorted_values[low] * (1 - frac) + sorted_values[high] * frac)


def bootstrap_ci(
    values: Sequence[float],
    *,
    stat: Callable[[Sequence[float]], float] = statistics.fmean,
    boot: int = 5000,
    alpha: float = 0.05,
    seed: int = 42,
) -> Dict[str, Any]:
    """percentile bootstrap：返回点估计 + [lo, hi] + 标准误。"""
    data = [float(v) for v in values]
    if not data:
        return {"point": 0.0, "lo": 0.0, "hi": 0.0, "se": 0.0, "boot": 0}
    rng = random.Random(seed)
    n = len(data)
    point = float(stat(data))
    if n == 1 or boot <= 0:
        return {"point": round(point, 4), "lo": round(point, 4), "hi": round(point, 4), "se": 0.0, "boot": 0}
    stats: List[float] = []
    for _ in range(boot):
        sample = [data[rng.randrange(n)] for _ in range(n)]
        stats.append(float(stat(sample)))
    stats.sort()
    lo = percentile(stats, alpha / 2.0)
    hi = percentile(stats, 1 - alpha / 2.0)
    se = statistics.pstdev(stats) if len(stats) > 1 else 0.0
    return {
        "point": round(point, 4),
        "lo": round(lo, 4),
        "hi": round(hi, 4),
        "se": round(se, 4),
        "boot": boot,
    }


def normal_cdf(x: float) -> float:
    return 0.5 * (1.0 + math.erf(x / math.sqrt(2.0)))


def sign_flip_p_value(deltas: Sequence[float], *, boot: int = 5000, seed: int = 42) -> float:
    """成对 sign-flip permutation test 的双侧 p 值。"""
    data = [float(d) for d in deltas if abs(float(d)) > EPS]
    if not data:
        return 1.0
    observed = abs(statistics.fmean(data))
    rng = random.Random(seed + 1)
    n = len(data)
    hits = 0
    for _ in range(boot):
        total = 0.0
        for value in data:
            total += value if rng.random() < 0.5 else -value
        if abs(total / n) >= observed - 1e-12:
            hits += 1
    return round((hits + 1) / (boot + 1), 4)


def _rate(rows: Sequence[Dict[str, Any]], outcome: str) -> float:
    if not rows:
        return 0.0
    return sum(1 for r in rows if r["outcome"] == outcome) / float(len(rows))


# --------------------------------------------------------------------------- #
# 主流程
# --------------------------------------------------------------------------- #
def evaluate(
    a_items: Sequence[Dict[str, Any]],
    b_items: Sequence[Dict[str, Any]],
    *,
    judge: Judge,
    label_a: str = "A",
    label_b: str = "B",
    boot: int = 5000,
    alpha: float = 0.05,
    seed: int = 42,
) -> Dict[str, Any]:
    rows: List[Dict[str, Any]] = []
    for item_a, item_b in zip(a_items, b_items):
        item_id = str(item_a.get("id"))
        score_a = judge.score(item_to_record(item_a, label_a))
        score_b = judge.score(item_to_record(item_b, label_b))
        delta = round(float(score_a["total"]) - float(score_b["total"]), 4)
        outcome = "win" if delta > EPS else ("loss" if delta < -EPS else "tie")
        rows.append(
            {
                "id": item_id,
                "a": {k: score_a[k] for k in ("correctness", "reasoning", "completeness", "total")},
                "b": {k: score_b[k] for k in ("correctness", "reasoning", "completeness", "total")},
                "delta": delta,
                "outcome": outcome,
                "a_verify": score_a.get("verify_status"),
                "b_verify": score_b.get("verify_status"),
            }
        )

    deltas = [r["delta"] for r in rows]
    a_totals = [r["a"]["total"] for r in rows]
    b_totals = [r["b"]["total"] for r in rows]
    wins = sum(1 for r in rows if r["outcome"] == "win")
    losses = sum(1 for r in rows if r["outcome"] == "loss")
    ties = len(rows) - wins - losses
    delta_ci = bootstrap_ci(deltas, boot=boot, alpha=alpha, seed=seed)
    win_ci = bootstrap_ci(
        [1.0 if r["outcome"] == "win" else 0.0 for r in rows],
        boot=boot,
        alpha=alpha,
        seed=seed + 7,
    )
    p_value = sign_flip_p_value(deltas, boot=boot, seed=seed)
    z = 0.0
    if delta_ci["se"] > 0:
        z = delta_ci["point"] / delta_ci["se"]

    report: Dict[str, Any] = {
        "judge": judge.name,
        "labels": {"a": label_a, "b": label_b},
        "n": len(rows),
        "summary": {
            "wins": wins,
            "losses": losses,
            "ties": ties,
            "win_rate": round(wins / len(rows), 4) if rows else 0.0,
            "loss_rate": round(losses / len(rows), 4) if rows else 0.0,
            "tie_rate": round(ties / len(rows), 4) if rows else 0.0,
            "mean_total_a": round(statistics.fmean(a_totals), 4) if a_totals else 0.0,
            "mean_total_b": round(statistics.fmean(b_totals), 4) if b_totals else 0.0,
            "mean_delta": delta_ci["point"],
            "median_delta": round(statistics.median(deltas), 4) if deltas else 0.0,
            "delta_ci": {"lo": delta_ci["lo"], "hi": delta_ci["hi"], "alpha": alpha, "boot": boot},
            "win_rate_ci": {"lo": win_ci["lo"], "hi": win_ci["hi"]},
            "p_value": p_value,
            "z": round(z, 4),
            "significant_by_ci": bool(delta_ci["lo"] > 0 or delta_ci["hi"] < 0),
            "significant_by_p": bool(p_value < alpha),
            "significant": bool(
                p_value < alpha and (delta_ci["lo"] > 0 or delta_ci["hi"] < 0)
            ),
            "seed": seed,
        },
        "per_item": rows,
    }
    for label, key in ((label_a, "a"), (label_b, "b")):
        report["summary"]["axes_%s" % key] = {
            axis: round(statistics.fmean([r[key][axis] for r in rows]), 3) if rows else 0.0
            for axis in ("correctness", "reasoning", "completeness")
        }
    return report


def to_markdown(report: Dict[str, Any]) -> str:
    s = report["summary"]
    a, b = report["labels"]["a"], report["labels"]["b"]
    lines = [
        "### 评测对比：%s vs %s（judge=%s, n=%d）" % (a, b, report["judge"], report["n"]),
        "",
        "| 指标 | %s | %s | Δ(A-B) |" % (a, b),
        "|---|---|---|---|",
        "| 平均 total | %.3f | %.3f | %+.3f |"
        % (s["mean_total_a"], s["mean_total_b"], s["mean_delta"]),
        "| correctness | %.3f | %.3f | %+.3f |"
        % (s["axes_a"]["correctness"], s["axes_b"]["correctness"], s["axes_a"]["correctness"] - s["axes_b"]["correctness"]),
        "| reasoning | %.3f | %.3f | %+.3f |"
        % (s["axes_a"]["reasoning"], s["axes_b"]["reasoning"], s["axes_a"]["reasoning"] - s["axes_b"]["reasoning"]),
        "| completeness | %.3f | %.3f | %+.3f |"
        % (s["axes_a"]["completeness"], s["axes_b"]["completeness"], s["axes_a"]["completeness"] - s["axes_b"]["completeness"]),
        "",
        "| 胜/负/平 | 数量 | 比例 |",
        "|---|---|---|",
        "| %s 胜 | %d | %.1f%% |" % (a, s["wins"], s["win_rate"] * 100),
        "| %s 胜 | %d | %.1f%% |" % (b, s["losses"], s["loss_rate"] * 100),
        "| 平 | %d | %.1f%% |" % (s["ties"], s["tie_rate"] * 100),
        "",
        "* 平均 Δ 的 %.0f%% bootstrap CI: [%+.3f, %+.3f]（%d 次重采样）"
        % ((1 - s["delta_ci"]["alpha"]) * 100, s["delta_ci"]["lo"], s["delta_ci"]["hi"], s["delta_ci"]["boot"]),
        "* 胜率 CI: [%.3f, %.3f]，sign-flip p=%.4f（z=%.2f）"
        % (s["win_rate_ci"]["lo"], s["win_rate_ci"]["hi"], s["p_value"], s["z"]),
        "* 显著（α=%.2f，CI 与 p 同时判据）：%s（CI 判据=%s，p 判据=%s）"
        % (
            s["delta_ci"]["alpha"],
            s["significant"],
            s["significant_by_ci"],
            s["significant_by_p"],
        ),
        "",
        "| 题号 | %s total | %s total | Δ | 结果 |" % (a, b),
        "|---|---|---|---|---|",
    ]
    for row in report["per_item"]:
        lines.append(
            "| %s | %.2f | %.2f | %+.2f | %s |"
            % (row["id"], row["a"]["total"], row["b"]["total"], row["delta"], row["outcome"])
        )
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m distill.eval_harness", description="两模型同题同序对比 + bootstrap CI"
    )
    parser.add_argument("--a", required=True, help="模型 A 输出目录或 JSONL")
    parser.add_argument("--b", required=True, help="模型 B 输出目录或 JSONL")
    parser.add_argument("--label-a", default="model_a")
    parser.add_argument("--label-b", default="model_b")
    parser.add_argument("--out", default="eval_report.json")
    parser.add_argument("--md", default=None, help="markdown 表格落盘路径")
    parser.add_argument("--judge", choices=["heuristic", "verifiable"], default="heuristic")
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--auto-exec", action="store_true")
    parser.add_argument("--boot", type=int, default=5000)
    parser.add_argument("--alpha", type=float, default=0.05)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--align-by-id", action="store_true", help="允许按 id 重排 B（默认要求严格同序）")
    parser.add_argument("--allow-empty", action="store_true")
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    a_items = load_dir(args.a)
    b_items = load_dir(args.b)
    if not a_items or not b_items:
        sys.stderr.write("输入为空：A=%d B=%d\n" % (len(a_items), len(b_items)))
        return 2 if not args.allow_empty else 0
    a_items, b_items, problems = check_alignment(a_items, b_items, align_by_id=args.align_by_id)
    if problems:
        sys.stderr.write("对齐失败（要求同题同序，或加 --align-by-id）：\n")
        for problem in problems:
            sys.stderr.write("  - %s\n" % problem)
        return 3
    if len(a_items) != len(b_items) or not a_items:
        sys.stderr.write("对齐后仍不一致：A=%d B=%d\n" % (len(a_items), len(b_items)))
        return 3

    judge = build_judge(args.judge, timeout=args.timeout, auto_exec=args.auto_exec)
    report = evaluate(
        a_items,
        b_items,
        judge=judge,
        label_a=args.label_a,
        label_b=args.label_b,
        boot=args.boot,
        alpha=args.alpha,
        seed=args.seed,
    )
    markdown = to_markdown(report)
    report["markdown"] = markdown
    write_json(args.out, report)
    if args.md:
        parent = os.path.dirname(os.path.abspath(args.md))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.md, "w", encoding="utf-8") as handle:
            handle.write(markdown + "\n")
    print(markdown)
    print()
    print(json.dumps(report["summary"], ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
