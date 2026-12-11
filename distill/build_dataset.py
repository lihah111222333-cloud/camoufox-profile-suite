"""按分数阈值 + 难度分层抽样，产出训练/验证/评测切分。

过滤顺序（每一步都单独计数，写进 dataset_stats.json）::

    invalid -> no_score -> min_total -> min_correctness -> unverified
            -> difficulty_range -> per_domain_cap

抽样策略：
  * ``difficulty``（默认）：按 difficulty 1..5 分层，每层按比例用**最大余数法**分配，
    层内用 ``random.Random(seed + difficulty)`` 打散 —— 同一 seed 结果完全可复现；
  * ``random``：全量打散后按比例切；
  * ``none``：保持输入顺序顺序切（用于对照/调试）。

CLI::

    python -m distill.build_dataset --traces traces.deduped.jsonl \\
        --scores scores.jsonl --out-dir distill/data/out --stats
"""

from __future__ import annotations

import argparse
import json
import math
import os
import random
import statistics
import sys
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from . import schema
from .schema import content_to_text, validate, write_json, write_jsonl

SCORE_KEYS = ("correctness", "reasoning", "completeness", "total")


# --------------------------------------------------------------------------- #
# 分数加载
# --------------------------------------------------------------------------- #
def load_scores(path: str, *, prefer_judge: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """id -> score row。同一 id 多条时按 (judge 匹配, total) 取优，完全确定。"""
    rows = schema.load_jsonl(path)
    best: Dict[str, Tuple[Tuple[int, float], Dict[str, Any]]] = {}
    for row in rows:
        rec_id = row.get("id")
        if not isinstance(rec_id, str) or not rec_id:
            continue
        total = row.get("total")
        if not isinstance(total, (int, float)):
            continue
        judge_match = 1 if (prefer_judge and row.get("judge") == prefer_judge) else 0
        key = (judge_match, float(total))
        current = best.get(rec_id)
        if current is None or key >= current[0]:
            best[rec_id] = (key, row)
    return {rec_id: payload for rec_id, (_, payload) in best.items()}


def attach_scores(record: Dict[str, Any], score_row: Dict[str, Any]) -> Dict[str, Any]:
    scores = {key: score_row.get(key) for key in SCORE_KEYS if score_row.get(key) is not None}
    if "judge" in score_row:
        scores["judge"] = score_row["judge"]
    if "verify_status" in score_row:
        scores["verify_status"] = score_row["verify_status"]
    record.setdefault("meta", {})["scores"] = scores
    return record


# --------------------------------------------------------------------------- #
# 抽样
# --------------------------------------------------------------------------- #
def normalize_ratios(ratios: Sequence[float]) -> List[float]:
    total = sum(ratios)
    if total <= 0:
        raise ValueError("切分比例之和必须 > 0")
    return [r / total for r in ratios]


def allocate_counts(total: int, ratios: Sequence[float]) -> List[int]:
    """最大余数法：各份之和 == total，且大小份比例尽量贴近 ratios。"""
    if total <= 0:
        return [0 for _ in ratios]
    raw = [total * r for r in ratios]
    base = [int(math.floor(x)) for x in raw]
    remainder = total - sum(base)
    order = sorted(range(len(ratios)), key=lambda i: (-(raw[i] - base[i]), i))
    for i in order[:remainder]:
        base[i] += 1
    return base


def enforce_min_size(counts: List[int], ratios: Sequence[float], min_size: int) -> List[int]:
    """确保 ratio>0 的切分至少 min_size 条，从当前最大份借。"""
    if min_size <= 0:
        return counts
    counts = list(counts)
    for idx, ratio in enumerate(ratios):
        if ratio <= 0:
            continue
        while counts[idx] < min_size:
            donor = max(range(len(counts)), key=lambda i: (counts[i], -i))
            if donor == idx or counts[donor] <= min_size:
                break
            counts[donor] -= 1
            counts[idx] += 1
    return counts


def split_records(
    records: Sequence[Dict[str, Any]],
    *,
    ratios: Sequence[float],
    strategy: str = "difficulty",
    seed: int = 42,
    min_size: int = 0,
) -> Tuple[Dict[str, List[Dict[str, Any]]], Dict[str, Any]]:
    names = ("train", "val", "eval")
    ratios = normalize_ratios(ratios)
    splits: Dict[str, List[Dict[str, Any]]] = {name: [] for name in names}
    layout: Dict[str, Any] = {}

    if strategy == "none":
        counts = allocate_counts(len(records), ratios)
        cursor = 0
        for name, count in zip(names, counts):
            splits[name] = list(records[cursor : cursor + count])
            cursor += count
        layout["mode"] = "sequential"
        layout["counts"] = dict(zip(names, counts))
        return splits, layout

    if strategy == "random":
        shuffled = list(records)
        random.Random(seed).shuffle(shuffled)
        counts = enforce_min_size(allocate_counts(len(shuffled), ratios), ratios, min_size)
        cursor = 0
        for name, count in zip(names, counts):
            splits[name] = shuffled[cursor : cursor + count]
            cursor += count
        layout["mode"] = "random"
        layout["counts"] = dict(zip(names, counts))
        return splits, layout

    # 默认：按 difficulty 分层
    groups: Dict[int, List[Dict[str, Any]]] = {}
    for record in records:
        groups.setdefault(int(record["difficulty"]), []).append(record)
    per_level: Dict[str, Any] = {}
    for level in sorted(groups):
        bucket = list(groups[level])
        random.Random(seed + level).shuffle(bucket)
        counts = allocate_counts(len(bucket), ratios)
        per_level[str(level)] = {"input": len(bucket), "alloc": dict(zip(names, counts))}
        cursor = 0
        for name, count in zip(names, counts):
            splits[name].extend(bucket[cursor : cursor + count])
            cursor += count
    # 层内抽完后各自打散，避免同一 difficulty 在文件里成块
    for name in names:
        random.Random("%s-%s" % (seed, name)).shuffle(splits[name])
    layout["mode"] = "difficulty-stratified"
    layout["per_difficulty"] = per_level
    return splits, layout


# --------------------------------------------------------------------------- #
# 过滤
# --------------------------------------------------------------------------- #
def filter_records(
    records: Sequence[Dict[str, Any]],
    scores: Dict[str, Dict[str, Any]],
    *,
    min_total: float,
    min_correctness: float,
    require_verified: bool,
    min_difficulty: int,
    max_difficulty: int,
    per_domain_cap: int,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, int]]:
    kept: List[Dict[str, Any]] = []
    dropped: List[Dict[str, Any]] = []
    reasons: Dict[str, int] = {}

    def drop(record_id: Any, reason: str, detail: Any = None) -> None:
        dropped.append({"id": record_id, "reason": reason, "detail": detail})
        reasons[reason] = reasons.get(reason, 0) + 1

    for record in records:
        errs = validate(record)
        if errs:
            drop(record.get("id"), "schema_invalid", errs[0])
            continue
        score_row = scores.get(record["id"])
        if score_row is None:
            existing = (record.get("meta") or {}).get("scores")
            if isinstance(existing, dict) and isinstance(existing.get("total"), (int, float)):
                score_row = existing
            else:
                drop(record["id"], "no_score")
                continue
        scored = attach_scores(record, score_row)
        total = float(score_row.get("total", 0.0))
        correctness = float(score_row.get("correctness", 0) or 0)
        if total < min_total:
            drop(record["id"], "below_min_total", total)
            continue
        if correctness < min_correctness:
            drop(record["id"], "below_min_correctness", correctness)
            continue
        if require_verified and not (score_row.get("verified") or (record.get("meta") or {}).get("verified")):
            drop(record["id"], "unverified")
            continue
        if not (min_difficulty <= int(record["difficulty"]) <= max_difficulty):
            drop(record["id"], "difficulty_range", record["difficulty"])
            continue
        kept.append(scored)

    if per_domain_cap > 0:
        by_domain: Dict[str, List[Dict[str, Any]]] = {}
        for record in kept:
            by_domain.setdefault(record["domain"], []).append(record)
        capped: List[Dict[str, Any]] = []
        for domain in sorted(by_domain):
            bucket = sorted(
                by_domain[domain],
                key=lambda r: (-float(((r.get("meta") or {}).get("scores") or {}).get("total", 0.0)), r["id"]),
            )
            capped.extend(bucket[:per_domain_cap])
            for record in bucket[per_domain_cap:]:
                drop(record["id"], "per_domain_cap", domain)
        kept = capped

    return kept, dropped, reasons


# --------------------------------------------------------------------------- #
# 统计
# --------------------------------------------------------------------------- #
def _dist(values: Sequence[float]) -> Dict[str, Any]:
    if not values:
        return {"mean": 0.0, "median": 0.0, "min": 0.0, "max": 0.0}
    return {
        "mean": round(statistics.fmean(values), 3),
        "median": round(statistics.median(values), 3),
        "min": round(min(values), 2),
        "max": round(max(values), 2),
    }


def _total_hist(values: Sequence[float]) -> Dict[str, int]:
    hist: Dict[str, int] = {}
    for value in values:
        if value <= 0:
            key = "0.0"
        elif value >= 5:
            key = "5.0"
        else:
            key = "%d-%d" % (int(value), int(value) + 1)
        hist[key] = hist.get(key, 0) + 1
    return dict(sorted(hist.items()))


def build_dataset_stats(
    *,
    input_count: int,
    kept: Sequence[Dict[str, Any]],
    dropped: Sequence[Dict[str, Any]],
    drop_reasons: Dict[str, int],
    splits: Dict[str, List[Dict[str, Any]]],
    layout: Dict[str, Any],
    ratios: Sequence[float],
    args: argparse.Namespace,
    score_judges: Sequence[str],
) -> Dict[str, Any]:
    names = ("train", "val", "eval")
    split_stats: Dict[str, Any] = {}
    total_kept = len(kept) or 1
    for name in names:
        rows = splits[name]
        totals = [float((r["meta"].get("scores") or {}).get("total", 0.0)) for r in rows]
        by_difficulty: Dict[str, int] = {}
        by_domain: Dict[str, int] = {}
        for record in rows:
            by_difficulty[str(record["difficulty"])] = by_difficulty.get(str(record["difficulty"]), 0) + 1
            by_domain[record["domain"]] = by_domain.get(record["domain"], 0) + 1
        split_stats[name] = {
            "count": len(rows),
            "ratio_actual": round(len(rows) / total_kept, 4),
            "score": _dist(totals),
            "total_hist": _total_hist(totals),
            "by_difficulty": dict(sorted(by_difficulty.items())),
            "by_domain": dict(sorted(by_domain.items())),
            "ids": [r["id"] for r in rows],
        }
    totals_all = [float((r["meta"].get("scores") or {}).get("total", 0.0)) for r in kept]
    return {
        "input_records": input_count,
        "kept_records": len(kept),
        "dropped_records": len(dropped),
        "drop_reasons": dict(sorted(drop_reasons.items())),
        "drop_examples": list(dropped[:20]),
        "thresholds": {
            "min_total": args.min_total,
            "min_correctness": args.min_correctness,
            "require_verified": bool(args.require_verified),
            "min_difficulty": args.min_difficulty,
            "max_difficulty": args.max_difficulty,
            "per_domain_cap": args.per_domain_cap,
        },
        "split": {
            "ratios_requested": [round(r, 4) for r in normalize_ratios(ratios)],
            "strategy": args.strategy,
            "seed": args.seed,
            "layout": layout,
            "splits": split_stats,
        },
        "score_distribution": {
            "kept": _dist(totals_all),
            "total_hist": _total_hist(totals_all),
            "judges": sorted({j for j in score_judges if j}),
        },
        "per_domain": dict(
            sorted(
                {
                    domain: sum(1 for r in kept if r["domain"] == domain)
                    for domain in {r["domain"] for r in kept}
                }.items()
            )
        ),
        "per_difficulty": dict(
            sorted(
                {
                    str(level): sum(1 for r in kept if int(r["difficulty"]) == level)
                    for level in {int(r["difficulty"]) for r in kept}
                }.items()
            )
        ),
        "generated_at": schema.utc_now_iso(),
    }


def format_stats(stats: Dict[str, Any]) -> str:
    lines = [
        "build_dataset: input=%d kept=%d dropped=%d"
        % (stats["input_records"], stats["kept_records"], stats["dropped_records"]),
        "  drop_reasons: %s" % json.dumps(stats["drop_reasons"], ensure_ascii=False, sort_keys=True),
        "  thresholds: %s" % json.dumps(stats["thresholds"], ensure_ascii=False, sort_keys=True),
        "  split(strategy=%s seed=%s):"
        % (stats["split"]["strategy"], stats["split"]["seed"]),
    ]
    for name in ("train", "val", "eval"):
        part = stats["split"]["splits"][name]
        lines.append(
            "    %-5s n=%-3d actual=%.4f mean=%.3f hist=%s by_difficulty=%s"
            % (
                name,
                part["count"],
                part["ratio_actual"],
                part["score"]["mean"],
                json.dumps(part["total_hist"], ensure_ascii=False, sort_keys=True),
                json.dumps(part["by_difficulty"], ensure_ascii=False, sort_keys=True),
            )
        )
    lines.append(
        "  kept_score: mean=%.3f median=%.3f min=%.2f max=%.2f"
        % (
            stats["score_distribution"]["kept"]["mean"],
            stats["score_distribution"]["kept"]["median"],
            stats["score_distribution"]["kept"]["min"],
            stats["score_distribution"]["kept"]["max"],
        )
    )
    return "\n".join(lines)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m distill.build_dataset",
        description="阈值过滤 + 难度分层抽样，产出 train/val/eval",
    )
    parser.add_argument("--traces", required=True)
    parser.add_argument("--scores", default=None, help="scores.jsonl；记录自带 meta.scores 时可省略")
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--train", type=float, default=0.7)
    parser.add_argument("--val", type=float, default=0.15)
    parser.add_argument("--eval", type=float, default=0.15)
    parser.add_argument("--min-total", type=float, default=3.0)
    parser.add_argument("--min-correctness", type=float, default=2.0)
    parser.add_argument("--require-verified", action="store_true")
    parser.add_argument("--min-difficulty", type=int, default=1)
    parser.add_argument("--max-difficulty", type=int, default=5)
    parser.add_argument("--per-domain-cap", type=int, default=0, help="每个 domain 最多保留多少条（0=不限）")
    parser.add_argument("--strategy", choices=["difficulty", "random", "none"], default="difficulty")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--min-split", type=int, default=0, help="非空切分的最小条数")
    parser.add_argument("--prefer-judge", default="VerifiableJudge")
    parser.add_argument("--stats", action="store_true")
    parser.add_argument("--stats-out", default=None)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    started = time.time()
    records = schema.load_jsonl(args.traces)
    if not records:
        sys.stderr.write("traces 为空: %s\n" % args.traces)
        return 2
    scores: Dict[str, Dict[str, Any]] = {}
    if args.scores:
        scores = load_scores(args.scores, prefer_judge=args.prefer_judge)
    kept, dropped, reasons = filter_records(
        records,
        scores,
        min_total=args.min_total,
        min_correctness=args.min_correctness,
        require_verified=args.require_verified,
        min_difficulty=args.min_difficulty,
        max_difficulty=args.max_difficulty,
        per_domain_cap=args.per_domain_cap,
    )
    if not kept:
        sys.stderr.write("过滤后为空：放宽 --min-total / --min-correctness 或去掉 --require-verified\n")
        return 2

    ratios = [args.train, args.val, args.eval]
    splits, layout = split_records(
        kept,
        ratios=ratios,
        strategy=args.strategy,
        seed=args.seed,
        min_size=args.min_split,
    )
    os.makedirs(args.out_dir, exist_ok=True)
    written: Dict[str, int] = {}
    for name in ("train", "val", "eval"):
        for record in splits[name]:
            record["meta"]["split"] = name
        written[name] = write_jsonl(os.path.join(args.out_dir, "%s.jsonl" % name), splits[name])
    write_jsonl(os.path.join(args.out_dir, "dropped.jsonl"), dropped)

    judges = sorted({str(r.get("judge")) for r in scores.values() if r.get("judge")})
    stats = build_dataset_stats(
        input_count=len(records),
        kept=kept,
        dropped=dropped,
        drop_reasons=reasons,
        splits=splits,
        layout=layout,
        ratios=ratios,
        args=args,
        score_judges=judges,
    )
    stats["written"] = written
    stats["out_dir"] = os.path.abspath(args.out_dir)
    stats["elapsed_ms"] = int((time.time() - started) * 1000)
    stats_path = args.stats_out or os.path.join(args.out_dir, "dataset_stats.json")
    write_json(stats_path, stats)
    if args.stats:
        print(format_stats(stats))
        print(json.dumps(stats, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
