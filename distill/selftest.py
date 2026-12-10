#!/usr/bin/env python3
"""回归自测：不联网、不训练，只验证管道的确定性行为。

跑法::

    python3 -m distill.selftest        # 本机
    node ops/scripts/remote-ops.mjs exec -- python3 -m distill.selftest   # tp5 / py3.10

覆盖：
  schema 校验正反例、脏行容忍；
  collector 三条输入路径 + 跳过计数 + id 冲突改名；
  dedupe 精确模式 / 纯 LSH 模式 / keep=longest；
  judge Heuristic 排序性、Verifiable pass/fail/skip、LLMJudge 解析契约（不发请求）；
  build_dataset 过滤、分层、可复现；
  eval_harness 分位数 / bootstrap / sign-flip / 对齐校验。
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
from typing import Any, Dict, List

from . import build_dataset, collector, dedupe, eval_harness, judge, schema

HERE = os.path.dirname(os.path.abspath(__file__))
SYNTH = os.path.join(HERE, "data", "synth")
RESULTS: List[tuple] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    RESULTS.append((name, bool(condition), detail))
    print("%s %s%s" % ("PASS" if condition else "FAIL", name, (" | " + detail) if detail and not condition else ""))


def sample_record(rec_id: str = "t-0001", **overrides: Any) -> Dict[str, Any]:
    record = schema.make_record(
        rec_id=rec_id,
        domain="code",
        difficulty=3,
        messages=[
            {"role": "user", "content": "写一个加法函数并自测。"},
            {"role": "assistant", "content": "```python\ndef add(a, b):\n    return a + b\n```\n自测通过。"},
        ],
        tools=[{"name": "python", "args": {}, "result": "ok"}],
        model="unit-test",
        ts="2026-12-10T00:00:00Z",
        verified=True,
    )
    record.update(overrides)
    return record


def test_schema() -> None:
    rec = sample_record()
    check("schema.valid_record", schema.validate(rec) == [], str(schema.validate(rec)))

    bad = sample_record()
    del bad["tools"]
    check("schema.missing_field", any("缺少必填字段" in e for e in schema.validate(bad)))

    bad = sample_record(difficulty=9)
    check("schema.bad_difficulty", any("超出" in e for e in schema.validate(bad)))

    bad = sample_record(ts="2026-13-45 99:99")  # type: ignore[call-arg]
    bad["meta"] = {"model": "m", "ts": "nope", "verified": True}
    check("schema.bad_ts", any("ISO8601" in e for e in schema.validate(bad)))

    bad = sample_record()
    bad["extra_field"] = 1
    check("schema.unknown_field", any("未知顶层字段" in e for e in schema.validate(bad)))

    bad = sample_record()
    bad["tools"] = [{"name": "x"}]
    errs = schema.validate(bad)
    check("schema.tool_shape", any("args" in e for e in errs) and any("result" in e for e in errs))

    bad = sample_record()
    bad["messages"] = [{"role": "assistant", "content": "只有助手"}]
    check("schema.no_user", any("user" in e for e in schema.validate(bad)))

    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "dirty.jsonl")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(json.dumps(rec, ensure_ascii=False) + "\n")
            handle.write("{bad json}\n")
            handle.write("\n")
            handle.write("[1,2,3]\n")
            handle.write(json.dumps(sample_record("t-0002"), ensure_ascii=False) + "\n")
        errors: Dict[str, Any] = {}
        rows = list(schema.iter_jsonl(path, errors=errors))
        check("schema.iter_jsonl_tolerant", len(rows) == 2 and errors.get("bad_lines") == 2, json.dumps(errors))
        raised = False
        try:
            list(schema.iter_jsonl(path, skip_invalid=False))
        except ValueError:
            raised = True
        check("schema.iter_jsonl_strict", raised)


def test_collector() -> None:
    records, stats = collector.collect(SYNTH)
    check("collector.total", len(records) == 30, "got %d" % len(records))
    check("collector.skips", stats["skipped"] == 2 and stats["files_failed"] == 2, json.dumps(stats["skip_reasons"]))
    check(
        "collector.formats",
        stats["by_format"].get("jsonl", {}).get("records") == 18
        and stats["by_format"].get("csv", {}).get("records") == 6
        and stats["by_format"].get("markdown", {}).get("records") == 6,
        json.dumps(stats["by_format"]),
    )
    by_id = {r["id"]: r for r in records}
    md = by_id.get("md-tp5-disk")
    check("collector.md_front_matter", bool(md) and md["domain"] == "ops" and md["difficulty"] == 3 and len(md["tools"]) == 1)
    check("collector.tool_session", len(by_id["ops-1001"]["tools"]) >= 1 and by_id["ops-1001"]["messages"][-1]["role"] == "assistant")
    check("collector.csv_alias", by_id["csv-0006"]["difficulty"] == 5 and by_id["csv-0006"]["domain"] == "math")
    check("collector.pair_alias", by_id["code-0002"]["domain"] == "code")
    check("collector.verify_passthrough", isinstance(by_id["code-0001"].get("verify"), dict))

    # id 冲突：两个文件同一 id 应被改名而不是覆盖
    with tempfile.TemporaryDirectory() as tmp:
        for name in ("a.jsonl", "b.jsonl"):
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as handle:
                handle.write(json.dumps({"id": "dup", "prompt": "p-" + name, "response": "r"}, ensure_ascii=False) + "\n")
        rows, st = collector.collect(tmp)
        ids = sorted(r["id"] for r in rows)
        check("collector.id_collision", ids == ["dup", "dup-2"] and st["id_collisions"] == 1, json.dumps(ids))


def test_dedupe() -> None:
    records, _ = collector.collect(SYNTH)
    kept, report = dedupe.dedupe_records(records, threshold=0.8)
    check("dedupe.exact_mode", report["removed"] == 4 and report["kept"] == 26, json.dumps(report["cluster_size_histogram"]))
    check("dedupe.exact_flag", report["candidates"]["exact_mode"] is True)
    kept_ids = {r["id"] for r in kept}
    check("dedupe.kept_representative", {"code-0001", "data-0003", "ops-1001", "md-db-deadlock"} <= kept_ids)

    # 强制纯 LSH（不做全量精确比较），结果应一致
    kept_lsh, report_lsh = dedupe.dedupe_records(records, threshold=0.8, exact_max=0)
    check(
        "dedupe.lsh_only",
        report_lsh["removed"] == 4 and report_lsh["candidates"]["exact_mode"] is False,
        json.dumps(report_lsh["candidates"]),
    )
    check("dedupe.lsh_precision", report_lsh["candidates"]["lsh_pairs"] == 4, str(report_lsh["candidates"]["lsh_pairs"]))

    # keep=longest 保留更长的那条
    body = "先按主键分桶，再对每个桶求哈希和，最后用 EXCEPT 做双向差集定位具体行，整个流程三步。"
    dup = [
        schema.make_record(
            rec_id="short",
            domain="code",
            difficulty=1,
            messages=[{"role": "user", "content": "同一问题"}, {"role": "assistant", "content": body}],
        ),
        schema.make_record(
            rec_id="long",
            domain="code",
            difficulty=1,
            messages=[
                {"role": "user", "content": "同一问题"},
                {"role": "assistant", "content": body + "补充：桶数取 64 即可，多了反而慢。"},
            ],
        ),
    ]
    kept_long, _ = dedupe.dedupe_records(dup, threshold=0.5, keep="longest")
    check("dedupe.keep_longest", [r["id"] for r in kept_long] == ["long"], str([r["id"] for r in kept_long]))

    check("dedupe.jaccard_identity", dedupe.jaccard({"a", "b"}, {"a", "b"}) == 1.0)
    check("dedupe.jaccard_disjoint", dedupe.jaccard({"a"}, {"b"}) == 0.0)
    sig = dedupe.minhash_signature({"x y z"}, dedupe.permutation_params(8, 13))
    check("dedupe.signature_len", len(sig) == 8)


def test_judge() -> None:
    strong = schema.make_record(
        rec_id="strong",
        domain="code",
        difficulty=3,
        messages=[
            {"role": "user", "content": "写一个 LRU 并测试。"},
            {
                "role": "assistant",
                "content": (
                    "思路：OrderedDict 维护顺序。\n\n"
                    "```python\nfrom collections import OrderedDict\nc = OrderedDict()\n```\n\n"
                    "要点：\n- 读取时 move_to_end\n- 写入超限 popitem(last=False)\n- 容量为 0 直接拒绝\n\n"
                    "自测：`assert len(c) == 0`，实测输出 3/3 passed，验证通过。\n\n"
                    "结论：标准库已覆盖全部语义。"
                ),
            },
        ],
        reasoning="先想清楚 get/put 都要刷新热度，再决定淘汰顺序，最后用断言验证。",
        tools=[{"name": "python", "args": {}, "result": "3/3 passed"}],
        model="m",
        verified=True,
    )
    weak = schema.make_record(
        rec_id="weak",
        domain="code",
        difficulty=3,
        messages=[
            {"role": "user", "content": "写一个 LRU 并测试。"},
            {"role": "assistant", "content": "大概是端口问题，不确定，可能重启就好。"},
        ],
        model="m",
    )
    hj = judge.HeuristicJudge()
    s_strong, s_weak = hj.score(strong), hj.score(weak)
    check("judge.heuristic_monotone", s_strong["total"] > s_weak["total"], "%s vs %s" % (s_strong["total"], s_weak["total"]))
    check("judge.heuristic_range", all(1 <= s_strong[k] <= 5 for k in ("correctness", "reasoning", "completeness")))
    check("judge.heuristic_total_formula", s_weak["total"] == judge.combine_total(s_weak["correctness"], s_weak["reasoning"], s_weak["completeness"]))

    vj = judge.VerifiableJudge(timeout=10)
    passed = vj.score(sample_record(verify={"kind": "python", "code": "assert 1 + 1 == 2"}))
    failed = vj.score(sample_record(verify={"kind": "python", "code": "assert 1 + 1 == 3"}))
    check("judge.verifiable_pass", passed["verify_status"] == "pass" and passed["correctness"] == 5 and passed["total"] > 0)
    check("judge.verifiable_fail_zero", failed["verify_status"] == "fail" and failed["total"] == 0.0)
    skipped = vj.score(sample_record())
    check("judge.verifiable_skip", skipped["verify_status"] == "skip" and skipped["total"] > 0)

    auto = judge.VerifiableJudge(timeout=10, auto_exec=True)
    auto_hit = auto.score(sample_record())  # 代码块 add(a,b) 能跑通
    check("judge.auto_exec", auto_hit["verify_status"] == "pass" and auto_hit["verify_source"].startswith("auto"), json.dumps(auto_hit.get("verify_detail"))[:120])
    auto_off = judge.VerifiableJudge(timeout=10, auto_exec=False).score(sample_record())
    check("judge.auto_exec_default_off", auto_off["verify_status"] == "skip")

    timeout_out = judge.run_python_snippet("while True:\n    pass", timeout=0.5)
    check("judge.timeout", timeout_out["status"] == "timeout", timeout_out["status"])

    pytest_out = judge.run_pytest_case("def test_ok():\n    assert 1 + 1 == 2\n", timeout=20)
    check("judge.pytest_runner", pytest_out["status"] == "pass", "%s %s" % (pytest_out["runner"], pytest_out["detail"][:80]))

    # LLM 接口契约：解析器严格，基类不发请求
    llm = judge.LLMJudge(provider="PROVIDER", model="MODEL")
    parsed = llm.parse_response('{"correctness": 4, "reasoning": 3, "completeness": 5, "why": "ok"}')
    check("judge.llm_parse", parsed["total"] == judge.combine_total(4, 3, 5) and parsed["why"] == "ok")
    bad_parse = False
    try:
        llm.parse_response('{"correctness": 9}')
    except judge.JudgeResponseError:
        bad_parse = True
    check("judge.llm_parse_strict", bad_parse)
    raised = False
    try:
        llm.score(sample_record())
    except (judge.JudgeResponseError, NotImplementedError):
        raised = True
    check("judge.llm_no_network", raised)
    mock = judge.MockLLMJudge()
    mocked = mock.score(sample_record())
    check("judge.llm_mock", mocked["correctness"] == 4 and mocked["judge"].startswith("mock"))


def test_build_dataset() -> None:
    records, _ = collector.collect(SYNTH)
    kept, _ = dedupe.dedupe_records(records, threshold=0.8)
    scored = []
    hj = judge.HeuristicJudge()
    for record in kept:
        payload = hj.score(record)
        record["meta"]["scores"] = {k: payload[k] for k in ("correctness", "reasoning", "completeness", "total")}
        scored.append(record)
    filtered, dropped, reasons = build_dataset.filter_records(
        scored,
        {},
        min_total=3.0,
        min_correctness=2.0,
        require_verified=False,
        min_difficulty=1,
        max_difficulty=5,
        per_domain_cap=0,
    )
    check("build.filter_threshold", 0 < len(filtered) < len(scored) and reasons.get("below_min_total"), json.dumps(reasons))

    ratios = [0.7, 0.15, 0.15]
    splits, layout = build_dataset.split_records(filtered, ratios=ratios, strategy="difficulty", seed=42)
    total = sum(len(v) for v in splits.values())
    check("build.split_total", total == len(filtered))
    check("build.split_names", set(splits) == {"train", "val", "eval"})
    check("build.ratios", abs(splits["train"].__len__() / total - 0.7) <= 0.25, json.dumps(layout.get("counts", {})))
    level_kept = {int(r["difficulty"]) for r in filtered}
    level_out = {int(r["difficulty"]) for name in splits for r in splits[name]}
    check("build.stratify_all_levels", level_kept == level_out)

    splits2, _ = build_dataset.split_records(filtered, ratios=ratios, strategy="difficulty", seed=42)
    same = all([r["id"] for r in splits[k]] == [r["id"] for r in splits2[k]] for k in splits)
    check("build.deterministic", same)
    check(
        "build.allocate_largest_remainder",
        build_dataset.allocate_counts(10, [0.7, 0.15, 0.15]) == [7, 2, 1],
        str(build_dataset.allocate_counts(10, [0.7, 0.15, 0.15])),
    )

    capped, dropped_cap, reasons_cap = build_dataset.filter_records(
        scored,
        {},
        min_total=0.0,
        min_correctness=1.0,
        require_verified=False,
        min_difficulty=1,
        max_difficulty=5,
        per_domain_cap=1,
    )
    check("build.per_domain_cap", len(capped) == len({r["domain"] for r in scored}) and reasons_cap.get("per_domain_cap"))


def test_eval_harness() -> None:
    check("eval.percentile", abs(eval_harness.percentile([0, 10], 0.5) - 5.0) < 1e-9)
    ci = eval_harness.bootstrap_ci([1.0, 2.0, 3.0, 4.0], boot=500, seed=7)
    check("eval.bootstrap_ci", ci["lo"] <= ci["point"] <= ci["hi"] and ci["boot"] == 500, json.dumps(ci))
    check("eval.normal_cdf", abs(eval_harness.normal_cdf(0.0) - 0.5) < 1e-12 and eval_harness.normal_cdf(3) > 0.99)
    p_same = eval_harness.sign_flip_p_value([0.0, 0.0, 0.0], boot=200, seed=1)
    p_diff = eval_harness.sign_flip_p_value([1.0, 1.1, 0.9, 1.2, 1.0, 0.8, 1.3, 1.05], boot=2000, seed=1)
    check("eval.sign_flip", p_same == 1.0 and p_diff < 0.05, "%s / %s" % (p_same, p_diff))

    a = [{"id": "1", "answer": "x"}, {"id": "2", "answer": "y"}]
    b = [{"id": "1", "answer": "x"}, {"id": "3", "answer": "z"}]
    _, _, problems = eval_harness.check_alignment(a, b, align_by_id=False)
    check("eval.alignment_detect", bool(problems), str(problems))
    ordered_a, ordered_b, _ = eval_harness.check_alignment(a, b, align_by_id=True)
    check("eval.alignment_by_id", [x["id"] for x in ordered_b] == ["1"])

    report = eval_harness.evaluate(
        [{"id": "1", "question": "q", "answer": "```python\nassert 1\n```\n自测通过，结论：ok。"}],
        [{"id": "1", "question": "q", "answer": "大概是 1，不确定。"}],
        judge=judge.HeuristicJudge(),
        boot=200,
    )
    check("eval.report_shape", report["n"] == 1 and report["summary"]["wins"] == 1 and "delta_ci" in report["summary"])
    check("eval.markdown", "评测对比" in eval_harness.to_markdown(report))


def main() -> int:
    for name, func in (
        ("schema", test_schema),
        ("collector", test_collector),
        ("dedupe", test_dedupe),
        ("judge", test_judge),
        ("build_dataset", test_build_dataset),
        ("eval_harness", test_eval_harness),
    ):
        print("-- %s --" % name)
        func()
    failed = [r for r in RESULTS if not r[1]]
    print("\n%d checks, %d passed, %d failed" % (len(RESULTS), len(RESULTS) - len(failed), len(failed)))
    if failed:
        for name, _, detail in failed:
            print("  FAIL %s %s" % (name, detail))
        return 1
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
