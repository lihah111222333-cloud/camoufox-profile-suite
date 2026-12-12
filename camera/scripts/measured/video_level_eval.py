#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""视频级换脸评测器：整脸 vs 局部融合的逐帧检测、聚合判定与时序自然度评测。

架构约束：
- 本机仅运行 cv2 / numpy / scipy / onnxruntime（SCRFD + ArcFace），严禁引入 torch。
- 深度检测器（universal_fake_detect, rine_4class 等）一律通过 SSH 在 tp5 的
  `/root/kyc-bench/venv/bin/python measured/score_detectors.py` 上执行。
- 所有 JSON 产物落盘到 `--out-dir`（默认 `.tmp/video-eval/`），远端原始打分 JSON
  保留在 `tp5:/root/kyc-bench/`。

用法示例：
  ~/faceswap/venv/bin/python camera/scripts/measured/video_level_eval.py \
      --seq-dir .tmp/seq-01 \
      --score-dir .tmp/seq-01-score \
      --out-dir .tmp/video-eval
"""
from __future__ import annotations

import argparse
import concurrent.futures
import importlib.util
import json
import math
import shlex
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Optional

import cv2
import numpy as np

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _load_forensic_pure():
    """直接按路径加载 forensic_pure.py，绕开 detectors/__init__.py 对 torch 的导入。"""
    spec = importlib.util.spec_from_file_location(
        "forensic_pure", HERE / "detectors" / "forensic_pure.py"
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f"无法加载 forensic_pure.py: {HERE / 'detectors' / 'forensic_pure.py'}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_FORENSIC_PURE = _load_forensic_pure()
compute_radial_spectrum_stats = _FORENSIC_PURE.compute_radial_spectrum_stats


# ---------------------------------------------------------------------------
# Pure statistical & geometry helpers (unit-testable without models/SSH)
# ---------------------------------------------------------------------------


def finite_array(values: list[Optional[float]]) -> np.ndarray:
    cleaned = [float(v) for v in values if v is not None and math.isfinite(float(v))]
    return np.asarray(cleaned, dtype=np.float64)


def summarize_series(values: list[Optional[float]]) -> dict[str, Any]:
    arr = finite_array(values)
    total = len(values)
    valid = int(arr.size)
    if valid == 0:
        return {
            "n_total": total,
            "n_valid": 0,
            "n_missing": total,
            "mean": None,
            "std": None,
            "min": None,
            "p05": None,
            "median": None,
            "p95": None,
            "max": None,
        }
    return {
        "n_total": total,
        "n_valid": valid,
        "n_missing": total - valid,
        "mean": float(np.mean(arr)),
        "std": float(np.std(arr, ddof=1)) if valid > 1 else 0.0,
        "min": float(np.min(arr)),
        "p05": float(np.percentile(arr, 5)),
        "median": float(np.percentile(arr, 50)),
        "p95": float(np.percentile(arr, 95)),
        "max": float(np.max(arr)),
    }


def aggregate_detector_scores(
    scores: list[Optional[float]],
    threshold: float = 0.5,
) -> dict[str, Any]:
    """计算检测器逐帧 p_fake 的单帧与视频级四种聚合（median / p95 / max / top10%_mean）。"""
    arr = finite_array(scores)
    n_total = len(scores)
    n_valid = int(arr.size)
    if n_valid == 0:
        return {
            "n_total": n_total,
            "n_valid": 0,
            "threshold": threshold,
            "mean": None,
            "std": None,
            "min": None,
            "p05": None,
            "over_threshold_count": 0,
            "over_threshold_rate": None,
            "top10_k": 0,
            "aggregations": {
                k: {"value": None, "verdict": "UNKNOWN"}
                for k in ("median", "p95", "max", "top10_mean")
            },
        }

    top10_k = max(1, int(math.ceil(0.10 * n_valid)))
    sorted_desc = np.sort(arr)[::-1]
    agg_values = {
        "median": float(np.percentile(arr, 50)),
        "p95": float(np.percentile(arr, 95)),
        "max": float(np.max(arr)),
        "top10_mean": float(np.mean(sorted_desc[:top10_k])),
    }
    aggregations = {
        k: {
            "value": v,
            "verdict": "FAKE" if v >= threshold else "REAL",
        }
        for k, v in agg_values.items()
    }
    over_cnt = int(np.sum(arr >= threshold))
    diffs = np.abs(np.diff(arr)) if n_valid > 1 else np.asarray([], dtype=np.float64)
    return {
        "n_total": n_total,
        "n_valid": n_valid,
        "threshold": threshold,
        "mean": float(np.mean(arr)),
        "std": float(np.std(arr, ddof=1)) if n_valid > 1 else 0.0,
        "min": float(np.min(arr)),
        "p05": float(np.percentile(arr, 5)),
        "over_threshold_count": over_cnt,
        "over_threshold_rate": float(over_cnt / n_valid),
        "top10_k": top10_k,
        "aggregations": aggregations,
        "temporal_abs_diff": {
            "mean": float(np.mean(diffs)) if diffs.size else None,
            "std": float(np.std(diffs, ddof=1)) if diffs.size > 1 else (0.0 if diffs.size == 1 else None),
            "p95": float(np.percentile(diffs, 95)) if diffs.size else None,
            "max": float(np.max(diffs)) if diffs.size else None,
        },
    }


def build_ellipse_ring_mask(
    shape_hw: tuple[int, int],
    bbox: list[float] | tuple[float, float, float, float],
    inner_scale: float = 0.80,
    outer_scale: float = 1.15,
    axis_factors: tuple[float, float] = (0.5, 0.5),
) -> np.ndarray:
    """按 bbox 与半轴缩放构造椭圆环带掩膜（外椭圆减去内椭圆，返回 bool 数组）。

    默认 `axis_factors=(0.5, 0.5)` 对应 bbox 本身的半轴 `(w/2, h/2)`，
    内 0.80×、外 1.15× 半轴。也可传入部分融合掩膜自身的 `(ax_f, ay_f)` 以检查
    特定变体自身羽化带上的抖动。
    """
    h, w = int(shape_hw[0]), int(shape_hw[1])
    x0, y0, x1, y1 = [float(v) for v in bbox]
    bw = max(x1 - x0, 2.0)
    bh = max(y1 - y0, 2.0)
    cx = int(round((x0 + x1) * 0.5))
    cy = int(round((y0 + y1) * 0.5))
    ax = bw * float(axis_factors[0])
    ay = bh * float(axis_factors[1])

    outer_ax = max(2, int(round(ax * outer_scale)))
    outer_ay = max(2, int(round(ay * outer_scale)))
    inner_ax = max(1, min(outer_ax - 1, int(round(ax * inner_scale))))
    inner_ay = max(1, min(outer_ay - 1, int(round(ay * inner_scale))))

    outer = np.zeros((h, w), dtype=np.uint8)
    inner = np.zeros((h, w), dtype=np.uint8)
    cv2.ellipse(outer, (cx, cy), (outer_ax, outer_ay), 0, 0, 360, 255, -1)
    cv2.ellipse(inner, (cx, cy), (inner_ax, inner_ay), 0, 0, 360, 255, -1)
    return (outer > 0) & (inner == 0)


def infer_video_segments(manifest: dict[str, Any], n_frames: int) -> tuple[list[dict[str, Any]], set[int]]:
    """根据 manifest['videos'] 的原始视频帧数推导分段区间与拼接切点索引（t 表示 t-1 -> t 为切点）。"""
    videos = manifest.get("videos") or []
    segments: list[dict[str, Any]] = []
    cut_transitions: set[int] = set()
    cursor = 0
    for vp in videos:
        p = Path(vp).expanduser()
        if not p.is_file():
            return [], set()
        cap = cv2.VideoCapture(str(p))
        cnt = int(cap.get(cv2.CAP_PROP_FRAME_COUNT) or 0)
        cap.release()
        if cnt <= 0:
            return [], set()
        if cursor >= n_frames:
            break
        end = min(n_frames, cursor + cnt)
        if cursor > 0:
            cut_transitions.add(cursor)
        segments.append({"name": p.stem, "start": cursor, "end": end, "frames": end - cursor})
        cursor = end
    return segments, cut_transitions


def summarize_transitions(
    per_transition: list[Optional[float]],
    cut_transitions: set[int],
    segments: list[dict[str, Any]],
) -> dict[str, Any]:
    """同时给出全序列、去切点（仅连续动作帧）以及分动作段的时序统计。

    `per_transition[i]` 对应帧 `i -> i+1` 的差分（即目标帧索引 `t = i + 1`）。
    """
    all_stats = summarize_series(per_transition)
    no_cut_vals = [
        v for idx, v in enumerate(per_transition) if (idx + 1) not in cut_transitions
    ]
    no_cut_stats = summarize_series(no_cut_vals)
    per_seg: dict[str, Any] = {}
    for seg in segments:
        # Transitions strictly inside [start, end): target frame t in [start+1, end-1]
        seg_vals = [
            per_transition[t - 1]
            for t in range(seg["start"] + 1, seg["end"])
            if 0 <= (t - 1) < len(per_transition)
        ]
        per_seg[seg["name"]] = summarize_series(seg_vals)
    return {
        "all_transitions": all_stats,
        "within_segment_no_cuts": no_cut_stats,
        "cut_transition_target_frames": sorted(cut_transitions),
        "by_segment": per_seg,
    }


def evaluate_dual_detector_rule(
    detector_summary: dict[str, dict[str, Any]],
    variants: list[str],
    detectors: list[str],
    baseline: str = "full",
    threshold: float = 0.5,
) -> dict[str, Any]:
    """按'两个检测器必须同向改善'规则，对比各变体与 baseline（默认 full）并给出排序与结论。"""
    if baseline not in variants:
        baseline = variants[0]
    agg_keys = ["mean", "median", "p95", "max", "top10_mean"]

    def _get_val(var: str, det: str, metric: str) -> Optional[float]:
        d = detector_summary.get(var, {}).get(det)
        if not d or "error" in d:
            return None
        if metric == "mean":
            return d.get("mean")
        return d.get("aggregations", {}).get(metric, {}).get("value")

    comparisons: dict[str, dict[str, Any]] = {}
    for cand in variants:
        if cand == baseline:
            continue
        by_metric: dict[str, Any] = {}
        for metric in agg_keys:
            deltas: dict[str, Optional[float]] = {}
            rel_pcts: dict[str, Optional[float]] = {}
            for det in detectors:
                b_val = _get_val(baseline, det, metric)
                c_val = _get_val(cand, det, metric)
                if b_val is None or c_val is None:
                    deltas[det] = None
                    rel_pcts[det] = None
                else:
                    deltas[det] = c_val - b_val
                    rel_pcts[det] = ((c_val - b_val) / b_val * 100.0) if abs(b_val) > 1e-12 else None
            valid_deltas = [d for d in deltas.values() if d is not None]
            if len(valid_deltas) != len(detectors):
                direction = "INCOMPLETE"
            elif all(d < 0.0 for d in valid_deltas):
                direction = "CO_IMPROVED"
            elif all(d > 0.0 for d in valid_deltas):
                direction = "CO_WORSENED"
            elif all(abs(d) < 1e-12 for d in valid_deltas):
                direction = "TIED"
            else:
                direction = "DIVERGENT"
            by_metric[metric] = {
                "deltas_vs_baseline": deltas,
                "rel_pct_vs_baseline": rel_pcts,
                "direction": direction,
            }
        comparisons[cand] = by_metric

    # Per-aggregation pass/fail table across all variants (including real if present)
    all_vars = (["real"] if "real" in detector_summary else []) + variants
    agg_decisions: dict[str, dict[str, Any]] = {}
    for agg in ("median", "p95", "max", "top10_mean"):
        var_decisions: dict[str, Any] = {}
        for var in all_vars:
            per_det = {}
            vals = []
            for det in detectors:
                v = _get_val(var, det, agg)
                per_det[det] = {
                    "value": v,
                    "verdict": "UNKNOWN" if v is None else ("FAKE" if v >= threshold else "REAL"),
                }
                if v is not None:
                    vals.append(v)
            if len(vals) != len(detectors):
                joint_or = "UNKNOWN"
                joint_and = "UNKNOWN"
            else:
                # OR-gate (any detector flags >= threshold -> FAKE) is the stricter real-world KYC ensemble
                joint_or = "FAKE" if any(v >= threshold for v in vals) else "REAL"
                # AND-gate (all detectors flag >= threshold -> FAKE)
                joint_and = "FAKE" if all(v >= threshold for v in vals) else "REAL"
            var_decisions[var] = {
                "per_detector": per_det,
                "joint_any_detector_flags": joint_or,
                "joint_all_detectors_flag": joint_and,
                "worst_detector_pfake": max(vals) if vals else None,
            }
        # Ranking of swap variants under this aggregation:
        # Prioritize variants that achieve CO_IMPROVED vs baseline, then lower worst-case detector p_fake,
        # then lower mean across detectors.
        def _rank_key(v: str) -> tuple[int, float, float]:
            worst = var_decisions[v]["worst_detector_pfake"]
            d_vals = [_get_val(v, det, agg) for det in detectors]
            mean_d = float(np.mean([x for x in d_vals if x is not None])) if all(x is not None for x in d_vals) else float("inf")
            passed_strict = 0 if var_decisions[v]["joint_any_detector_flags"] == "REAL" else 1
            return (passed_strict, worst if worst is not None else float("inf"), mean_d)

        agg_decisions[agg] = {
            "variants": var_decisions,
            "swap_ranking_by_strict_gate": sorted(variants, key=_rank_key),
        }

    # Summarize co-directional improvement count over the 4 video aggregations
    co_improved_counts = {}
    for cand in variants:
        if cand == baseline:
            co_improved_counts[cand] = {"note": "baseline"}
            continue
        dirs = {agg: comparisons[cand][agg]["direction"] for agg in ("median", "p95", "max", "top10_mean")}
        co_improved_counts[cand] = {
            "by_aggregation": dirs,
            "co_improved_count": sum(1 for d in dirs.values() if d == "CO_IMPROVED"),
            "co_worsened_count": sum(1 for d in dirs.values() if d == "CO_WORSENED"),
            "divergent_count": sum(1 for d in dirs.values() if d == "DIVERGENT"),
        }

    return {
        "rule": "two_detectors_must_improve_in_same_direction",
        "baseline": baseline,
        "threshold": threshold,
        "detectors": detectors,
        "comparisons_vs_baseline": comparisons,
        "co_directional_summary": co_improved_counts,
        "aggregation_decisions": agg_decisions,
    }


# ---------------------------------------------------------------------------
# Remote scoring on tp5 (SSH + score_detectors.py; zero local torch)
# ---------------------------------------------------------------------------


def _run_cmd(cmd: list[str], check: bool = True) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(cmd, text=True, capture_output=True)
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"命令失败 (exit={proc.returncode}): {' '.join(cmd)}\n"
            f"--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
        )
    return proc


def ensure_remote_sequence(
    remote_host: str,
    local_score_dir: Path,
    remote_seq_dir: str,
    subdirs: list[str],
    expected_frames: int,
    force_sync: bool = False,
) -> dict[str, Any]:
    """确保 tp5 远端序列目录帧数齐全；若不齐全或强制同步则增量 rsync。"""
    def _remote_counts() -> dict[str, int]:
        script = "; ".join(
            f"echo {shlex.quote(d)}:$(ls {shlex.quote(remote_seq_dir)}/{shlex.quote(d)}/*.jpg 2>/dev/null | wc -l)"
            for d in subdirs
        )
        proc = _run_cmd(["ssh", "-o", "BatchMode=yes", remote_host, script])
        out: dict[str, int] = {}
        for line in proc.stdout.splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = int(v.strip())
        return out

    counts = _remote_counts()
    complete = all(counts.get(d, 0) >= expected_frames for d in subdirs)
    synced = False
    if force_sync or not complete:
        print(
            f"[remote] 远端 {remote_host}:{remote_seq_dir} 帧数 {counts} (期望每目录 {expected_frames})，执行增量 rsync...",
            flush=True,
        )
        _run_cmd(["ssh", "-o", "BatchMode=yes", remote_host, f"mkdir -p {shlex.quote(remote_seq_dir)}"])
        _run_cmd(
            [
                "rsync",
                "-az",
                f"{str(local_score_dir).rstrip('/')}/",
                f"{remote_host}:{remote_seq_dir.rstrip('/')}/",
            ]
        )
        synced = True
        counts = _remote_counts()
        if not all(counts.get(d, 0) >= expected_frames for d in subdirs):
            raise RuntimeError(
                f"同步后远端帧数仍不匹配: {counts} vs expected={expected_frames}"
            )
    else:
        print(f"[remote] 远端 {remote_host}:{remote_seq_dir} 帧数已齐全: {counts}", flush=True)
    return {"remote_seq_dir": remote_seq_dir, "counts": counts, "synced": synced}


def run_remote_scoring(
    remote_host: str,
    remote_bench_dir: str,
    remote_seq_dir: str,
    seq_tag: str,
    variants: list[str],
    detectors: list[str],
    weights_root: str,
    out_dir: Path,
    remote_threads: int = 32,
    reuse_remote_json: bool = False,
    expected_frames: int = 200,
) -> dict[str, Any]:
    """在 tp5 上为每个变体构造 real/ + fake/ 符号链接对并并行调用 score_detectors.py。"""
    det_arg = ",".join(detectors)
    out_dir.mkdir(parents=True, exist_ok=True)

    def _score_one(variant: str) -> dict[str, Any]:
        t0 = time.monotonic()
        pair_dir = f"{remote_bench_dir}/pairs-{seq_tag}-{variant}"
        remote_json = f"{remote_bench_dir}/video-eval-{seq_tag}-{variant}.json"
        local_json = out_dir / f"remote-{seq_tag}-{variant}.json"

        reused = False
        if reuse_remote_json:
            chk = _run_cmd(
                [
                    "ssh",
                    "-o",
                    "BatchMode=yes",
                    remote_host,
                    f"test -f {shlex.quote(remote_json)} && cat {shlex.quote(remote_json)}",
                ],
                check=False,
            )
            if chk.returncode == 0 and chk.stdout.strip():
                try:
                    parsed = json.loads(chk.stdout)
                    if all(
                        d in parsed
                        and "error" not in parsed[d]
                        and parsed[d].get("n_pairs") == expected_frames
                        for d in detectors
                    ):
                        local_json.write_text(chk.stdout, encoding="utf-8")
                        reused = True
                        return {
                            "variant": variant,
                            "pair_dir": pair_dir,
                            "remote_json": remote_json,
                            "local_json": str(local_json),
                            "reused": True,
                            "elapsed_sec": round(time.monotonic() - t0, 2),
                            "data": parsed,
                        }
                except json.JSONDecodeError:
                    pass

        remote_cmd = (
            f"set -euo pipefail; "
            f"mkdir -p {shlex.quote(pair_dir)}; "
            f"ln -sfn {shlex.quote(remote_seq_dir + '/real')} {shlex.quote(pair_dir + '/real')}; "
            f"ln -sfn {shlex.quote(remote_seq_dir + '/' + variant)} {shlex.quote(pair_dir + '/fake')}; "
            f"cd {shlex.quote(remote_bench_dir)} && "
            f"OMP_NUM_THREADS={int(remote_threads)} "
            f"MKL_NUM_THREADS={int(remote_threads)} "
            f"OPENBLAS_NUM_THREADS={int(remote_threads)} "
            f"./venv/bin/python measured/score_detectors.py "
            f"--pairs {shlex.quote(pair_dir)} "
            f"--weights-root {shlex.quote(weights_root)} "
            f"--detectors {shlex.quote(det_arg)} "
            f"--out {shlex.quote(remote_json)}"
        )
        print(f"[remote] 启动 {variant} 打分 ({det_arg}) -> {remote_host}:{remote_json}", flush=True)
        proc = _run_cmd(["ssh", "-o", "BatchMode=yes", remote_host, remote_cmd])
        raw = _run_cmd(
            ["ssh", "-o", "BatchMode=yes", remote_host, f"cat {shlex.quote(remote_json)}"]
        ).stdout
        local_json.write_text(raw, encoding="utf-8")
        elapsed = round(time.monotonic() - t0, 2)
        print(f"[remote] 完成 {variant} 打分，耗时 {elapsed}s", flush=True)
        for line in proc.stdout.strip().splitlines():
            print(f"  [{variant}] {line}", flush=True)
        return {
            "variant": variant,
            "pair_dir": pair_dir,
            "remote_json": remote_json,
            "local_json": str(local_json),
            "reused": reused,
            "elapsed_sec": elapsed,
            "stdout": proc.stdout.strip(),
            "data": json.loads(raw),
        }

    runs: dict[str, Any] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, len(variants))) as pool:
        futs = {pool.submit(_score_one, v): v for v in variants}
        for fut in concurrent.futures.as_completed(futs):
            res = fut.result()
            runs[res["variant"]] = res
    return runs


def parse_remote_detector_scores(
    remote_runs: dict[str, Any],
    frame_names: list[str],
    variants: list[str],
    detectors: list[str],
    threshold: float,
    segments: list[dict[str, Any]],
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, list[Optional[float]]]], dict[str, Any]]:
    """整理远端逐帧分数与 logit、校验 real 一致性、计算聚合统计、标定阈值与分动作段统计。"""
    per_frame_scores: dict[str, dict[str, list[Optional[float]]]] = {
        v: {} for v in ["real", *variants]
    }
    summary: dict[str, dict[str, Any]] = {v: {} for v in ["real", *variants]}
    real_consistency: dict[str, Any] = {}

    def _logit_agg(vals: list[Optional[float]]) -> dict[str, Any]:
        arr = finite_array(vals)
        if arr.size == 0:
            return {"mean": None, "std": None, "median": None, "p95": None, "max": None, "top10_mean": None}
        k = max(1, int(math.ceil(0.10 * arr.size)))
        return {
            "mean": float(np.mean(arr)),
            "std": float(np.std(arr, ddof=1)) if arr.size > 1 else 0.0,
            "median": float(np.percentile(arr, 50)),
            "p95": float(np.percentile(arr, 95)),
            "max": float(np.max(arr)),
            "top10_mean": float(np.mean(np.sort(arr)[::-1][:k])),
        }

    for det in detectors:
        real_series_by_run: dict[str, list[Optional[float]]] = {}
        real_logits_ref: list[Optional[float]] = []
        for var in variants:
            det_payload = remote_runs[var]["data"].get(det)
            if not det_payload or "error" in det_payload:
                err_msg = (det_payload or {}).get("error", "missing detector result")
                summary[var][det] = {"error": err_msg}
                per_frame_scores[var][det] = [None] * len(frame_names)
                continue

            row_map = {r["name"]: r for r in det_payload.get("rows", [])}
            r_scores: list[Optional[float]] = []
            f_scores: list[Optional[float]] = []
            r_logits: list[Optional[float]] = []
            f_logits: list[Optional[float]] = []
            for name in frame_names:
                row = row_map.get(name)
                if row is None:
                    r_scores.append(None)
                    f_scores.append(None)
                    r_logits.append(None)
                    f_logits.append(None)
                else:
                    rv = row.get("real")
                    fv = row.get("fake")
                    meta = row.get("meta") or {}
                    rl = meta.get("real.logit")
                    fl = meta.get("fake.logit")
                    r_scores.append(float(rv) if rv is not None and math.isfinite(float(rv)) else None)
                    f_scores.append(float(fv) if fv is not None and math.isfinite(float(fv)) else None)
                    r_logits.append(float(rl) if rl is not None and math.isfinite(float(rl)) else None)
                    f_logits.append(float(fl) if fl is not None and math.isfinite(float(fl)) else None)

            real_series_by_run[var] = r_scores
            if not real_logits_ref:
                real_logits_ref = r_logits
            per_frame_scores[var][det] = f_scores

            agg = aggregate_detector_scores(f_scores, threshold=threshold)
            agg["auc_pfake_vs_real"] = det_payload.get("auc_pfake")
            agg["logits"] = _logit_agg(f_logits)
            agg["by_segment"] = {
                seg["name"]: aggregate_detector_scores(
                    f_scores[seg["start"] : seg["end"]], threshold=threshold
                )
                for seg in segments
            }
            summary[var][det] = agg

        if real_series_by_run:
            ref_var = next(iter(real_series_by_run))
            ref_real = real_series_by_run[ref_var]
            per_frame_scores["real"][det] = ref_real
            max_diff = 0.0
            for other_var, other_real in real_series_by_run.items():
                if other_var == ref_var:
                    continue
                for a, b in zip(ref_real, other_real):
                    if a is not None and b is not None:
                        max_diff = max(max_diff, abs(a - b))
            real_consistency[det] = {
                "reference_run": ref_var,
                "runs_checked": sorted(real_series_by_run.keys()),
                "max_abs_diff": float(max_diff),
            }
            real_agg = aggregate_detector_scores(ref_real, threshold=threshold)
            real_agg["auc_pfake_vs_real"] = None
            real_agg["logits"] = _logit_agg(real_logits_ref)
            real_agg["by_segment"] = {
                seg["name"]: aggregate_detector_scores(
                    ref_real[seg["start"] : seg["end"]], threshold=threshold
                )
                for seg in segments
            }
            summary["real"][det] = real_agg

            # Real-calibrated thresholds (real_p95 and real_max on the same H.264 domain)
            r_p95 = real_agg["aggregations"]["p95"]["value"]
            r_max = real_agg["aggregations"]["max"]["value"]
            for var in ["real", *variants]:
                d_entry = summary[var].get(det)
                if not d_entry or "error" in d_entry:
                    continue
                arr = finite_array(per_frame_scores[var][det])
                cal: dict[str, Any] = {}
                for cname, thr_val in (("real_p95", r_p95), ("real_max", r_max)):
                    if thr_val is None or arr.size == 0:
                        cal[cname] = {"threshold": thr_val, "over_count": None, "aggregations": {}}
                        continue
                    cal[cname] = {
                        "threshold": thr_val,
                        "over_count": int(np.sum(arr > thr_val)),
                        "over_rate": float(np.sum(arr > thr_val) / arr.size),
                        "aggregations": {
                            ak: ("FAKE" if (d_entry["aggregations"][ak]["value"] or 0.0) > thr_val else "REAL")
                            for ak in ("median", "p95", "max", "top10_mean")
                        },
                    }
                d_entry["calibrated_against_real"] = cal
        else:
            summary["real"][det] = {"error": "no successful remote runs"}
            per_frame_scores["real"][det] = [None] * len(frame_names)

    return summary, per_frame_scores, real_consistency


# ---------------------------------------------------------------------------
# Local temporal + identity evaluation (full-res, pure cv2/numpy/onnx)
# ---------------------------------------------------------------------------


def compute_local_temporal_and_identity(
    seq_dir: Path,
    manifest: dict[str, Any],
    variants: list[str],
    models_dir: Path,
    source_face_path: Path,
    scrfd_provider: str,
    segments: list[dict[str, Any]],
    cut_transitions: set[int],
) -> tuple[dict[str, Any], dict[str, Any]]:
    """在本机全分辨率序列上计算身份余弦、缝合带抖动、亮度 AE 漂移与高频能量时序。"""
    from camera.live.models import ArcFaceEncoder, SCRFDDetector

    records = manifest["records"]
    all_vars = ["real", *variants]
    mask_specs: dict[str, list[float]] = manifest.get("mask") or {}

    print(f"[local] 加载 SCRFD ({scrfd_provider}) 与 ArcFace (cpu)...", flush=True)
    det = SCRFDDetector(str(models_dir / "det_10g.onnx"), provider=scrfd_provider)
    arc = ArcFaceEncoder(str(models_dir / "w600k_r50.onnx"), provider="cpu")

    src_img = cv2.imread(str(source_face_path), cv2.IMREAD_COLOR)
    if src_img is None:
        raise FileNotFoundError(f"无法读取目标身份图 source_face: {source_face_path}")
    src_face = det.detect_largest(src_img)
    if src_face is None:
        raise RuntimeError(f"目标身份图未检测到人脸: {source_face_path}")
    src_emb = arc.embed(src_img, src_face.kps)

    # Per-frame accumulators
    cos_series: dict[str, list[Optional[float]]] = {v: [] for v in all_vars}
    luma_series: dict[str, list[float]] = {v: [] for v in all_vars}
    hf_series: dict[str, list[float]] = {v: [] for v in all_vars}
    beta_series: dict[str, list[float]] = {v: [] for v in all_vars}

    # Transition accumulators (length = N - 1)
    seam_bbox_diff_mean: dict[str, list[float]] = {v: [] for v in all_vars}
    seam_bbox_diff_spatial_std: dict[str, list[float]] = {v: [] for v in all_vars}
    seam_bbox_paired_resid: dict[str, list[float]] = {v: [] for v in all_vars}
    seam_bbox_ring_pixels: list[int] = []

    # Own-mask seam ring (for partial variants present in manifest['mask'])
    own_mask_vars = [v for v in variants if v in mask_specs]
    seam_own_var_diff: dict[str, list[float]] = {v: [] for v in own_mask_vars}
    seam_own_real_diff: dict[str, list[float]] = {v: [] for v in own_mask_vars}
    seam_own_paired_resid: dict[str, list[float]] = {v: [] for v in own_mask_vars}

    prev_grays: dict[str, np.ndarray] = {}
    t0 = time.monotonic()
    n_frames = len(records)

    for idx, rec in enumerate(records):
        name = rec["name"]
        bbox = rec["bbox"]
        cur_grays: dict[str, np.ndarray] = {}

        for v in all_vars:
            img_path = seq_dir / v / name
            bgr = cv2.imread(str(img_path), cv2.IMREAD_COLOR)
            if bgr is None:
                raise FileNotFoundError(f"缺少图像帧: {img_path}")

            gray_u8 = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
            gray_f = gray_u8.astype(np.float32)
            cur_grays[v] = gray_f

            # 1) Identity cosine
            face = det.detect_largest(bgr)
            if face is not None:
                emb = arc.embed(bgr, face.kps)
                cos_series[v].append(float(np.dot(emb, src_emb)))
            else:
                cos_series[v].append(None)

            # 2) Global luma mean
            luma_series[v].append(float(np.mean(gray_f)))

            # 3) High-frequency energy ratio (reusing forensic_pure.compute_radial_spectrum_stats)
            spec = compute_radial_spectrum_stats(bgr)
            hf_series[v].append(float(spec["high_freq_energy_ratio"]))
            beta_series[v].append(float(spec["spectral_slope_beta"]))

        # 4) Seam-band temporal frame difference (t-1 -> t)
        if idx > 0:
            shape_hw = cur_grays["real"].shape
            ring_bbox = build_ellipse_ring_mask(
                shape_hw, bbox, inner_scale=0.80, outer_scale=1.15, axis_factors=(0.5, 0.5)
            )
            seam_bbox_ring_pixels.append(int(np.count_nonzero(ring_bbox)))
            real_signed_diff = cur_grays["real"][ring_bbox] - prev_grays["real"][ring_bbox]
            for v in all_vars:
                v_signed_diff = cur_grays[v][ring_bbox] - prev_grays[v][ring_bbox]
                v_abs_diff = np.abs(v_signed_diff)
                seam_bbox_diff_mean[v].append(float(np.mean(v_abs_diff)))
                seam_bbox_diff_spatial_std[v].append(float(np.std(v_abs_diff)))
                seam_bbox_paired_resid[v].append(float(np.mean(np.abs(v_signed_diff - real_signed_diff))))

            # Variant-specific own mask ring (inner 0.80x, outer 1.15x of variant's own mask semi-axes)
            for v in own_mask_vars:
                ax_f, ay_f = float(mask_specs[v][0]), float(mask_specs[v][1])
                ring_own = build_ellipse_ring_mask(
                    shape_hw, bbox, inner_scale=0.80, outer_scale=1.15, axis_factors=(ax_f, ay_f)
                )
                r_diff = cur_grays["real"][ring_own] - prev_grays["real"][ring_own]
                v_diff = cur_grays[v][ring_own] - prev_grays[v][ring_own]
                seam_own_real_diff[v].append(float(np.mean(np.abs(r_diff))))
                seam_own_var_diff[v].append(float(np.mean(np.abs(v_diff))))
                seam_own_paired_resid[v].append(float(np.mean(np.abs(v_diff - r_diff))))

        prev_grays = cur_grays
        if (idx + 1) % 50 == 0 or (idx + 1) == n_frames:
            print(
                f"[local] 进度 {idx + 1}/{n_frames} 帧，耗时 {time.monotonic() - t0:.1f}s",
                flush=True,
            )

    # Aggregate local metrics into structured summary
    identity_summary: dict[str, Any] = {}
    seam_bbox_summary: dict[str, Any] = {}
    seam_own_summary: dict[str, Any] = {}
    luma_summary: dict[str, Any] = {}
    hf_summary: dict[str, Any] = {}

    for v in all_vars:
        # Identity
        cos_vals = cos_series[v]
        cos_abs_diffs: list[Optional[float]] = [
            abs(cos_vals[i] - cos_vals[i - 1])
            if (cos_vals[i] is not None and cos_vals[i - 1] is not None)
            else None
            for i in range(1, n_frames)
        ]
        identity_summary[v] = {
            **summarize_series(cos_vals),
            "abs_diff": summarize_transitions(cos_abs_diffs, cut_transitions, segments),
            "by_segment": {
                seg["name"]: summarize_series(cos_vals[seg["start"] : seg["end"]])
                for seg in segments
            },
        }

        # Seam band (unified bbox ring)
        seam_bbox_summary[v] = {
            "frame_diff_mean": summarize_transitions(seam_bbox_diff_mean[v], cut_transitions, segments),
            "frame_diff_spatial_std": summarize_transitions(seam_bbox_diff_spatial_std[v], cut_transitions, segments),
            "paired_temporal_residual_vs_real": summarize_transitions(
                seam_bbox_paired_resid[v], cut_transitions, segments
            ),
        }

        # Luma / AE drift
        l_vals = luma_series[v]
        l_signed_diff = [l_vals[i] - l_vals[i - 1] for i in range(1, n_frames)]
        l_abs_diff = [abs(x) for x in l_signed_diff]
        l_real_signed = [luma_series["real"][i] - luma_series["real"][i - 1] for i in range(1, n_frames)]
        l_paired_resid = [abs(a - b) for a, b in zip(l_signed_diff, l_real_signed)]
        luma_summary[v] = {
            "luma_level": summarize_series(l_vals),
            "first_diff_signed": summarize_transitions(l_signed_diff, cut_transitions, segments),
            "first_diff_abs": summarize_transitions(l_abs_diff, cut_transitions, segments),
            "paired_diff_residual_vs_real": summarize_transitions(l_paired_resid, cut_transitions, segments),
        }

        # High-frequency energy ratio
        hf_vals = hf_series[v]
        hf_abs_diff = [abs(hf_vals[i] - hf_vals[i - 1]) for i in range(1, n_frames)]
        hf_summary[v] = {
            "hf_ratio": summarize_series(hf_vals),
            "spectral_slope_beta": summarize_series(beta_series[v]),
            "hf_first_diff_abs": summarize_transitions(hf_abs_diff, cut_transitions, segments),
            "by_segment": {
                seg["name"]: summarize_series(hf_vals[seg["start"] : seg["end"]])
                for seg in segments
            },
        }

    # Add explicit delta vs real comparisons for seam, luma, hf
    for scope in ("all_transitions", "within_segment_no_cuts"):
        r_mean = seam_bbox_summary["real"]["frame_diff_mean"][scope]["mean"]
        r_std = seam_bbox_summary["real"]["frame_diff_mean"][scope]["std"]
        for v in all_vars:
            cur = seam_bbox_summary[v]["frame_diff_mean"][scope]
            cur["delta_vs_real_mean"] = (cur["mean"] - r_mean) if (cur["mean"] is not None and r_mean is not None) else None
            cur["rel_pct_vs_real_mean"] = (
                ((cur["mean"] - r_mean) / r_mean * 100.0)
                if (cur["mean"] is not None and r_mean is not None and r_mean > 1e-12)
                else None
            )
            cur["delta_vs_real_std"] = (cur["std"] - r_std) if (cur["std"] is not None and r_std is not None) else None

        lr_mean = luma_summary["real"]["first_diff_abs"][scope]["mean"]
        lr_std = luma_summary["real"]["first_diff_signed"][scope]["std"]
        for v in all_vars:
            luma_summary[v]["first_diff_abs"][scope]["delta_vs_real_mean"] = (
                luma_summary[v]["first_diff_abs"][scope]["mean"] - lr_mean
            )
            luma_summary[v]["first_diff_signed"][scope]["delta_vs_real_std"] = (
                luma_summary[v]["first_diff_signed"][scope]["std"] - lr_std
            )

    r_hf_mean = hf_summary["real"]["hf_ratio"]["mean"]
    for v in all_vars:
        hf_summary[v]["hf_ratio"]["delta_vs_real_mean"] = hf_summary[v]["hf_ratio"]["mean"] - r_hf_mean
        hf_summary[v]["hf_ratio"]["ratio_vs_real_mean"] = (
            hf_summary[v]["hf_ratio"]["mean"] / r_hf_mean if r_hf_mean > 1e-12 else None
        )

    for v in own_mask_vars:
        v_tr = summarize_transitions(seam_own_var_diff[v], cut_transitions, segments)
        r_tr = summarize_transitions(seam_own_real_diff[v], cut_transitions, segments)
        res_tr = summarize_transitions(seam_own_paired_resid[v], cut_transitions, segments)
        for scope in ("all_transitions", "within_segment_no_cuts"):
            vm = v_tr[scope]["mean"]
            rm = r_tr[scope]["mean"]
            v_tr[scope]["real_same_ring_mean"] = rm
            v_tr[scope]["real_same_ring_std"] = r_tr[scope]["std"]
            v_tr[scope]["delta_vs_real_mean"] = vm - rm
            v_tr[scope]["rel_pct_vs_real_mean"] = ((vm - rm) / rm * 100.0) if rm > 1e-12 else None
            v_tr[scope]["delta_vs_real_std"] = v_tr[scope]["std"] - r_tr[scope]["std"]
        seam_own_summary[v] = {
            "mask_spec": mask_specs[v],
            "ring_scales": [0.80, 1.15],
            "frame_diff_mean": v_tr,
            "paired_temporal_residual_vs_real": res_tr,
        }

    local_summary = {
        "source_face": str(source_face_path),
        "frames": n_frames,
        "ring_geometry_bbox": {
            "axis_factors": [0.5, 0.5],
            "inner_scale": 0.80,
            "outer_scale": 1.15,
            "mean_ring_pixels": float(np.mean(seam_bbox_ring_pixels)) if seam_bbox_ring_pixels else 0.0,
        },
        "identity_arcface": identity_summary,
        "seam_band_jitter_bbox": seam_bbox_summary,
        "seam_band_jitter_own_mask": seam_own_summary,
        "luma_ae_drift": luma_summary,
        "hf_energy_temporal": hf_summary,
    }
    per_frame_local = {
        "identity_cos": cos_series,
        "luma_mean": luma_series,
        "hf_ratio": hf_series,
        "spectral_slope_beta": beta_series,
        "seam_bbox_diff_mean": seam_bbox_diff_mean,
        "seam_bbox_paired_resid": seam_bbox_paired_resid,
    }
    return local_summary, per_frame_local


# ---------------------------------------------------------------------------
# Markdown summary rendering
# ---------------------------------------------------------------------------


def _fmt(v: Optional[float], digits: int = 4) -> str:
    if v is None or not math.isfinite(v):
        return "N/A"
    return f"{v:.{digits}f}"


def _fmt_prob(v: Optional[float]) -> str:
    """对概率值自适应格式：>= 1e-3 用 4 位小数，< 1e-3 用科学计数法避免显示成 0.0000。"""
    if v is None or not math.isfinite(v):
        return "N/A"
    av = abs(v)
    if av == 0.0:
        return "0"
    if av < 1e-3:
        return f"{v:.2e}"
    return f"{v:.4f}"


def _fmt_signed_prob(v: Optional[float]) -> str:
    if v is None or not math.isfinite(v):
        return "N/A"
    sign = "+" if v > 0 else ""
    return f"{sign}{_fmt_prob(v)}"


def render_markdown_summary(report: dict[str, Any]) -> str:
    variants = report["variants"]
    all_vars = ["real", *variants]
    detectors = report["detectors"]
    det_sum = report["detectors_summary"]
    loc = report["local_metrics"]
    verdict = report["verdict"]
    thr = verdict["threshold"]

    lines: list[str] = []
    lines.append(f"# 视频级换脸评测摘要（{report['sequence_name']}，{report['frames']} 帧）")
    lines.append("")
    lines.append(f"- 全分辨率序列：`{report['seq_dir']}`")
    lines.append(f"- 远端打分目录：`{report['remote_sync']['remote_seq_dir']}`（宿主 `{report['remote_host']}`）")
    lines.append(f"- 固定判定阈值：`p_fake >= {thr:.2f}` 判假（FAKE），`< {thr:.2f}` 判真（REAL）")
    if report["segments"]:
        seg_str = ", ".join(f"{s['name']}[{s['start']}..{s['end']-1}]" for s in report["segments"])
        lines.append(f"- 动作分段：{seg_str}（去切点统计排除切点目标帧 {report['cut_transition_target_frames']}）")
    lines.append("")

    # Table 1: Detection & Aggregation
    lines.append("## 1. 逐帧检测与视频级聚合判定（UFD & RINE）")
    lines.append("")
    lines.append(
        "| 变体 | 检测器 | AUC(vs real) | mean (logit) | >0.5帧 | median | p95 | max | top10%-mean |"
    )
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for var in all_vars:
        for det in detectors:
            d = det_sum[var][det]
            if "error" in d:
                lines.append(f"| {var} | {det} | ERR | ERR | ERR | ERR | ERR | ERR | ERR |")
                continue
            ag = d["aggregations"]
            lg = (d.get("logits") or {}).get("mean")
            over_s = f"{d['over_threshold_count']}/{d['n_valid']}"
            auc_s = "—" if var == "real" else _fmt(d.get("auc_pfake_vs_real"), 4)
            lines.append(
                f"| {var} | {det} | {auc_s} | {_fmt_prob(d['mean'])} ({_fmt(lg, 2)}) | {over_s} | "
                f"{_fmt_prob(ag['median']['value'])} ({ag['median']['verdict']}) | "
                f"{_fmt_prob(ag['p95']['value'])} ({ag['p95']['verdict']}) | "
                f"{_fmt_prob(ag['max']['value'])} ({ag['max']['verdict']}) | "
                f"{_fmt_prob(ag['top10_mean']['value'])} ({ag['top10_mean']['verdict']}) |"
            )
    lines.append("")

    # Table 2: Dual-detector co-directional rule
    lines.append("## 2. 双检测器同向改善检验（基准：full）")
    lines.append("")
    lines.append("| 候选变体 | 聚合指标 | ΔUFD (vs full) | ΔRINE (vs full) | 规则判定 |")
    lines.append("|---|---|---:|---:|---|")
    for cand, by_m in verdict["comparisons_vs_baseline"].items():
        for metric in ("mean", "median", "p95", "max", "top10_mean"):
            row = by_m[metric]
            du = row["deltas_vs_baseline"].get("universal_fake_detect")
            dr = row["deltas_vs_baseline"].get("rine_4class")
            lines.append(
                f"| {cand} | {metric} | {_fmt_signed_prob(du)} | "
                f"{_fmt_signed_prob(dr)} | {row['direction']} |"
            )
    lines.append("")

    # Table 3: Identity & Temporal metrics
    lines.append("## 3. 身份与时序自然度（全分辨率 1280×720）")
    lines.append("")
    lines.append(
        "| 变体 | ArcFace mean±std (min) | 缝合带帧差 mean±std（去切点） | Δ缝合带 vs real | 配对缝合残差 mean（去切点） | AE |Δluma| mean（去切点） | hf_ratio mean±std |"
    )
    lines.append("|---|---:|---:|---:|---:|---:|---:|")
    for var in all_vars:
        ide = loc["identity_arcface"][var]
        sb = loc["seam_band_jitter_bbox"][var]["frame_diff_mean"]["within_segment_no_cuts"]
        pr = loc["seam_band_jitter_bbox"][var]["paired_temporal_residual_vs_real"]["within_segment_no_cuts"]
        ae = loc["luma_ae_drift"][var]["first_diff_abs"]["within_segment_no_cuts"]
        hf = loc["hf_energy_temporal"][var]["hf_ratio"]
        delta_sb = sb["delta_vs_real_mean"]
        delta_sb_s = "—" if var == "real" else f"{'+' if (delta_sb or 0) > 0 else ''}{_fmt(delta_sb, 4)} ({_fmt(sb['rel_pct_vs_real_mean'], 2)}%)"
        lines.append(
            f"| {var} | {_fmt(ide['mean'], 4)}±{_fmt(ide['std'], 4)} ({_fmt(ide['min'], 4)}) | "
            f"{_fmt(sb['mean'], 4)}±{_fmt(sb['std'], 4)} | {delta_sb_s} | "
            f"{_fmt(pr['mean'], 4)} | {_fmt(ae['mean'], 4)} | "
            f"{_fmt(hf['mean'], 5)}±{_fmt(hf['std'], 5)} |"
        )
    lines.append("")

    own_seams = loc.get("seam_band_jitter_own_mask") or {}
    if own_seams:
        lines.append("## 3b. 局部融合自有掩膜缝合带抖动（内 0.80× / 外 1.15× 各自掩膜半轴，去切点）")
        lines.append("")
        lines.append("| 变体 | 掩膜参数 | 变体环带帧差 mean±std | 同环带 real mean | Δ vs real | 配对残差 mean |")
        lines.append("|---|---|---:|---:|---:|---:|")
        for var, obj in own_seams.items():
            wc = obj["frame_diff_mean"]["within_segment_no_cuts"]
            pr = obj["paired_temporal_residual_vs_real"]["within_segment_no_cuts"]
            lines.append(
                f"| {var} | {obj['mask_spec']} | {_fmt(wc['mean'], 4)}±{_fmt(wc['std'], 4)} | "
                f"{_fmt(wc['real_same_ring_mean'], 4)} | "
                f"+{_fmt(wc['delta_vs_real_mean'], 4)} (+{_fmt(wc['rel_pct_vs_real_mean'], 2)}%) | "
                f"{_fmt(pr['mean'], 4)} |"
            )
        lines.append("")

    # Table 4: Aggregation pass/fail summary (fixed 0.50 + real-calibrated thresholds)
    lines.append("## 4. 聚合方式判定矩阵（固定阈值 0.50 与真机标定阈值）")
    lines.append("")
    lines.append("| 聚合方式 | real | " + " | ".join(variants) + " | 严控排序（0.50阈值） |")
    lines.append("|---|---|" + "|".join(["---"] * len(variants)) + "|---|")
    for agg in ("median", "p95", "max", "top10_mean"):
        ad = verdict["aggregation_decisions"][agg]
        cells = [ad["variants"][v]["joint_any_detector_flags"] for v in all_vars]
        rank_s = " > ".join(ad["swap_ranking_by_strict_gate"])
        lines.append(f"| {agg} | " + " | ".join(cells) + f" | {rank_s} |")
    lines.append("")

    lines.append("### 真机分布标定阈值下（real_p95 / real_max）的逐检测器越线与聚合判定")
    lines.append("")
    lines.append("| 检测器 | 变体 | >real_p95帧 | >real_max帧 | real_max 阈值下 (median / p95 / max / top10%) |")
    lines.append("|---|---|---:|---:|---|")
    for det in detectors:
        for var in all_vars:
            cal = (det_sum[var].get(det) or {}).get("calibrated_against_real") or {}
            c95 = cal.get("real_p95") or {}
            cmax = cal.get("real_max") or {}
            ag_m = cmax.get("aggregations") or {}
            verdict_str = " / ".join(ag_m.get(k, "N/A") for k in ("median", "p95", "max", "top10_mean"))
            lines.append(
                f"| {det} | {var} | {c95.get('over_count', 'N/A')}/{report['frames']} | "
                f"{cmax.get('over_count', 'N/A')}/{report['frames']} | {verdict_str} |"
            )
    lines.append("")

    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Main CLI
# ---------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description="视频级换脸评测器（远端 tp5 检测 + 本机时序/身份）")
    ap.add_argument("--seq-dir", required=True, help="全分辨率序列目录（含 manifest.json, real/, 变体目录）")
    ap.add_argument("--score-dir", default=None, help="供远端打分的压缩序列目录（默认自动检测 <seq-dir>-score）")
    ap.add_argument("--variants", default=None, help="逗号分隔变体名（默认取 manifest.json['variants']）")
    ap.add_argument("--source-face", default=None, help="目标身份照片路径（默认取 manifest.json['source_face']）")
    ap.add_argument("--models", default=str(Path.home() / "faceswap" / "models"), help="本机 ONNX 模型目录")
    ap.add_argument("--provider", default="coreml", help="SCRFD ONNX Runtime provider（ArcFace 固定 cpu）")
    ap.add_argument("--remote-host", default="tp5", help="远端 torch 宿主机 SSH 别名")
    ap.add_argument("--remote-bench-dir", default="/root/kyc-bench", help="远端 kyc-bench 目录")
    ap.add_argument("--remote-seq-dir", default=None, help="远端序列目录（默认 <remote-bench-dir>/<score-dir.name>）")
    ap.add_argument("--weights-root", default="/root/kyc-bench/weights", help="远端检测器权重根目录")
    ap.add_argument("--detectors", default="universal_fake_detect,rine_4class", help="远端检测器列表")
    ap.add_argument("--remote-threads", type=int, default=32, help="远端每个 score_detectors 进程线程数")
    ap.add_argument("--sync-remote", action="store_true", help="强制增量同步 score-dir 到远端")
    ap.add_argument("--reuse-remote-json", action="store_true", help="若远端已有帧数匹配的 JSON 则直接复用")
    ap.add_argument("--threshold", type=float, default=0.5, help="p_fake 判假阈值")
    ap.add_argument("--out-dir", default=".tmp/video-eval", help="本机 JSON 与摘要输出目录")
    ap.add_argument("--out-json", default=None, help="总报告 JSON 路径（默认 <out-dir>/<seq>-video-eval.json）")
    ap.add_argument("--out-md", default=None, help="Markdown 表格摘要路径（默认 <out-dir>/<seq>-summary.md）")
    args = ap.parse_args()

    seq_dir = Path(args.seq_dir).expanduser().resolve()
    manifest_path = seq_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"缺少 manifest.json: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    variants = (
        [v.strip() for v in args.variants.split(",") if v.strip()]
        if args.variants
        else list(manifest.get("variants") or [])
    )
    if not variants:
        raise ValueError("未找到待测变体（manifest['variants'] 为空且未传 --variants）")

    detectors = [d.strip() for d in args.detectors.split(",") if d.strip()]
    records = manifest.get("records") or []
    frame_names = [r["name"] for r in records]
    n_frames = len(frame_names)
    if n_frames == 0:
        raise ValueError("manifest['records'] 为空")

    # Auto-detect score-dir
    if args.score_dir:
        score_dir = Path(args.score_dir).expanduser().resolve()
    else:
        auto_score = seq_dir.parent / f"{seq_dir.name}-score"
        score_dir = auto_score if auto_score.is_dir() else seq_dir

    remote_seq_dir = args.remote_seq_dir or f"{args.remote_bench_dir.rstrip('/')}/{score_dir.name}"
    source_face_path = Path(args.source_face or manifest["source_face"]).expanduser()
    models_dir = Path(args.models).expanduser()
    out_dir = Path(args.out_dir).expanduser()
    out_dir.mkdir(parents=True, exist_ok=True)

    seq_tag = seq_dir.name
    out_json = Path(args.out_json).expanduser() if args.out_json else (out_dir / f"{seq_tag}-video-eval.json")
    out_md = Path(args.out_md).expanduser() if args.out_md else (out_dir / f"{seq_tag}-summary.md")

    segments, cut_transitions = infer_video_segments(manifest, n_frames)
    t_total = time.monotonic()

    # Step 1: Ensure remote sequence is complete
    remote_sync = ensure_remote_sequence(
        remote_host=args.remote_host,
        local_score_dir=score_dir,
        remote_seq_dir=remote_seq_dir,
        subdirs=["real", *variants],
        expected_frames=n_frames,
        force_sync=args.sync_remote,
    )

    # Step 2: Run remote tp5 scoring and local full-res metrics in parallel!
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        fut_remote = pool.submit(
            run_remote_scoring,
            args.remote_host,
            args.remote_bench_dir,
            remote_seq_dir,
            seq_tag,
            variants,
            detectors,
            args.weights_root,
            out_dir,
            args.remote_threads,
            args.reuse_remote_json,
            n_frames,
        )
        fut_local = pool.submit(
            compute_local_temporal_and_identity,
            seq_dir,
            manifest,
            variants,
            models_dir,
            source_face_path,
            args.provider,
            segments,
            cut_transitions,
        )
        remote_runs = fut_remote.result()
        local_summary, per_frame_local = fut_local.result()

    # Step 3: Parse remote scores & evaluate dual-detector rules
    det_summary, per_frame_det, real_consistency = parse_remote_detector_scores(
        remote_runs=remote_runs,
        frame_names=frame_names,
        variants=variants,
        detectors=detectors,
        threshold=args.threshold,
        segments=segments,
    )
    verdict = evaluate_dual_detector_rule(
        detector_summary=det_summary,
        variants=variants,
        detectors=detectors,
        baseline="full" if "full" in variants else variants[0],
        threshold=args.threshold,
    )

    report = {
        "sequence_name": seq_tag,
        "seq_dir": str(seq_dir),
        "score_dir": str(score_dir),
        "remote_host": args.remote_host,
        "remote_sync": remote_sync,
        "remote_artifacts": {
            v: {
                "pair_dir": remote_runs[v]["pair_dir"],
                "remote_json": remote_runs[v]["remote_json"],
                "local_json": remote_runs[v]["local_json"],
                "reused": remote_runs[v]["reused"],
                "elapsed_sec": remote_runs[v]["elapsed_sec"],
            }
            for v in variants
        },
        "frames": n_frames,
        "frame_names": frame_names,
        "variants": variants,
        "mask_specs": manifest.get("mask") or {},
        "detectors": detectors,
        "segments": segments,
        "cut_transition_target_frames": sorted(cut_transitions),
        "real_score_consistency": real_consistency,
        "detectors_summary": det_summary,
        "local_metrics": local_summary,
        "verdict": verdict,
        "per_frame": {
            "detectors_pfake": per_frame_det,
            **per_frame_local,
        },
        "total_elapsed_sec": round(time.monotonic() - t_total, 2),
    }

    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    md_text = render_markdown_summary(report)
    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(md_text, encoding="utf-8")

    print("\n" + md_text, flush=True)
    print(f"json -> {out_json}")
    print(f"md   -> {out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
