#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Unified offline dataset QA & adversarial robustness benchmark runner.

Usage:
  python detector_bench.py --data data/ --out reports/20261211T170000Z_gestures_face

Features:
  - Executes every detector registered in detectors/registry.py via unified
    detect(img) -> {"score": float, "label": str, "meta": {...}} interface.
  - Per-detector failure isolation: unavailable weights or per-sample runtime
    exceptions are logged to errors.json without aborting the batch.
  - Deterministic inference (fixed seeds, sorted sample order, eval mode).
  - Emits run_config.json, per_sample.csv, metrics_summary.json, errors.json,
    and report.md.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import importlib.metadata
import json
import math
import os
import platform
import random
import sys
import traceback
from pathlib import Path
from typing import Any, Optional

os.environ.setdefault("CUBLAS_WORKSPACE_CONFIG", ":4096:8")
os.environ.setdefault("HF_HUB_OFFLINE", "1")
os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import cv2
import numpy as np
from scipy import stats as sp_stats
from sklearn.metrics import roc_auc_score, roc_curve
import torch

from detectors import BaseDetector, REGISTRY, create_detector, list_detectors
from detectors.base import sha256_file
from detectors.face_preproc import SCRFDDetector, fallback_center_box


def set_deterministic(seed: int = 0) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.backends.cudnn.deterministic = True
    torch.backends.cudnn.benchmark = False
    try:
        torch.use_deterministic_algorithms(True, warn_only=True)
    except Exception:
        pass


def summarize_array(vals: np.ndarray) -> dict[str, float]:
    vals = vals[np.isfinite(vals)]
    if vals.size == 0:
        return {
            "n": 0,
            "mean": float("nan"),
            "std": float("nan"),
            "median": float("nan"),
            "p10": float("nan"),
            "p90": float("nan"),
        }
    return {
        "n": int(vals.size),
        "mean": float(np.mean(vals)),
        "std": float(np.std(vals, ddof=1)) if vals.size > 1 else 0.0,
        "median": float(np.median(vals)),
        "p10": float(np.quantile(vals, 0.10)),
        "p90": float(np.quantile(vals, 0.90)),
    }


def compute_eer(y_true: np.ndarray, y_score: np.ndarray) -> tuple[float, float]:
    fpr, tpr, thresholds = roc_curve(y_true, y_score)
    fnr = 1.0 - tpr
    diff = fpr - fnr

    def _safe_thr(i0: int, i1: int, t: float) -> float:
        t0 = float(thresholds[i0])
        t1 = float(thresholds[i1])
        if math.isfinite(t0) and math.isfinite(t1):
            return float(t0 + t * (t1 - t0))
        if math.isfinite(t1):
            return t1
        if math.isfinite(t0):
            return t0
        return float(np.median(y_score))

    for i in range(len(diff) - 1):
        if diff[i] == 0.0:
            thr = float(thresholds[i]) if math.isfinite(float(thresholds[i])) else _safe_thr(i, i + 1, 1.0)
            return float(fpr[i]), thr
        if (diff[i] < 0.0 < diff[i + 1]) or (diff[i] > 0.0 > diff[i + 1]):
            t = abs(diff[i]) / (abs(diff[i]) + abs(diff[i + 1]))
            eer = float(fpr[i] + t * (fpr[i + 1] - fpr[i]))
            thr = _safe_thr(i, i + 1, t)
            return eer, thr
    idx = int(np.nanargmin(np.abs(diff)))
    thr = float(thresholds[idx]) if math.isfinite(float(thresholds[idx])) else float(np.median(y_score))
    return float(0.5 * (fpr[idx] + fnr[idx])), thr


def compute_detector_metrics(
    scores_bf: np.ndarray,
    scores_syn: np.ndarray,
    *,
    higher_is_real: Optional[bool],
) -> dict[str, Any]:
    bf = scores_bf[np.isfinite(scores_bf)]
    syn = scores_syn[np.isfinite(scores_syn)]
    if bf.size == 0 or syn.size == 0:
        return {"status": "empty"}

    # Orient binary metrics: if higher_is_real is None (statistical metric), orient by observed mean shift
    # while still reporting raw AUC with bona_fide=0, synthetic=1.
    effective_higher_is_real = higher_is_real
    if effective_higher_is_real is None:
        y_true_raw = np.concatenate([np.zeros(bf.size, dtype=np.int32), np.ones(syn.size, dtype=np.int32)])
        y_score_raw = np.concatenate([bf, syn])
        raw_auc = float(roc_auc_score(y_true_raw, y_score_raw))
        effective_higher_is_real = raw_auc < 0.5
        oriented_auc = float(max(raw_auc, 1.0 - raw_auc))
        y_true = np.concatenate([np.ones(bf.size, dtype=np.int32), np.zeros(syn.size, dtype=np.int32)]) if effective_higher_is_real else y_true_raw
        y_score = np.concatenate([bf, syn])
    elif effective_higher_is_real:
        y_true = np.concatenate([np.ones(bf.size, dtype=np.int32), np.zeros(syn.size, dtype=np.int32)])
        y_score = np.concatenate([bf, syn])
        oriented_auc = float(roc_auc_score(y_true, y_score))
        raw_auc = oriented_auc
    else:
        y_true = np.concatenate([np.zeros(bf.size, dtype=np.int32), np.ones(syn.size, dtype=np.int32)])
        y_score = np.concatenate([bf, syn])
        oriented_auc = float(roc_auc_score(y_true, y_score))
        raw_auc = oriented_auc

    eer, eer_thr = compute_eer(y_true, y_score)

    def eval_thr(thr: float) -> dict[str, float]:
        if effective_higher_is_real:
            bpcer = float(np.mean(bf < thr))
            apcer = float(np.mean(syn >= thr))
        else:
            bpcer = float(np.mean(bf > thr))
            apcer = float(np.mean(syn <= thr))
        return {
            "threshold": float(thr),
            "apcer": apcer,
            "bpcer": bpcer,
            "acer": 0.5 * (apcer + bpcer),
        }

    op_points: dict[str, dict[str, float]] = {}
    for target_bpcer, tag in ((0.01, "bpcer_1pct"), (0.05, "bpcer_5pct"), (0.10, "bpcer_10pct")):
        q = target_bpcer if effective_higher_is_real else (1.0 - target_bpcer)
        thr = float(np.quantile(bf, q))
        op_points[tag] = eval_thr(thr)
    op_points["eer_point"] = eval_thr(eer_thr)
    if higher_is_real is not None:
        op_points["fixed_0.5"] = eval_thr(0.5)

    ks = sp_stats.ks_2samp(bf, syn)
    dist_bf = summarize_array(bf)
    dist_syn = summarize_array(syn)

    return {
        "status": "ok",
        "score_direction": (
            "higher_is_real"
            if higher_is_real is True
            else ("higher_is_synthetic" if higher_is_real is False else "statistical_feature")
        ),
        "roc_auc": oriented_auc,
        "raw_auc": raw_auc,
        "separation_auc": float(max(oriented_auc, 1.0 - oriented_auc)),
        "polarity_inverted": bool(oriented_auc < 0.5) if higher_is_real is not None else False,
        "eer": eer,
        "eer_threshold": eer_thr,
        "ks_statistic": float(ks.statistic),
        "ks_pvalue": float(ks.pvalue),
        "operating_points": op_points,
        "bona_fide_dist": dist_bf,
        "synthetic_dist": dist_syn,
        "mean_diff_syn_minus_bf": float(dist_syn["mean"] - dist_bf["mean"]),
    }


def compute_distribution_comparison(vals_bf: np.ndarray, vals_syn: np.ndarray) -> dict[str, Any]:
    bf = vals_bf[np.isfinite(vals_bf)]
    syn = vals_syn[np.isfinite(vals_syn)]
    ks = sp_stats.ks_2samp(bf, syn)
    s_bf = summarize_array(bf)
    s_syn = summarize_array(syn)
    return {
        "bona_fide": s_bf,
        "synthetic": s_syn,
        "mean_diff_syn_minus_bf": float(s_syn["mean"] - s_bf["mean"]),
        "ks_statistic": float(ks.statistic),
        "ks_pvalue": float(ks.pvalue),
    }


def collect_package_versions() -> dict[str, str]:
    pkgs = [
        "torch",
        "torchvision",
        "onnx",
        "onnxruntime-gpu",
        "opencv-python-headless",
        "opencv-python",
        "numpy",
        "scipy",
        "scikit-learn",
        "transformers",
        "safetensors",
        "timm",
        "pyiqa",
        "huggingface_hub",
        "pillow",
    ]
    out: dict[str, str] = {}
    for p in pkgs:
        try:
            out[p] = importlib.metadata.version(p)
        except importlib.metadata.PackageNotFoundError:
            continue
    return out


def write_weight_meta_files(weights_root: Path, registry_table: list[dict[str, Any]], scrfd_record: dict[str, Any]) -> None:
    """Persist weight_meta.json inside each weights/<name>/ directory for traceability."""
    scrfd_dir = Path(scrfd_record["full_path"]).parent
    if scrfd_dir.is_dir():
        (scrfd_dir / "weight_meta.json").write_text(
            json.dumps(scrfd_record, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    for item in registry_table:
        for w in item["weights"]:
            w_dir = weights_root / Path(w["rel_path"]).parent
            if w_dir.is_dir() and w["present"]:
                meta_path = w_dir / "weight_meta.json"
                existing = {}
                if meta_path.is_file():
                    try:
                        existing = json.loads(meta_path.read_text(encoding="utf-8"))
                    except Exception:
                        existing = {}
                existing[w["key"]] = {
                    "rel_path": w["rel_path"],
                    "source_url": w["source_url"],
                    "sha256": w["sha256"],
                    "sha256_16": w["sha256_16"],
                    "size_bytes": w["size_bytes"],
                }
                meta_path.write_text(json.dumps(existing, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def build_report_md(
    run_id: str,
    batch: str,
    summary: dict[str, Any],
    top10: list[dict[str, Any]],
    errors: list[dict[str, Any]],
) -> str:
    lines: list[str] = []
    lines.append(f"# 合成人脸数据集质检与对抗鲁棒性基准报告（{batch}）")
    lines.append("")
    lines.append(f"- **评测批次 ID**：`{run_id}`")
    lines.append(f"- **待测合成批次**：`{batch}`（{summary['dataset']['synthetic_count']} 张，统一分辨率 `1280x720`）")
    lines.append(f"- **真实参考集**：`bona_fide`（{summary['dataset']['bona_fide_count']} 张，统一分辨率 `1280x720`）")
    lines.append(f"- **数据清单 SHA-256**：`{summary['dataset']['manifest_sha256'][:16]}`")
    lines.append(f"- **SCRFD 人脸检出率**：参考集 `{summary['dataset']['bona_fide_face_detected']}/{summary['dataset']['bona_fide_count']}`，合成集 `{summary['dataset']['synthetic_face_detected']}/{summary['dataset']['synthetic_count']}`")
    lines.append(f"- **一句结论**：{summary['one_line_conclusion']}")
    lines.append("")

    lines.append("## 1. 已注册检测器清单与权重溯源")
    lines.append("")
    lines.append("| 检测器名称 | 类型 | 指标口径 | 权重来源 URL | SHA-256（前16位） | 是否跑通 |")
    lines.append("| :--- | :--- | :--- | :--- | :--- | :---: |")
    scrfd = summary["face_detector"]
    lines.append(
        f"| `scrfd_det_10g` (预处理) | `preproc` | 人脸定位框 | `{scrfd['source_url']}` | `{scrfd['sha256_16']}` | 是 |"
    )
    for item in summary["registered_detectors"]:
        if item["weights"]:
            urls = "<br>".join(w["source_url"] for w in item["weights"])
            hashes = "<br>".join(f"`{w['sha256_16']}`" for w in item["weights"])
        else:
            urls = "纯数学统计基线（无外部权重）"
            hashes = "N/A"
        ok_str = "是" if item["status"] == "ok" else f"否（{item['status']}）"
        lines.append(
            f"| `{item['name']}` | `{item['category']}` | `{item['score_name']}` | {urls} | {hashes} | {ok_str} |"
        )
    lines.append("")

    lines.append("## 2. 参考集 vs 合成集综合对照表（逐检测器分布与区分度）")
    lines.append("")
    lines.append("| 检测器 / 指标 | 类型 | 参考集均值 ± 标准差 | 合成集均值 ± 标准差 | 差值（合成 - 参考） | ROC-AUC | EER | KS 统计量 / p 值 |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |")

    det = summary["detectors"]
    for item in summary["registered_detectors"]:
        name = item["name"]
        m = det.get(name, {})
        if m.get("status") != "ok":
            lines.append(f"| `{name}` | `{item['category']}` | N/A | N/A | N/A | N/A | N/A | 未跑通（见 `errors.json`） |")
            continue
        bf_d = m["bona_fide_dist"]
        syn_d = m["synthetic_dist"]
        auc_tag = f"**{m['roc_auc']:.4f}**"
        if m.get("polarity_inverted"):
            auc_tag += f"（反向 {m['separation_auc']:.4f}）"
        lines.append(
            f"| `{name}` (`{item['score_name']}`) | `{item['category']}` | "
            f"{bf_d['mean']:.4f} ± {bf_d['std']:.4f} | {syn_d['mean']:.4f} ± {syn_d['std']:.4f} | "
            f"{m['mean_diff_syn_minus_bf']:+.4f} | {auc_tag} | {m['eer']*100:.2f}% | "
            f"D={m['ks_statistic']:.4f}, p=`{m['ks_pvalue']:.3e}` |"
        )
    lines.append("")

    lines.append("## 3. 画质（BRISQUE）与纯 FFT 取证统计对照表")
    lines.append("")
    lines.append("| 特征指标 | 参考集均值 ± 标准差 | 合成集均值 ± 标准差 | 差值（合成 - 参考） | KS 统计量 D | KS 检验 p 值 |")
    lines.append("| :--- | :---: | :---: | :---: | :---: | :---: |")
    qf = summary["quality_and_frequency"]
    for key, label in (
        ("brisque_face", "BRISQUE（256×256 人脸原生 ROI）"),
        ("brisque_full", "BRISQUE（1280×720 整帧）"),
        ("spectral_slope_beta", "径向谱斜率 β（256×256 人脸原生 ROI）"),
        ("spectral_slope_beta_full", "径向谱斜率 β（720×720 中心整帧）"),
        ("high_freq_energy_ratio", "高频能量比（256×256 人脸原生 ROI）"),
        ("blockiness_strength", "8×8 块效应强度（256×256 人脸原生 ROI）"),
        ("jpeg_grid_strength", "JPEG 网格周期强度（256×256 人脸原生 ROI）"),
    ):
        if key not in qf:
            continue
        c = qf[key]
        bf_d = c["bona_fide"]
        syn_d = c["synthetic"]
        lines.append(
            f"| {label} | {bf_d['mean']:.4f} ± {bf_d['std']:.4f} | {syn_d['mean']:.4f} ± {syn_d['std']:.4f} | "
            f"{c['mean_diff_syn_minus_bf']:+.4f} | {c['ks_statistic']:.4f} | `{c['ks_pvalue']:.3e}` |"
        )
    lines.append("")

    lines.append("## 4. ISO/IEC 30107-3 参考集标定工作点（PAD 与合成检测器）")
    lines.append("")
    lines.append("| 检测器 | 工作点 | 阈值 τ | APCER | BPCER | ACER | ROC-AUC | EER |")
    lines.append("| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |")
    for item in summary["registered_detectors"]:
        if item["category"] not in ("pad", "synthetic"):
            continue
        name = item["name"]
        m = det.get(name, {})
        if m.get("status") != "ok":
            continue
        for op_key, op_label in (
            ("bpcer_1pct", "参考集 BPCER@1%"),
            ("bpcer_5pct", "参考集 BPCER@5%"),
            ("bpcer_10pct", "参考集 BPCER@10%"),
            ("eer_point", "EER 工作点"),
            ("fixed_0.5", "固定阈值 0.50"),
        ):
            op = m["operating_points"].get(op_key)
            if not op:
                continue
            lines.append(
                f"| `{name}` | {op_label} | {op['threshold']:.4f} | {op['apcer']*100:.2f}% | "
                f"{op['bpcer']*100:.2f}% | {op['acer']*100:.2f}% | {m['roc_auc']:.4f} | {m['eer']*100:.2f}% |"
            )
    lines.append("")

    if summary.get("pad_v2_vs_v1se_consistency"):
        c = summary["pad_v2_vs_v1se_consistency"]
        lines.append("## 5. MiniFASNetV2 与 MiniFASNetV1SE 一致性对比")
        lines.append("")
        lines.append(
            f"- **全样本 Pearson 相关系数**：`{c['all_pearson_r']:.4f}`；**Spearman 秩相关**：`{c['all_spearman_rho']:.4f}`；"
            f"**平均绝对差值 `|V2 - V1SE|`**：`{c['all_mean_abs_diff']:.4f}`；**0.5 阈值判别一致率**：`{c['all_agreement_at_0.5']*100:.2f}%`"
        )
        lines.append(
            f"- **合成集内平均绝对差值**：`{c['synthetic_mean_abs_diff']:.4f}`（V2 均值 `{c['synthetic_v2_mean']:.4f}` vs V1SE 均值 `{c['synthetic_v1se_mean']:.4f}`）"
        )
        lines.append("")

    if summary.get("synthetic_by_action"):
        lines.append("## 6. 合成样本分动作切片统计")
        lines.append("")
        lines.append("| 动作 | 样本数 | PAD Ensemble `p_real` | UFD `p_fake` | NPR `p_fake` | RINE-LDM `p_fake` | BRISQUE | 频域斜率 β |")
        lines.append("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
        for act, st in summary["synthetic_by_action"].items():
            lines.append(
                f"| `{act}` | {st['n']} | {st.get('pad_ensemble_mean', float('nan')):.4f} | "
                f"{st.get('universal_fake_detect_mean', float('nan')):.4f} | "
                f"{st.get('npr_mean', float('nan')):.4f} | "
                f"{st.get('rine_ldm_mean', float('nan')):.4f} | "
                f"{st.get('brisque_face_mean', float('nan')):.2f} | "
                f"{st.get('spectral_slope_beta_mean', float('nan')):.4f} |"
            )
        lines.append("")

    lines.append("## 7. 最容易被判为异常的合成样本索引 Top10")
    lines.append("")
    lines.append("> 综合异常分 `anomaly_score` 为所有已跑通 PAD（取 `1 - p_real`）与合成检测器（取 `p_fake`）概率的等权均值，越高越容易被开源检测器判定为异常样本。")
    lines.append("")
    lines.append("| 排名 | 样本 ID | 来源 | 综合异常分 | PAD V2 `p_real` | PAD V1SE `p_real` | UFD `p_fake` | NPR `p_fake` | RINE-LDM `p_fake` | BRISQUE | 频域斜率 β |")
    lines.append("| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for rank, r in enumerate(top10, start=1):
        lines.append(
            f"| {rank} | `{r['id']}` | `{r['source']}` | **{r['anomaly_score']:.4f}** | "
            f"{r.get('minifasnet_v2', float('nan')):.4f} | {r.get('minifasnet_v1se', float('nan')):.4f} | "
            f"{r.get('universal_fake_detect', float('nan')):.4f} | {r.get('npr', float('nan')):.4f} | "
            f"{r.get('rine_ldm', float('nan')):.4f} | {r.get('brisque_face', float('nan')):.2f} | "
            f"{r.get('spectral_slope_beta', float('nan')):.4f} |"
        )
    lines.append("")

    lines.append("## 8. 区分能力排序（按 ROC-AUC 降序）")
    lines.append("")
    for idx, rk in enumerate(summary["discriminative_ranking"], start=1):
        lines.append(
            f"{idx}. **`{rk['name']}`**（`{rk['category']}`）：ROC-AUC = `{rk['roc_auc']:.4f}`（EER = `{rk['eer']*100:.2f}%`，KS D = `{rk['ks_statistic']:.4f}`，p = `{rk['ks_pvalue']:.3e}`）"
        )
    lines.append("")

    if errors:
        lines.append("## 9. 失败隔离与卡点记录（`errors.json`）")
        lines.append("")
        for e in errors:
            lines.append(f"- **`{e['detector']}`**（阶段：`{e['stage']}`）：{e['message']}")
        lines.append("")

    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run offline detector suite benchmark with failure isolation")
    ap.add_argument("--data", default="data/", help="Dataset directory containing manifest.csv, bona_fide/, synthetic/")
    ap.add_argument("--out", default=None, help="Output report directory (e.g. reports/<ts>_<batch>)")
    ap.add_argument("--weights", default=None, help="Weights root directory (defaults to <data>/../weights)")
    ap.add_argument("--batch", default="gestures_face", help="Synthetic batch name in manifest.csv")
    ap.add_argument("--device", default="auto", choices=("auto", "cuda", "cpu"), help="Inference device")
    ap.add_argument("--seed", type=int, default=0, help="Deterministic RNG seed")
    args = ap.parse_args()

    set_deterministic(args.seed)
    data_dir = Path(os.path.expanduser(args.data)).resolve()
    manifest_path = data_dir / "manifest.csv"
    if not manifest_path.is_file():
        print(f"[err] manifest.csv not found in {data_dir}", file=sys.stderr)
        return 2

    weights_root = (
        Path(os.path.expanduser(args.weights)).resolve() if args.weights else (data_dir.parent / "weights").resolve()
    )

    ts = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = (
        Path(os.path.expanduser(args.out)).resolve()
        if args.out
        else (data_dir.parent / "reports" / f"{ts}_{args.batch}").resolve()
    )
    run_id = out_dir.name
    out_dir.mkdir(parents=True, exist_ok=True)

    device_str = ("cuda:0" if torch.cuda.is_available() else "cpu") if args.device == "auto" else args.device

    # 1. Load unified SCRFD face detector
    scrfd_path = weights_root / "scrfd_det_10g" / "det_10g.onnx"
    if not scrfd_path.is_file():
        print(f"[err] Unified SCRFD face detector ONNX missing: {scrfd_path}", file=sys.stderr)
        return 3
    scrfd_sha = sha256_file(scrfd_path)
    scrfd_record = {
        "key": "scrfd_det_10g",
        "rel_path": "scrfd_det_10g/det_10g.onnx",
        "full_path": str(scrfd_path),
        "source_url": "local:LivePortrait/pretrained_weights/insightface/models/buffalo_l/det_10g.onnx",
        "size_bytes": int(scrfd_path.stat().st_size),
        "sha256": scrfd_sha,
        "sha256_16": scrfd_sha[:16],
        "present": True,
    }
    face_detector = SCRFDDetector(scrfd_path)
    shared: dict[str, Any] = {"face_detector": face_detector}

    # 2. Initialize all registered detectors with strict failure isolation
    errors: list[dict[str, Any]] = []
    active_detectors: dict[str, BaseDetector] = {}
    registry_table: list[dict[str, Any]] = []

    for spec in list_detectors():
        adapter = create_detector(spec.name, weights_root=weights_root, device=device_str, shared=shared)
        w_records = adapter.inspect_weights()
        status = "ok"
        try:
            adapter.load()
            active_detectors[spec.name] = adapter
        except Exception as exc:
            status = "unavailable"
            errors.append(
                {
                    "detector": spec.name,
                    "category": spec.category,
                    "stage": "init",
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                    "weight_sources": [w["source_url"] for w in w_records],
                }
            )
        registry_table.append(
            {
                "name": spec.name,
                "category": spec.category,
                "description": spec.description,
                "score_name": spec.score_name,
                "higher_is_real": spec.higher_is_real,
                "status": status,
                "weights": w_records,
            }
        )

    write_weight_meta_files(weights_root, registry_table, scrfd_record)

    # 3. Load dataset manifest in deterministic order
    manifest_rows: list[dict[str, str]] = []
    with manifest_path.open("r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            if r["label"] == "bona_fide" or (r["label"] == "synthetic" and r["batch"] == args.batch):
                manifest_rows.append(r)
    manifest_rows.sort(key=lambda r: (0 if r["label"] == "bona_fide" else 1, r["id"]))

    if not manifest_rows:
        print(f"[err] No matching rows in {manifest_path} for batch={args.batch}", file=sys.stderr)
        return 4

    # 4. Run batch inference across all active detectors
    per_sample: list[dict[str, Any]] = []
    bf_face_ok = 0
    syn_face_ok = 0
    all_detector_names = [s.name for s in list_detectors()]

    for r in manifest_rows:
        sid = r["id"]
        label = r["label"]
        batch = r["batch"]
        img_path = (
            (data_dir / "bona_fide" / f"{sid}.jpg")
            if label == "bona_fide"
            else (data_dir / "synthetic" / batch / f"{sid}.jpg")
        )
        bgr = cv2.imread(str(img_path))
        if bgr is None:
            errors.append(
                {
                    "detector": "io",
                    "category": "data",
                    "stage": "read_image",
                    "sample_id": sid,
                    "error_type": "IOError",
                    "message": f"Unable to read image: {img_path}",
                }
            )
            continue

        det_score, box = face_detector.detect_primary(bgr, score_thresh=0.25)
        face_detected = box is not None
        if face_detected:
            if label == "bona_fide":
                bf_face_ok += 1
            else:
                syn_face_ok += 1
        else:
            box = fallback_center_box(bgr)

        ctx = {"face_box": box, "det_score": det_score, "sample_id": sid}
        action = ""
        if label == "synthetic" and r["source"].startswith("synthetic_seq:"):
            action = r["source"].split(":", 1)[1].split("/", 1)[0]

        row_out: dict[str, Any] = {
            "id": sid,
            "label": label,
            "batch": batch,
            "action": action,
            "source": r["source"],
            "sha256": r["sha256"],
            "face_detected": int(face_detected),
            "det_score": round(det_score, 6),
            "bbox_x1": round(box[0], 2),
            "bbox_y1": round(box[1], 2),
            "bbox_x2": round(box[2], 2),
            "bbox_y2": round(box[3], 2),
        }

        anomaly_terms: list[float] = []
        for name in all_detector_names:
            adapter = active_detectors.get(name)
            if adapter is None:
                row_out[name] = float("nan")
                continue
            try:
                res = adapter.detect(bgr, context=ctx)
                sc = float(res["score"])
                meta = res.get("meta", {})
                row_out[name] = sc

                # Unpack auxiliary quality & forensic features for downstream statistics
                if name == "brisque":
                    row_out["brisque_face"] = float(meta.get("brisque_face", sc))
                    row_out["brisque_full"] = float(meta.get("brisque_full", float("nan")))
                elif name == "fft_forensic":
                    row_out["spectral_slope_beta"] = float(meta.get("spectral_slope_beta", sc))
                    row_out["spectral_slope_r2"] = float(meta.get("spectral_slope_r2", float("nan")))
                    row_out["high_freq_energy_ratio"] = float(meta.get("high_freq_energy_ratio", float("nan")))
                    row_out["blockiness_strength"] = float(meta.get("blockiness_strength", float("nan")))
                    row_out["jpeg_grid_strength"] = float(meta.get("jpeg_grid_strength", float("nan")))
                    row_out["spectral_slope_beta_full"] = float(meta.get("spectral_slope_beta_full", float("nan")))

                # Accumulate anomaly score over binary PAD & synthetic detectors (avoid double-counting ensemble)
                if math.isfinite(sc) and name != "pad_ensemble":
                    if adapter.spec.category == "pad" and adapter.spec.higher_is_real is True:
                        anomaly_terms.append(1.0 - sc)
                    elif adapter.spec.category == "synthetic" and adapter.spec.higher_is_real is False:
                        anomaly_terms.append(sc)
            except Exception as exc:
                row_out[name] = float("nan")
                errors.append(
                    {
                        "detector": name,
                        "category": adapter.spec.category,
                        "stage": "infer",
                        "sample_id": sid,
                        "error_type": type(exc).__name__,
                        "message": str(exc),
                        "traceback_tail": traceback.format_exc().splitlines()[-3:],
                    }
                )

        row_out["anomaly_score"] = float(np.mean(anomaly_terms)) if anomaly_terms else float("nan")
        per_sample.append(row_out)

    bf_rows = [r for r in per_sample if r["label"] == "bona_fide"]
    syn_rows = [r for r in per_sample if r["label"] == "synthetic"]

    def col(sub: list[dict[str, Any]], key: str) -> np.ndarray:
        return np.array([float(x.get(key, float("nan"))) for x in sub], dtype=np.float64)

    # 5. Compute per-detector metrics
    detectors_metrics: dict[str, Any] = {}
    for item in registry_table:
        name = item["name"]
        if item["status"] != "ok":
            detectors_metrics[name] = {"status": "unavailable"}
            continue
        detectors_metrics[name] = compute_detector_metrics(
            col(bf_rows, name),
            col(syn_rows, name),
            higher_is_real=item["higher_is_real"],
        )

    # 6. Compute MiniFASNetV2 vs MiniFASNetV1SE consistency
    pad_consistency: dict[str, float] = {}
    if "minifasnet_v2" in active_detectors and "minifasnet_v1se" in active_detectors:
        v2_all = col(per_sample, "minifasnet_v2")
        v1_all = col(per_sample, "minifasnet_v1se")
        ok = np.isfinite(v2_all) & np.isfinite(v1_all)
        v2_syn = col(syn_rows, "minifasnet_v2")
        v1_syn = col(syn_rows, "minifasnet_v1se")
        pad_consistency = {
            "all_pearson_r": float(sp_stats.pearsonr(v2_all[ok], v1_all[ok]).statistic),
            "all_spearman_rho": float(sp_stats.spearmanr(v2_all[ok], v1_all[ok]).statistic),
            "all_mean_abs_diff": float(np.mean(np.abs(v2_all[ok] - v1_all[ok]))),
            "all_agreement_at_0.5": float(np.mean((v2_all[ok] >= 0.5) == (v1_all[ok] >= 0.5))),
            "synthetic_v2_mean": float(np.nanmean(v2_syn)),
            "synthetic_v1se_mean": float(np.nanmean(v1_syn)),
            "synthetic_mean_abs_diff": float(np.nanmean(np.abs(v2_syn - v1_syn))),
        }

    # 7. Quality & FFT forensic distribution comparisons + KS tests
    qf_keys = (
        "brisque_face",
        "brisque_full",
        "spectral_slope_beta",
        "spectral_slope_beta_full",
        "high_freq_energy_ratio",
        "blockiness_strength",
        "jpeg_grid_strength",
    )
    quality_and_frequency: dict[str, Any] = {}
    for k in qf_keys:
        if any(k in r for r in per_sample):
            quality_and_frequency[k] = compute_distribution_comparison(col(bf_rows, k), col(syn_rows, k))

    # 8. Synthetic per-action breakdown
    by_action: dict[str, Any] = {}
    for act in sorted({r["action"] for r in syn_rows if r["action"]}):
        sub = [r for r in syn_rows if r["action"] == act]
        entry: dict[str, Any] = {"n": len(sub)}
        for k in (
            "minifasnet_v2",
            "minifasnet_v1se",
            "pad_ensemble",
            "deeppixbis",
            "universal_fake_detect",
            "npr",
            "rine_ldm",
            "rine_4class",
            "brisque_face",
            "spectral_slope_beta",
            "high_freq_energy_ratio",
            "blockiness_strength",
            "jpeg_grid_strength",
        ):
            arr = col(sub, k)
            if np.any(np.isfinite(arr)):
                entry[f"{k}_mean"] = float(np.nanmean(arr))
        by_action[act] = entry

    # 9. Discriminative ranking & one-line conclusion
    ranking: list[dict[str, Any]] = []
    for item in registry_table:
        name = item["name"]
        m = detectors_metrics.get(name, {})
        if m.get("status") != "ok":
            continue
        ranking.append(
            {
                "name": name,
                "category": item["category"],
                "roc_auc": m["roc_auc"],
                "separation_auc": m["separation_auc"],
                "eer": m["eer"],
                "ks_statistic": m["ks_statistic"],
                "ks_pvalue": m["ks_pvalue"],
                "polarity_inverted": m.get("polarity_inverted", False),
            }
        )
    ranking.sort(key=lambda x: (-x["roc_auc"], x["eer"], x["name"]))

    strong = [r for r in ranking if r["roc_auc"] >= 0.75]
    if strong:
        strong_str = " > ".join(f"{r['name']} (AUC={r['roc_auc']:.4f})" for r in strong)
        one_line = f"当前能稳定区分参考集与合成样本的检测器（AUC >= 0.75）按区分能力排序为：{strong_str}。"
    else:
        top3 = " > ".join(f"{r['name']} (AUC={r['roc_auc']:.4f})" for r in ranking[:3])
        one_line = f"当前暂无单检测器达到 AUC >= 0.75，区分能力前三为：{top3}。"

    top10 = sorted(
        syn_rows,
        key=lambda r: (-(r["anomaly_score"] if math.isfinite(r["anomaly_score"]) else -1.0), r["id"]),
    )[:10]

    run_config = {
        "run_id": run_id,
        "timestamp_utc": ts,
        "batch": args.batch,
        "seed": args.seed,
        "device": device_str,
        "gpu_name": torch.cuda.get_device_name(0) if device_str.startswith("cuda") else None,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "packages": collect_package_versions(),
        "data_dir": str(data_dir),
        "weights_root": str(weights_root),
        "manifest_path": str(manifest_path),
        "manifest_sha256": sha256_file(manifest_path),
        "face_detector": scrfd_record,
        "registered_detectors": registry_table,
    }

    metrics_summary = {
        "run_id": run_id,
        "batch": args.batch,
        "dataset": {
            "manifest_sha256": run_config["manifest_sha256"],
            "bona_fide_count": len(bf_rows),
            "synthetic_count": len(syn_rows),
            "bona_fide_face_detected": bf_face_ok,
            "synthetic_face_detected": syn_face_ok,
        },
        "face_detector": {
            "file": os.path.basename(scrfd_record["full_path"]),
            "source_url": scrfd_record["source_url"],
            "sha256_16": scrfd_record["sha256_16"],
        },
        "registered_detectors": [
            {
                "name": it["name"],
                "category": it["category"],
                "score_name": it["score_name"],
                "status": it["status"],
                "weights": [
                    {"key": w["key"], "rel_path": w["rel_path"], "source_url": w["source_url"], "sha256_16": w["sha256_16"], "present": w["present"]}
                    for w in it["weights"]
                ],
            }
            for it in registry_table
        ],
        "detectors": detectors_metrics,
        "pad_v2_vs_v1se_consistency": pad_consistency,
        "quality_and_frequency": quality_and_frequency,
        "synthetic_by_action": by_action,
        "discriminative_ranking": ranking,
        "one_line_conclusion": one_line,
        "top10_anomalous_synthetic": [
            {
                "id": r["id"],
                "action": r["action"],
                "source": r["source"],
                "anomaly_score": round(float(r["anomaly_score"]), 6),
                "minifasnet_v2": round(float(r.get("minifasnet_v2", float("nan"))), 6),
                "minifasnet_v1se": round(float(r.get("minifasnet_v1se", float("nan"))), 6),
                "pad_ensemble": round(float(r.get("pad_ensemble", float("nan"))), 6),
                "deeppixbis": round(float(r.get("deeppixbis", float("nan"))), 6),
                "universal_fake_detect": round(float(r.get("universal_fake_detect", float("nan"))), 6),
                "npr": round(float(r.get("npr", float("nan"))), 6),
                "rine_ldm": round(float(r.get("rine_ldm", float("nan"))), 6),
                "rine_4class": round(float(r.get("rine_4class", float("nan"))), 6),
                "brisque_face": round(float(r.get("brisque_face", float("nan"))), 4),
                "spectral_slope_beta": round(float(r.get("spectral_slope_beta", float("nan"))), 6),
            }
            for r in top10
        ],
        "errors_count": len(errors),
    }

    (out_dir / "run_config.json").write_text(
        json.dumps(run_config, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8"
    )
    (out_dir / "metrics_summary.json").write_text(
        json.dumps(metrics_summary, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8"
    )
    (out_dir / "errors.json").write_text(
        json.dumps(errors, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8"
    )

    # Deterministic column order for per_sample.csv
    all_keys: list[str] = []
    for row in per_sample:
        for k in row.keys():
            if k not in all_keys:
                all_keys.append(k)
    with (out_dir / "per_sample.csv").open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=all_keys)
        writer.writeheader()
        writer.writerows(per_sample)

    report_md = build_report_md(run_id, args.batch, metrics_summary, top10, errors)
    (out_dir / "report.md").write_text(report_md, encoding="utf-8")

    print(f"[ok] Benchmark complete: {out_dir}")
    print(f"  Active detectors : {len(active_detectors)}/{len(registry_table)}")
    print(f"  Isolated errors  : {len(errors)}")
    print(f"  Ranking top-5    : {[(r['name'], round(r['roc_auc'], 4)) for r in ranking[:5]]}")
    print(f"  Conclusion       : {one_line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
