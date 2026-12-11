#!/usr/bin/env python3
"""从任意一张照片自动生成"只含人脸"的摄像头素材。

流程：
  1. insightface 检测人脸，取最大那张
  2. 按人脸尺寸自动算 4:3 画幅（保留发际与颈部，不含手持证件）
  3. LivePortrait retarget 生成 7 个动作
  4. 构建 idle 循环
  5. 分发到全部 GB10 节点并重启服务

用法：
  python prepare_identity.py --image /tmp/identity.jpg --name jlzefspaft815@gmail.com
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
import re
import socket
import subprocess
import sys
import time

import cv2
import numpy as np

NODES = ["spark-f2a2", "spark-f0e0", "spark-05e6", "spark-f9b3"]
SSH = [
    "ssh",
    "-o", "BatchMode=yes",
    "-o", "ServerAliveInterval=15",
    "-o", "ServerAliveCountMax=6",
    "-o", "TCPKeepAlive=yes",
    "-o", "ConnectTimeout=10",
    "-o", "ControlMaster=no",
    "-o", "ControlPath=none",
]
REMOTE = "~/facecam"
MIN_FACE_REJECT_PX = 110
MIN_FACE_WARN_PX = 160
MIN_1280_FACE_PX = 400
REQUIRED_ACTIONS = ("blink", "down", "left", "mouth", "nod", "right", "turn", "up")
MIN_IDLE_FRAMES = 16
MIN_ACTION_FRAMES = 32


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _atomic_write_json(path: str, data: dict) -> None:
    parent = os.path.dirname(path)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def write_gestures_manifest(gdir: str, size_str: str) -> dict:
    """生成 gestures_face/manifest.json（包含每动作帧数与每个文件的 sha256/bytes）。"""
    frames_counts: dict[str, int] = {}
    files_map: dict[str, dict] = {}
    all_dirs = ("idle", *REQUIRED_ACTIONS)
    for action in all_dirs:
        sub = os.path.join(gdir, action)
        if not os.path.isdir(sub):
            frames_counts[action] = 0
            continue
        jpgs = sorted(
            f for f in os.listdir(sub)
            if f.lower().endswith((".jpg", ".jpeg", ".png"))
        )
        frames_counts[action] = len(jpgs)
        for fname in jpgs:
            full = os.path.join(sub, fname)
            h = hashlib.sha256()
            nbytes = 0
            with open(full, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
                    nbytes += len(chunk)
            rel = f"{action}/{fname}"
            files_map[rel] = {"sha256": h.hexdigest(), "bytes": nbytes}
    manifest = {
        "generatedAt": _utc_iso(),
        "size": size_str,
        "frames": frames_counts,
        "files": files_map,
    }
    _atomic_write_json(os.path.join(gdir, "manifest.json"), manifest)
    return manifest


def run_ssh_retry(cmd: list[str], *, max_retries: int = 3, backoffs=(1, 3, 9), **kw) -> subprocess.CompletedProcess:
    """对退出码 255（SSH/SCP 传输层断开）按 1s/3s/9s 指数退避重试 3 次。"""
    last = None
    for attempt in range(max_retries + 1):
        last = subprocess.run(cmd, **kw)
        if last.returncode != 255 or attempt >= max_retries:
            return last
        wait_s = backoffs[min(attempt, len(backoffs) - 1)]
        print(f"  ! ssh exit=255, retrying in {wait_s}s ({attempt + 1}/{max_retries})", flush=True)
        time.sleep(wait_s)
    return last


def validate_gestures_dir(
    gdir: str,
    min_idle: int = MIN_IDLE_FRAMES,
    min_action: int = MIN_ACTION_FRAMES,
) -> tuple[bool, dict]:
    """校验生成目录完整：必须包含 idle(>=16) 与 8 个动作(各>=32)，且每张 .jpg 非空可读。"""
    required = {"idle": min_idle, **{a: min_action for a in REQUIRED_ACTIONS}}
    counts: dict[str, int] = {}
    missing: list[str] = []
    insufficient: dict[str, int] = {}
    unreadable: list[str] = []
    if not os.path.isdir(gdir):
        return False, {
            "counts": counts,
            "missing": sorted(required.keys()),
            "insufficient": insufficient,
            "unreadable": unreadable,
            "error": f"目录不存在: {gdir}",
        }
    for name, min_req in required.items():
        sub = os.path.join(gdir, name)
        if not os.path.isdir(sub):
            missing.append(name)
            counts[name] = 0
            continue
        jpgs = sorted(os.path.join(sub, f) for f in os.listdir(sub) if f.lower().endswith(".jpg"))
        valid = 0
        for fp in jpgs:
            try:
                if os.path.getsize(fp) <= 0:
                    unreadable.append(os.path.relpath(fp, gdir))
                    continue
                im = cv2.imread(fp, cv2.IMREAD_COLOR)
                if im is None or im.size == 0:
                    unreadable.append(os.path.relpath(fp, gdir))
                    continue
                valid += 1
            except Exception:
                unreadable.append(os.path.relpath(fp, gdir))
        counts[name] = valid
        if valid == 0:
            missing.append(name)
        elif valid < min_req:
            insufficient[name] = valid
    ok = not missing and not insufficient and not unreadable
    return ok, {
        "counts": counts,
        "missing": missing,
        "insufficient": insufficient,
        "unreadable": unreadable[:20],
    }


GATE_BG_DIFF_MAX = 0.5
GATE_EDGE_SHIFT_MAX_PX = 2.0
GATE_FACE_GRAD_MIN_P95 = 85.0


def _subpixel_peak(profile: np.ndarray, idx: int) -> float:
    if 0 < idx < len(profile) - 1:
        denom = float(profile[idx - 1] - 2.0 * profile[idx] + profile[idx + 1])
        if abs(denom) > 1e-6:
            delta = 0.5 * float(profile[idx - 1] - profile[idx + 1]) / denom
            if abs(delta) <= 1.0:
                return float(idx) + delta
    return float(idx)


def _count_double_edges(bgr: np.ndarray, face_bbox: list[int] | None = None) -> int:
    """灰度图人脸两侧轮廓带水平扫描线：梯度 > mean+2.2σ 的强边，统计间隔 4–30px 的双峰对数量。"""
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY).astype(np.float32)
    h, w = gray.shape
    gx = np.abs(cv2.Sobel(gray, cv2.CV_32F, 1, 0, ksize=3))
    thr = float(gx.mean() + 2.2 * gx.std())
    if face_bbox and len(face_bbox) == 4:
        fx0, fy0, fx1, fy1 = [int(v) for v in face_bbox]
        fw = max(1, fx1 - fx0)
        lb = (max(0, int(fx0 - 0.21 * fw)), min(w, int(fx0 + 0.13 * fw)))
        rb = (max(0, int(fx1 - 0.13 * fw)), min(w, int(fx1 + 0.27 * fw)))
        y0 = max(0, int(fy0 - 0.12 * max(1, fy1 - fy0)))
        y1 = min(h, int(fy1 - 0.06 * max(1, fy1 - fy0)))
    else:
        lb = (int(w * 0.34), int(w * 0.42))
        rb = (int(w * 0.58), int(w * 0.67))
        y0, y1 = int(h * 0.25), int(h * 0.86)
    cnt = 0
    for y in range(y0, y1, 8):
        for bx0, bx1 in (lb, rb):
            row = gx[y, bx0:bx1]
            if row.size < 8:
                continue
            strong = np.where((row > thr) & (row >= np.roll(row, 1)) & (row >= np.roll(row, -1)))[0]
            if len(strong) < 2:
                continue
            peaks = [int(strong[0])]
            for p in strong[1:]:
                if p - peaks[-1] <= 3:
                    if row[p] > row[peaks[-1]]:
                        peaks[-1] = int(p)
                else:
                    peaks.append(int(p))
            for a, b in zip(peaks, peaks[1:]):
                if 4 <= (b - a) <= 30:
                    cnt += 1
    return int(cnt)


def evaluate_generation_gates(
    gdir: str,
    face_bbox: list[int] | None = None,
    warnings: list[str] | None = None,
) -> dict:
    """生成期门禁 2（背景静止 + 竖边位移）与门禁 3（人脸清晰度梯度 p95 >= 85 软告警）。

    在原子切换前执行：
      - 门禁 2（硬拦截）：
          1) 背景区（上 20% + 左 25%）相对首帧平均差 backgroundDiff > 0.5 -> passed=False
          2) 背景竖边 Sobel 列能量峰值 x 极差 edgeShiftPx > 2.0px -> passed=False
      - 门禁 3（软告警，不阻断）：
          人脸区梯度 p95 < 85.0 -> 写 WARNING 并记录 faceGradientP95
    """
    all_actions = list(REQUIRED_ACTIONS) + ["idle"]
    per_action_bg: dict[str, dict] = {}
    max_bg_diff = 0.0
    max_bg_action = None
    max_edge_shift = 0.0
    max_edge_action = None
    face_grad_samples: list[float] = []
    double_edge_stats: dict[str, list[int]] = {}

    for act in all_actions:
        sub = os.path.join(gdir, act)
        if not os.path.isdir(sub):
            continue
        jpgs = sorted(os.path.join(sub, f) for f in os.listdir(sub) if f.lower().endswith(".jpg"))
        if len(jpgs) < 2:
            continue

        # turn 与 idle 全帧检测，其余动作均匀抽样 8 帧（必含首尾帧）
        if act in ("turn", "idle") or len(jpgs) <= 8:
            sample_paths = jpgs
        else:
            idxs = sorted({int(round(i * (len(jpgs) - 1) / 7.0)) for i in range(8)})
            sample_paths = [jpgs[i] for i in idxs]

        frames = []
        for fp in sample_paths:
            im = cv2.imread(fp, cv2.IMREAD_COLOR)
            if im is not None:
                frames.append(im)
        if len(frames) < 2:
            continue

        h, w = frames[0].shape[:2]
        bg_mask = np.zeros((h, w), dtype=bool)
        bg_mask[:max(1, int(h * 0.20)), :] = True
        bg_mask[:, :max(1, int(w * 0.25))] = True

        f0 = frames[0].astype(np.float32)
        diffs = [float(np.abs(f.astype(np.float32) - f0)[bg_mask].mean()) for f in frames]
        act_bg_mean = float(np.mean(diffs))
        act_bg_max = float(np.max(diffs))

        # 确定左右纯背景竖边搜索带（严格避开画面边缘 16px 与头部转头活动包络，覆盖门框等垂直结构线）
        y_lo, y_hi = int(h * 0.15), int(h * 0.85)
        edge_pad = 16
        if face_bbox and len(face_bbox) == 4:
            fx0, fy0, fx1, fy1 = [int(v) for v in face_bbox]
            left_end = max(int(w * 0.25), min(int(w * 0.45), fx0 - 65))
            right_start = min(int(w * 0.75), max(int(w * 0.55), fx1 + 65))
        else:
            fx0, fy0, fx1, fy1 = int(w * 0.35), int(h * 0.20), int(w * 0.65), int(h * 0.80)
            left_end = int(w * 0.28)
            right_start = int(w * 0.72)

        # 用尾帧（中性姿态）找最显著的纯背景竖边，并在局部 ±16px 内跟踪其位移，避免跳到相邻门框另一侧或头发
        g_ref = cv2.cvtColor(frames[-1], cv2.COLOR_BGR2GRAY).astype(np.float32)
        gx_ref = np.abs(cv2.Sobel(g_ref, cv2.CV_32F, 1, 0, ksize=3))
        strips: list[tuple[int, int, int]] = []
        for s_lo, s_hi in ((edge_pad, left_end), (right_start, w - edge_pad)):
            if s_hi - s_lo < 20:
                continue
            prof_ref = gx_ref[y_lo:y_hi, s_lo:s_hi].mean(axis=0)
            pk_rel = int(np.argmax(prof_ref))
            if float(prof_ref[pk_rel]) > 5.0:
                pk_x = s_lo + pk_rel
                w_lo = max(s_lo, pk_x - 16)
                w_hi = min(s_hi, pk_x + 17)
                strips.append((w_lo, w_hi, pk_x))

        act_edge_shift = 0.0
        for w_lo, w_hi, _ in strips:
            xs = []
            for f in frames:
                gf = cv2.cvtColor(f, cv2.COLOR_BGR2GRAY).astype(np.float32)
                gxf = np.abs(cv2.Sobel(gf, cv2.CV_32F, 1, 0, ksize=3))
                prof = gxf[y_lo:y_hi, w_lo:w_hi].mean(axis=0)
                idx = int(np.argmax(prof))
                xs.append(float(w_lo) + _subpixel_peak(prof, idx))
            if xs:
                act_edge_shift = max(act_edge_shift, float(max(xs) - min(xs)))

        per_action_bg[act] = {
            "mean": round(act_bg_mean, 4),
            "max": round(act_bg_max, 4),
            "edgeShiftPx": round(act_edge_shift, 3),
            "sampled": len(frames),
        }
        if act_bg_max > max_bg_diff:
            max_bg_diff = act_bg_max
            max_bg_action = act
        if act_edge_shift > max_edge_shift:
            max_edge_shift = act_edge_shift
            max_edge_action = act

        # 门禁 3：在 turn 与 idle 上抽样计算人脸区梯度 p95；同时统计双边缘残影计数
        if act in ("idle", "left", "right", "turn"):
            de_picks = [frames[i] for i in (0, min(1, len(frames) - 1), min(2, len(frames) - 1))]
            double_edge_stats[act] = [_count_double_edges(pf, face_bbox=face_bbox) for pf in de_picks]
        if act in ("turn", "idle"):
            rx0, ry0 = max(0, fx0), max(0, fy0)
            rx1, ry1 = min(w, fx1), min(h, fy1)
            if rx1 > rx0 + 16 and ry1 > ry0 + 16:
                picks = [frames[0], frames[len(frames) // 2], frames[-1]]
                for pf in picks:
                    gp = cv2.cvtColor(pf, cv2.COLOR_BGR2GRAY).astype(np.float32)
                    roi = gp[ry0:ry1, rx0:rx1]
                    sgx = cv2.Sobel(roi, cv2.CV_32F, 1, 0, ksize=3)
                    sgy = cv2.Sobel(roi, cv2.CV_32F, 0, 1, ksize=3)
                    face_grad_samples.append(float(np.percentile(np.hypot(sgx, sgy), 95)))

    face_grad_p95 = round(float(np.mean(face_grad_samples)), 2) if face_grad_samples else 0.0
    reasons: list[str] = []
    if max_bg_diff > GATE_BG_DIFF_MAX:
        reasons.append(
            f"背景漂移 {max_bg_diff:.2f}（阈值 {GATE_BG_DIFF_MAX}）：请检查 flag_stitching 是否被关闭"
        )
    if max_edge_shift > GATE_EDGE_SHIFT_MAX_PX:
        reasons.append(
            f"背景竖边位移 {max_edge_shift:.2f}px（阈值 {GATE_EDGE_SHIFT_MAX_PX}px）：请检查 flag_stitching 是否被关闭"
        )

    passed = len(reasons) == 0
    if face_grad_samples and face_grad_p95 < GATE_FACE_GRAD_MIN_P95:
        warn_msg = (
            f"人脸清晰度梯度 p95={face_grad_p95:.2f} 低于推荐下限 {GATE_FACE_GRAD_MIN_P95:.0f}（不阻断切换，建议检查源图清晰度）"
        )
        print(f"[warn] {warn_msg}", flush=True)
        if warnings is not None and warn_msg not in warnings:
            warnings.append(warn_msg)

    turn_bg = per_action_bg.get("turn", {})
    idle_bg = per_action_bg.get("idle", {})
    de_summary = {}
    if double_edge_stats:
        means = {k: round(float(np.mean(v)), 1) for k, v in double_edge_stats.items() if v}
        l_m = means.get("left")
        r_m = means.get("right")
        asym_pct = (
            round(abs(l_m - r_m) / max(1.0, max(l_m, r_m)) * 100.0, 2)
            if (l_m is not None and r_m is not None)
            else None
        )
        de_summary = {
            "samples": double_edge_stats,
            "means": means,
            "leftRightAsymPct": asym_pct,
        }
    return {
        "backgroundDiff": round(max_bg_diff, 4),
        "backgroundDiffAction": max_bg_action,
        "turnBackgroundDiffMean": turn_bg.get("mean"),
        "turnBackgroundDiffMax": turn_bg.get("max"),
        "idleBackgroundDiffMean": idle_bg.get("mean"),
        "idleBackgroundDiffMax": idle_bg.get("max"),
        "edgeShiftPx": round(max_edge_shift, 3),
        "edgeShiftAction": max_edge_action,
        "faceGradientP95": face_grad_p95,
        "doubleEdge": de_summary,
        "thresholds": {
            "backgroundDiffMax": GATE_BG_DIFF_MAX,
            "edgeShiftMaxPx": GATE_EDGE_SHIFT_MAX_PX,
            "faceGradientMinP95": GATE_FACE_GRAD_MIN_P95,
        },
        "passed": passed,
        "reasons": reasons,
        "perAction": per_action_bg,
    }


def laplacian_variance(bgr: np.ndarray) -> float:
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    return float(cv2.Laplacian(gray, cv2.CV_64F).var())


def apply_usm(bgr: np.ndarray, radius: float = 1.2, strength: float = 0.6) -> np.ndarray:
    blur = cv2.GaussianBlur(bgr, (0, 0), sigmaX=radius)
    return cv2.addWeighted(bgr, 1.0 + strength, blur, -strength, 0)


def enhance_output_frames(
    out_dir: str,
    enhance: str,
    restore_python: str,
    restore_script: str,
    weight: float,
    warnings: list[str],
    usm_radius: float = 1.2,
    usm_strength: float = 0.6,
    exclude_dirs: tuple[str, ...] = ("idle",),
) -> dict:
    """对 LivePortrait 生成的全部动作帧做输出后处理（usm 或批量 GPU gfpgan）。"""
    result = {
        "enhance_requested": enhance,
        "enhance_used": "none",
        "frames_processed": 0,
        "elapsed_s": 0.0,
        "per_frame_ms": 0.0,
        "lap_before_mean": None,
        "lap_after_mean": None,
    }
    if enhance == "none":
        return result

    if enhance == "usm":
        exclude_set = set(exclude_dirs)
        files: list[str] = []
        for root, dirs, names in os.walk(out_dir):
            dirs[:] = sorted(d for d in dirs if d not in exclude_set)
            for name in sorted(names):
                if name.lower().endswith(".jpg"):
                    files.append(os.path.join(root, name))
        t0 = time.monotonic()
        lap_before_list: list[float] = []
        lap_after_list: list[float] = []
        for fp in files:
            bgr = cv2.imread(fp, cv2.IMREAD_COLOR)
            if bgr is None:
                continue
            lap_before_list.append(laplacian_variance(bgr))
            sharp = apply_usm(bgr, radius=usm_radius, strength=usm_strength)
            lap_after_list.append(laplacian_variance(sharp))
            tmp = fp + ".tmp.jpg"
            cv2.imwrite(tmp, sharp, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
            os.replace(tmp, fp)
        elapsed_s = time.monotonic() - t0
        n = len(lap_after_list)
        result.update({
            "enhance_used": "usm",
            "frames_processed": n,
            "elapsed_s": round(elapsed_s, 3),
            "per_frame_ms": round(elapsed_s * 1000.0 / n, 2) if n else 0.0,
            "lap_before_mean": round(float(np.mean(lap_before_list)), 3) if lap_before_list else None,
            "lap_after_mean": round(float(np.mean(lap_after_list)), 3) if lap_after_list else None,
        })
        print(
            f"  [output-enhance] method=usm(r={usm_radius},a={usm_strength}) frames={n} "
            f"elapsed={result['elapsed_s']:.2f}s ({result['per_frame_ms']:.2f}ms/f) "
            f"lap={result['lap_before_mean']} -> {result['lap_after_mean']}",
            flush=True,
        )
        return result

    # enhance == "gfpgan" (batch single-process GPU)
    py = os.path.expanduser(restore_python)
    script = os.path.expanduser(restore_script)
    if not os.path.isfile(py) or not os.path.isfile(script):
        msg = f"输出批量修复({enhance})环境或脚本缺失 ({py} / {script})，已自动回退为 none"
        warnings.append(msg)
        print(f"[warn] {msg}", flush=True)
        return result

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [
                py,
                script,
                "--in-dir",
                out_dir,
                "--exclude",
                ",".join(exclude_dirs),
                "--method",
                "gfpgan",
                "--weight",
                str(weight),
            ],
            capture_output=True,
            text=True,
            timeout=300,
        )
    except Exception as exc:
        msg = f"输出批量修复({enhance})调用异常，已回退为 none：{exc}"
        warnings.append(msg)
        print(f"[warn] {msg}", flush=True)
        return result

    elapsed_s = round(time.monotonic() - t0, 3)
    parsed = None
    for line in reversed((proc.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                break
            except Exception:
                pass

    if proc.returncode != 0 or not parsed or not parsed.get("ok"):
        reason = (parsed or {}).get("error") or ((proc.stderr or "").strip().splitlines()[-1:] or [f"exit={proc.returncode}"])[0]
        msg = f"输出批量修复({enhance})失败，已回退为 none：{str(reason)[:180]}"
        warnings.append(msg)
        print(f"[warn] {msg}", flush=True)
        result["elapsed_s"] = elapsed_s
        return result

    result.update({
        "enhance_used": str(parsed.get("method") or enhance),
        "device": parsed.get("device"),
        "frames_processed": int(parsed.get("frames_processed") or 0),
        "fallback_count": int(parsed.get("fallback_count") or 0),
        "init_s": parsed.get("init_s"),
        "infer_s": parsed.get("infer_s"),
        "elapsed_s": float(parsed.get("elapsed_s", elapsed_s)),
        "per_frame_ms": float(parsed.get("per_frame_ms") or 0.0),
        "lap_before_mean": parsed.get("lap_before_mean"),
        "lap_after_mean": parsed.get("lap_after_mean"),
    })
    print(
        f"  [output-enhance] method={result['enhance_used']} device={result.get('device')} "
        f"frames={result['frames_processed']} elapsed={result['elapsed_s']:.2f}s "
        f"({result['per_frame_ms']:.2f}ms/f) lap={result['lap_before_mean']} -> {result['lap_after_mean']}",
        flush=True,
    )
    return result


def run_face_restore(
    face_path: str,
    method: str,
    restore_python: str,
    restore_script: str,
    weight: float,
    warnings: list[str],
) -> dict:
    """在独立 venv 下调用 restore_face.py；任意失败自动回退为 none 并记录 warning，不中断生成。"""
    before_img = cv2.imread(face_path, cv2.IMREAD_COLOR)
    lap_before = laplacian_variance(before_img) if before_img is not None else None
    result = {
        "restore_requested": method,
        "restore_used": "none",
        "restore_elapsed_s": 0.0,
        "lap_before": round(lap_before, 3) if lap_before is not None else None,
        "lap_after": round(lap_before, 3) if lap_before is not None else None,
        "psnr": None,
    }
    if method == "none":
        return result

    py = os.path.expanduser(restore_python)
    script = os.path.expanduser(restore_script)
    if not os.path.isfile(py):
        msg = f"人脸修复({method})环境不存在 ({py})，已自动回退为 none"
        warnings.append(msg)
        print(f"[warn] {msg}", flush=True)
        return result
    if not os.path.isfile(script):
        msg = f"人脸修复脚本不存在 ({script})，已自动回退为 none"
        warnings.append(msg)
        print(f"[warn] {msg}", flush=True)
        return result

    tmp_out = face_path + ".restored.jpg"
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            [py, script, "--in", face_path, "--out", tmp_out, "--method", method, "--weight", str(weight)],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except Exception as exc:
        msg = f"人脸修复({method})调用异常，已自动回退为 none：{exc}"
        warnings.append(msg)
        print(f"[warn] {msg}", flush=True)
        return result

    elapsed = round(time.monotonic() - t0, 3)
    parsed = None
    for line in reversed((proc.stdout or "").splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            try:
                parsed = json.loads(line)
                break
            except Exception:
                pass

    if proc.returncode != 0 or not parsed or not parsed.get("ok") or not os.path.isfile(tmp_out):
        reason = (parsed or {}).get("error") or (proc.stderr or "").strip().splitlines()[-1:] or [f"exit={proc.returncode}"]
        if isinstance(reason, list):
            reason = reason[0] if reason else f"exit={proc.returncode}"
        msg = f"人脸修复({method})失败，已自动回退为 none：{str(reason)[:180]}"
        warnings.append(msg)
        print(f"[warn] {msg}", flush=True)
        try:
            if os.path.exists(tmp_out):
                os.remove(tmp_out)
        except Exception:
            pass
        result["restore_elapsed_s"] = elapsed
        return result

    os.replace(tmp_out, face_path)
    result.update({
        "restore_used": str(parsed.get("method") or method),
        "restore_elapsed_s": float(parsed.get("elapsed_s", elapsed)),
        "lap_before": parsed.get("lap_before", result["lap_before"]),
        "lap_after": parsed.get("lap_after", result["lap_after"]),
        "psnr": parsed.get("psnr"),
        "restore_device": parsed.get("device"),
    })
    print(
        f"  [restore] method={result['restore_used']} device={result.get('restore_device')} "
        f"elapsed={result['restore_elapsed_s']:.2f}s lap={result['lap_before']} -> {result['lap_after']} "
        f"psnr={result['psnr']}dB",
        flush=True,
    )
    return result


def detect_faces(img: np.ndarray, repo: str, allow_empty: bool = False):
    """用 LivePortrait 自带的 SCRFD(retinaface.py + det_10g.onnx) 检测，避免装 insightface。"""
    import importlib.util

    import onnxruntime

    rf = os.path.join(repo, "src/utils/dependencies/insightface/model_zoo/retinaface.py")
    spec = importlib.util.spec_from_file_location("lp_retinaface", rf)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    model = os.path.join(repo, "pretrained_weights/insightface/models/buffalo_l/det_10g.onnx")
    sess = onnxruntime.InferenceSession(model, providers=["CPUExecutionProvider"])
    det = mod.RetinaFace(model_file=model, session=sess)

    def _run_det(thresh: float | None = None):
        if thresh is not None and hasattr(det, "det_thresh"):
            det.det_thresh = thresh
        boxes, _kps = det.detect(img, input_size=(640, 640), max_num=0)
        res = []
        for b in boxes:
            x1, y1, x2, y2, sc = [float(v) for v in b[:5]]
            ix1, iy1, ix2, iy2 = int(round(x1)), int(round(y1)), int(round(x2)), int(round(y2))
            fw, fh = max(0, ix2 - ix1), max(0, iy2 - iy1)
            res.append({"bbox": [ix1, iy1, ix2, iy2], "w": fw, "h": fh, "score": sc})
        res.sort(key=lambda f: f["w"] * f["h"], reverse=True)
        return res

    out = _run_det()
    if out:
        # 补扫低阈值(0.25)以防手持证件上的小头像漏检；仅追加位于主脸下方且不与已有框重叠的次级小脸
        main_b = out[0]["bbox"]
        main_w = max(1, main_b[2] - main_b[0])
        main_y2 = main_b[3]
        low_cand = _run_det(0.25)
        for c in low_cand:
            cb = c["bbox"]
            if cb[1] <= main_y2 or (cb[2] - cb[0]) >= main_w * 0.6:
                continue
            dup = False
            for ex in out:
                eb = ex["bbox"]
                ix0, iy0 = max(cb[0], eb[0]), max(cb[1], eb[1])
                ix1, iy1 = min(cb[2], eb[2]), min(cb[3], eb[3])
                inter = max(0, ix1 - ix0) * max(0, iy1 - iy0)
                area_c = max(1, (cb[2] - cb[0]) * (cb[3] - cb[1]))
                if inter / area_c > 0.3:
                    dup = True
                    break
            if not dup:
                out.append(c)
    if not out:
        weak = _run_det(0.2)
        if allow_empty:
            return [], weak
        if weak:
            mw, mh = weak[0]["w"], weak[0]["h"]
            err_msg = (
                f"没有检测到合格人脸（检测到 {len(weak)} 张低置信候选，最大脸 {mw}×{mh}px）；"
                f"请换正面清晰、人脸 >=160px 的照片，或改用拍摄按钮现场拍"
            )
            print(f"[detect] 检测到 0 张合格人脸（低置信候选 {len(weak)} 张，最大脸 {mw}×{mh}px）", flush=True)
            print(f"[err] {err_msg}", flush=True)
            print(json.dumps({
                "ok": False,
                "face_count": 0,
                "weak_count": len(weak),
                "face_px": mw,
                "face_size": [mw, mh],
                "warnings": [],
                "error": err_msg,
            }, ensure_ascii=False), flush=True)
            raise SystemExit(2)
        err_msg = "检测到 0 张人脸（最大脸 0px）；请换正面清晰、人脸 >=160px 的照片，或改用拍摄按钮现场拍"
        print("[detect] 检测到 0 张人脸，最大脸 0×0px", flush=True)
        print(f"[err] {err_msg}", flush=True)
        print(json.dumps({
            "ok": False,
            "face_count": 0,
            "face_px": 0,
            "face_size": [0, 0],
            "warnings": [],
            "error": err_msg,
        }, ensure_ascii=False), flush=True)
        raise SystemExit(2)
    return (out, []) if allow_empty else out


def crop_face(
    img: np.ndarray,
    bbox,
    out_size=(1280, 720),
    others=None,
    warnings: list[str] | None = None,
) -> np.ndarray:
    """按人脸尺寸自动构图（脸高占比 ~0.54、头顶留白 ~20%、下巴/颈部留白 ~26%）。

    越界时不 clamp/压缩裁切框，也不使用 BORDER_REPLICATE（避免边缘条纹），
    而是先将源图按 cover 放大并强高斯模糊作为背景底图，再将源图有效区域按严格等比缩放
    合成到目标位置，保证人脸 w/h 比例无任何拉伸失真。
    当主脸下方存在手持证件次级小脸时，严格强制 bottom <= hard_bottom，宁可收紧构图也不放进证件。
    """
    out_w, out_h = int(out_size[0]), int(out_size[1])
    img_h, img_w = img.shape[:2]
    x1, y1, x2, y2 = [float(v) for v in bbox]
    fw = max(1.0, x2 - x1)
    fh = max(1.0, y2 - y1)
    cx = (x1 + x2) / 2.0

    # 默认构图：top = y1 - 0.37*fh, height = 1.85*fh -> 脸高 54.1%, 头顶 20.0% (18-28%), 下巴 25.9% (>=20%)
    top = y1 - 0.37 * fh
    height = 1.85 * fh
    bg_source = img

    # 下方若存在明显更小的脸（手持证件上的头像），硬约束 bottom <= hard_bottom，绝对排除证件
    if others:
        below = [o for o in others if o["bbox"][1] > y2 and (o["bbox"][2] - o["bbox"][0]) < fw * 0.6]
        if below:
            # 证件头像上方通常还有约 1.2–1.35×头像高的证件抬头边框（如 DRIVER LICENSE 横幅）
            hard_bottom = min(
                float(o["bbox"][1]) - max(0.12 * fh, float(o["bbox"][3] - o["bbox"][1]) * 1.35)
                for o in below
            )
            # 防止极端情况把下巴本身切掉（至少保留到主脸下巴 y2）
            hard_bottom = max(y2 + 2.0, hard_bottom)
            # 模糊背景仅从 hard_bottom 以上裁取，彻底避免证件透进模糊边缘
            bg_cut = max(1, min(img_h, int(np.floor(hard_bottom))))
            bg_source = img[:bg_cut, :]

            if top + height > hard_bottom:
                chin_avail = max(1.0, hard_bottom - y2)
                span_face_chin = hard_bottom - y1  # = fh + chin_avail
                # 联立求解满足 3 目标的 height 区间：
                #   1) chin_margin = chin_avail / height >= 0.20          -> height <= chin_avail / 0.20
                #   2) top_margin  = (height - span) / height in [0.18, 0.28] -> height in [span/0.82, span/0.72]
                #   3) face_ratio  = fh / height in [0.50, 0.58]          -> height in [fh/0.58, fh/0.50]
                h_lo = max(fh / 0.58, span_face_chin / 0.82)
                h_hi = min(fh / 0.50, span_face_chin / 0.72, chin_avail / 0.20)
                if h_lo <= h_hi:
                    height = min(max(1.85 * fh, h_lo), h_hi)
                    top = hard_bottom - height
                else:
                    # 冲突规则：优先彻底排除证件（bottom == hard_bottom 不可违背），
                    # 兼顾脸高占比接近 <=0.58 与避免顶端截断，并记录构图收紧告警。
                    height = max(fh / 0.58, span_face_chin / 0.82)
                    top = hard_bottom - height
                    if top < 0.0 and hard_bottom >= fh / 0.62:
                        top = 0.0
                        height = hard_bottom
                    tight_warn = "为避开证件，构图已收紧"
                    if warnings is not None and tight_warn not in warnings:
                        warnings.append(tight_warn)
                    print(
                        f"[warn] {tight_warn} (hard_bottom={hard_bottom:.1f}, top={top:.1f}, "
                        f"height={height:.1f}, chin_avail={chin_avail:.1f}px)",
                        flush=True,
                    )

    width = height * (out_w / float(out_h))
    left = cx - width / 2.0
    right = left + width
    bottom = top + height

    # 1. 构建模糊背景底图（源图有效安全区按 cover 等比缩放 + 强高斯模糊）
    bg_h_src, bg_w_src = bg_source.shape[:2]
    bg_scale = max(out_w / float(bg_w_src), out_h / float(bg_h_src))
    bg_w = max(out_w, int(round(bg_w_src * bg_scale)))
    bg_h = max(out_h, int(round(bg_h_src * bg_scale)))
    bg_resized = cv2.resize(bg_source, (bg_w, bg_h), interpolation=cv2.INTER_AREA if bg_scale < 1.0 else cv2.INTER_CUBIC)
    bg_x0 = (bg_w - out_w) // 2
    bg_y0 = (bg_h - out_h) // 2
    canvas = bg_resized[bg_y0:bg_y0 + out_h, bg_x0:bg_x0 + out_w].copy()
    blur_sigma = max(24.0, out_w / 32.0)
    canvas = cv2.GaussianBlur(canvas, (0, 0), sigmaX=blur_sigma, sigmaY=blur_sigma)

    # 2. 计算源图有效交集并严格等比映射到目标画布（scale_x == scale_y，零拉伸）
    sx0 = max(0.0, left)
    sy0 = max(0.0, top)
    sx1 = min(float(img_w), right)
    sy1 = min(float(img_h), bottom)

    if sx1 <= sx0 or sy1 <= sy0:
        return canvas

    ix0, iy0 = int(np.floor(sx0)), int(np.floor(sy0))
    ix1, iy1 = int(np.ceil(sx1)), int(np.ceil(sy1))
    ix0 = max(0, min(img_w - 1, ix0))
    iy0 = max(0, min(img_h - 1, iy0))
    ix1 = max(ix0 + 1, min(img_w, ix1))
    iy1 = max(iy0 + 1, min(img_h, iy1))

    scale = out_h / height  # 等于 out_w / width
    dx0 = int(round((ix0 - left) * scale))
    dy0 = int(round((iy0 - top) * scale))
    dx1 = int(round((ix1 - left) * scale))
    dy1 = int(round((iy1 - top) * scale))

    # 裁剪目标坐标在画布范围内（同步按等比映射回源图，绝不拉伸）
    if dx0 < 0:
        ix0 += int(round(-dx0 / scale))
        dx0 = 0
    if dy0 < 0:
        iy0 += int(round(-dy0 / scale))
        dy0 = 0
    if dx1 > out_w:
        ix1 -= int(round((dx1 - out_w) / scale))
        dx1 = out_w
    if dy1 > out_h:
        iy1 -= int(round((dy1 - out_h) / scale))
        dy1 = out_h

    dst_w = dx1 - dx0
    dst_h = dy1 - dy0
    if dst_w <= 0 or dst_h <= 0 or ix1 <= ix0 or iy1 <= iy0:
        return canvas

    patch = img[iy0:iy1, ix0:ix1]
    interp = cv2.INTER_LANCZOS4 if dst_w > patch.shape[1] else cv2.INTER_AREA
    patch_resized = cv2.resize(patch, (dst_w, dst_h), interpolation=interp)

    # 3. 仅在发生越界的边缘做柔和羽化混合（16px），消除生硬接缝
    need_feather_l = dx0 > 0
    need_feather_r = dx1 < out_w
    need_feather_t = dy0 > 0
    need_feather_b = dy1 < out_h
    if any((need_feather_l, need_feather_r, need_feather_t, need_feather_b)):
        alpha = np.ones((dst_h, dst_w), dtype=np.float32)
        fpx = max(8, min(24, dst_w // 12, dst_h // 12))
        ramp = np.linspace(0.0, 1.0, fpx, dtype=np.float32)
        if need_feather_l:
            alpha[:, :fpx] *= ramp[None, :]
        if need_feather_r:
            alpha[:, -fpx:] *= ramp[::-1][None, :]
        if need_feather_t:
            alpha[:fpx, :] *= ramp[:, None]
        if need_feather_b:
            alpha[-fpx:, :] *= ramp[::-1][:, None]
        a3 = alpha[..., None]
        roi = canvas[dy0:dy1, dx0:dx1].astype(np.float32)
        blended = patch_resized.astype(np.float32) * a3 + roi * (1.0 - a3)
        canvas[dy0:dy1, dx0:dx1] = np.clip(blended, 0, 255).astype(np.uint8)
    else:
        canvas[dy0:dy1, dx0:dx1] = patch_resized

    return canvas


def run(cmd, **kw):
    print("  $", " ".join(cmd) if isinstance(cmd, list) else cmd, flush=True)
    return subprocess.run(cmd, check=True, **kw)


def remote(node: str, script: str) -> str:
    out = run_ssh_retry(SSH + [node, script], capture_output=True, text=True)
    if out.returncode != 0:
        print(f"  ! {node}: {out.stderr.strip()[:200]}", flush=True)
    return out.stdout.strip()


def main() -> None:
    t_total_start = time.monotonic()
    ap = argparse.ArgumentParser()
    ap.add_argument("--image", required=True)
    ap.add_argument("--name", default="default", help="环境名，用于落盘目录")
    ap.add_argument("--size", default="1280x720")
    ap.add_argument("--frames", type=int, default=32)
    ap.add_argument("--restore", choices=["none", "gfpgan", "codeformer"], default="gfpgan",
                    help="人脸画质修复方式（默认 gfpgan：输入端单次修复，避免输出端方形贴回框破坏门框与头发轮廓）")
    ap.add_argument("--restore-mode", choices=["input", "output", "both"], default="input",
                    help="修复阶段：input=仅修复输入脸（默认，配合掩膜内 USM 兼顾清晰度与零残影）；output=仅增强输出帧；both=输入与输出均增强")
    ap.add_argument("--output-enhance", choices=["none", "usm", "gfpgan"], default="none",
                    help="LivePortrait 输出帧后处理增强方式（默认 none；可选 usm / gfpgan）")
    ap.add_argument("--pasteback", choices=["mask", "none"], default="mask",
                    help="贴回模式：mask=人脸+颈部羽化遮罩贴回静态原背景（默认）；none=旧版整图裁剪贴回")
    ap.add_argument("--allow-no-stitch", action="store_true",
                    help="透传逃生开关给 build_gestures_retarget.py（默认关闭，开启仍会被门禁 2 校验）")
    ap.add_argument("--restore-weight", type=float, default=0.55)
    ap.add_argument("--restore-python", default=os.path.expanduser("~/facecam-build/restore-venv/bin/python"))
    ap.add_argument("--restore-script", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "restore_face.py"))
    ap.add_argument("--amp-yaw", type=float, default=26.0)
    ap.add_argument("--amp-pitch", type=float, default=30.0)
    ap.add_argument("--amp-turn", type=float, default=40.0)
    ap.add_argument("--amp-shift", type=float, default=0.035)
    ap.add_argument("--lip-open", type=float, default=0.95)
    ap.add_argument("--liveportrait", default=os.path.expanduser("~/facecam-build/LivePortrait"))
    ap.add_argument("--skip-deploy", action="store_true")
    ap.add_argument("--check-only", action="store_true", help="仅检测人脸并校验尺寸，不跑 LivePortrait")
    ap.add_argument("--status-file", default=None,
                    help="实时状态文件路径（默认 /tmp/facecam/<name>/gen-status.json，供宿主机短连接轮询）")
    ap.add_argument("--test-fail-action", default=None,
                    help="测试用：在原子切换前故意移除指定动作目录以触发校验失败与回滚")
    ap.add_argument("--test-override-action", default=None,
                    help="测试用：格式 <action>:<dir>，在门禁校验前将指定目录替换入暂存目录以验证门禁 2 拦截")
    args = ap.parse_args()

    safe_name = re.sub(r"[^A-Za-z0-9._@-]+", "_", str(args.name or "default")).strip("_") or "default"
    status_file = os.path.expanduser(args.status_file or f"/tmp/facecam/{safe_name}/gen-status.json")
    gen_status: dict = {
        "phase": "detecting",
        "state": "running",
        "action": None,
        "frames": {},
        "size": args.size,
        "startedAt": _utc_iso(),
        "updatedAt": _utc_iso(),
        "finishedAt": None,
        "pid": os.getpid(),
        "facePx": None,
        "faceSize": None,
        "faceCount": None,
        "restoredFacePx": None,
        "restore": None,
        "restore_used": "none",
        "pasteback": args.pasteback,
        "gates": None,
        "warnings": [],
        "error": None,
    }

    def update_gen_status(**patch) -> None:
        gen_status.update(patch)
        gen_status["updatedAt"] = _utc_iso()
        if not args.check_only:
            try:
                _atomic_write_json(status_file, gen_status)
            except Exception:
                pass

    update_gen_status(phase="detecting", state="running")

    img = cv2.imread(os.path.expanduser(args.image))
    if img is None:
        err_msg = f"读不出图片 {args.image}，请确认上传的是有效的 JPG/PNG/WebP 图片"
        update_gen_status(phase="failed", state="failed", finishedAt=_utc_iso(), error=err_msg)
        print(f"[err] {err_msg}", flush=True)
        print(json.dumps({"ok": False, "face_count": 0, "face_px": 0, "warnings": [], "error": err_msg}, ensure_ascii=False), flush=True)
        raise SystemExit(2)

    print("[1/5] 检测人脸", flush=True)
    try:
        faces = detect_faces(img, args.liveportrait)
    except SystemExit as exc:
        update_gen_status(phase="failed", state="failed", finishedAt=_utc_iso(), error="没有检测到合格人脸，请换正面清晰、人脸 >=160px 的照片")
        raise exc
    bbox = faces[0]["bbox"]
    fw = bbox[2] - bbox[0]
    fh = bbox[3] - bbox[1]
    face_px = fw
    warnings: list[str] = []
    print(f"[detect] 检测到 {len(faces)} 张人脸，最大脸 {fw}×{fh}px (score={faces[0]['score']:.3f}) bbox={bbox}", flush=True)

    if len(faces) > 1:
        multi_warn = f"检测到 {len(faces)} 张脸，已取最大的一张"
        warnings.append(multi_warn)
        print(f"[warn] {multi_warn}", flush=True)

    if face_px < MIN_FACE_REJECT_PX:
        err_msg = f"源图人脸仅 {face_px}px，放大后会检测失败；请换 >=160px 的照片，或改用拍摄按钮现场拍"
        update_gen_status(
            phase="failed",
            state="failed",
            finishedAt=_utc_iso(),
            facePx=face_px,
            faceSize=[fw, fh],
            faceCount=len(faces),
            warnings=list(warnings),
            error=err_msg,
        )
        print(f"[err] {err_msg}", flush=True)
        print(json.dumps({
            "ok": False,
            "face_count": len(faces),
            "face_px": face_px,
            "face_size": [fw, fh],
            "bbox": bbox,
            "warnings": [],
            "error": err_msg,
        }, ensure_ascii=False), flush=True)
        raise SystemExit(2)

    if face_px < MIN_FACE_WARN_PX:
        warn_msg = f"源图人脸仅 {face_px}px（建议 >=160px），放大后清晰度与边缘细节可能下降，建议改用更清晰的照片或现场拍摄"
        warnings.append(warn_msg)
        print(f"[warn] {warn_msg}", flush=True)

    update_gen_status(
        phase="cropping",
        facePx=face_px,
        faceSize=[fw, fh],
        faceCount=len(faces),
        warnings=list(warnings),
    )

    print("IDENTITY_DETECT: " + json.dumps({
        "face_count": len(faces),
        "face_px": face_px,
        "face_size": [fw, fh],
        "bbox": bbox,
        "warnings": warnings,
    }, ensure_ascii=False), flush=True)

    if args.check_only:
        print(json.dumps({
            "ok": True,
            "check_only": True,
            "face_count": len(faces),
            "face_px": face_px,
            "face_size": [fw, fh],
            "bbox": bbox,
            "warnings": warnings,
        }, ensure_ascii=False), flush=True)
        return

    print("[2/5] 自动裁出人脸画幅", flush=True)
    out_size = tuple(int(v) for v in args.size.lower().split("x"))
    face = crop_face(img, bbox, out_size=out_size, others=faces[1:], warnings=warnings)
    face_path = os.path.expanduser("~/facecam/identity_face.jpg")
    raw_face_path = os.path.expanduser("~/facecam/identity_face_raw.jpg")
    cv2.imwrite(raw_face_path, face, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
    cv2.imwrite(face_path, face, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
    print(f"  {face.shape} -> {face_path}", flush=True)

    effective_restore_mode = args.restore_mode
    if args.restore == "codeformer" and effective_restore_mode == "output":
        effective_restore_mode = "input"
    input_restore_method = args.restore if effective_restore_mode in ("input", "both") else "none"
    restore_info = run_face_restore(
        face_path=face_path,
        method=input_restore_method,
        restore_python=args.restore_python,
        restore_script=args.restore_script,
        weight=args.restore_weight,
        warnings=warnings,
    )
    restore_info["restore_mode"] = effective_restore_mode
    restore_info["restore_arg"] = args.restore
    restore_info["output_enhance_arg"] = args.output_enhance
    if args.restore == "none" and args.output_enhance == "none":
        print("[restore] restore_used=none output_enhance=none (按参数关闭修复)", flush=True)

    # 若输出目标 >= 1280 宽，检查修复后人脸宽度是否足以支撑 1280×720（不足 <400px 仅 warning，仍按 1280 生成）
    restored_img = cv2.imread(face_path, cv2.IMREAD_COLOR)
    restored_face_px = face_px
    cropped_face_bbox = None
    if restored_img is not None:
        r_faces, _ = detect_faces(restored_img, args.liveportrait, allow_empty=True)
        if r_faces:
            restored_face_px = r_faces[0]["w"]
            cropped_face_bbox = r_faces[0]["bbox"]
    if out_size[0] >= 1280 and restored_face_px < MIN_1280_FACE_PX:
        warn_1280 = "源图细节不足以支撑 1280×720，建议保持 960×720"
        if warn_1280 not in warnings:
            warnings.append(warn_1280)
        print(f"[warn] {warn_1280}（当前修复后人脸宽={restored_face_px}px < {MIN_1280_FACE_PX}px，仍按 {args.size} 生成）", flush=True)

    print("[3/5] LivePortrait retarget（原子暂存目录）", flush=True)
    import glob
    import shutil

    t_retarget_start = time.monotonic()
    live_dir = os.path.expanduser("~/facecam/gestures_face")
    staging_dir = live_dir + ".new"
    old_dir = live_dir + ".old"
    live_npy = os.path.expanduser("~/facecam/idle_face.npy")
    staging_npy = live_npy + ".new"

    def _cleanup_staging() -> None:
        for p in (staging_dir, staging_npy):
            try:
                if os.path.isdir(p):
                    shutil.rmtree(p, ignore_errors=True)
                elif os.path.exists(p):
                    os.remove(p)
            except Exception:
                pass

    _cleanup_staging()
    os.makedirs(staging_dir, exist_ok=True)
    retarget_elapsed_s = 0.0
    output_enhance_info: dict = {}
    validation: dict = {}
    gates: dict = {}
    gate_exit_code = 1
    try:
        update_gen_status(
            phase="generating",
            action="retarget",
            restoredFacePx=restored_face_px,
            restore=restore_info,
            restore_used=restore_info.get("restore_used", "none"),
            warnings=list(warnings),
        )
        retarget_cmd = [
            os.path.join(args.liveportrait, ".venv/bin/python"),
            "-u",
            os.path.expanduser("~/camera/scripts/build_gestures_retarget.py"),
            "--source", face_path,
            "--out", staging_dir,
            "--frames", str(args.frames),
            "--size", args.size,
            "--quality", "95",
            "--amp-yaw", str(args.amp_yaw),
            "--amp-pitch", str(args.amp_pitch),
            "--amp-turn", str(args.amp_turn),
            "--amp-shift", str(args.amp_shift),
            "--lip-neutral", "0.0",
            "--lip-open", str(args.lip_open),
            "--pasteback", str(args.pasteback),
        ]
        if args.allow_no_stitch:
            retarget_cmd.append("--allow-no-stitch")
        print("  $", " ".join(retarget_cmd), flush=True)
        proc = subprocess.Popen(
            retarget_cmd,
            cwd=args.liveportrait,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
        )
        assert proc.stdout is not None
        ok_pat = re.compile(r"^\[ok\]\s+([a-zA-Z0-9_-]+):\s+(\d+)\s*帧")
        for line in proc.stdout:
            sys.stdout.write(line)
            sys.stdout.flush()
            m_ok = ok_pat.match(line.strip())
            if m_ok:
                act_name = m_ok.group(1)
                act_frames = int(m_ok.group(2))
                cur_frames = dict(gen_status.get("frames") or {})
                cur_frames[act_name] = act_frames
                update_gen_status(phase="generating", action=act_name, frames=cur_frames)
        rc = proc.wait()
        if rc != 0:
            raise subprocess.CalledProcessError(rc, retarget_cmd)
        retarget_elapsed_s = round(time.monotonic() - t_retarget_start, 3)

        output_enhance_method = args.output_enhance if effective_restore_mode in ("output", "both") else "none"
        if output_enhance_method == "none" and args.restore == "gfpgan" and effective_restore_mode in ("output", "both"):
            output_enhance_method = "gfpgan"
        if output_enhance_method != "none":
            update_gen_status(phase="enhancing", action=output_enhance_method, warnings=list(warnings))
            print(f"[3.5/5] 输出帧增强 ({output_enhance_method})", flush=True)
        output_enhance_info = enhance_output_frames(
            out_dir=staging_dir,
            enhance=output_enhance_method,
            restore_python=args.restore_python,
            restore_script=args.restore_script,
            weight=args.restore_weight,
            warnings=warnings,
        )
        effective_restore_used = restore_info.get("restore_used", "none")
        if effective_restore_used == "none" and output_enhance_info.get("enhance_used", "none") != "none":
            effective_restore_used = str(output_enhance_info["enhance_used"])
            restore_info["restore_used"] = effective_restore_used
        update_gen_status(
            restore=restore_info,
            restore_used=effective_restore_used,
            outputEnhance=output_enhance_info,
            warnings=list(warnings),
        )

        update_gen_status(phase="idle", action="idle", warnings=list(warnings))
        print("[4/5] 构建 idle 循环（暂存目录）", flush=True)
        idle = os.path.join(staging_dir, "idle")
        os.makedirs(idle, exist_ok=True)
        left_tail = sorted(glob.glob(os.path.join(staging_dir, "left", "frame_*.jpg")))[-5:][::-1]
        right_tail = sorted(glob.glob(os.path.join(staging_dir, "right", "frame_*.jpg")))[-5:][::-1]
        # 无缝 ping-pong：neutral -> 微左 -> neutral -> 微右 -> 回到 neutral 前一帧（16 帧）
        seq = left_tail + left_tail[-2:0:-1] + right_tail + right_tail[-2:0:-1]
        idle_frames = []
        for i, f in enumerate(seq):
            dst = os.path.join(idle, "frame_%05d.jpg" % i)
            shutil.copy(f, dst)
            im = cv2.imread(dst, cv2.IMREAD_COLOR)
            if im is not None:
                idle_frames.append(im)
        if len(idle_frames) < MIN_IDLE_FRAMES:
            raise RuntimeError(f"idle 循环帧数不足（{len(idle_frames)} < {MIN_IDLE_FRAMES}）")
        # np.save 会自动补 .npy 后缀，用文件对象直写避免变成 .npy.new.npy
        with open(staging_npy, "wb") as npy_fh:
            np.save(npy_fh, np.stack(idle_frames, axis=0))
        print(f"  idle {len(seq)} 帧 -> {staging_npy}", flush=True)

        if args.test_fail_action:
            bad_sub = os.path.join(staging_dir, str(args.test_fail_action).strip())
            if os.path.isdir(bad_sub):
                shutil.rmtree(bad_sub)
                print(f"[test] 已模拟破坏暂存动作目录: {args.test_fail_action}", flush=True)

        if args.test_override_action:
            if ":" in args.test_override_action:
                ov_act, ov_src = args.test_override_action.split(":", 1)
                ov_act = ov_act.strip()
                ov_src = os.path.expanduser(ov_src.strip())
                if ov_act and os.path.isdir(ov_src):
                    dst_sub = os.path.join(staging_dir, ov_act)
                    if os.path.isdir(dst_sub):
                        shutil.rmtree(dst_sub)
                    shutil.copytree(ov_src, dst_sub)
                    print(f"[test] 已注入测试动作目录到暂存区: {ov_act} <- {ov_src}", flush=True)

        min_act = min(MIN_ACTION_FRAMES, max(1, int(args.frames)))
        valid_ok, validation = validate_gestures_dir(staging_dir, min_idle=MIN_IDLE_FRAMES, min_action=min_act)
        if not valid_ok:
            raise RuntimeError(
                f"素材完整性校验失败：missing={validation.get('missing')}, "
                f"insufficient={validation.get('insufficient')}, unreadable={len(validation.get('unreadable', []))}"
            )

        update_gen_status(phase="gating", action="gates", frames=validation.get("counts") or {}, warnings=list(warnings))
        gates = evaluate_generation_gates(staging_dir, face_bbox=cropped_face_bbox, warnings=warnings)
        update_gen_status(gates=gates, warnings=list(warnings))
        print("[gates] " + json.dumps(gates, ensure_ascii=False), flush=True)
        if not gates.get("passed", False):
            gate_exit_code = 2
            raise RuntimeError("；".join(gates.get("reasons") or ["背景静止性门禁未通过"]))

        update_gen_status(phase="manifest", action="manifest", frames=validation.get("counts") or {}, gates=gates, warnings=list(warnings))
        manifest = write_gestures_manifest(staging_dir, args.size)
        print(f"  [manifest] {len(manifest['files'])} files -> {os.path.join(staging_dir, 'manifest.json')}", flush=True)
    except Exception as exc:
        _cleanup_staging()
        err_msg = str(exc) if gate_exit_code == 2 else f"动作素材生成未通过完整性校验，已保留旧素材并清理暂存目录：{exc}"
        update_gen_status(
            phase="failed",
            state="failed",
            finishedAt=_utc_iso(),
            gates=gates or None,
            warnings=list(warnings),
            error=err_msg,
        )
        print(f"[err] {err_msg}", flush=True)
        print(json.dumps({
            "ok": False,
            "error": err_msg,
            "gates": gates or None,
            "validation": validation,
            "preserved_old": os.path.isdir(live_dir),
            "staging_cleaned": not os.path.exists(staging_dir),
        }, ensure_ascii=False), flush=True)
        raise SystemExit(gate_exit_code)

    # 校验通过后执行原子切换：gestures_face -> gestures_face.old, gestures_face.new -> gestures_face
    if os.path.isdir(old_dir):
        shutil.rmtree(old_dir, ignore_errors=True)
    if os.path.exists(live_dir):
        os.rename(live_dir, old_dir)
    os.rename(staging_dir, live_dir)
    os.replace(staging_npy, live_npy)
    print(f"  [atomic-swap] {staging_dir} -> {live_dir}", flush=True)

    out_dir = live_dir
    summary = validation.get("counts") or {}
    print("  " + json.dumps(summary, ensure_ascii=False), flush=True)

    action_timings = {}
    index_json_path = os.path.join(out_dir, "index.json")
    if os.path.isfile(index_json_path):
        try:
            action_timings = json.load(open(index_json_path, "r", encoding="utf-8"))
        except Exception:
            action_timings = {}

    if args.skip_deploy:
        if os.path.isdir(old_dir):
            shutil.rmtree(old_dir, ignore_errors=True)
        print("[5/5] 跳过分发", flush=True)
        final_payload = {
            "ok": True,
            "bbox": bbox,
            "face_count": len(faces),
            "face_px": face_px,
            "face_size": [fw, fh],
            "restored_face_px": restored_face_px,
            "restore": restore_info,
            "restore_used": restore_info.get("restore_used", "none"),
            "output_enhance": output_enhance_info,
            "pasteback": args.pasteback,
            "gates": gates,
            "retarget_elapsed_s": retarget_elapsed_s,
            "total_elapsed_s": round(time.monotonic() - t_total_start, 3),
            "warnings": warnings,
            "actions": summary,
            "action_timings": action_timings,
            "manifest_files": len(manifest["files"]),
            "size": args.size,
        }
        update_gen_status(
            phase="done",
            state="done",
            action=None,
            frames=summary,
            finishedAt=_utc_iso(),
            restore=restore_info,
            restore_used=restore_info.get("restore_used", "none"),
            gates=gates,
            warnings=list(warnings),
            error=None,
            manifestFiles=len(manifest["files"]),
            retargetElapsedS=retarget_elapsed_s,
            totalElapsedS=final_payload["total_elapsed_s"],
        )
        print(json.dumps(final_payload, ensure_ascii=False), flush=True)
        return

    update_gen_status(phase="deploying", action="deploy", frames=summary, warnings=list(warnings))
    print("[5/5] 原子分发到全部节点", flush=True)
    local_host = socket.gethostname()
    local_facecam = os.path.expanduser(REMOTE)
    remote_swap_cmd = (
        f"set -e; "
        f"rm -rf {REMOTE}/gestures_face.new {REMOTE}/idle_face.npy.new; "
        f"mkdir -p {REMOTE}/gestures_face.new; "
        f"tar -C {REMOTE}/gestures_face.new -xf -; "
        f"if [ -f {REMOTE}/gestures_face.new/idle_face.npy ]; then "
        f"  mv -f {REMOTE}/gestures_face.new/idle_face.npy {REMOTE}/idle_face.npy.new; "
        f"fi; "
        f"for d in blink down left mouth nod right turn up; do "
        f"  c=$(find {REMOTE}/gestures_face.new/$d -maxdepth 1 -name '*.jpg' -size +0c 2>/dev/null | wc -l); "
        f"  [ \"$c\" -ge {MIN_ACTION_FRAMES} ] || {{ rm -rf {REMOTE}/gestures_face.new {REMOTE}/idle_face.npy.new; echo \"missing_or_short:$d=$c\" >&2; exit 1; }}; "
        f"done; "
        f"ic=$(find {REMOTE}/gestures_face.new/idle -maxdepth 1 -name '*.jpg' -size +0c 2>/dev/null | wc -l); "
        f"[ \"$ic\" -ge {MIN_IDLE_FRAMES} ] || {{ rm -rf {REMOTE}/gestures_face.new {REMOTE}/idle_face.npy.new; echo \"missing_or_short:idle=$ic\" >&2; exit 1; }}; "
        f"rm -rf {REMOTE}/gestures_face.old; "
        f"if [ -d {REMOTE}/gestures_face ]; then mv {REMOTE}/gestures_face {REMOTE}/gestures_face.old; fi; "
        f"mv {REMOTE}/gestures_face.new {REMOTE}/gestures_face; "
        f"if [ -f {REMOTE}/idle_face.npy.new ]; then mv -f {REMOTE}/idle_face.npy.new {REMOTE}/idle_face.npy; fi"
    )
    deploy_results = {}
    for node in NODES:
        if node == "spark-f9b3":
            deploy_results[node] = "ok (local)"
            continue
        if local_host == "spark-f9b3":
            tar = subprocess.Popen(
                ["tar", "-C", live_dir, "-cf", "-", ".", "-C", local_facecam, "idle_face.npy"],
                stdout=subprocess.PIPE,
            )
        else:
            tar = subprocess.Popen(
                SSH + ["spark-f9b3", f"tar -C {REMOTE}/gestures_face -cf - . -C {REMOTE} idle_face.npy"],
                stdout=subprocess.PIPE,
            )
        untar = subprocess.Popen(
            SSH + [node, remote_swap_cmd],
            stdin=tar.stdout,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert tar.stdout is not None
        tar.stdout.close()  # 让 tar 在 untar 提前退出时收到 SIGPIPE，避免写管道死锁
        _, err = untar.communicate()
        tar.wait()
        status = "ok" if untar.returncode == 0 else f"fail ({err.strip()[:160]})"
        deploy_results[node] = status
        print(f"  {node}: {status}", flush=True)

    for node in NODES:
        if node == local_host:
            subprocess.run(
                ["bash", "-lc", "systemctl --user restart facecam 2>/dev/null; systemctl --user restart lbsvc 2>/dev/null; true"],
                check=False,
            )
        else:
            remote(node, "systemctl --user restart facecam 2>/dev/null; systemctl --user restart lbsvc 2>/dev/null; true")
    print("  服务已重启", flush=True)

    # 重启完成后再清理各节点 gestures_face.old
    if os.path.isdir(old_dir):
        shutil.rmtree(old_dir, ignore_errors=True)
    for node in NODES:
        if node != local_host:
            remote(node, f"rm -rf {REMOTE}/gestures_face.old")

    final_payload = {
        "ok": True,
        "bbox": bbox,
        "face_count": len(faces),
        "face_px": face_px,
        "face_size": [fw, fh],
        "restored_face_px": restored_face_px,
        "restore": restore_info,
        "restore_used": restore_info.get("restore_used", "none"),
        "output_enhance": output_enhance_info,
        "pasteback": args.pasteback,
        "gates": gates,
        "retarget_elapsed_s": retarget_elapsed_s,
        "total_elapsed_s": round(time.monotonic() - t_total_start, 3),
        "warnings": warnings,
        "actions": summary,
        "action_timings": action_timings,
        "manifest_files": len(manifest["files"]),
        "size": args.size,
    }
    update_gen_status(
        phase="done",
        state="done",
        action=None,
        frames=summary,
        finishedAt=_utc_iso(),
        restore=restore_info,
        restore_used=restore_info.get("restore_used", "none"),
        gates=gates,
        warnings=list(warnings),
        error=None,
        manifestFiles=len(manifest["files"]),
        retargetElapsedS=retarget_elapsed_s,
        totalElapsedS=final_payload["total_elapsed_s"],
    )
    print(json.dumps(final_payload, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
