#!/usr/bin/env python3
"""Trigger a realism-metrics sampling round on probe.py, poll for completion, and print a summary table.

Usage:
  python3 camera/browser_camera/collect_metrics.py --port 18080 --wait 25
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request


def http_json(url: str, method: str = "GET", payload: dict | None = None, timeout: float = 5.0) -> dict:
    data = None
    headers = {}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json; charset=utf-8"
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
        return json.loads(raw or "{}")


def fmt_num(val, fmt: str = "{:.3f}") -> str:
    if isinstance(val, (int, float)):
        return fmt.format(val)
    return "N/A"


def format_table(rows: list[tuple[str, str, str, str]]) -> str:
    headers = ("指标", "实测", "阈值", "结论")
    lines = [
        f"| {headers[0]} | {headers[1]} | {headers[2]} | {headers[3]} |",
        "| :--- | :--- | :--- | :--- |",
    ]
    for r in rows:
        lines.append(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} |")
    return "\n".join(lines)


def evaluate_and_render(metrics: dict) -> tuple[bool, list[str], str]:
    warnings: list[str] = []

    vis = metrics.get("visibilityState")
    was_hidden = bool(metrics.get("wasHiddenDuringSample"))
    sampling = metrics.get("sampling") or {}
    eff_fps = sampling.get("effectiveFps") if sampling.get("effectiveFps") is not None else metrics.get("effectiveFps")
    frames_collected = metrics.get("framesCollected")
    target_frames = metrics.get("targetFrames", 300)
    timed_out = bool(metrics.get("timedOut"))
    kdiag = metrics.get("kernelDiag") or {}

    actual_w = sampling.get("actualWidth") or metrics.get("width")
    actual_h = sampling.get("actualHeight") or metrics.get("height")
    cfg_w = sampling.get("kernelCfgWidth")
    cfg_h = sampling.get("kernelCfgHeight")
    req_w = sampling.get("requestedWidth")
    req_h = sampling.get("requestedHeight")
    actual_size_str = f"{actual_w}x{actual_h}" if actual_w and actual_h else "N/A"
    cfg_size_str = f"{cfg_w}x{cfg_h}" if cfg_w and cfg_h else "未知"
    matches_cfg = bool(cfg_w and cfg_h and actual_w == cfg_w and actual_h == cfg_h)
    matches_req = bool(not req_w or not req_h or (actual_w == req_w and actual_h == req_h))
    mismatch_reason = sampling.get("mismatchReason")
    if not matches_cfg:
        if not mismatch_reason:
            if req_w == actual_w and req_h == actual_h and (req_w != cfg_w or req_h != cfg_h):
                mismatch_reason = f"请求尺寸 {req_w}x{req_h} 覆盖了内核 cfg 尺寸 {cfg_size_str}"
            else:
                mismatch_reason = f"实际采样 {actual_size_str} != 内核 cfg {cfg_size_str}"
        size_verdict = f"MISMATCH ({mismatch_reason})"
        size_ok = False
    elif not matches_req:
        size_verdict = f"FAIL (实际 {actual_size_str} != 请求 {req_w}x{req_h})"
        size_ok = False
    else:
        size_verdict = "PASS"
        size_ok = True

    fps_ok = isinstance(eff_fps, (int, float)) and eff_fps >= 25.0

    if vis != "visible" or was_hidden:
        warnings.append(
            f"[WARN] 页面不在前台或采样期间切到后台 (visibilityState={vis}, wasHiddenDuringSample={was_hidden})，"
            "浏览器会节流视频帧/定时器，指标可能失真；请保持自检页处于前台窗口后重试。"
        )
    if not fps_ok:
        warnings.append(
            f"[WARN] 有效帧率低于 25 fps (effectiveFps={fmt_num(eff_fps, '{:.2f}')})，"
            "页面可能未在前台、vsync 节拍偏移或渲染负载过高，采样时序与时域指标可能失真。"
        )
    if timed_out or (isinstance(frames_collected, int) and frames_collected < target_frames):
        warnings.append(
            f"[WARN] 采样未满目标帧数 (framesCollected={frames_collected}/{target_frames}, timedOut={timed_out})。"
        )
    if kdiag.get("fpnError"):
        warnings.append(f"[WARN] 内核报告 FPN 错误: fpnError={kdiag.get('fpnError')}")

    fpn = metrics.get("fpn") or {}
    fpn_bg = fpn.get("bgStd")
    fpn_ref = fpn.get("faceRoiStd") if fpn.get("faceRoiStd") is not None else fpn.get("fullStd")
    fpn_ok = isinstance(fpn_bg, (int, float)) and fpn_bg >= 0.8

    bg = metrics.get("bgTemporalStd") or {}
    bg_mean = bg.get("mean")
    bg_ok = isinstance(bg_mean, (int, float)) and (0.5 <= bg_mean <= 2.0)

    expo = metrics.get("exposure") or {}
    expo_rstd = expo.get("relStdPct")
    expo_mdev = expo.get("maxDevPct")
    expo_rstd_ok = isinstance(expo_rstd, (int, float)) and expo_rstd >= 0.2
    expo_mdev_ok = isinstance(expo_mdev, (int, float)) and expo_mdev <= 2.5

    ae = metrics.get("ae") or {}
    ae_post_n = ae.get("postConvSamples") or 0
    ae_std = ae.get("postConvStdPct")
    ae_dev = ae.get("maxAbsDevFrom1Pct")
    ae_overall_dev = ae.get("overallMaxAbsDevFrom1Pct")
    ae_std_ok = isinstance(ae_post_n, int) and ae_post_n >= 2 and isinstance(ae_std, (int, float)) and ae_std <= 1.0
    ae_dev_ok = (
        isinstance(ae_post_n, int)
        and ae_post_n >= 1
        and isinstance(ae_dev, (int, float))
        and ae_dev <= 2.2
        and (ae_overall_dev is None or (isinstance(ae_overall_dev, (int, float)) and ae_overall_dev <= 2.2))
    )

    psnr = metrics.get("psnr") or {}
    psnr_reason = psnr.get("reason") or "camoufox.camera.realism 仅在 child 读取一次，页面无法切换"

    tpsd = metrics.get("temporalPsd") or {}
    tpsd_beta = tpsd.get("beta")
    tpsd_spike = tpsd.get("maxSpikeDb")
    tpsd_lspike = tpsd.get("maxLocalSpikeDb")
    tpsd_peak_hz = tpsd.get("peakFreqHz")
    tpsd_375 = tpsd.get("spikeAt375HzDb")
    tpsd_has = isinstance(tpsd_beta, (int, float))
    tpsd_ok = bool(tpsd.get("pass")) if tpsd_has else True

    cn = metrics.get("chromaNoise") or {}
    cn_cb = cn.get("cbToY")
    cn_cr = cn.get("crToY")
    cn_rg = cn.get("corrRG")
    cn_bg = cn.get("corrBG")
    cn_has = isinstance(cn_cb, (int, float))
    cn_ok = bool(cn.get("pass")) if cn_has else True

    prnu = metrics.get("prnu") or {}
    prnu_same = prnu.get("sameDeviceNcc")
    prnu_diff = prnu.get("diffDeviceMaxAbsNcc")
    prnu_seed = prnu.get("seed")
    prnu_has = bool(prnu_seed or isinstance(prnu_same, (int, float)) or isinstance(prnu_diff, (int, float)))
    prnu_ok = bool(prnu.get("pass")) if prnu_has else True

    pg = metrics.get("poissonGaussian") or {}
    pg_a = pg.get("slopeA")
    pg_r2 = pg.get("r2")
    pg_sb = pg.get("readNoiseSqrtB")
    pg_has = isinstance(pg_a, (int, float))
    pg_ok = bool(pg.get("pass")) if pg_has else True

    vig = metrics.get("vignette") or {}
    vig_ratio = vig.get("cornerCenterRatio")
    vig_ae = vig.get("aeRoiAttenPct")
    vig_obs = vig.get("observedCornerCenterRatio")
    vig_has = isinstance(vig_ratio, (int, float))
    vig_ok = bool(vig.get("pass")) if vig_has else True

    fmtf = metrics.get("focusMtf") or {}
    fm_exc = fmtf.get("excursionPct")
    fm_step = fmtf.get("maxStepPct")
    fm_mtf = fmtf.get("mtf") or {}
    fm_drop = fm_mtf.get("totalDropDb")
    fm_mono = fm_mtf.get("monotone")
    fm_has = isinstance(fm_exc, (int, float))
    fm_ok = bool(fmtf.get("pass")) if fm_has else True

    camera_mode = metrics.get("cameraMode") or kdiag.get("mode") or "pack"
    is_live_mode = camera_mode == "live"
    live_gate = metrics.get("liveGate") if isinstance(metrics.get("liveGate"), dict) else None

    geom = metrics.get("geometryGate") or {}
    geom_bg_diff = geom.get("backgroundDiff")
    geom_edge_shift = geom.get("backgroundEdgeShiftPx")
    geom_face_p95 = geom.get("faceGradientP95")
    geom_has = (not is_live_mode) and any(
        isinstance(v, (int, float)) for v in (geom_bg_diff, geom_edge_shift, geom_face_p95)
    )
    geom_bg_ok = isinstance(geom_bg_diff, (int, float)) and geom_bg_diff <= 1.0
    geom_edge_ok = isinstance(geom_edge_shift, (int, float)) and geom_edge_shift <= 2.0
    geom_face_ok = isinstance(geom_face_p95, (int, float)) and geom_face_p95 >= 85.0
    geom_ok = (geom_bg_ok and geom_edge_ok and geom_face_ok) if geom_has else True

    live_gate_ok = True
    if is_live_mode and live_gate:
        lg_fps = live_gate.get("liveFps")
        lg_p95 = live_gate.get("liveE2eP95Ms")
        lg_fdr = live_gate.get("faceDetectRate")
        lg_seq = bool(live_gate.get("swapSeqAdvance"))
        lg_fb = live_gate.get("fallbackCount")
        lg_fps_ok = isinstance(lg_fps, (int, float)) and lg_fps >= 20.0
        lg_p95_ok = isinstance(lg_p95, (int, float)) and lg_p95 <= 120.0
        lg_fdr_ok = isinstance(lg_fdr, (int, float)) and lg_fdr >= 0.9
        lg_fb_ok = isinstance(lg_fb, (int, float)) and lg_fb == 0
        live_gate_ok = bool(lg_fps_ok and lg_p95_ok and lg_fdr_ok and lg_seq and lg_fb_ok)

    def red_fail(label: str = "FAIL") -> str:
        return f"\x1b[31m🔴 {label}\x1b[0m" if sys.stdout.isatty() else f"🔴 {label}"

    pperf = kdiag.get("paintPerf") or {}
    pperf_avg = pperf.get("avgMs")
    pperf_p95 = pperf.get("p95Ms")
    pperf_real = pperf.get("realismMs")

    rows = [
        (
            "采样尺寸",
            f"{actual_size_str} (cfg={cfg_size_str})",
            "与内核 cfg 一致",
            size_verdict,
        ),
        (
            "有效帧率 (effectiveFps)",
            f"{fmt_num(eff_fps, '{:.2f}')} fps",
            ">= 25.0 fps",
            "PASS" if fps_ok else "FAIL",
        ),
        (
            "FPN 3×3 残差 std (背景块)",
            fmt_num(fpn_bg, "{:.4f}"),
            ">= 0.8",
            "PASS" if fpn_ok else "FAIL",
        ),
        (
            "FPN 3×3 残差 std (人脸 ROI)",
            fmt_num(fpn_ref, "{:.4f}"),
            "参考",
            "INFO",
        ),
        (
            "背景时域 std (100×100)",
            f"{fmt_num(bg_mean, '{:.4f}')} (R={fmt_num(bg.get('r'), '{:.3f}')}, G={fmt_num(bg.get('g'), '{:.3f}')}, B={fmt_num(bg.get('b'), '{:.3f}')})",
            "0.5 - 2.0",
            "PASS" if bg_ok else "FAIL",
        ),
        (
            "曝光相对 std",
            f"{fmt_num(expo_rstd, '{:.4f}')}%",
            ">= 0.2%",
            "PASS" if expo_rstd_ok else "FAIL",
        ),
        (
            "曝光最大偏移",
            f"{fmt_num(expo_mdev, '{:.4f}')}%",
            "<= 2.5%",
            "PASS" if expo_mdev_ok else "FAIL",
        ),
        (
            "AE 收敛后 gain σ",
            f"{fmt_num(ae_std, '{:.4f}')}% (n={ae_post_n})",
            "<= 1.0%",
            "PASS" if ae_std_ok else "FAIL",
        ),
        (
            "AE |gain - 1| 最大偏移",
            f"{fmt_num(ae_dev, '{:.4f}')}% (全程={fmt_num(ae_overall_dev, '{:.4f}')}%)",
            "<= 2.2%",
            "PASS" if ae_dev_ok else "FAIL",
        ),
        (
            "PSNR",
            "SKIP",
            "SKIP",
            f"SKIP ({psnr_reason})",
        ),
    ]
    if tpsd_has:
        rows.append(
            (
                "时域 Welch 谱 (1/f β / 尖峰)",
                f"β={fmt_num(tpsd_beta, '{:.3f}')}, maxSpike={fmt_num(tpsd_spike, '{:.2f}')}dB @{fmt_num(tpsd_peak_hz, '{:.2f}')}Hz (local={fmt_num(tpsd_lspike, '{:.2f}')}dB, 3.75Hz={fmt_num(tpsd_375, '{:.2f}')}dB)",
                "β∈[0.5,1.2], 尖峰<=6dB",
                "PASS" if tpsd_ok else "FAIL",
            )
        )
    if cn_has:
        rows.append(
            (
                "色度噪声 (Cb/Y, Cr/Y, R-G/B-G)",
                f"Cb/Y={fmt_num(cn_cb, '{:.3f}')}, Cr/Y={fmt_num(cn_cr, '{:.3f}')}, r(R,G)={fmt_num(cn_rg, '{:.3f}')}, r(B,G)={fmt_num(cn_bg, '{:.3f}')}",
                "比∈[0.35,0.75], r∈[0.25,0.70]",
                "PASS" if cn_ok else "FAIL",
            )
        )
    if prnu_has:
        rows.append(
            (
                "PRNU 跨会话/跨设备 NCC",
                f"seed={prnu_seed or 'N/A'}, sameNCC={fmt_num(prnu_same, '{:.4f}')}, diff|NCC|={fmt_num(prnu_diff, '{:.4f}')}",
                "同>=0.65, 异<0.05",
                "PASS" if prnu_ok else "FAIL",
            )
        )
    if pg_has:
        tiers = pg.get("tiers") or []
        tier_str = "/".join(f"{t.get('tier')[0].upper()}:{fmt_num(t.get('medStd'), '{:.2f}')}@{fmt_num(t.get('meanLuma'), '{:.0f}')}" for t in tiers)
        rows.append(
            (
                "Poisson-Gaussian (a / R² / √b)",
                f"a={fmt_num(pg_a, '{:.5f}')}, R²={fmt_num(pg_r2, '{:.3f}')}, √b={fmt_num(pg_sb, '{:.3f}')} ({tier_str})",
                "a>0, R²>=0.80, √b∈[0.4,1.0]",
                "PASS" if pg_ok else "FAIL",
            )
        )
    if vig_has:
        rows.append(
            (
                "镜头暗角 (四角/中心比 & AE 衰减)",
                f"optical={fmt_num(vig_ratio, '{:.4f}')}, AE衰减={fmt_num(vig_ae, '{:.3f}')}%, obs={fmt_num(vig_obs, '{:.4f}')}",
                "比∈[0.85,0.93], AE<1.5%",
                "PASS" if vig_ok else "FAIL",
            )
        )
    if fm_has:
        rows.append(
            (
                "对焦呼吸 & MTF 滚降",
                f"excursion={fmt_num(fm_exc, '{:.3f}')}% (maxStep={fmt_num(fm_step, '{:.4f}')}%), MTF drop={fmt_num(fm_drop, '{:.2f}')}dB (mono={fm_mono})",
                "0.15%-0.35%, 单调滚降",
                "PASS" if fm_ok else "FAIL",
            )
        )
    if is_live_mode and live_gate:
        lg_fps = live_gate.get("liveFps")
        lg_p95 = live_gate.get("liveE2eP95Ms")
        lg_fdr = live_gate.get("faceDetectRate")
        lg_seq_ok = bool(live_gate.get("swapSeqAdvance"))
        lg_fb = live_gate.get("fallbackCount")
        rows.extend(
            [
                (
                    "实时帧率 (liveFps)",
                    f"{fmt_num(lg_fps, '{:.2f}')} fps",
                    ">= 20 fps",
                    "PASS" if (isinstance(lg_fps, (int, float)) and lg_fps >= 20.0) else red_fail("FAIL"),
                ),
                (
                    "实时端到端延迟 (liveE2eP95Ms)",
                    f"{fmt_num(lg_p95, '{:.1f}')} ms",
                    "<= 120 ms",
                    "PASS" if (isinstance(lg_p95, (int, float)) and lg_p95 <= 120.0) else red_fail("FAIL"),
                ),
                (
                    "人脸检出率 (faceDetectRate)",
                    f"{fmt_num(lg_fdr * 100 if isinstance(lg_fdr, (int, float)) else None, '{:.1f}')}%",
                    ">= 90.0%",
                    "PASS" if (isinstance(lg_fdr, (int, float)) and lg_fdr >= 0.9) else red_fail("FAIL"),
                ),
                (
                    "帧序号递增 (swapSeqAdvance)",
                    f"+{live_gate.get('swapSeqDelta', 0)} (end={live_gate.get('swapSeqEnd', 0)})",
                    "持续增长",
                    "PASS" if lg_seq_ok else red_fail("FAIL"),
                ),
                (
                    "自动回退次数 (fallbackCount)",
                    str(lg_fb if lg_fb is not None else "N/A"),
                    "== 0",
                    "PASS" if (isinstance(lg_fb, (int, float)) and lg_fb == 0) else red_fail("FAIL"),
                ),
            ]
        )
    elif geom_has:
        rows.append(
            (
                "背景静止性 (backgroundDiff)",
                f"{fmt_num(geom_bg_diff, '{:.4f}')} (max={fmt_num(geom.get('backgroundDiffMax'), '{:.4f}')})",
                "<= 1.0",
                "PASS" if geom_bg_ok else red_fail("FAIL"),
            )
        )
        rows.append(
            (
                "背景竖向边缘位移 (backgroundEdgeShiftPx)",
                f"{fmt_num(geom_edge_shift, '{:.3f}')} px (anchorX={fmt_num(geom.get('edgeAnchorX'), '{:.1f}')})",
                "<= 2.0 px",
                "PASS" if geom_edge_ok else red_fail("FAIL"),
            )
        )
        rows.append(
            (
                "人脸清晰度 (faceGradientP95)",
                f"{fmt_num(geom_face_p95, '{:.2f}')}",
                ">= 85",
                "PASS" if geom_face_ok else red_fail("FAIL"),
            )
        )
    if isinstance(pperf_avg, (int, float)):
        rows.append(
            (
                "单帧绘制耗时 (kernel paintPerf)",
                f"avg={fmt_num(pperf_avg, '{:.2f}')}ms, p95={fmt_num(pperf_p95, '{:.2f}')}ms, realism={fmt_num(pperf_real, '{:.2f}')}ms",
                "增量 <= 3.0ms",
                "INFO",
            )
        )

    if is_live_mode and live_gate:
        all_ok = bool(size_ok and live_gate_ok)
    else:
        all_ok = bool(size_ok and fps_ok and fpn_ok and bg_ok and expo_rstd_ok and expo_mdev_ok and ae_std_ok and ae_dev_ok and geom_ok)
    return all_ok, warnings, format_table(rows)


def main() -> int:
    ap = argparse.ArgumentParser(description="触发 probe.py 指标采样并打印评估表")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--width", type=int, default=960, help="请求采样宽度（默认 960）")
    ap.add_argument("--height", type=int, default=720, help="请求采样高度（默认 720）")
    ap.add_argument("--wait", type=float, default=25.0, help="等待采样完成的最长秒数")
    ap.add_argument("--poll-interval", type=float, default=0.5, help="轮询间隔（秒）")
    ap.add_argument("--json", action="store_true", help="同时打印完整 JSON")
    args = ap.parse_args()

    base_url = f"http://{args.host}:{args.port}"
    req_id = f"cli-{int(time.time() * 1000)}"

    try:
        trig = http_json(
            f"{base_url}/request-metrics",
            method="POST",
            payload={"reqId": req_id, "width": args.width, "height": args.height},
        )
    except urllib.error.URLError as exc:
        print(f"[ERROR] 无法连接 probe 服务 {base_url}: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:
        print(f"[ERROR] 触发采样失败: {exc}", file=sys.stderr)
        return 2

    if not trig.get("ok"):
        print(f"[ERROR] /request-metrics 返回异常: {trig}", file=sys.stderr)
        return 2

    deadline = time.monotonic() + max(1.0, args.wait)
    status_url = f"{base_url}/metrics-status?{urllib.parse.urlencode({'reqId': req_id})}"
    last_status = None
    matched = None

    while time.monotonic() < deadline:
        try:
            st = http_json(status_url, method="GET")
            last_status = st
            if st.get("matched"):
                matched = st["matched"]
                break
        except Exception as exc:
            last_status = {"error": str(exc)}
        time.sleep(max(0.1, args.poll_interval))

    if matched is None:
        print(f"[ERROR] 等待 {args.wait:.1f}s 内未收到采样结果 (reqId={req_id})", file=sys.stderr)
        if isinstance(last_status, dict):
            if last_status.get("pendingReqId") == req_id:
                print(
                    "[HINT] 请求仍处于 pending 状态：请确认自检页 http://"
                    f"{args.host}:{args.port}/ 已打开、摄像头流已就绪且页面处于前台。",
                    file=sys.stderr,
                )
            elif last_status.get("activeReqId") == req_id:
                print(
                    "[HINT] 采样已启动但超时未完成：页面可能处于后台或帧率过低，请保持前台并适当增大 --wait。",
                    file=sys.stderr,
                )
            else:
                print(f"[HINT] 最后状态: {json.dumps(last_status, ensure_ascii=False)}", file=sys.stderr)
        return 1

    all_ok, warnings, table_str = evaluate_and_render(matched)

    for w in warnings:
        print(w)
    if warnings:
        print()

    print(table_str)
    print()
    bg = matched.get("bgBlock") or {}
    expo = matched.get("exposure") or {}
    ae = matched.get("ae") or {}
    sampling = matched.get("sampling") or {}
    kdiag = matched.get("kernelDiag") or {}
    print(f"落盘文件: {matched.get('file') or 'N/A'}")
    print(
        f"采样概况: {matched.get('width')}x{matched.get('height')} "
        f"(req={sampling.get('requestedWidth')}x{sampling.get('requestedHeight')}, "
        f"cfg={sampling.get('kernelCfgWidth')}x{sampling.get('kernelCfgHeight')}) | "
        f"模式={matched.get('callbackMode')} | "
        f"帧数={matched.get('framesCollected')}/{matched.get('targetFrames')} | "
        f"effectiveFps={fmt_num(matched.get('effectiveFps'), '{:.2f}')} | "
        f"耗时={fmt_num(matched.get('durationMs'), '{:.0f}')}ms (计算 {fmt_num(matched.get('computeMs'), '{:.0f}')}ms, "
        f"帧均 {fmt_num(matched.get('avgFrameWorkMs'), '{:.2f}')}ms)"
    )
    print(
        f"默认恢复: restoredToDefault={sampling.get('restoredToDefault')} | "
        f"restoredSettings={json.dumps(sampling.get('restoredSettings'), ensure_ascii=False)}"
    )
    print(
        f"可见性: visibilityState={matched.get('visibilityState')} "
        f"(start={matched.get('startVisibilityState')}, wasHiddenDuringSample={matched.get('wasHiddenDuringSample')})"
    )
    print(
        f"背景块: x={bg.get('x')}, y={bg.get('y')}, {bg.get('w')}x{bg.get('h')} "
        f"(spatialVar={bg.get('spatialVariance')}, spatialStd={bg.get('spatialStd')})"
    )
    print(
        f"曝光序列: n={expo.get('frames')}, mean={expo.get('mean')}, "
        f"min={expo.get('min')}, max={expo.get('max')} | "
        f"kernel.fpnError={kdiag.get('fpnError')}"
    )
    print(f"kernel.ae: {json.dumps(kdiag.get('ae'), ensure_ascii=False)}")
    print(f"ae.first30 ({len(ae.get('first30') or [])}): {ae.get('first30')}")
    if ae.get("bootFirst30"):
        print(f"ae.bootFirst30 ({len(ae.get('bootFirst30') or [])}): {ae.get('bootFirst30')}")

    if args.json:
        print()
        print(json.dumps(matched, ensure_ascii=False, indent=2))

    return 0 if all_ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
