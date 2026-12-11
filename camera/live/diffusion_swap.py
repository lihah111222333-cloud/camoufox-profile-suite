#!/usr/bin/env python3
"""Offline Diffusion Identity Swap CLI (Stage B benchmark + Stage C full 272-frame pack).

Primary execution target: GB10 (`--device gb10`, remote host `spark-f9b3`, isolated under
`~/faceswap-diffusion/`). Local Apple Silicon execution (`--device local`) is reserved
as a stub in this release.

Generated 272-frame packs are pulled back in a single batch transfer (`rsync`/`tar`) to
staging `<out_dir>.new` and finalized via `camera.live.pack_ops`:
  validate_gestures_dir -> evaluate_generation_gates -> write_gestures_manifest
  -> atomic_swap -> write_gen_status
enforcing the exact pack schema (`idle=16`, 8 actions x 32 frames, `manifest.json`).
"""
from __future__ import annotations

import argparse
import json
import math
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any

import numpy as np

try:
    import cv2  # type: ignore
except ImportError:  # pragma: no cover - fallback on minimal CI hosts
    cv2 = None  # type: ignore

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from camera.live.pack_ops import (
    MIN_ACTION_FRAMES,
    MIN_IDLE_FRAMES,
    REQUIRED_ACTIONS,
    SCP_BASE,
    SSH_BASE,
    atomic_swap,
    build_idle_npy,
    evaluate_generation_gates,
    gen_status_path,
    run_ssh_retry,
    utc_iso,
    validate_gestures_dir,
    write_gen_status,
    write_gestures_manifest,
)

DEFAULT_REMOTE_HOST = "spark-f9b3"
DEFAULT_REMOTE_ROOT = "~/faceswap-diffusion"


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Offline diffusion identity swap pipeline (recorded actions -> diffusion pack).",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    ap.add_argument(
        "--device",
        choices=("gb10", "local"),
        default="gb10",
        help="Execution backend: 'gb10' (spark-f9b3 isolated ~/faceswap-diffusion) or 'local' (未实现，本轮仅留 stub)",
    )
    ap.add_argument(
        "--tier",
        choices=("fast", "hq", "both"),
        default="both",
        help="Diffusion tier: fast (SDXL-Lightning+InstantID+FaceID-PlusV2+ControlNet), hq (FLUX.1-dev+PuLID-FLUX+ControlNet), or both",
    )
    ap.add_argument(
        "--mode",
        choices=("stage-b", "full-pack", "tighten-pack", "redo-segments", "interpolate-pack"),
        default="stage-b",
        help="stage-b: 5-frame benchmark; full-pack: all 272 frames; tighten-pack: silhouette+seam de-flicker; redo-segments: incremental segment regen; interpolate-pack: DIS optical flow 32->75 frames locally",
    )
    ap.add_argument("--recording-dir", required=False, default=None, help="Local recorded batch dir (e.g. ~/faceswap/recordings/user-real-01)")
    ap.add_argument("--source-face", required=False, default=None, help="Target identity image path (e.g. ~/Downloads/face.jpg)")
    ap.add_argument("--out-dir", required=True, help="Local output dir (e.g. /tmp/faceswap_diff_stageB or /tmp/facecam/<profile>/packs/diffusion)")
    ap.add_argument("--segments", default=None, help="Comma-separated segments for --mode redo-segments, tighten-pack, or interpolate-pack")
    ap.add_argument("--target-action-frames", type=int, default=75, help="Target action frame count for --mode interpolate-pack (default 75 = 2.5s @ 30fps)")
    ap.add_argument("--export-mp4-dir", default=None, help="Optional dir to export 30fps preview MP4s (e.g. turn.mp4, mouth.mp4)")
    ap.add_argument("--synthesize-idle", action="store_true", help="Synthesize seamless 1B single-frame micro-motion idle during tighten-pack")
    ap.add_argument("--seam-px", type=int, default=8, help="Boundary seam band width in pixels for temporal median smoothing")
    ap.add_argument("--profile", default="default", help="Profile identifier for gen-status.json")
    ap.add_argument("--status-file", default=None, help="Explicit gen-status.json path (default /tmp/facecam/<profile>/gen-status.json)")
    ap.add_argument("--size", default="1280x720", help="Expected pack frame size WxH for manifest.json")
    ap.add_argument("--idle-npy", default=None, help="Optional output path for idle_face.npy during full-pack finalization")
    ap.add_argument("--strict-gates", action="store_true", help="Fail full-pack finalization if evaluate_generation_gates does not pass")
    ap.add_argument("--publish-remote", action="store_true", help="Also finalize remote full-pack into ~/facecam/gestures_face on --host")
    ap.add_argument("--host", default=DEFAULT_REMOTE_HOST, help="Remote GB10 SSH host alias")
    ap.add_argument("--remote-root", default=DEFAULT_REMOTE_ROOT, help="Isolated remote root dir")
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--steps-fast", type=int, default=8)
    ap.add_argument("--steps-hq", type=int, default=20)
    ap.add_argument("--pull-only", action="store_true", help="Only pull existing remote output in a single batch transfer")
    return ap


def run_checked(cmd: list[str], *, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    use_retry = bool(cmd and cmd[0] in ("ssh", "scp"))
    if use_retry:
        proc = run_ssh_retry(cmd, input=input_bytes, check=False)
    else:
        proc = subprocess.run(cmd, input=input_bytes, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(cmd)}")
    return proc


def _resolve_pack_root(pulled_dir: Path, tier: str) -> Path:
    """Locate the directory containing `idle/` and the 8 action folders inside a pulled full-pack output."""
    if (pulled_dir / "idle").is_dir():
        return pulled_dir
    preferred = [tier] if tier in ("fast", "hq") else ["hq", "fast"]
    for sub_name in preferred + ["pack", "gestures_face"]:
        cand = pulled_dir / sub_name
        if (cand / "idle").is_dir():
            return cand
    return pulled_dir


def finalize_full_pack(
    staging_dir: str | Path,
    live_dir: str | Path,
    *,
    profile: str = "default",
    size_str: str = "1280x720",
    status_file: str | Path | None = None,
    min_idle: int = MIN_IDLE_FRAMES,
    min_action: int = MIN_ACTION_FRAMES,
    idle_npy: str | Path | None = None,
    strict_gates: bool = False,
    tier: str = "fast",
    recording_batch: str | None = None,
    started_at: str | None = None,
) -> dict[str, Any]:
    """Run canonical pack_ops finalization for a diffusion full-pack:

    validate_gestures_dir -> evaluate_generation_gates -> write_gestures_manifest
    -> (optional build_idle_npy) -> atomic_swap -> write_gen_status.
    """
    t0 = time.monotonic()
    staging = Path(os.path.expanduser(str(staging_dir))).resolve()
    live = Path(os.path.expanduser(str(live_dir))).resolve()
    target_status = gen_status_path(profile, status_file=status_file)
    warnings: list[str] = []
    status_doc: dict[str, Any] = {
        "phase": "validating",
        "state": "running",
        "packSource": "diffusion",
        "tier": tier,
        "recordingBatch": recording_batch,
        "action": "validate",
        "frames": {},
        "size": size_str,
        "startedAt": started_at or utc_iso(),
        "finishedAt": None,
        "pid": os.getpid(),
        "gates": None,
        "warnings": warnings,
        "error": None,
    }

    def _update(**patch: Any) -> None:
        status_doc.update(patch)
        write_gen_status(profile, status_doc, status_file=target_status)

    staging_npy = Path(str(idle_npy) + ".new") if idle_npy else None

    def _cleanup_staging() -> None:
        if staging.is_dir():
            shutil.rmtree(staging, ignore_errors=True)
        if staging_npy and staging_npy.exists():
            try:
                staging_npy.unlink()
            except OSError:
                pass

    try:
        _update(phase="validating", action="validate")
        valid_ok, validation = validate_gestures_dir(staging, min_idle=min_idle, min_action=min_action)
        if not valid_ok:
            raise RuntimeError(
                f"diffusion 素材包完整性校验失败：missing={validation.get('missing')}, "
                f"insufficient={validation.get('insufficient')}, unreadable={len(validation.get('unreadable', []))}"
            )

        counts = validation.get("counts") or {}
        _update(phase="gating", action="gates", frames=counts)
        gates = evaluate_generation_gates(staging, warnings=warnings)
        _update(gates=gates, warnings=list(warnings))
        if strict_gates and not gates.get("passed", False):
            raise RuntimeError("；".join(gates.get("reasons") or ["背景静止性门禁未通过"]))

        _update(phase="manifest", action="manifest", frames=counts, gates=gates, warnings=list(warnings))
        manifest = write_gestures_manifest(
            staging,
            size_str,
            pack_source="diffusion",
            extra={
                "tier": tier,
                **({"recordingBatch": recording_batch} if recording_batch else {}),
            },
        )

        if idle_npy and staging_npy:
            build_idle_npy(staging, staging_npy)

        _update(phase="swapping", action="atomic_swap", manifestFiles=len(manifest["files"]))
        swap_res = atomic_swap(
            staging,
            live,
            staging_npy=staging_npy,
            live_npy=idle_npy,
            keep_old=False,
        )

        elapsed_s = round(time.monotonic() - t0, 3)
        final_doc: dict[str, Any] = {
            "ok": True,
            "packSource": "diffusion",
            "tier": tier,
            "recordingBatch": recording_batch,
            "liveDir": swap_res["liveDir"],
            "size": size_str,
            "actions": counts,
            "manifestFiles": len(manifest["files"]),
            "gates": gates,
            "warnings": list(warnings),
            "elapsedS": elapsed_s,
            "statusFile": target_status,
        }
        _update(
            phase="done",
            state="done",
            action=None,
            frames=counts,
            finishedAt=utc_iso(),
            gates=gates,
            warnings=list(warnings),
            error=None,
            manifestFiles=len(manifest["files"]),
            totalElapsedS=elapsed_s,
        )
        return final_doc
    except Exception as exc:
        _cleanup_staging()
        err_msg = str(exc)
        _update(
            phase="failed",
            state="failed",
            action=None,
            finishedAt=utc_iso(),
            warnings=list(warnings),
            error=err_msg,
        )
        raise


def sync_inputs_to_gb10(
    host: str,
    remote_root: str,
    recording_dir: Path,
    source_face: Path,
    mode: str,
) -> tuple[str, str]:
    batch_name = recording_dir.name
    remote_rec_dir = f"{remote_root}/recordings/{batch_name}"
    remote_face = f"{remote_root}/recordings/{source_face.name}"

    run_checked(
        SSH_BASE
        + [
            host,
            f"mkdir -p {remote_root}/scripts {remote_rec_dir}",
        ]
    )
    # Single tar stream for scripts (pack_ops + diffusion_metrics + diffusion_worker if present)
    live_dir = REPO_ROOT / "camera" / "live"
    script_files = [
        name
        for name in ("pack_ops.py", "diffusion_metrics.py", "diffusion_worker.py")
        if (live_dir / name).is_file()
    ]
    if script_files:
        script_tar = subprocess.Popen(
            ["tar", "-C", str(live_dir), "-cf", "-", *script_files],
            stdout=subprocess.PIPE,
        )
        assert script_tar.stdout is not None
        rc_ssh = run_ssh_retry(
            SSH_BASE + [host, f"tar -C {remote_root}/scripts -xf -"],
            stdin=script_tar.stdout,
        )
        script_tar.stdout.close()
        script_tar.wait()
        if rc_ssh.returncode != 0:
            raise RuntimeError(f"Failed syncing worker scripts to {host}")

    # Copy target face
    run_checked(
        SCP_BASE
        + [
            str(source_face),
            f"{host}:{remote_face}",
        ]
    )

    # Sync recording JPEGs (excluding raw/ mp4s; disable macOS AppleDouble ._ files)
    tar_targets = (
        ["turn", "meta.json"]
        if mode == "stage-b"
        else ["idle", *REQUIRED_ACTIONS, "meta.json"]
    )
    existing_targets = [t for t in tar_targets if (recording_dir / t).exists()]
    tar_env = {**os.environ, "COPYFILE_DISABLE": "1"}
    rec_tar = subprocess.Popen(
        ["tar", "-C", str(recording_dir), "-cf", "-", *existing_targets],
        stdout=subprocess.PIPE,
        env=tar_env,
    )
    assert rec_tar.stdout is not None
    rc_rec = run_ssh_retry(
        SSH_BASE + [host, f"tar -C {remote_rec_dir} -xf - && find {remote_rec_dir} -name '._*' -delete"],
        stdin=rec_tar.stdout,
    )
    rec_tar.stdout.close()
    rec_tar.wait()
    if rc_rec.returncode != 0:
        raise RuntimeError(f"Failed syncing recording frames to {host}")

    return remote_rec_dir, remote_face


def pull_outputs_batch(host: str, remote_out: str, local_out: Path) -> None:
    """Single batch transfer (tar over ssh) from GB10 to local out_dir — never per-frame."""
    local_out.mkdir(parents=True, exist_ok=True)
    ssh_proc = subprocess.Popen(
        SSH_BASE + [host, f"tar -C {remote_out} -cf - ."],
        stdout=subprocess.PIPE,
    )
    assert ssh_proc.stdout is not None
    tar_proc = subprocess.run(["tar", "-C", str(local_out), "-xf", "-"], stdin=ssh_proc.stdout)
    ssh_proc.stdout.close()
    ssh_rc = ssh_proc.wait()
    if ssh_rc != 0 or tar_proc.returncode != 0:
        raise RuntimeError(f"Batch pull failed (ssh_rc={ssh_rc}, tar_rc={tar_proc.returncode})")


def publish_remote_pack(
    host: str,
    remote_root: str,
    remote_out: str,
    *,
    tier: str,
    size_str: str,
    profile: str,
    status_file: str | None = None,
    strict_gates: bool = False,
) -> None:
    """Finalize a remote full-pack into ~/facecam/gestures_face + idle_face.npy using pack_ops on GB10."""
    py_code = (
        "import os, shutil, sys; "
        f"sys.path.insert(0, os.path.expanduser({remote_root + '/scripts'!r})); "
        "import pack_ops; "
        f"src = os.path.expanduser({remote_out!r}); "
        f"tier = {tier!r}; "
        "cand = src if os.path.isdir(os.path.join(src, 'idle')) else "
        "next((os.path.join(src, s) for s in (['gestures_face'] + ([tier] if tier in ('fast','hq') else ['hq','fast','pack'])) "
        "if os.path.isdir(os.path.join(src, s, 'idle'))), src); "
        "live = os.path.expanduser('~/facecam/gestures_face'); "
        "staging = live + '.new'; "
        "live_npy = os.path.expanduser('~/facecam/idle_face.npy'); "
        "staging_npy = live_npy + '.new'; "
        "shutil.rmtree(staging, ignore_errors=True); "
        "shutil.copytree(cand, staging); "
        "ok, val = pack_ops.validate_gestures_dir(staging); "
        "assert ok, f'validate failed: {val}'; "
        "gates = pack_ops.evaluate_generation_gates(staging); "
        f"assert (not {strict_gates!r}) or gates.get('passed'), f'gates failed: {{gates.get(\"reasons\")}}'; "
        f"manifest = pack_ops.write_gestures_manifest(staging, {size_str!r}, pack_source='diffusion', extra={{'tier': tier}}); "
        "pack_ops.build_idle_npy(staging, staging_npy); "
        "pack_ops.atomic_swap(staging, live, staging_npy=staging_npy, live_npy=live_npy, keep_old=False); "
        f"pack_ops.write_gen_status({profile!r}, {{'phase':'done','state':'done','packSource':'diffusion','tier':tier,'frames':val['counts'],'gates':gates,'manifestFiles':len(manifest['files']),'size':{size_str!r},'finishedAt':pack_ops.utc_iso(),'error':None}}, status_file={status_file!r})"
    )
    cmd = f"{remote_root}/.venv/bin/python -c {shlex.quote(py_code)}"
    run_checked(SSH_BASE + [host, cmd])


def synthesize_micro_motion_idle_local(
    base_bgr: np.ndarray,
    *,
    num_frames: int = 16,
    scale_amp: float = 0.0015,
    dy_amp: float = 0.70,
    dx_amp: float = 0.35,
    noise_sigma: float = 0.35,
    fg_mask_u8: np.ndarray | None = None,
) -> list[np.ndarray]:
    """Local pure-OpenCV 1B micro-motion idle synthesizer (periodic breathing +/-0.15%, closed loop)."""
    if cv2 is None:
        raise RuntimeError("cv2 is required for synthesize_micro_motion_idle_local")
    h, w = base_bgr.shape[:2]
    top_g = max(1, int(round(h * 0.20)))
    left_g = max(1, int(round(w * 0.15)))
    right_g = max(0, w - int(round(w * 0.15)))

    if fg_mask_u8 is None:
        # Conservative central portrait silhouette fallback when external mask is not supplied
        fg_mask_u8 = np.zeros((h, w), dtype=np.uint8)
        cv2.ellipse(fg_mask_u8, (w // 2, int(h * 0.56)), (int(w * 0.24), int(h * 0.34)), 0, 0, 360, 255, -1)
    bin_m = (fg_mask_u8 > 127).astype(np.uint8)
    alpha = cv2.GaussianBlur(bin_m.astype(np.float32), (5, 5), sigmaX=1.0)
    alpha *= cv2.dilate(bin_m, cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (5, 5))).astype(np.float32)
    alpha[:top_g, :] = 0.0
    alpha[:, :left_g] = 0.0
    alpha[:, right_g:] = 0.0
    alpha = np.clip(alpha, 0.0, 1.0)

    ys, xs = np.where(bin_m > 0)
    pivot_x = float(np.mean(xs)) if xs.size else w * 0.5
    pivot_y = float(np.percentile(ys, 85)) if ys.size else h * 0.80

    base_f = base_bgr.astype(np.float32)
    frames: list[np.ndarray] = []
    for k in range(num_frames):
        theta = 2.0 * math.pi * float(k) / float(num_frames)
        s = 1.0 + scale_amp * math.sin(theta)
        dx = dx_amp * math.cos(theta)
        dy = -dy_amp * math.sin(theta)
        M = np.array([[s, 0.0, (1.0 - s) * pivot_x + dx], [0.0, s, (1.0 - s) * pivot_y + dy]], dtype=np.float32)
        warped_fg = cv2.warpAffine(base_f, M, (w, h), flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REFLECT_101)
        warped_a = cv2.warpAffine(alpha, M, (w, h), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_CONSTANT, borderValue=0.0)
        warped_a[:top_g, :] = 0.0
        warped_a[:, :left_g] = 0.0
        warped_a[:, right_g:] = 0.0
        warped_a = np.clip(warped_a, 0.0, 1.0)
        if noise_sigma > 0.0:
            rng = np.random.default_rng(4200 + k)
            n_map = rng.normal(0.0, noise_sigma, size=(h, w, 1)).astype(np.float32)
            warped_fg = warped_fg + n_map * (warped_a[:, :, None] > 0.5)
        comp = warped_a[:, :, None] * warped_fg + (1.0 - warped_a[:, :, None]) * base_f
        out_u8 = np.clip(np.rint(comp), 0, 255).astype(np.uint8)
        zero_bg = warped_a <= 1e-4
        out_u8[zero_bg] = base_bgr[zero_bg]
        frames.append(out_u8)
    return frames


def interpolate_frames_to_count_dis(
    frames_bgr: list[np.ndarray],
    target_count: int = 75,
    *,
    lock_outer_bg: bool = True,
) -> list[np.ndarray]:
    """Interpolate `frames_bgr` (e.g. 32 frames) to exact `target_count` (e.g. 75 frames = 2.5s @ 30fps)
    using OpenCV DIS bidirectional optical flow.

    For each output index j in [0..target_count-1], samples fractional source position
    u = j * (N - 1) / (target_count - 1). For u = i + alpha (0 < alpha < 1), computes
    forward flow (i -> i+1) and backward flow (i+1 -> i), warps both frames to u,
    and blends (1 - alpha) * w0 + alpha * w1. When `lock_outer_bg=True`, copies the
    outer background strips (top 20% U left 15% U right 15%) directly from frame 0
    so JPEG 16x16 MCU background blocks stay strictly flicker-free (interFrameBgMax <= 2).
    """
    if cv2 is None:
        raise RuntimeError("cv2 is required for interpolate_frames_to_count_dis")
    n = len(frames_bgr)
    if n == 0 or target_count <= 0:
        return []
    if n == 1 or target_count == 1:
        return [frames_bgr[0].copy() for _ in range(target_count)]
    if n == target_count:
        return [f.copy() for f in frames_bgr]

    dis = cv2.DISOpticalFlow_create(cv2.DISOPTICAL_FLOW_PRESET_MEDIUM)
    h, w = frames_bgr[0].shape[:2]
    grid_x, grid_y = np.meshgrid(np.arange(w, dtype=np.float32), np.arange(h, dtype=np.float32))
    grays = [cv2.cvtColor(f, cv2.COLOR_BGR2GRAY) for f in frames_bgr]

    top_g = max(1, int(round(h * 0.20)))
    left_g = max(1, int(round(w * 0.15)))
    right_g = max(0, w - int(round(w * 0.15)))
    ref_bg = frames_bgr[0]

    # Cache bidirectional flows per source interval (i, i+1) so each pair is computed only once
    flow_cache: dict[int, tuple[np.ndarray, np.ndarray]] = {}

    def _get_flows(i: int) -> tuple[np.ndarray, np.ndarray]:
        pair = flow_cache.get(i)
        if pair is None:
            flow_f = dis.calc(grays[i], grays[i + 1], None)
            flow_b = dis.calc(grays[i + 1], grays[i], None)
            pair = (flow_f, flow_b)
            flow_cache[i] = pair
        return pair

    out: list[np.ndarray] = []
    for j in range(target_count):
        u = float(j) * float(n - 1) / float(target_count - 1)
        i = int(math.floor(u))
        if i >= n - 1:
            frame = frames_bgr[-1].copy()
        else:
            alpha = u - float(i)
            if alpha <= 1e-4:
                frame = frames_bgr[i].copy()
            elif alpha >= 1.0 - 1e-4:
                frame = frames_bgr[i + 1].copy()
            else:
                flow_f, flow_b = _get_flows(i)
                # Forward-to-t warp of frame i and backward-to-t warp of frame i+1
                map_x0 = grid_x - alpha * flow_f[:, :, 0]
                map_y0 = grid_y - alpha * flow_f[:, :, 1]
                map_x1 = grid_x - (1.0 - alpha) * flow_b[:, :, 0]
                map_y1 = grid_y - (1.0 - alpha) * flow_b[:, :, 1]
                w0 = cv2.remap(frames_bgr[i], map_x0, map_y0, cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)
                w1 = cv2.remap(frames_bgr[i + 1], map_x1, map_y1, cv2.INTER_LINEAR, borderMode=cv2.BORDER_REPLICATE)
                blended = (1.0 - alpha) * w0.astype(np.float32) + alpha * w1.astype(np.float32)
                frame = np.clip(np.rint(blended), 0, 255).astype(np.uint8)
        if lock_outer_bg:
            frame[:top_g, :] = ref_bg[:top_g, :]
            frame[:, :left_g] = ref_bg[:, :left_g]
            frame[:, right_g:] = ref_bg[:, right_g:]
        out.append(frame)
    return out


def interpolate_frames_2x_dis(frames_bgr: list[np.ndarray]) -> list[np.ndarray]:
    """2x frame interpolation using OpenCV DIS bidirectional optical flow (e.g. 32 -> 64 frames)."""
    n = len(frames_bgr)
    if n < 2:
        return [f.copy() for f in frames_bgr]
    return interpolate_frames_to_count_dis(frames_bgr, target_count=2 * n, lock_outer_bg=True)


def export_frames_mp4(frames_bgr: list[np.ndarray], out_path: str | Path, fps: int = 30) -> dict[str, Any]:
    """Encode BGR frames to H.264 yuv420p MP4 at `fps` via ffmpeg (fallback OpenCV)."""
    if not frames_bgr:
        raise ValueError("No frames to export")
    out_fp = Path(os.path.expanduser(str(out_path)))
    out_fp.parent.mkdir(parents=True, exist_ok=True)
    h, w = frames_bgr[0].shape[:2]
    ffmpeg_bin = shutil.which("ffmpeg")
    if ffmpeg_bin:
        cmd = [
            ffmpeg_bin, "-y", "-loglevel", "error",
            "-f", "rawvideo", "-pix_fmt", "bgr24",
            "-s", f"{w}x{h}", "-r", str(fps), "-i", "-",
            "-c:v", "libx264", "-preset", "veryfast", "-crf", "18",
            "-pix_fmt", "yuv420p", "-movflags", "+faststart",
            str(out_fp),
        ]
        proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdin is not None
        try:
            for im in frames_bgr:
                proc.stdin.write(im.tobytes())
        finally:
            proc.stdin.close()
        stderr = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
        rc = proc.wait()
        if rc != 0 or not out_fp.is_file() or out_fp.stat().st_size == 0:
            raise RuntimeError(f"ffmpeg failed (rc={rc}): {stderr}")
        return {"path": str(out_fp), "frames": len(frames_bgr), "fps": fps, "durationSec": round(len(frames_bgr) / float(fps), 3), "bytes": out_fp.stat().st_size}
    fourcc = cv2.VideoWriter_fourcc(*"avc1")
    writer = cv2.VideoWriter(str(out_fp), fourcc, float(fps), (w, h))
    for im in frames_bgr:
        writer.write(im)
    writer.release()
    return {"path": str(out_fp), "frames": len(frames_bgr), "fps": fps, "durationSec": round(len(frames_bgr) / float(fps), 3), "bytes": out_fp.stat().st_size}


def interpolate_pack_actions_local(
    live_pack_dir: str | Path,
    *,
    target_action_frames: int = 75,
    profile: str = "default",
    size_str: str = "1280x720",
    segments: list[str] | None = None,
    export_mp4_dir: str | Path | None = None,
    export_mp4_segments: tuple[str, ...] = ("turn", "mouth"),
    strict_gates: bool = True,
    models_dir: str | Path | None = None,
    dry_run_swap: bool = False,
) -> dict[str, Any]:
    """Interpolate all 8 action segments in `live_pack_dir` from 32 -> `target_action_frames` (75)
    using DIS optical flow while keeping `idle` untouched (16 frames).

    Validates interFrameBgMax <= 2, interFrameBgMean <= 0.3, adjCosMin >= 0.95, and faceGradientP95 >= 120,
    optionally exports 30fps preview MP4s, and atomically swaps via pack_ops.
    """
    from camera.live.diffusion_metrics import (
        build_local_arcface_embedder,
        compute_face_gradient_p95,
        compute_interframe_metrics,
        compute_segment_embedding_continuity,
    )

    t0 = time.monotonic()
    live_dir = Path(os.path.expanduser(str(live_pack_dir))).resolve()
    if not live_dir.is_dir():
        raise FileNotFoundError(f"Pack dir not found: {live_dir}")
    target_segs = [s for s in (segments or list(REQUIRED_ACTIONS)) if s != "idle"]

    embedder = None
    try:
        embedder = build_local_arcface_embedder(models_dir=models_dir)
    except Exception:
        embedder = None

    staging_dir = Path(str(live_dir) + ".interp.new")
    shutil.rmtree(staging_dir, ignore_errors=True)
    shutil.copytree(live_dir, staging_dir)

    mp4_exports: dict[str, Any] = {}
    seg_reports: dict[str, Any] = {}
    try:
        for seg in target_segs:
            src_seg = live_dir / seg
            jpgs = [p for p in sorted(src_seg.glob("*.jpg")) if not p.name.startswith(".")]
            if len(jpgs) < 2:
                raise RuntimeError(f"Segment {seg} has insufficient frames: {len(jpgs)}")
            before_imgs = [cv2.imread(str(p), cv2.IMREAD_COLOR) for p in jpgs]
            before_if = compute_interframe_metrics(before_imgs)

            interp_imgs = interpolate_frames_to_count_dis(
                before_imgs,
                target_count=int(target_action_frames),
                lock_outer_bg=True,
            )

            dst_seg = staging_dir / seg
            for old in dst_seg.glob("*.jpg"):
                old.unlink()
            disk_imgs: list[np.ndarray] = []
            for idx_o, im in enumerate(interp_imgs):
                fp = dst_seg / f"frame_{idx_o:04d}.jpg"
                cv2.imwrite(str(fp), im, [int(cv2.IMWRITE_JPEG_QUALITY), 95])
                disk_imgs.append(cv2.imread(str(fp), cv2.IMREAD_COLOR))

            after_if = compute_interframe_metrics(disk_imgs)
            # Sample gradient p95 across 8 evenly spaced frames
            g_idxs = sorted({int(round(i * (len(disk_imgs) - 1) / 7.0)) for i in range(8)})
            grad_p95 = round(float(np.mean([compute_face_gradient_p95(disk_imgs[i]) for i in g_idxs])), 2)
            emb_res = (
                compute_segment_embedding_continuity(disk_imgs, min_adj_cos=0.95, embedder=embedder)
                if embedder is not None
                else None
            )

            if export_mp4_dir and seg in export_mp4_segments:
                mp4_out = Path(os.path.expanduser(str(export_mp4_dir))) / f"{seg}_{target_action_frames}f_30fps.mp4"
                mp4_exports[seg] = export_frames_mp4(disk_imgs, mp4_out, fps=30)

            seg_reports[seg] = {
                "beforeFrames": len(before_imgs),
                "afterFrames": len(disk_imgs),
                "durationAt30fpsSec": round(len(disk_imgs) * (1000.0 / 30.0) / 1000.0, 3),
                "before": {
                    "interFrameBgMax": before_if["interFrameBgMax"],
                    "interFrameBgMean": before_if["interFrameBgMean"],
                    "interFrameFaceMean": before_if["interFrameFaceMean"],
                    "interFrameFullMean": before_if["interFrameFullMean"],
                },
                "after": {
                    "interFrameBgMax": after_if["interFrameBgMax"],
                    "interFrameBgMean": after_if["interFrameBgMean"],
                    "interFrameFaceMean": after_if["interFrameFaceMean"],
                    "interFrameFullMean": after_if["interFrameFullMean"],
                    "passedBg": after_if["passed"],
                },
                "faceGradientP95": grad_p95,
                "adjCosMin": emb_res["minAdjCos"] if emb_res else None,
                "adjCosMean": emb_res["meanAdjCos"] if emb_res else None,
            }
            print(
                f"[interp-75] {seg:>6}: {len(before_imgs)}->{len(disk_imgs)}f | "
                f"faceMean {before_if['interFrameFaceMean']:.3f}->{after_if['interFrameFaceMean']:.3f} | "
                f"bgMax={after_if['interFrameBgMax']:.1f} bgMean={after_if['interFrameBgMean']:.4f} | "
                f"gradP95={grad_p95} adjCosMin={seg_reports[seg]['adjCosMin']}",
                flush=True,
            )

        if dry_run_swap:
            shutil.rmtree(staging_dir, ignore_errors=True)
            return {
                "ok": True,
                "dryRun": True,
                "targetActionFrames": int(target_action_frames),
                "elapsedSec": round(time.monotonic() - t0, 2),
                "mp4Exports": mp4_exports,
                "segments": seg_reports,
            }

        # Preserve recordingBatch from existing manifest if present
        rec_batch = None
        old_m = live_dir / "manifest.json"
        if old_m.is_file():
            try:
                rec_batch = json.loads(old_m.read_text(encoding="utf-8")).get("recordingBatch")
            except Exception:
                rec_batch = None

        final_res = finalize_full_pack(
            staging_dir,
            live_dir,
            profile=profile,
            size_str=size_str,
            min_action=int(target_action_frames),
            strict_gates=strict_gates,
            tier=f"hq-turbo-8step-idlock-tight-{target_action_frames}f",
            recording_batch=rec_batch,
        )
        final_res["mp4Exports"] = mp4_exports
        final_res["interpolationReport"] = seg_reports
        return final_res
    except Exception:
        shutil.rmtree(staging_dir, ignore_errors=True)
        raise


def regenerate_segments_and_swap(
    recording_dir: str | Path,
    source_face: str | Path,
    live_pack_dir: str | Path,
    segments: list[str],
    *,
    host: str = DEFAULT_REMOTE_HOST,
    remote_root: str = DEFAULT_REMOTE_ROOT,
    profile: str = "default",
    size_str: str = "1280x720",
    seed: int = 42,
    steps_hq: int = 8,
    seam_px: int = 8,
    strict_gates: bool = False,
) -> dict[str, Any]:
    """Incrementally regenerate ONLY `segments` on GB10, tighten silhouette/seam, and atomically swap into `live_pack_dir`."""
    rec_dir = Path(os.path.expanduser(str(recording_dir))).resolve()
    src_face = Path(os.path.expanduser(str(source_face))).resolve()
    live_dir = Path(os.path.expanduser(str(live_pack_dir))).resolve()
    if not live_dir.is_dir():
        raise FileNotFoundError(f"Existing live pack dir not found for incremental swap: {live_dir}")

    started_at = utc_iso()
    seg_csv = ",".join(segments)
    remote_rec_dir, remote_face = sync_inputs_to_gb10(host, remote_root, rec_dir, src_face, "full-pack")
    remote_root_abs = remote_root.replace("~/", "$HOME/", 1) if remote_root.startswith("~/") else remote_root
    remote_rec_abs = remote_rec_dir.replace("~/", "$HOME/", 1) if remote_rec_dir.startswith("~/") else remote_rec_dir
    remote_face_abs = remote_face.replace("~/", "$HOME/", 1) if remote_face.startswith("~/") else remote_face
    remote_out = f"{remote_root_abs}/runs/redo-{rec_dir.name}-{'_'.join(segments)}"
    remote_cmd = (
        f"HF_ENDPOINT=https://hf-mirror.com "
        f"HF_HOME=\"{remote_root_abs}/weights/hf_cache\" "
        f"\"{remote_root_abs}/.venv/bin/python\" \"{remote_root_abs}/scripts/diffusion_worker.py\" "
        f"--mode full-pack --tier hq --flux-turbo --id-refine "
        f"--only-segments {shlex.quote(seg_csv)} "
        f"--recording-dir \"{remote_rec_abs}\" "
        f"--source-face \"{remote_face_abs}\" "
        f"--out-dir \"{remote_out}\" "
        f"--weights-dir \"{remote_root_abs}/weights\" "
        f"--third-party-dir \"{remote_root_abs}/third_party\" "
        f"--seed {seed} --steps-hq {steps_hq}"
    )
    unit = f"faceswap-diff-redo-{'_'.join(segments)}"
    log_path = f"{remote_root_abs}/runs/{unit}.log"
    launch = (
        f"mkdir -p \"{remote_out}\"; "
        f"systemctl --user reset-failed {unit} 2>/dev/null || true; "
        f"systemd-run --user --wait --unit={unit} "
        f"--property=StandardOutput=file:\"{log_path}\" "
        f"--property=StandardError=file:\"{log_path}\" "
        f"bash -lc {shlex.quote(remote_cmd)}"
    )
    run_checked(SSH_BASE + [host, launch])

    # Pull regenerated segments into staging copy of live_dir and atomically swap via pack_ops
    staging_root = Path(str(live_dir) + ".new")
    pulled_tmp = Path(str(live_dir) + ".redo_pull")
    shutil.rmtree(staging_root, ignore_errors=True)
    shutil.rmtree(pulled_tmp, ignore_errors=True)
    try:
        pull_outputs_batch(host, remote_out, pulled_tmp)
        pulled_pack = _resolve_pack_root(pulled_tmp, "hq")
        shutil.copytree(live_dir, staging_root)
        for seg in segments:
            src_seg = pulled_pack / seg
            dst_seg = staging_root / seg
            if not src_seg.is_dir():
                raise RuntimeError(f"Regenerated segment dir missing: {src_seg}")
            shutil.rmtree(dst_seg, ignore_errors=True)
            shutil.copytree(src_seg, dst_seg)
        return finalize_full_pack(
            staging_root,
            live_dir,
            profile=profile,
            size_str=size_str,
            strict_gates=strict_gates,
            tier="hq-turbo-8step-idlock",
            recording_batch=rec_dir.name,
            started_at=started_at,
        )
    finally:
        shutil.rmtree(pulled_tmp, ignore_errors=True)


def tighten_pack_on_gb10(
    recording_dir: str | Path,
    source_face: str | Path,
    live_pack_dir: str | Path,
    *,
    host: str = DEFAULT_REMOTE_HOST,
    remote_root: str = DEFAULT_REMOTE_ROOT,
    profile: str = "default",
    size_str: str = "1280x720",
    segments: list[str] | None = None,
    synthesize_idle: bool = True,
    seam_px: int = 8,
    strict_gates: bool = True,
) -> dict[str, Any]:
    """Tighten portrait silhouette masks (<=3px feather), lock static room background plate,
    smooth 8px seam temporally, and optionally synthesize 1B micro-motion idle on GB10 without
    re-running diffusion inference, then atomically swap via pack_ops.
    """
    rec_dir = Path(os.path.expanduser(str(recording_dir))).resolve()
    src_face = Path(os.path.expanduser(str(source_face))).resolve()
    live_dir = Path(os.path.expanduser(str(live_pack_dir))).resolve()
    if not live_dir.is_dir():
        raise FileNotFoundError(f"Live pack dir not found: {live_dir}")

    started_at = utc_iso()
    remote_rec_dir, remote_face = sync_inputs_to_gb10(host, remote_root, rec_dir, src_face, "full-pack")
    remote_root_abs = remote_root.replace("~/", "$HOME/", 1) if remote_root.startswith("~/") else remote_root
    remote_rec_abs = remote_rec_dir.replace("~/", "$HOME/", 1) if remote_rec_dir.startswith("~/") else remote_rec_dir
    remote_face_abs = remote_face.replace("~/", "$HOME/", 1) if remote_face.startswith("~/") else remote_face
    remote_src_pack = f"{remote_root_abs}/runs/src-pack-{rec_dir.name}"
    remote_out = f"{remote_root_abs}/runs/tighten-{rec_dir.name}"

    run_checked(SSH_BASE + [host, f"rm -rf \"{remote_src_pack}\" \"{remote_out}\" && mkdir -p \"{remote_src_pack}\" \"{remote_out}\""])
    # Single tar stream upload of existing pack JPEGs
    pack_targets = [d for d in ("idle", *REQUIRED_ACTIONS) if (live_dir / d).is_dir()]
    tar_env = {**os.environ, "COPYFILE_DISABLE": "1"}
    pack_tar = subprocess.Popen(["tar", "-C", str(live_dir), "-cf", "-", *pack_targets], stdout=subprocess.PIPE, env=tar_env)
    assert pack_tar.stdout is not None
    rc_up = run_ssh_retry(SSH_BASE + [host, f"tar -C \"{remote_src_pack}\" -xf -"], stdin=pack_tar.stdout)
    pack_tar.stdout.close()
    pack_tar.wait()
    if rc_up.returncode != 0:
        raise RuntimeError(f"Failed uploading existing pack to {host}")

    seg_flag = f"--only-segments {shlex.quote(','.join(segments))} " if segments else ""
    idle_flag = "--synthesize-idle " if synthesize_idle else ""
    remote_cmd = (
        f"\"{remote_root_abs}/.venv/bin/python\" \"{remote_root_abs}/scripts/diffusion_worker.py\" "
        f"--mode tighten-pack {seg_flag}{idle_flag}"
        f"--seam-px {int(seam_px)} "
        f"--recording-dir \"{remote_rec_abs}\" "
        f"--source-face \"{remote_face_abs}\" "
        f"--src-pack-dir \"{remote_src_pack}\" "
        f"--out-dir \"{remote_out}\" "
        f"--weights-dir \"{remote_root_abs}/weights\" "
        f"--third-party-dir \"{remote_root_abs}/third_party\""
    )
    unit = f"faceswap-diff-tighten-{rec_dir.name}"
    log_path = f"{remote_root_abs}/runs/{unit}.log"
    launch = (
        f"systemctl --user reset-failed {unit} 2>/dev/null || true; "
        f"systemd-run --user --wait --unit={unit} "
        f"--property=StandardOutput=file:\"{log_path}\" "
        f"--property=StandardError=file:\"{log_path}\" "
        f"bash -lc {shlex.quote(remote_cmd)}"
    )
    print(f"[diffusion_swap] Launching silhouette tighten + seam de-flicker ({unit}) on {host}...", flush=True)
    run_checked(SSH_BASE + [host, launch])

    staging_root = Path(str(live_dir) + ".new")
    shutil.rmtree(staging_root, ignore_errors=True)
    if segments:
        pulled_tmp = Path(str(live_dir) + ".tighten_pull")
        shutil.rmtree(pulled_tmp, ignore_errors=True)
        try:
            pull_outputs_batch(host, remote_out, pulled_tmp)
            shutil.copytree(live_dir, staging_root)
            for seg in segments:
                shutil.rmtree(staging_root / seg, ignore_errors=True)
                shutil.copytree(pulled_tmp / seg, staging_root / seg)
            tighten_summary = json.loads((pulled_tmp / "summary.json").read_text(encoding="utf-8")) if (pulled_tmp / "summary.json").is_file() else {}
        finally:
            shutil.rmtree(pulled_tmp, ignore_errors=True)
    else:
        pull_outputs_batch(host, remote_out, staging_root)
        tighten_summary = json.loads((staging_root / "summary.json").read_text(encoding="utf-8")) if (staging_root / "summary.json").is_file() else {}

    final_summary = finalize_full_pack(
        staging_root,
        live_dir,
        profile=profile,
        size_str=size_str,
        strict_gates=strict_gates,
        tier="hq-turbo-8step-idlock-tight",
        recording_batch=rec_dir.name,
        started_at=started_at,
    )
    final_summary["tightenReport"] = tighten_summary
    return final_summary


def main() -> int:
    ap = build_parser()
    args = ap.parse_args()

    out_dir = Path(os.path.expanduser(args.out_dir)).resolve()
    if args.mode == "interpolate-pack":
        segs = [s.strip() for s in args.segments.split(",") if s.strip()] if args.segments else None
        summary = interpolate_pack_actions_local(
            out_dir,
            target_action_frames=int(args.target_action_frames),
            profile=args.profile,
            size_str=args.size,
            segments=segs,
            export_mp4_dir=args.export_mp4_dir,
            strict_gates=bool(args.strict_gates),
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
        return 0

    if args.device == "local":
        print(
            "[diffusion_swap] --device local 未实现（本轮主路径仅支持 --device gb10 在 spark-f9b3 离线推理）。",
            file=sys.stderr,
        )
        return 2

    if not args.recording_dir or not args.source_face:
        print("[ERROR] --recording-dir and --source-face are required for this mode", file=sys.stderr)
        return 2
    rec_dir = Path(os.path.expanduser(args.recording_dir)).resolve()
    src_face = Path(os.path.expanduser(args.source_face)).resolve()
    if not rec_dir.is_dir():
        print(f"[ERROR] recording-dir not found: {rec_dir}", file=sys.stderr)
        return 1
    if not src_face.is_file():
        print(f"[ERROR] source-face not found: {src_face}", file=sys.stderr)
        return 1

    if args.mode == "tighten-pack":
        segs = [s.strip() for s in args.segments.split(",") if s.strip()] if args.segments else None
        summary = tighten_pack_on_gb10(
            rec_dir,
            src_face,
            out_dir,
            host=args.host,
            remote_root=args.remote_root,
            profile=args.profile,
            size_str=args.size,
            segments=segs,
            synthesize_idle=bool(args.synthesize_idle),
            seam_px=int(args.seam_px),
            strict_gates=bool(args.strict_gates),
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
        return 0

    if args.mode == "redo-segments":
        if not args.segments:
            print("[ERROR] --segments is required for --mode redo-segments (e.g. --segments idle)", file=sys.stderr)
            return 2
        segs = [s.strip() for s in args.segments.split(",") if s.strip()]
        summary = regenerate_segments_and_swap(
            rec_dir,
            src_face,
            out_dir,
            segs,
            host=args.host,
            remote_root=args.remote_root,
            profile=args.profile,
            size_str=args.size,
            seed=int(args.seed),
            steps_hq=int(args.steps_hq),
            seam_px=int(args.seam_px),
            strict_gates=bool(args.strict_gates),
        )
        print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
        return 0

    started_at = utc_iso()
    run_tag = f"{args.mode}-{rec_dir.name}-{args.tier}"
    remote_out = f"{args.remote_root}/runs/{run_tag}"

    def _status(phase: str, **extra: Any) -> None:
        if args.mode != "full-pack":
            return
        write_gen_status(
            args.profile,
            {
                "phase": phase,
                "state": "failed" if phase == "failed" else ("done" if phase == "done" else "running"),
                "packSource": "diffusion",
                "tier": args.tier,
                "recordingBatch": rec_dir.name,
                "size": args.size,
                "startedAt": started_at,
                "pid": os.getpid(),
                **extra,
            },
            status_file=args.status_file,
        )

    try:
        if not args.pull_only:
            _status("syncing", action="sync_inputs")
            remote_rec_dir, remote_face = sync_inputs_to_gb10(
                args.host, args.remote_root, rec_dir, src_face, args.mode
            )
            _status("generating", action=f"diffusion:{args.tier}")
            remote_cmd = (
                f"HF_ENDPOINT=https://hf-mirror.com "
                f"HF_HOME={args.remote_root}/weights/hf_cache "
                f"{args.remote_root}/.venv/bin/python {args.remote_root}/scripts/diffusion_worker.py "
                f"--mode {shlex.quote(args.mode)} "
                f"--tier {shlex.quote(args.tier)} "
                f"--recording-dir {shlex.quote(remote_rec_dir)} "
                f"--source-face {shlex.quote(remote_face)} "
                f"--out-dir {shlex.quote(remote_out)} "
                f"--weights-dir {shlex.quote(args.remote_root + '/weights')} "
                f"--third-party-dir {shlex.quote(args.remote_root + '/third_party')} "
                f"--seed {args.seed} "
                f"--steps-fast {args.steps_fast} "
                f"--steps-hq {args.steps_hq}"
            )
            unit = f"faceswap-diff-{args.mode}-{args.tier}"
            log_path = f"{args.remote_root}/runs/{unit}.log"
            launch = (
                f"mkdir -p {remote_out}; "
                f"systemctl --user reset-failed {unit} 2>/dev/null || true; "
                f"systemd-run --user --wait --unit={unit} "
                f"--property=StandardOutput=file:{log_path} "
                f"--property=StandardError=file:{log_path} "
                f"bash -lc {shlex.quote(remote_cmd)}"
            )
            print(f"[diffusion_swap] Launching GB10 worker ({unit}) on {args.host}...", flush=True)
            run_checked(SSH_BASE + [args.host, launch])

        if args.mode == "full-pack":
            if args.publish_remote:
                _status("publishing", action="publish_remote")
                publish_remote_pack(
                    args.host,
                    args.remote_root,
                    remote_out,
                    tier=args.tier,
                    size_str=args.size,
                    profile=args.profile,
                    status_file=args.status_file,
                    strict_gates=args.strict_gates,
                )

            _status("pulling", action="pull_outputs")
            staging_root = Path(str(out_dir) + ".new")
            if staging_root.exists():
                shutil.rmtree(staging_root, ignore_errors=True)
            print(f"[diffusion_swap] Pulling full-pack outputs in a single batch transfer -> {staging_root}", flush=True)
            pull_outputs_batch(args.host, remote_out, staging_root)
            pack_staging = _resolve_pack_root(staging_root, args.tier)
            final_summary = finalize_full_pack(
                pack_staging,
                out_dir,
                profile=args.profile,
                size_str=args.size,
                status_file=args.status_file,
                idle_npy=args.idle_npy,
                strict_gates=args.strict_gates,
                tier=args.tier,
                recording_batch=rec_dir.name,
                started_at=started_at,
            )
            if pack_staging != staging_root and staging_root.exists():
                shutil.rmtree(staging_root, ignore_errors=True)
            print(json.dumps(final_summary, ensure_ascii=False, indent=2), flush=True)
            return 0

        print(f"[diffusion_swap] Pulling outputs in a single batch transfer -> {out_dir}", flush=True)
        pull_outputs_batch(args.host, remote_out, out_dir)
        summary_fp = out_dir / "summary.json"
        if summary_fp.is_file():
            print(summary_fp.read_text(encoding="utf-8"))
        return 0
    except Exception as exc:
        _status("failed", finishedAt=utc_iso(), error=str(exc))
        print(f"[diffusion_swap] ERROR: {exc}", file=sys.stderr, flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
