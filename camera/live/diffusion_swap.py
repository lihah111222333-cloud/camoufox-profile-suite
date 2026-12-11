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
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any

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
        choices=("stage-b", "full-pack"),
        default="stage-b",
        help="stage-b: 5-frame benchmark + 10-frame stability on turn/; full-pack: all 272 frames -> pack",
    )
    ap.add_argument("--recording-dir", required=True, help="Local recorded batch dir (e.g. ~/faceswap/recordings/user-real-01)")
    ap.add_argument("--source-face", required=True, help="Target identity image path (e.g. ~/Downloads/face.jpg)")
    ap.add_argument("--out-dir", required=True, help="Local output dir (e.g. /tmp/faceswap_diff_stageB or /tmp/facecam/<profile>/packs/diffusion)")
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

    # Sync recording JPEGs (excluding raw/ mp4s)
    tar_targets = (
        ["turn", "meta.json"]
        if mode == "stage-b"
        else ["idle", *REQUIRED_ACTIONS, "meta.json"]
    )
    existing_targets = [t for t in tar_targets if (recording_dir / t).exists()]
    rec_tar = subprocess.Popen(
        ["tar", "-C", str(recording_dir), "-cf", "-", *existing_targets],
        stdout=subprocess.PIPE,
    )
    assert rec_tar.stdout is not None
    rc_rec = run_ssh_retry(
        SSH_BASE + [host, f"tar -C {remote_rec_dir} -xf -"],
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


def main() -> int:
    ap = build_parser()
    args = ap.parse_args()

    if args.device == "local":
        print(
            "[diffusion_swap] --device local 未实现（本轮主路径仅支持 --device gb10 在 spark-f9b3 离线推理）。",
            file=sys.stderr,
        )
        return 2

    rec_dir = Path(os.path.expanduser(args.recording_dir)).resolve()
    src_face = Path(os.path.expanduser(args.source_face)).resolve()
    out_dir = Path(os.path.expanduser(args.out_dir)).resolve()
    if not rec_dir.is_dir():
        print(f"[ERROR] recording-dir not found: {rec_dir}", file=sys.stderr)
        return 1
    if not src_face.is_file():
        print(f"[ERROR] source-face not found: {src_face}", file=sys.stderr)
        return 1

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
