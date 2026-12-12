#!/usr/bin/env python3
"""Real-Camoufox-159 end-to-end chaos test runner for kernel virtual camera (pack + fallback + live).

Creates isolated temporary fixtures under /tmp/facecam/chaos-e2e-* (never mutating
existing /tmp/facecam/kyc-* dirs or restarting the live daemon on 127.0.0.1:18765),
runs Camoufox 159 across adversarial scenarios on port 18899, and cleans up on exit.

Usage:
  ~/faceswap/venv/bin/python camera/scripts/chaos_pack_e2e.py [--port 18899] [--skip-live] [--json-out /tmp/chaos-e2e.json]
"""
from __future__ import annotations

import argparse
import base64
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

import cv2
import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
VERIFY_KERNEL = REPO_ROOT / "camera" / "live" / "verify_kernel.py"
CAMOUFOX_BIN = (
    "/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/"
    "runtime/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/MacOS/camoufox"
)


def make_synthetic_frame(w: int = 320, h: int = 180, tint: tuple[int, int, int] = (180, 140, 120)) -> np.ndarray:
    img = np.zeros((h, w, 3), dtype=np.uint8)
    img[:, :] = tint
    yy, xx = np.indices((h, w))
    grad = ((xx * 90) // max(1, w) + (yy * 50) // max(1, h)).astype(np.uint8)
    img[:, :, 0] = np.clip(img[:, :, 0].astype(np.int32) - 40 + grad, 20, 235).astype(np.uint8)
    img[:, :, 1] = np.clip(img[:, :, 1].astype(np.int32) - 30 + (grad // 2), 20, 235).astype(np.uint8)
    cv2.ellipse(img, (w // 2, h // 2), (w // 5, h // 3), 0, 0, 360, (195, 175, 165), -1)
    cv2.circle(img, (w // 2 - w // 14, h // 2 - h // 10), max(3, w // 40), (45, 45, 45), -1)
    cv2.circle(img, (w // 2 + w // 14, h // 2 - h // 10), max(3, w // 40), (45, 45, 45), -1)
    return img


def encode_b64(img: np.ndarray, ext: str) -> str:
    ok, buf = cv2.imencode(ext, img)
    if not ok:
        raise RuntimeError(f"cv2.imencode failed for {ext}")
    return base64.b64encode(buf.tobytes()).decode("ascii")


def write_fixture(dir_path: Path, config: dict, idle: list, actions: dict | None = None, action_text: str = "") -> None:
    dir_path.mkdir(parents=True, exist_ok=True)
    (dir_path / "config.json").write_text(json.dumps(config), encoding="utf-8")
    (dir_path / "idle.json").write_text(json.dumps(idle), encoding="utf-8")
    (dir_path / "actions.json").write_text(json.dumps(actions or {}), encoding="utf-8")
    (dir_path / "action").write_text(action_text, encoding="utf-8")


def run_verify(mode: str, facecam_dir: Path, port: int, out_dir: Path, name: str,
               duration_ms: int = 2000, timeout: int = 30, skip_health: bool = False) -> tuple[int, dict | None, str, float, Path]:
    out_png = out_dir / f"{name}.png"
    out_json = out_dir / f"{name}.json"
    cmd = [
        sys.executable,
        str(VERIFY_KERNEL),
        "--mode", mode,
        "--facecam-dir", str(facecam_dir),
        "--port", str(port),
        "--out-png", str(out_png),
        "--out-json", str(out_json),
        "--duration-ms", str(duration_ms),
        "--timeout", str(timeout),
    ]
    if skip_health:
        cmd.append("--skip-health-check")
    t0 = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    dt = round(time.monotonic() - t0, 2)
    data = None
    if out_json.exists():
        try:
            data = json.loads(out_json.read_text(encoding="utf-8"))
        except Exception:
            data = None
    err = (proc.stderr or "")[-600:]
    return proc.returncode, data, err, dt, out_png


def check_png_non_black(png_path: Path) -> tuple[bool, dict]:
    if not png_path.exists():
        return False, {"exists": False}
    im = cv2.imread(str(png_path))
    if im is None:
        return False, {"exists": True, "readable": False}
    mean = float(im.mean())
    std = float(im.std())
    return (mean > 15.0 and std > 5.0), {"shape": list(im.shape), "mean": round(mean, 2), "std": round(std, 2)}


def run_hot_action_and_config_reload(facecam_dir: Path, port: int, timeout: int = 30) -> dict:
    """Mid-stream chaos: triggers actions (blink -> nod -> reset) and hot-mutates config.json while Camoufox streams."""
    html = """<!doctype html><html><body><video id="v" autoplay playsinline muted></video><script>
(async () => {
  const t0 = Date.now();
  while (!window.__CAMERA_KERNEL__ && Date.now() - t0 < 5000) await new Promise(r => setTimeout(r, 40));
  const s = await navigator.mediaDevices.getUserMedia({ video: { width: { ideal: 640 }, height: { ideal: 360 }, frameRate: { ideal: 30 } }, audio: false });
  const v = document.getElementById('v');
  v.srcObject = s;
  await v.play();
  await fetch('/ready', { method: 'POST', body: 'ok' });
  await new Promise(r => setTimeout(r, 3200));
  const payload = {
    ok: true,
    videoWidth: v.videoWidth,
    videoHeight: v.videoHeight,
    kernel: JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)),
  };
  await fetch('/result', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(payload) });
  s.getTracks().forEach(t => t.stop());
})().catch(e => fetch('/result', { method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ ok: false, error: String(e) }) }));
</script></body></html>""".encode("utf-8")

    ready_ev = threading.Event()
    done_ev = threading.Event()
    holder: dict = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n)
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            if self.path == "/ready":
                ready_ev.set()
            elif self.path == "/result":
                holder["data"] = json.loads(raw.decode("utf-8"))
                done_ev.set()

    srv = http.server.HTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    prof_dir = tempfile.mkdtemp(prefix="camoufox_chaos_hot_")
    Path(prof_dir, "user.js").write_text(
        'user_pref("camoufox.camera.realProbe", false);\n'
        f'user_pref("camoufox.camera.dir", "{facecam_dir}");\n'
        'user_pref("media.navigator.permission.disabled", true);\n',
        encoding="utf-8",
    )
    env = os.environ.copy()
    env["CAMOUFOX_FACECAM_DIR"] = str(facecam_dir)

    t0 = time.monotonic()
    proc = subprocess.Popen(
        [CAMOUFOX_BIN, "-no-remote", "-profile", prof_dir, f"http://127.0.0.1:{port}/"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        if not ready_ev.wait(timeout=timeout):
            return {"passed": False, "dtSec": round(time.monotonic() - t0, 2), "error": "timeout waiting for /ready"}
        # Mid-stream chaos: rapid actions + config.json rewrite while streaming
        (facecam_dir / "action").write_text(json.dumps({"action": "blink", "ms": 700, "ts": int(time.time() * 1000)}), encoding="utf-8")
        time.sleep(0.55)
        (facecam_dir / "action").write_text(json.dumps({"action": "nod", "ms": 700, "ts": int(time.time() * 1000)}), encoding="utf-8")
        time.sleep(0.55)
        (facecam_dir / "config.json").write_text(
            json.dumps({"mode": "pack", "width": 640, "height": 360, "fps": 30, "label": "FaceTime HD Camera", "videoInputCount": 1}),
            encoding="utf-8",
        )
        time.sleep(0.55)
        (facecam_dir / "action").write_text(json.dumps({"action": "reset", "ms": 0, "ts": int(time.time() * 1000)}), encoding="utf-8")

        if not done_ev.wait(timeout=timeout):
            return {"passed": False, "dtSec": round(time.monotonic() - t0, 2), "error": "timeout waiting for /result"}
        data = holder.get("data") or {}
        k = data.get("kernel") or {}
        ack_path = facecam_dir / "action-ack.json"
        ack = json.loads(ack_path.read_text(encoding="utf-8")) if ack_path.exists() else None
        passed = bool(
            data.get("ok") is True
            and int(k.get("framesDrawn") or 0) >= 30
            and int(k.get("actionTriggerCount") or 0) >= 2
            and k.get("currentAction") is None
            and k.get("error") is None
            and isinstance(ack, dict) and ack.get("ok") is True
        )
        return {
            "passed": passed,
            "dtSec": round(time.monotonic() - t0, 2),
            "framesDrawn": k.get("framesDrawn"),
            "actionTriggerCount": k.get("actionTriggerCount"),
            "lastAction": k.get("lastAction"),
            "currentAction": k.get("currentAction"),
            "ack": ack,
            "error": data.get("error") or k.get("error"),
        }
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=4)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        srv.shutdown()
        srv.server_close()
        shutil.rmtree(prof_dir, ignore_errors=True)


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18899)
    ap.add_argument("--timeout", type=int, default=30)
    ap.add_argument("--skip-live", action="store_true")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()

    if not Path(CAMOUFOX_BIN).exists():
        sys.exit(f"Camoufox binary not found: {CAMOUFOX_BIN}")

    jpg_b64 = encode_b64(make_synthetic_frame(320, 180, (180, 145, 120)), ".jpg")
    png_b64 = encode_b64(make_synthetic_frame(320, 180, (140, 175, 155)), ".png")
    webp_b64 = encode_b64(make_synthetic_frame(320, 180, (150, 150, 190)), ".webp")

    run_root = Path(tempfile.mkdtemp(prefix="chaos-e2e-", dir="/tmp/facecam"))
    out_dir = Path(tempfile.mkdtemp(prefix="camoufox_chaos_out_"))
    results: list[dict] = []

    try:
        # 1. Mixed JPEG + PNG + WebP idle pack
        d1 = run_root / "mixed-formats"
        write_fixture(d1, {"mode": "pack", "width": 320, "height": 180, "fps": 30, "label": "FaceTime HD Camera", "videoInputCount": 1}, [jpg_b64, png_b64, webp_b64])
        rc, data, err, dt, png_p = run_verify("pack", d1, args.port, out_dir, "s1_mixed", duration_ms=2000, timeout=args.timeout)
        non_black, png_stats = check_png_non_black(png_p)
        k = (data or {}).get("kernel") or {}
        sc = (data or {}).get("surfaceChecks") or {}
        passed = bool(rc == 0 and data and data.get("ok") and sc.get("allPassed") and int(k.get("framesDrawn") or 0) > 0 and k.get("fpnError") is None and non_black)
        results.append({"id": 1, "name": "pack_mixed_jpeg_png_webp", "passed": passed, "dtSec": dt, "rc": rc, "framesDrawn": k.get("framesDrawn"), "rvfcFps": (data or {}).get("rvfcFps"), "allChecks": sc.get("allPassed"), "png": png_stats, "err": err if not passed else ""})

        # 2. Corrupt + valid mixed idle.json
        d2 = run_root / "corrupt-plus-valid"
        write_fixture(d2, {"mode": "pack", "width": 320, "height": 180, "fps": 30, "label": "FaceTime HD Camera", "videoInputCount": 1}, ["/tmp/bad-path.jpg", "!!!not-base64!!!", "", jpg_b64])
        rc, data, err, dt, png_p = run_verify("pack", d2, args.port, out_dir, "s2_partial_corrupt", duration_ms=2000, timeout=args.timeout)
        non_black, png_stats = check_png_non_black(png_p)
        k = (data or {}).get("kernel") or {}
        sc = (data or {}).get("surfaceChecks") or {}
        passed = bool(rc == 0 and data and data.get("ok") and sc.get("allPassed") and k.get("framesReady") is True and int(k.get("framesDrawn") or 0) > 0 and non_black)
        results.append({"id": 2, "name": "pack_corrupt_plus_valid", "passed": passed, "dtSec": dt, "rc": rc, "framesDrawn": k.get("framesDrawn"), "rvfcFps": (data or {}).get("rvfcFps"), "allChecks": sc.get("allPassed"), "png": png_stats, "err": err if not passed else ""})

        # 3. All-corrupt idle.json -> must NOT hang and must NOT report fake green
        d3 = run_root / "all-corrupt"
        write_fixture(d3, {"mode": "pack", "width": 320, "height": 180, "fps": 30, "label": "FaceTime HD Camera", "videoInputCount": 1}, ["/tmp/missing-1.jpg", "/tmp/missing-2.jpg"])
        rc, data, err, dt, _ = run_verify("pack", d3, args.port, out_dir, "s3_all_corrupt", duration_ms=1000, timeout=args.timeout)
        k = (data or {}).get("kernel") or {}
        sc = (data or {}).get("surfaceChecks") or {}
        passed = bool(rc == 0 and data and k.get("framesReady") is False and int(k.get("framesDrawn") or 0) == 0 and "idle frame decode failed" in str(k.get("error") or "") and sc.get("framesRendered") is False and sc.get("allPassed") is False)
        results.append({"id": 3, "name": "pack_all_corrupt_no_fake_green", "passed": passed, "dtSec": dt, "rc": rc, "framesReady": k.get("framesReady"), "framesDrawn": k.get("framesDrawn"), "kernelError": k.get("error"), "framesRenderedCheck": sc.get("framesRendered"), "allChecks": sc.get("allPassed")})

        # 4. Adversarial config.json (huge dims, 1080p model, fps=120, empty videoInputCount, non-hex deviceId)
        d4 = run_root / "adversarial-config"
        write_fixture(
            d4,
            {
                "mode": "pack",
                "width": 100000,
                "height": 100000,
                "fps": 120,
                "maxWidth": 3840,
                "maxHeight": 2160,
                "maxFps": 120,
                "videoInputCount": "",
                "deviceId": "default",
                "groupId": "default",
                "cameraModel": {"model": "MacBookPro18,1", "label": "FaceTime HD Camera", "maxWidth": 1920, "maxHeight": 1080, "maxFps": 60},
            },
            [png_b64],
        )
        rc, data, err, dt, png_p = run_verify("pack", d4, args.port, out_dir, "s4_adv_cfg", duration_ms=2000, timeout=args.timeout)
        non_black, png_stats = check_png_non_black(png_p)
        k = (data or {}).get("kernel") or {}
        caps = (data or {}).get("capabilities") or {}
        sc = (data or {}).get("surfaceChecks") or {}
        passed = bool(
            rc == 0 and data and data.get("ok")
            and sc.get("allPassed")
            and (caps.get("width") or {}).get("max") == 1280
            and (caps.get("height") or {}).get("max") == 720
            and (caps.get("frameRate") or {}).get("max") == 30
            and int(k.get("framesDrawn") or 0) > 0
            and non_black
        )
        results.append({"id": 4, "name": "pack_adversarial_config_clamped", "passed": passed, "dtSec": dt, "rc": rc, "caps": caps, "framesDrawn": k.get("framesDrawn"), "allChecks": sc.get("allPassed"), "png": png_stats, "err": err if not passed else ""})

        # 5. videoInputCount: 0 -> NotFoundError expectedNoDevice
        d5 = run_root / "zero-dev"
        write_fixture(d5, {"mode": "pack", "width": 640, "height": 480, "fps": 30, "videoInputCount": 0}, [jpg_b64])
        rc, data, err, dt, _ = run_verify("pack", d5, args.port, out_dir, "s5_zero", duration_ms=1000, timeout=args.timeout)
        sc = (data or {}).get("surfaceChecks") or {}
        passed = bool(data and data.get("ok") is False and "NotFoundError" in str(data.get("error") or "") and sc.get("expectedNoDevice") is True and sc.get("allPassed") is True)
        results.append({"id": 5, "name": "pack_zero_video_inputs", "passed": passed, "dtSec": dt, "rc": rc, "error": (data or {}).get("error"), "surfaceChecks": sc})

        # 6. Live mode with unreachable daemon -> auto-fallback to pack without hang/black screen
        d6 = run_root / "live-fallback"
        write_fixture(
            d6,
            {
                "mode": "live",
                "liveCapture": "daemon",
                "liveUrl": "http://127.0.0.1:18799/stream.bin",
                "width": 640,
                "height": 360,
                "fps": 30,
                "label": "FaceTime HD Camera",
                "videoInputCount": 1,
            },
            [jpg_b64, png_b64],
        )
        rc, data, err, dt, png_p = run_verify("live", d6, args.port, out_dir, "s6_live_fallback", duration_ms=3500, timeout=args.timeout, skip_health=True)
        non_black, png_stats = check_png_non_black(png_p)
        k = (data or {}).get("kernel") or {}
        sc = (data or {}).get("surfaceChecks") or {}
        passed = bool(
            rc == 0 and data and data.get("ok")
            and sc.get("allPassed")
            and k.get("configuredMode") == "live"
            and k.get("mode") == "live-fallback"
            and int(k.get("fallbackCount") or 0) >= 1
            and int(k.get("framesDrawn") or 0) > 0
            and non_black
        )
        results.append({"id": 6, "name": "live_unreachable_auto_fallback_to_pack", "passed": passed, "dtSec": dt, "rc": rc, "mode": k.get("mode"), "fallbackCount": k.get("fallbackCount"), "fallbackReason": k.get("liveFallbackReason"), "framesDrawn": k.get("framesDrawn"), "allChecks": sc.get("allPassed"), "png": png_stats, "err": err if not passed else ""})

        # 7. Mid-stream hot action trigger (blink -> nod -> reset) + config.json hot reload
        d7 = run_root / "hot-action"
        write_fixture(
            d7,
            {"mode": "pack", "width": 640, "height": 360, "fps": 30, "label": "FaceTime HD Camera", "videoInputCount": 1},
            [jpg_b64, png_b64],
            actions={"blink": [png_b64, jpg_b64], "nod": [webp_b64, jpg_b64]},
        )
        hot_res = run_hot_action_and_config_reload(d7, args.port, timeout=args.timeout)
        results.append({"id": 7, "name": "pack_hot_action_and_config_reload", **hot_res})

        # 8. Live mode regression (read-only against existing /tmp/facecam/kyc-live and running daemon)
        kyc_live = Path("/tmp/facecam/kyc-live")
        if not args.skip_live and kyc_live.is_dir():
            daemon_up = False
            try:
                with urllib.request.urlopen("http://127.0.0.1:18765/health", timeout=2) as r:
                    daemon_up = r.status == 200
            except Exception:
                daemon_up = False
            if daemon_up:
                rc, data, err, dt, png_p = run_verify("live", kyc_live, args.port, out_dir, "s8_live_reg", duration_ms=2000, timeout=args.timeout)
                non_black, png_stats = check_png_non_black(png_p)
                k = (data or {}).get("kernel") or {}
                sc = (data or {}).get("surfaceChecks") or {}
                passed = bool(
                    rc == 0 and data and data.get("ok")
                    and sc.get("allPassed")
                    and k.get("mode") == "live"
                    and int(k.get("framesDrawn") or 0) > 0
                    and int(k.get("liveBmpCloseFailed") or 0) == 0
                    and non_black
                )
                results.append({"id": 8, "name": "live_regression_readonly", "passed": passed, "dtSec": dt, "rc": rc, "framesDrawn": k.get("framesDrawn"), "rvfcFps": (data or {}).get("rvfcFps"), "closeFailed": k.get("liveBmpCloseFailed"), "allChecks": sc.get("allPassed"), "png": png_stats, "err": err if not passed else ""})
    finally:
        shutil.rmtree(run_root, ignore_errors=True)
        shutil.rmtree(out_dir, ignore_errors=True)

    passed_count = sum(1 for r in results if r.get("passed"))
    summary = {
        "total": len(results),
        "passed": passed_count,
        "failed": len(results) - passed_count,
        "allPassed": passed_count == len(results),
        "results": results,
    }
    if args.json_out:
        Path(args.json_out).write_text(json.dumps(summary, indent=2, ensure_ascii=False), encoding="utf-8")

    print(f"\n=== Real-Camoufox E2E Chaos Summary: {passed_count}/{len(results)} PASSED ===")
    for r in results:
        tag = "PASS" if r["passed"] else "FAIL"
        print(f"  [{tag}] #{r['id']} {r['name']} (dt={r.get('dtSec')}s)")
        if not r["passed"]:
            print("       detail:", json.dumps(r, ensure_ascii=False))
    if not summary["allPassed"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
