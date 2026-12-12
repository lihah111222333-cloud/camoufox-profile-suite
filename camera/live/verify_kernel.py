#!/usr/bin/env python3
"""End-to-end Camoufox kernel camera verifier for both 'live' and 'pack' modes.

Launches an isolated temporary Camoufox instance against a local test page,
captures window.__CAMERA_KERNEL__, track.getSettings(), enumerateDevices(),
requestVideoFrameCallback FPS over --duration seconds, and a PNG grab from <video>.
"""
from __future__ import annotations

import argparse
import base64
import http.server
import json
import re
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

CAMOUFOX_BIN = (
    "/Applications/Camoufox Studio.app/Contents/Resources/resources/suite/"
    "runtime/camoufox/browsers/official/159.0-beta.43-7a9e73d2/Camoufox.app/Contents/MacOS/camoufox"
)

TEST_HTML = """<!doctype html>
<html>
<head><meta charset="utf-8"><title>Kernel Camera Verify</title></head>
<body style="margin:0;background:#111;color:#eee;font:14px monospace">
<video id="v" autoplay playsinline muted style="width:640px;height:360px;background:#000"></video>
<pre id="out">starting...</pre>
<script>
(async () => {
  const outEl = document.getElementById('out');
  const v = document.getElementById('v');
  const durationMs = __DURATION_MS__;
  try {
    // Wait up to 3s for kernel hook to appear
    const tWait = Date.now();
    while (!window.__CAMERA_KERNEL__ && Date.now() - tWait < 3000) {
      await new Promise(r => setTimeout(r, 50));
    }
    const snapshot = (list) => list.filter(d => d.kind === 'videoinput').map(d => ({
      deviceId: d.deviceId, label: d.label, groupId: d.groupId
    }));
    const videoDevicesBefore = snapshot(await navigator.mediaDevices.enumerateDevices());
    const gumStr = String(navigator.mediaDevices.getUserMedia);
    const enumStr = String(navigator.mediaDevices.enumerateDevices);
    const stream = await navigator.mediaDevices.getUserMedia({
      video: { width: { ideal: 1280 }, height: { ideal: 720 }, frameRate: { ideal: 30 } },
      audio: false
    });
    v.srcObject = stream;
    await v.play();
    const track = stream.getVideoTracks()[0];
    const settings = track.getSettings ? track.getSettings() : {};
    // 授权后再枚举一次：注入实现必须在授权态给出与 getSettings 一致的 deviceId/groupId
    const videoDevicesAfter = snapshot(await navigator.mediaDevices.enumerateDevices());
    const capabilities = track.getCapabilities ? track.getCapabilities() : null;
    const supportedConstraints = navigator.mediaDevices.getSupportedConstraints
      ? JSON.parse(JSON.stringify(navigator.mediaDevices.getSupportedConstraints())) : null;
    const videoDevices = videoDevicesAfter.length ? videoDevicesAfter : videoDevicesBefore;

    // Warm up 800ms so stream settles
    await new Promise(r => setTimeout(r, 800));

    let rvfcCount = 0;
    let firstTs = 0;
    let lastTs = 0;
    let firstPresented = null;
    let lastPresented = null;
    let done = false;

    const measurePromise = new Promise(resolve => {
      const start = performance.now();
      function step(now, meta) {
        if (done) return;
        rvfcCount += 1;
        if (!firstTs) firstTs = now;
        lastTs = now;
        if (meta && typeof meta.presentedFrames === 'number') {
          if (firstPresented === null) firstPresented = meta.presentedFrames;
          lastPresented = meta.presentedFrames;
        }
        if (now - start >= durationMs) {
          done = true;
          resolve();
          return;
        }
        if (typeof v.requestVideoFrameCallback === 'function') {
          v.requestVideoFrameCallback(step);
        } else {
          requestAnimationFrame(t => step(t, null));
        }
      }
      if (typeof v.requestVideoFrameCallback === 'function') {
        v.requestVideoFrameCallback(step);
      } else {
        requestAnimationFrame(t => step(t, null));
      }
      setTimeout(() => { if (!done) { done = true; resolve(); } }, durationMs + 3000);
    });

    await measurePromise;

    const c = document.createElement('canvas');
    c.width = v.videoWidth || 1280;
    c.height = v.videoHeight || 720;
    c.getContext('2d').drawImage(v, 0, 0, c.width, c.height);
    const pngB64 = c.toDataURL('image/png').split(',')[1];
    const measuredVideoWidth = v.videoWidth;
    const measuredVideoHeight = v.videoHeight;
    // Snapshot primary kernel diagnostics BEFORE secondary probes so intentional OverconstrainedError / resize probes don't overwrite primary error/perf/requested
    const primaryKernel = window.__CAMERA_KERNEL__ ? JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)) : null;

    // Secondary probes run AFTER primary stream measurement & snapshot so shared canvas isn't resized mid-test:
    // 1) 软约束越界回落：ideal 超过上限时必须成功并夹回 capabilities 范围内（先跑，与主路 1280×720 同尺寸免重复重建贴图）
    let outOfRangeIdeal = null;
    try {
      const s3 = await navigator.mediaDevices.getUserMedia({
        video: { width: { ideal: 9999 }, height: { ideal: 9999 }, frameRate: { ideal: 120 } },
        audio: false
      });
      const t3 = s3.getVideoTracks()[0];
      const s3Settings = t3 && t3.getSettings ? t3.getSettings() : {};
      s3.getTracks().forEach(t => t.stop());
      outOfRangeIdeal = { ok: true, settings: s3Settings };
    } catch (e) {
      outOfRangeIdeal = { ok: false, errorName: String((e && e.name) || ''), error: String(e) };
    }

    // 2) 硬约束越界拒绝：exact 超过上限时必须抛 OverconstrainedError
    let outOfRangeExact = null;
    try {
      const s4 = await navigator.mediaDevices.getUserMedia({
        video: { width: { exact: 9999 } },
        audio: false
      });
      s4.getTracks().forEach(t => t.stop());
      outOfRangeExact = { rejected: false, errorName: null, constraint: null };
    } catch (e) {
      outOfRangeExact = {
        rejected: true,
        errorName: String((e && e.name) || ''),
        constraint: String((e && e.constraint) || ''),
      };
    }

    // 3) 重复 getUserMedia 后 deviceId/groupId 是否稳定
    const s2 = await navigator.mediaDevices.getUserMedia({ video: true, audio: false });
    const t2 = s2.getVideoTracks()[0];
    const settings2 = t2 && t2.getSettings ? t2.getSettings() : {};
    s2.getTracks().forEach(t => t.stop());
    const deviceIdStableAcrossStreams = !!settings.deviceId && settings.deviceId === settings2.deviceId;
    const groupIdStableAcrossStreams = !!settings.groupId && settings.groupId === settings2.groupId;

    const dtSec = (lastTs > firstTs) ? (lastTs - firstTs) / 1000 : 0;
    const rvfcFps = dtSec > 0 ? Number(((rvfcCount - 1) / dtSec).toFixed(2)) : 0;
    const presentedDelta = (firstPresented !== null && lastPresented !== null) ? (lastPresented - firstPresented) : null;
    const presentedFps = (dtSec > 0 && presentedDelta !== null) ? Number((presentedDelta / dtSec).toFixed(2)) : rvfcFps;

    const payload = {
      ok: true,
      videoWidth: measuredVideoWidth,
      videoHeight: measuredVideoHeight,
      rvfcFrames: rvfcCount,
      rvfcFps,
      presentedDelta,
      presentedFps,
      settings,
      capabilities,
      supportedConstraints,
      deviceIdStableAcrossStreams,
      groupIdStableAcrossStreams,
      settings2deviceId: settings2.deviceId,
      settings2groupId: settings2.groupId,
      outOfRangeIdeal,
      outOfRangeExact,
      videoDevices,
      videoDevicesBefore,
      videoDevicesAfter,
      enumIsNative: /\\[native code\\]/.test(enumStr),
      gumToString: gumStr.slice(0, 80),
      kernel: primaryKernel,
      pngB64
    };
    outEl.textContent = JSON.stringify({ ...payload, pngB64: `<${pngB64.length} b64>` }, null, 2);
    await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
    stream.getTracks().forEach(t => t.stop());
  } catch (err) {
    const payload = {
      ok: false,
      error: String(err && err.stack ? err.stack : err),
      kernel: window.__CAMERA_KERNEL__ ? JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)) : null
    };
    outEl.textContent = JSON.stringify(payload, null, 2);
    await fetch('/result', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
  }
})();
</script>
</body>
</html>
"""



HEX64 = re.compile(r"^[0-9a-f]{64}$")


def compute_surface_checks(data: dict) -> dict:
    """KYC 注入检测会跑的设备面不变量。全部为 true 才算通过。"""
    # videoInputCount: 0 时规范行为就是 getUserMedia 抛 NotFoundError，这不算缺陷
    if "NotFoundError" in str(data.get("error") or ""):
        return {"expectedNoDevice": True, "allPassed": True,
                "observed": {"error": str(data.get("error"))}}

    settings = data.get("settings") or {}
    caps = data.get("capabilities") or {}
    after = data.get("videoDevicesAfter") or data.get("videoDevices") or []
    first = after[0] if after else {}
    dev = str(settings.get("deviceId") or "")
    grp = str(settings.get("groupId") or "")
    enum_dev = str(first.get("deviceId") or "")
    enum_grp = str(first.get("groupId") or "")
    label = str(first.get("label") or "")

    def _in_range(val, cap_obj, eps=0.0) -> bool:
        if not isinstance(cap_obj, dict):
            return False
        lo, hi = cap_obj.get("min"), cap_obj.get("max")
        if not isinstance(val, (int, float)) or not isinstance(lo, (int, float)) or not isinstance(hi, (int, float)):
            return False
        return (lo - eps) <= val <= (hi + eps)

    caps_cover_settings = bool(
        isinstance(caps, dict)
        and _in_range(settings.get("width"), caps.get("width"))
        and _in_range(settings.get("height"), caps.get("height"))
        and _in_range(settings.get("frameRate"), caps.get("frameRate"))
        and (
            "aspectRatio" not in settings
            or _in_range(settings.get("aspectRatio"), caps.get("aspectRatio"), eps=1e-3)
        )
        and str(caps.get("deviceId") or "") == dev
        and str(caps.get("groupId") or "") == grp
        and (
            "facingMode" not in settings
            or (isinstance(caps.get("facingMode"), list) and settings.get("facingMode") in caps.get("facingMode"))
        )
    )

    oor_ideal = data.get("outOfRangeIdeal") or {}
    oor_ideal_settings = oor_ideal.get("settings") if isinstance(oor_ideal, dict) else {}
    oor_ideal_clamped = bool(
        isinstance(oor_ideal, dict)
        and oor_ideal.get("ok") is True
        and isinstance(oor_ideal_settings, dict)
        and _in_range(oor_ideal_settings.get("width"), caps.get("width"))
        and _in_range(oor_ideal_settings.get("height"), caps.get("height"))
        and _in_range(oor_ideal_settings.get("frameRate"), caps.get("frameRate"))
    )

    oor_exact = data.get("outOfRangeExact") or {}
    oor_exact_rejected = bool(
        isinstance(oor_exact, dict)
        and oor_exact.get("rejected") is True
        and oor_exact.get("errorName") == "OverconstrainedError"
    )

    checks = {
        "deviceIdIs64Hex": bool(HEX64.match(dev)),
        "groupIdIs64Hex": bool(HEX64.match(grp)),
        "groupIdDiffers": bool(grp) and grp != dev,
        "idInEnumeration": bool(dev) and dev == enum_dev,
        "groupMatchesEnumeration": bool(grp) and grp == enum_grp,
        "labelAfterGrant": bool(label.strip()),
        "enumIsNative": bool(data.get("enumIsNative")),
        "gumIsNative": "[native code]" in str(data.get("gumToString") or ""),
        # 防假绿：ok=true 但一帧没画出来（黑屏）不算通过
        "framesRendered": bool(
            int((data.get("kernel") or {}).get("framesDrawn") or 0) > 0
            or int((data.get("kernel") or {}).get("liveFramesDecoded") or 0) > 0
        ),
        "capabilitiesCoverSettings": caps_cover_settings,
        "outOfRangeIdealClamped": oor_ideal_clamped,
        "outOfRangeExactRejected": oor_exact_rejected,
        "deviceIdStableAcrossStreams": bool(data.get("deviceIdStableAcrossStreams"))
        and bool(data.get("groupIdStableAcrossStreams", True)),
    }
    checks["allPassed"] = all(v for k, v in checks.items() if k != "allPassed")
    checks["observed"] = {
        "settings.deviceId": dev,
        "settings.groupId": grp,
        "settings2.deviceId": str(data.get("settings2deviceId") or ""),
        "settings2.groupId": str(data.get("settings2groupId") or ""),
        "enum.deviceId": enum_dev,
        "enum.groupId": enum_grp,
        "enum.label": label,
        "outOfRangeIdeal": oor_ideal,
        "outOfRangeExact": oor_exact,
    }
    return checks

def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["live", "pack"], required=True)
    ap.add_argument("--facecam-dir", required=True)
    ap.add_argument("--port", type=int, default=18766)
    ap.add_argument("--duration-ms", type=int, default=4000)
    ap.add_argument("--timeout", type=int, default=25)
    ap.add_argument("--out-png", required=True)
    ap.add_argument("--out-json", required=True)
    ap.add_argument("--live-url", default="http://127.0.0.1:18765/stream.bin")
    ap.add_argument("--skip-health-check", action="store_true")
    ap.add_argument("--headless", action="store_true")
    args = ap.parse_args()

    if args.mode == "live" and not args.skip_health_check:
        health_url = args.live_url.rsplit("/", 1)[0] + "/health"
        with urllib.request.urlopen(health_url, timeout=3) as r:
            health = json.loads(r.read().decode("utf-8"))
        print("[verify] daemon health:", json.dumps(health), flush=True)

    result_holder: dict = {"got_get": False}
    done_ev = threading.Event()
    html_bytes = TEST_HTML.replace("__DURATION_MS__", str(args.duration_ms)).encode("utf-8")

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, fmt, *a):
            pass

        def do_GET(self):
            result_holder["got_get"] = True
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.end_headers()
            self.wfile.write(html_bytes)

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(n)
            result_holder["data"] = json.loads(raw.decode("utf-8"))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")
            done_ev.set()

    srv = http.server.HTTPServer(("127.0.0.1", args.port), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    prof_dir = tempfile.mkdtemp(prefix=f"camoufox_verify_{args.mode}_")
    # Disable realProbe in temp verification profile to avoid TCC dialog on temp profile
    user_js = Path(prof_dir) / "user.js"
    user_js.write_text(
        'user_pref("camoufox.camera.realProbe", false);\n'
        f'user_pref("camoufox.camera.dir", "{args.facecam_dir}");\n'
        'user_pref("media.navigator.permission.disabled", true);\n'
        'user_pref("dom.disable_open_during_load", false);\n',
        encoding="utf-8",
    )

    env = os.environ.copy()
    env["CAMOUFOX_FACECAM_DIR"] = args.facecam_dir

    cmd = [CAMOUFOX_BIN, "-no-remote", "-profile", prof_dir]
    if args.headless:
        cmd.append("-headless")
    cmd.append(f"http://127.0.0.1:{args.port}/")

    proc = subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        got = done_ev.wait(timeout=args.timeout)
        if not got:
            stderr_tail = ""
            try:
                proc.terminate()
                _, err = proc.communicate(timeout=3)
                stderr_tail = err.decode("utf-8", errors="replace")[-1500:]
            except Exception:
                pass
            sys.exit(f"[verify] TIMEOUT after {args.timeout}s waiting for browser result (got_get={result_holder.get('got_get')}).\nstderr:\n{stderr_tail}")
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

    data = result_holder["data"]
    png_b64 = data.pop("pngB64", None)
    if png_b64:
        Path(args.out_png).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out_png).write_bytes(base64.b64decode(png_b64))
        data["outPng"] = args.out_png

    data["surfaceChecks"] = compute_surface_checks(data)
    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_json).write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(data, indent=2, ensure_ascii=False))
    if not data.get("ok"):
        sys.exit(1)


if __name__ == "__main__":
    main()
