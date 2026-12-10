#!/usr/bin/env python3
"""验证浏览器里拿到的到底是真实摄像头还是注入的伪摄像头。

起一个本地页面：抓一帧 getUserMedia 画面 → 画到 canvas → 回传到本机 → 和参考帧比对。
指纹浏览器里打开 http://127.0.0.1:PORT/ 即可，结果会打印在终端并落盘。

用法:
  python3 probe.py --port 18080 --ref ../frames_jpeg/frame_000030.jpg
  # 浏览器访问 http://127.0.0.1:18080/ ，页面自动回传一帧
"""
from __future__ import annotations

import argparse
import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html><meta charset=utf-8><title>camera probe</title>
<style>body{font:14px/1.6 -apple-system;margin:24px;background:#111;color:#eee}
img{max-width:480px;border:1px solid #333;border-radius:6px}
code{color:#7fd}</style>
<h3>camera probe</h3>
<p id=s>正在请求摄像头…</p>
<img id=v>
<script>
(async () => {
  const s = document.getElementById('s');
  try {
    const stream = await navigator.mediaDevices.getUserMedia({video:{width:640,height:480}});
    const track = stream.getVideoTracks()[0];
    const st = track.getSettings();
    const devs = await navigator.mediaDevices.enumerateDevices();
    const cams = devs.filter(d => d.kind === 'videoinput').map(d => ({label:d.label, id:d.deviceId}));
    const v = document.getElementById('v');
    v.srcObject = stream; await v.play();
    await new Promise(r => setTimeout(r, 1200));
    const c = document.createElement('canvas');
    c.width = v.videoWidth; c.height = v.videoHeight;
    c.getContext('2d').drawImage(v, 0, 0);
    const jpg = c.toDataURL('image/jpeg', 0.9).split(',')[1];
    const meta = {track_label: track.label, settings: st, cams,
                  size: [c.width, c.height], ua: navigator.userAgent};
    const r = await fetch('/report', {method:'POST', body: JSON.stringify({meta, jpg})});
    const j = await r.json();
    s.innerHTML = '已回传：<code>' + j.file + '</code> · ' + j.verdict;
  } catch (e) { s.textContent = '失败: ' + e; }
})();
</script>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = json.loads(self.rfile.read(n) or b"{}")
        meta = data.get("meta", {})
        jpg = data.get("jpg") or ""
        raw = __import__("base64").b64decode(jpg) if jpg else b""
        out = os.path.join(ARGS.outdir, "browser_capture.jpg")
        with open(out, "wb") as fh:
            fh.write(raw)

        verdict = "已抓到帧（未做参考比对）"
        if ARGS.ref and os.path.exists(ARGS.ref) and raw:
            try:
                import cv2
                import numpy as np
                a = cv2.imdecode(np.frombuffer(raw, np.uint8), cv2.IMREAD_COLOR)
                b = cv2.imread(ARGS.ref, cv2.IMREAD_COLOR)
                if a is not None and b is not None:
                    b2 = cv2.resize(b, (a.shape[1], a.shape[0]))
                    diff = float(np.abs(a.astype(np.float32) - b2.astype(np.float32)).mean())
                    verdict = f"与参考帧平均差 {diff:.1f}（<12 判定为注入生效）"
                    if diff < 12:
                        verdict += " ✅"
            except ImportError:
                verdict = "已抓到帧（缺 cv2，跳过比对）"
        print(f"[probe] {json.dumps(meta, ensure_ascii=False)[:400]}", flush=True)
        print(f"[probe] 落盘 {out} · {verdict}", flush=True)
        body = json.dumps({"ok": True, "file": out, "verdict": verdict}, ensure_ascii=False).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--ref", default=os.path.join(os.path.dirname(__file__), "..",
                                                  "frames_jpeg", "frame_000030.jpg"))
    ap.add_argument("--outdir", default=os.path.join(os.path.dirname(__file__) or ".", "out"))
    ARGS = ap.parse_args()
    os.makedirs(ARGS.outdir, exist_ok=True)
    print(f"[ok] 打开 http://127.0.0.1:{ARGS.port}/ 验证摄像头", flush=True)
    ThreadingHTTPServer(("127.0.0.1", ARGS.port), H).serve_forever()
