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

PAGE = r"""<!doctype html><meta charset=utf-8><title>camera probe</title>
<style>body{font:13px/1.6 -apple-system;margin:16px;background:#111;color:#eee}
pre{background:#1b1b1b;padding:8px;border-radius:6px;white-space:pre-wrap}
img{max-width:420px;border:1px solid #333;border-radius:6px}
code{color:#7fd}</style>
<h3>camera probe</h3>
<pre id=diag>读取诊断…</pre>
<div id=s>准备中…</div>
<script>
(function () {
  var diagEl = document.getElementById('diag');
  var sEl = document.getElementById('s');
  function lines() {
    var md = navigator.mediaDevices;
    var g = md && md.getUserMedia;
    return ['secureContext       = ' + window.isSecureContext,
            'has mediaDevices    = ' + Boolean(md),
            '__CAMERA_READY__    = ' + String(window.__CAMERA_READY__),
            '__CAMERA_INJECTED__ = ' + String(window.__CAMERA_INJECTED__),
            '__CAMERA_KERNEL__   = ' + JSON.stringify(window.__CAMERA_KERNEL__ || null),
            'getUserMedia src    = ' + (g ? String(g).slice(0, 90).replace(/\s+/g, ' ') : '(none)') + '   （bind 过的函数在 Firefox 里会显示 native code，不能据此判断）',
            'wrappedJSObject     = ' + Boolean(window.wrappedJSObject),
            'origin              = ' + location.origin,
            'CAMERA_DIAG         = ' + JSON.stringify(window.__CAMERA_DIAG__ || null)].join('\n');
  }
  diagEl.textContent = lines();
  setInterval(function () { diagEl.textContent = lines(); }, 500);   // 持续刷新，抓取后到的 __CAMERA_DIAG__
  fetch('/diag', { method: 'POST', body: diagEl.textContent }).catch(function () {});
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    sEl.innerHTML = '<b style="color:#f66">navigator.mediaDevices 不存在</b>';
    return;
  }
  sEl.textContent = '正在请求摄像头…（3 秒超时）';
  var done = false;
  setTimeout(function () {
    fetch('/diag', { method: 'POST', body: 'AFTER2.5s\n' + lines() }).catch(function () {});
  }, 2500);
  setTimeout(function () {
    if (!done) {
      sEl.innerHTML = '<b style="color:#f90">getUserMedia 3 秒未返回 —— 走的是原生路径（注入没进主世界）</b>';
      fetch('/diag', { method: 'POST', body: 'RESULT: pending\n' + diagEl.textContent }).catch(function () {});
    }
  }, 3000);
  function postDiag(tag) {
    fetch('/diag', { method: 'POST', body: (tag ? tag + '\n' : '') + 'visibility=' + document.visibilityState + '\n' + lines() }).catch(function () {});
  }
  navigator.mediaDevices.getUserMedia({ video: { width: 640, height: 480 } }).then(function (stream) {
    var track = stream.getVideoTracks()[0];
    postDiag('STAGE:gUM-resolved tracks=' + stream.getVideoTracks().length + ' trackReady=' + (track && track.readyState));
    var v = document.createElement('video');
    v.muted = true; v.autoplay = true; v.playsInline = true;
    v.style.cssText = 'width:420px;border:1px solid #333;border-radius:6px';
    document.body.appendChild(v);
    v.srcObject = stream;
    return v.play().then(function () {
      postDiag('STAGE:v-play-ok readyState=' + v.readyState + ' dims=' + v.videoWidth + 'x' + v.videoHeight);
    }, function (pe) {
      postDiag('STAGE:v-play-err ' + String(pe) + ' readyState=' + v.readyState + ' dims=' + v.videoWidth + 'x' + v.videoHeight);
    }).then(function () {
      return new Promise(function (r) { setTimeout(r, 900); });
    }).then(function () {
      postDiag('STAGE:after-900ms readyState=' + v.readyState + ' dims=' + v.videoWidth + 'x' + v.videoHeight);
      var c = document.createElement('canvas');
      c.width = v.videoWidth || 640;
      c.height = v.videoHeight || 480;
      var cx = c.getContext('2d');
      cx.drawImage(v, 0, 0);
      var px = cx.getImageData(c.width >> 1, c.height >> 1, 1, 1).data;
      var imgA = cx.getImageData(0, 0, c.width, c.height).data;
      var minVal = 255, maxVal = 0;
      for (var i = 0; i < imgA.length; i += 4) {
        var y = (imgA[i] + imgA[i + 1] + imgA[i + 2]) / 3;
        if (y < minVal) minVal = y;
        if (y > maxVal) maxVal = y;
      }
      window.__PROBE_VIDEO__ = v;
      window.__PROBE_BASE_DATA__ = imgA;
      window.__PROBE_SNAP__ = function () {
        var sc = document.createElement('canvas');
        sc.width = v.videoWidth || 640;
        sc.height = v.videoHeight || 480;
        var sctx = sc.getContext('2d');
        sctx.drawImage(v, 0, 0);
        return {
          w: sc.width,
          h: sc.height,
          readyState: v.readyState,
          data: sctx.getImageData(0, 0, sc.width, sc.height).data,
          jpg: sc.toDataURL('image/jpeg', 0.85).split(',')[1]
        };
      };
      window.__PROBE_DIFF__ = function (d1, d2) {
        var n = Math.min(d1.length, d2.length);
        var sum = 0, cnt = 0;
        for (var j = 0; j < n; j += 4) {
          sum += Math.abs(d1[j] - d2[j]) + Math.abs(d1[j + 1] - d2[j + 1]) + Math.abs(d1[j + 2] - d2[j + 2]);
          cnt += 3;
        }
        return cnt ? (sum / cnt) : 0;
      };
      var enumPromise = Promise.race([
        navigator.mediaDevices.enumerateDevices().catch(function () { return []; }),
        new Promise(function (r) { setTimeout(function () { r([{ kind: 'timeout', label: 'enumerateDevices-timeout' }]); }, 1500); })
      ]);
      return enumPromise.then(function (devs) {
        postDiag('STAGE:enum-done count=' + devs.length);
        var meta = {
          kernel: window.__CAMERA_KERNEL__ || null,
          videoWidth: v.videoWidth,
          videoHeight: v.videoHeight,
          readyState: v.readyState,
          lumaRange: [Math.round(minVal), Math.round(maxVal)],
          label: track.label,
          settings: typeof track.getSettings === 'function' ? track.getSettings() : {},
          size: [c.width, c.height],
          center: Array.prototype.slice.call(px),
          cams: devs.filter(function (d) { return d.kind === 'videoinput' || d.kind === 'timeout'; }).map(function (d) { return d.label; }),
          diag: diagEl.textContent
        };
        done = true;
        // Start listening for on-demand gesture diff snapshots from /poll-snap
        setInterval(function () {
          fetch('/poll-snap').then(function (r) { return r.json(); }).then(function (cmd) {
            if (!cmd || !cmd.snapId) return;
            var s = window.__PROBE_SNAP__();
            var diffVsBase = window.__PROBE_DIFF__(window.__PROBE_BASE_DATA__, s.data);
            fetch('/snap-result', {
              method: 'POST',
              body: JSON.stringify({
                snapId: cmd.snapId,
                tag: cmd.tag || '',
                w: s.w,
                h: s.h,
                readyState: s.readyState,
                diffVsBase: Number(diffVsBase.toFixed(2)),
                kernel: window.__CAMERA_KERNEL__ || null,
                jpg: s.jpg
              })
            }).catch(function () {});
          }).catch(function () {});
        }, 250);
        return fetch('/report', { method: 'POST', body: JSON.stringify({ meta: meta, jpg: c.toDataURL('image/jpeg', 0.85).split(',')[1] }) })
          .then(function (r) { return r.json().catch(function () { return {}; }); })
          .then(function (j) {
            sEl.innerHTML = '已回传：<code>' + (j.file || '') + '</code> · ' + (j.verdict || '');
          });
      });
    });
  }).catch(function (e) {
    done = true;
    sEl.innerHTML = '<b style="color:#f66">失败：' + String(e) + '</b>';
    fetch('/diag', { method: 'POST', body: 'RESULT: error ' + String(e) + '\n' + diagEl.textContent }).catch(function () {});
  });
})();
</script>"""


PENDING_SNAP = None
SNAP_RESULTS = {}


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        global PENDING_SNAP
        if self.path.startswith('/poll-snap'):
            cmd = PENDING_SNAP
            PENDING_SNAP = None
            out = json.dumps(cmd or {}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        if self.path.startswith('/snap-status'):
            out = json.dumps(SNAP_RESULTS, ensure_ascii=False).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        body = PAGE.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        global PENDING_SNAP
        if self.path.startswith('/request-snap'):
            n = int(self.headers.get('content-length') or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            snap_id = str(body.get("snapId") or "snap1")
            PENDING_SNAP = {"snapId": snap_id, "tag": body.get("tag") or ""}
            out = json.dumps({"ok": True, "queued": PENDING_SNAP}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        if self.path.startswith('/snap-result'):
            n = int(self.headers.get('content-length') or 0)
            data = json.loads(self.rfile.read(n) or b"{}")
            snap_id = str(data.get("snapId") or "snap")
            jpg = data.pop("jpg", "")
            if jpg:
                raw = __import__("base64").b64decode(jpg)
                out_file = os.path.join(ARGS.outdir, f"browser_capture_{snap_id}.jpg")
                with open(out_file, "wb") as fh:
                    fh.write(raw)
                data["file"] = out_file
            SNAP_RESULTS[snap_id] = data
            print(f"[snap] {json.dumps(data, ensure_ascii=False)}", flush=True)
            out = json.dumps({"ok": True}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
        if self.path.startswith('/diag'):
            n = int(self.headers.get('content-length') or 0)
            body = self.rfile.read(n).decode('utf-8', 'replace')
            print('[diag] ' + body.replace('\n', ' | '), flush=True)
            out = json.dumps({'ok': True}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(out)))
            self.end_headers()
            self.wfile.write(out)
            return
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
        print(f"[probe] {json.dumps(meta, ensure_ascii=False)[:1200]}", flush=True)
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
