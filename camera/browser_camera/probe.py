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
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = r"""<!doctype html><meta charset=utf-8><title>camera probe</title>
<style>body{font:13px/1.6 -apple-system;margin:16px;background:#111;color:#eee}
pre{background:#1b1b1b;padding:8px;border-radius:6px;white-space:pre-wrap}
img{max-width:420px;border:1px solid #333;border-radius:6px}
code{color:#7fd}
.stage{display:flex;gap:16px;align-items:flex-start;flex-wrap:wrap;margin:12px 0}
.ctrl{background:#1b1b1b;border:1px solid #2c2c2c;border-radius:8px;padding:12px;min-width:260px}
.ctrl-title{font-weight:600;margin-bottom:8px;color:#fff}
.grid{display:grid;grid-template-columns:repeat(4,minmax(64px,1fr));gap:8px}
.gbtn{background:#262626;color:#f3f3f3;border:1px solid #3d3d3d;border-radius:6px;padding:8px 10px;font-size:13px;font-weight:600;cursor:pointer;transition:background .12s,border-color .12s}
.gbtn:hover{background:#333;border-color:#e8720c}
.gbtn:active,.gbtn.active{background:#e8720c;border-color:#e8720c;color:#fff}
.gbtn.reset{background:#1f2937;border-color:#374151}
.gstatus{margin-top:8px;font-size:12px;color:#9ca3af;min-height:18px}
</style>
<h3>camera probe</h3>
<div class=stage>
  <div id=videoWrap></div>
  <div class=ctrl>
    <div class=ctrl-title>摄像头动作控制</div>
    <div class=grid id=gestureGrid>
      <button type=button class=gbtn data-act=left>◀ 左</button>
      <button type=button class=gbtn data-act=right>右 ▶</button>
      <button type=button class=gbtn data-act=up>▲ 上</button>
      <button type=button class=gbtn data-act=down>▼ 下</button>
      <button type=button class=gbtn data-act=nod>点头</button>
      <button type=button class=gbtn data-act=turn>转头</button>
      <button type=button class=gbtn data-act=mouth>张嘴</button>
      <button type=button class=gbtn data-act=blink>眨眼</button>
      <button type=button class="gbtn reset" data-act=reset style="grid-column:span 4">↺ 复位</button>
    </div>
    <div class=gstatus id=gstatus>点击任意按钮即可在左侧画面中触发对应动作</div>
  </div>
</div>
<div id=s>准备中…</div>
<pre id=diag>读取诊断…</pre>
<script id=cfx-probe-state type=application/json>{}</script>
<script>
(function () {
  var diagEl = document.getElementById('diag');
  var sEl = document.getElementById('s');
  var stateEl = document.getElementById('cfx-probe-state');
  var liveProbeState = {
    kernel: null,
    gumToString: '',
    gumLength: -1,
    ownPropOnInstance: null,
    ownPropOnEnumerate: null,
    enumLength: -1,
    enumErr: null,
    gumErr: null,
    cameraPermission: null,
    env: null,
    trackLabel: '',
    settings: null,
    caps: null,
    enumDevs: []
  };
  function publishProbeState() {
    try {
      liveProbeState.kernel = window.__CAMERA_KERNEL__ ? JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)) : null;
      var md = navigator.mediaDevices;
      var gum = md && md.getUserMedia;
      var ed = md && md.enumerateDevices;
      liveProbeState.gumToString = gum ? Function.prototype.toString.call(gum).slice(0, 80) : '';
      liveProbeState.gumLength = gum ? gum.length : -1;
      liveProbeState.ownPropOnInstance = md ? Boolean(Object.getOwnPropertyDescriptor(md, 'getUserMedia')) : null;
      liveProbeState.ownPropOnEnumerate = md ? Boolean(Object.getOwnPropertyDescriptor(md, 'enumerateDevices')) : null;
      liveProbeState.enumLength = ed ? ed.length : -1;
      liveProbeState.env = {
        platform: String(navigator.platform || ''),
        userAgent: String(navigator.userAgent || ''),
        webdriver: Boolean(navigator.webdriver),
        hardwareConcurrency: Number(navigator.hardwareConcurrency || 0),
        screenW: Number(window.screen && window.screen.width || 0),
        screenH: Number(window.screen && window.screen.height || 0),
        dpr: Number(window.devicePixelRatio || 0)
      };
      if (stateEl) stateEl.textContent = JSON.stringify(liveProbeState);
    } catch (e) {}
  }
  var gStatusEl = document.getElementById('gstatus');
  var gestureGrid = document.getElementById('gestureGrid');
  if (gestureGrid) {
    gestureGrid.addEventListener('click', function (ev) {
      var btn = ev.target && ev.target.closest ? ev.target.closest('button[data-act]') : null;
      if (!btn) return;
      var act = btn.getAttribute('data-act');
      var label = btn.textContent.trim();
      Array.prototype.forEach.call(gestureGrid.querySelectorAll('button'), function (b) { b.classList.remove('active'); });
      btn.classList.add('active');
      gStatusEl.textContent = '正在触发：' + label + '…';
      fetch('/gesture', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: act, ms: 1500 })
      }).then(function (r) { return r.json().catch(function () { return {}; }); }).then(function (res) {
        if (res && res.ok) {
          gStatusEl.textContent = '✓ 已触发：' + label + '（' + (res.written ? res.written.length : 0) + ' 个环境）';
        } else {
          gStatusEl.textContent = '⚠ 触发失败：' + ((res && res.err) || '未知错误');
        }
      }).catch(function (err) {
        gStatusEl.textContent = '⚠ 请求失败：' + String(err);
      });
    });
  }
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
  publishProbeState();
  setInterval(function () { diagEl.textContent = lines(); publishProbeState(); }, 250);   // 持续刷新，抓取后到的 __CAMERA_DIAG__ 与主世界状态
  fetch('/diag', { method: 'POST', body: diagEl.textContent }).catch(function () {});
  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) {
    sEl.innerHTML = '<b style="color:#f66">navigator.mediaDevices 不存在</b>';
    return;
  }
  // ---- 摄像头指纹一致性采集 ----
  (function collectFingerprint() {
    try {
      const md = navigator.mediaDevices;
      const gum = md.getUserMedia, ed = md.enumerateDevices;
      const own = Object.getOwnPropertyDescriptor(md, 'getUserMedia');
      const ownEnum = Object.getOwnPropertyDescriptor(md, 'enumerateDevices');
      const protoDesc = Object.getOwnPropertyDescriptor(MediaDevices.prototype, 'getUserMedia');
      const fp = {
        gumToString: Function.prototype.toString.call(gum).slice(0, 80),
        edToString: Function.prototype.toString.call(ed).slice(0, 60),
        gumName: gum.name, gumLength: gum.length,
        ownPropOnInstance: Boolean(own),
        ownPropOnEnumerate: Boolean(ownEnum),
        enumLength: ed ? ed.length : -1,
        protoDescriptorValue: protoDesc ? typeof protoDesc.value : 'none',
        supported: Object.keys(md.getSupportedConstraints ? md.getSupportedConstraints() : {}).length
      };
      if (navigator.permissions && navigator.permissions.query) {
        navigator.permissions.query({ name: 'camera' }).then(function (st) {
          fp.cameraPermission = st.state;
          fp.permissionConsistent = (st.state === 'granted');
          liveProbeState.cameraPermission = st.state;
          publishProbeState();
        }).catch(function (e) {
          fp.cameraPermission = 'err:' + e.name;
          liveProbeState.cameraPermission = 'err:' + e.name;
          publishProbeState();
        });
      }
      md.enumerateDevices().then((list) => {
        fp.devices = list.map((d) => ({ kind: d.kind, label: d.label, deviceId: d.deviceId.slice(0, 8), groupId: d.groupId.slice(0, 8) }));
        fetch('/diag', { method: 'POST', body: 'FP: ' + JSON.stringify(fp) }).catch(() => {});
      }).catch((e) => {
        fp.devicesError = String(e);
        fetch('/diag', { method: 'POST', body: 'FP: ' + JSON.stringify(fp) }).catch(() => {});
      });
    } catch (e) {
      fetch('/diag', { method: 'POST', body: 'FP-ERROR: ' + String(e) }).catch(() => {});
    }
  })();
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
    window.__PROBE_TRACK__ = track;
    postDiag('STAGE:gUM-resolved tracks=' + stream.getVideoTracks().length + ' trackReady=' + (track && track.readyState));
    var v = document.createElement('video');
    v.muted = true; v.autoplay = true; v.playsInline = true;
    v.style.cssText = 'width:480px;max-width:100%;border:1px solid #333;border-radius:8px;display:block;background:#000';
    (document.getElementById('videoWrap') || document.body).appendChild(v);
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
        var videoDevs = devs.filter(function (d) { return d.kind === 'videoinput'; }).map(function (d) {
          return { kind: d.kind, label: d.label, deviceId: d.deviceId, groupId: d.groupId };
        });
        var trSettings = typeof track.getSettings === 'function' ? track.getSettings() : {};
        var trCaps = typeof track.getCapabilities === 'function' ? track.getCapabilities() : {};
        liveProbeState.trackLabel = String(track.label || '');
        liveProbeState.settings = trSettings;
        liveProbeState.caps = trCaps;
        liveProbeState.enumDevs = devs.map(function (d) {
          return { kind: String(d.kind || ''), label: String(d.label || ''), deviceId: String(d.deviceId || ''), groupId: String(d.groupId || '') };
        });
        publishProbeState();
        fetch('/diag', {
          method: 'POST',
          body: 'FP_POST: ' + JSON.stringify({
            videoinput: videoDevs,
            trackLabel: track.label,
            settings: trSettings,
            capabilities: trCaps
          })
        }).catch(function () {});
        var meta = {
          kernel: window.__CAMERA_KERNEL__ || null,
          videoWidth: v.videoWidth,
          videoHeight: v.videoHeight,
          readyState: v.readyState,
          lumaRange: [Math.round(minVal), Math.round(maxVal)],
          label: track.label,
          settings: trSettings,
          capabilities: trCaps,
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
    liveProbeState.gumErr = String((e && e.name ? e.name + ': ' : '') + (e && e.message ? e.message : e));
    publishProbeState();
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
        if self.path.startswith('/gesture'):
            n = int(self.headers.get('content-length') or 0)
            body = json.loads(self.rfile.read(n) or b"{}")
            action = str(body.get("action") or "").strip()
            ms = int(body.get("ms") or 1500)
            allowed = {"left", "right", "up", "down", "nod", "turn", "mouth", "blink", "shake", "reset"}
            if action not in allowed:
                out = json.dumps({"ok": False, "err": f"unsupported action: {action}"}, ensure_ascii=False).encode()
                self.send_response(400)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
                return
            written = []
            facecam_root = "/tmp/facecam"
            if os.path.isdir(facecam_root):
                payload = "" if action == "reset" else json.dumps(
                    {"action": action, "ms": ms, "ts": int(time.time() * 1000)}
                )
                for entry in sorted(os.listdir(facecam_root)):
                    d = os.path.join(facecam_root, entry)
                    if os.path.isdir(d) and os.path.exists(os.path.join(d, "config.json")):
                        ap = os.path.join(d, "action")
                        tmp = ap + ".tmp"
                        with open(tmp, "w", encoding="utf-8") as fh:
                            fh.write(payload)
                        os.replace(tmp, ap)
                        written.append(ap)
            print(f"[gesture] action={action} ms={ms} written={written}", flush=True)
            out = json.dumps({"ok": bool(written), "action": action, "ms": ms, "written": written}, ensure_ascii=False).encode()
            self.send_response(200 if written else 409)
            self.send_header("Content-Type", "application/json; charset=utf-8")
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


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18080)
    ap.add_argument("--ref", default=os.path.join(os.path.dirname(__file__), "..",
                                                  "frames_jpeg", "frame_000030.jpg"))
    ap.add_argument("--outdir", default=os.path.join(os.path.dirname(__file__) or ".", "out"))
    ARGS = ap.parse_args()
    os.makedirs(ARGS.outdir, exist_ok=True)
    print(f"[ok] 打开 http://127.0.0.1:{ARGS.port}/ 验证摄像头", flush=True)
    ReusableThreadingHTTPServer(("127.0.0.1", ARGS.port), H).serve_forever()
