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
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlparse
from urllib.request import Request, urlopen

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
.video-col{display:flex;flex-direction:column;gap:8px;max-width:100%}
.guide-bar{display:flex;gap:6px;align-items:center;flex-wrap:wrap;background:#1b1b1b;border:1px solid #2c2c2c;border-radius:8px;padding:8px 10px}
.guide-bar .tbtn{background:#262626;color:#f3f3f3;border:1px solid #3d3d3d;border-radius:6px;padding:5px 10px;font-size:12px;font-weight:600;cursor:pointer}
.guide-bar .tbtn:hover{border-color:#e8720c}
.guide-bar .tbtn.active{background:#e8720c;border-color:#e8720c;color:#fff}
.guide-bar .tbtn.primary{background:#2563eb;border-color:#2563eb;color:#fff}
.guide-bar .tbtn.doc{background:#0f766e;border-color:#0f766e;color:#fff}
.guide-bar .kind-pill{font-size:11px;padding:2px 6px;border-radius:999px;background:#222;border:1px solid #383838;color:#9ca3af}
.guide-bar .kind-pill.run{color:#fbbf24;border-color:rgba(245,158,11,.5)}
.guide-bar .kind-pill.ok{color:#4ade80;border-color:rgba(34,197,94,.5)}
.guide-bar .kind-pill.err{color:#f87171;border-color:rgba(239,68,68,.5)}
.guide-bar select{background:#222;color:#f3f3f3;border:1px solid #3d3d3d;border-radius:6px;padding:5px 8px;font-size:12px}
.video-stage{position:relative;display:inline-block;width:480px;max-width:100%;line-height:0;background:#0a0a0a;border-radius:8px}
#videoWrap{width:100%}
#videoWrap video{object-fit:contain;width:100%;height:auto;max-width:100%;display:block;border:1px solid #333;border-radius:8px;background:#000}
.guide-overlay{position:absolute;inset:0;pointer-events:none;overflow:hidden;border-radius:8px}
.guide-box{position:absolute;border:2px dashed #f59e0b;border-radius:10px;box-sizing:border-box;transition:border-color .15s,box-shadow .15s}
.guide-box.oval{border-radius:50%}
.guide-box.ready{border:2.5px solid #22c55e;box-shadow:0 0 12px rgba(34,197,94,.55)}
.guide-box .glabel{position:absolute;left:50%;top:-22px;transform:translateX(-50%);background:rgba(17,17,17,.82);color:#fbbf24;font-size:11px;line-height:1.2;padding:2px 6px;border-radius:4px;white-space:nowrap}
.guide-box.ready .glabel{color:#4ade80}
.guide-badge{position:absolute;top:8px;left:8px;background:rgba(17,17,17,.84);border:1px solid rgba(245,158,11,.6);color:#fbbf24;font-size:12px;font-weight:600;line-height:1.3;padding:3px 9px;border-radius:999px}
.guide-badge.ready{border-color:rgba(34,197,94,.8);color:#4ade80;background:rgba(6,78,59,.85)}
.guide-local-note{position:absolute;right:8px;bottom:8px;background:rgba(17,17,17,.62);color:rgba(243,244,246,.8);font-size:10.5px;line-height:1.25;padding:2px 7px;border-radius:4px;letter-spacing:.2px}
.capture-status{background:#1b1b1b;border:1px solid #2c2c2c;border-radius:8px;padding:8px 10px;font-size:12px;color:#d1d5db;min-height:20px;line-height:1.5;max-width:480px}
.capture-status.err{border-color:rgba(239,68,68,.55);color:#fca5a5}
.capture-status.ok{border-color:rgba(34,197,94,.55);color:#86efac}
.capture-status.warn{border-color:rgba(245,158,11,.55);color:#fde68a}
.geom-diag{background:#1b1b1b;border:1px solid #2c2c2c;border-radius:8px;padding:10px 12px;margin:10px 0;max-width:780px}
.geom-diag-title{font-weight:600;color:#fff;margin-bottom:6px;display:flex;align-items:center;gap:8px}
.geom-grid{display:grid;grid-template-columns:repeat(3,minmax(160px,1fr));gap:8px}
.geom-card{background:#141414;border:1px solid #2e2e2e;border-radius:6px;padding:7px 10px}
.geom-card.pass{border-color:rgba(34,197,94,.45)}
.geom-card.fail{border-color:rgba(239,68,68,.7);background:rgba(127,29,29,.22)}
.geom-label{font-size:11px;color:#9ca3af}
.geom-val{font-size:15px;font-weight:700;margin-top:2px;color:#f3f4f6}
.geom-badge{display:inline-block;font-size:11px;font-weight:700;padding:1px 6px;border-radius:4px;margin-left:6px}
.geom-badge.pass{background:rgba(34,197,94,.2);color:#4ade80}
.geom-badge.fail{background:rgba(239,68,68,.25);color:#f87171}
</style>
<h3>camera probe</h3>
<div class=stage>
  <div class=video-col>
    <div class=guide-bar id=guideBar>
      <input type=file id=portraitFileInput accept="image/jpeg,image/png,image/webp" style="display:none">
      <input type=file id=documentFileInput accept="image/jpeg,image/png,image/webp" style="display:none">
      <button type=button class="tbtn primary" id=btnUploadPortrait data-upload-kind=portrait>上传人像</button>
      <span class=kind-pill id=portraitStatusTag>未上传</span>
      <button type=button class="tbtn doc" id=btnUploadDocument data-upload-kind=document>上传证件</button>
      <span class=kind-pill id=documentStatusTag>未上传</span>
      <button type=button class=tbtn id=btnGuideId data-guide-mode=id>证件框</button>
      <button type=button class=tbtn id=btnGuideHandheld data-guide-mode=handheld>手持框</button>
      <button type=button class="tbtn primary" id=btnCaptureGuide>拍摄</button>
      <select id=ratioPreset title="引导框比例预设">
        <option value="1.585" selected>ID-1 (1.585)</option>
        <option value="1.42">护照 1.42</option>
        <option value="1.333333">4:3</option>
        <option value="1.777778">16:9</option>
      </select>
    </div>
    <div class=video-stage id=videoStage>
      <div id=videoWrap></div>
      <div class=guide-overlay id=guideOverlay data-mode=off data-ready=false></div>
    </div>
    <div class=capture-status id=captureStatus>拍摄引导默认关闭（不进摄像头画面）；需要辅助对齐时点击「证件框 / 手持框」，就位后点「拍摄」或「上传图片」生成素材</div>
  </div>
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
<div class=geom-diag id=geomDiag data-testid="camera-geometry-diag">
  <div class=geom-diag-title>
    <span id=geomDiagTitle>诊断 · 几何一致性门禁</span>
    <span class="geom-badge" id=geomOverallBadge>待采样</span>
  </div>
  <div class=geom-grid id=geomGrid>
    <div class=geom-card id=geomCardBgDiff data-metric="backgroundDiff">
      <div class=geom-label>backgroundDiff (≤ 1.0)</div>
      <div class=geom-val><span id=geomValBgDiff>--</span><span class=geom-badge id=geomBadgeBgDiff>--</span></div>
    </div>
    <div class=geom-card id=geomCardEdgeShift data-metric="backgroundEdgeShiftPx">
      <div class=geom-label>backgroundEdgeShiftPx (≤ 2.0 px)</div>
      <div class=geom-val><span id=geomValEdgeShift>--</span><span class=geom-badge id=geomBadgeEdgeShift>--</span></div>
    </div>
    <div class=geom-card id=geomCardFaceGrad data-metric="faceGradientP95">
      <div class=geom-label>faceGradientP95 (≥ 85)</div>
      <div class=geom-val><span id=geomValFaceGrad>--</span><span class=geom-badge id=geomBadgeFaceGrad>--</span></div>
    </div>
  </div>
  <div class=geom-grid id=liveGateGrid style="display:none;grid-template-columns:repeat(5,minmax(0,1fr))">
    <div class=geom-card id=liveCardFps data-metric="liveFps">
      <div class=geom-label>liveFps (≥ 20)</div>
      <div class=geom-val><span id=liveValFps>--</span><span class=geom-badge id=liveBadgeFps>--</span></div>
    </div>
    <div class=geom-card id=liveCardP95 data-metric="liveE2eP95Ms">
      <div class=geom-label>liveE2eP95Ms (≤ 120ms)</div>
      <div class=geom-val><span id=liveValP95>--</span><span class=geom-badge id=liveBadgeP95>--</span></div>
    </div>
    <div class=geom-card id=liveCardFaceRate data-metric="faceDetectRate">
      <div class=geom-label>faceDetectRate (≥ 0.90)</div>
      <div class=geom-val><span id=liveValFaceRate>--</span><span class=geom-badge id=liveBadgeFaceRate>--</span></div>
    </div>
    <div class=geom-card id=liveCardSeq data-metric="swapSeqAdvance">
      <div class=geom-label>swapSeqAdvance (增长)</div>
      <div class=geom-val><span id=liveValSeq>--</span><span class=geom-badge id=liveBadgeSeq>--</span></div>
    </div>
    <div class=geom-card id=liveCardFallback data-metric="fallbackCount">
      <div class=geom-label>fallbackCount (== 0)</div>
      <div class=geom-val><span id=liveValFallback>--</span><span class=geom-badge id=liveBadgeFallback>--</span></div>
    </div>
  </div>
</div>
<pre id=diag>读取诊断…</pre>
<script id=cfx-probe-state type=application/json>{}</script>
<pre id="cfx-metrics">{"status":"idle"}</pre>
<script>
(function () {
  var diagEl = document.getElementById('diag');
  var sEl = document.getElementById('s');
  var stateEl = document.getElementById('cfx-probe-state');
  var metricsEl = document.getElementById('cfx-metrics');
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
  var isMetricsSamplingActive = false;
  // ---- 拍摄引导覆盖层（页面加载即初始化，默认关闭；仅本地预览不进摄像头流；localStorage 记忆） ----
  (function initCaptureGuide() {
    var LS_MODE_KEY = 'cfx_probe_guide_mode';
    var LS_RATIO_KEY = 'cfx_probe_guide_ratio';
    var stageEl = document.getElementById('videoStage');
    var overlayEl = document.getElementById('guideOverlay');
    var btnId = document.getElementById('btnGuideId');
    var btnHand = document.getElementById('btnGuideHandheld');
    var btnCap = document.getElementById('btnCaptureGuide');
    var btnUploadPortrait = document.getElementById('btnUploadPortrait');
    var btnUploadDocument = document.getElementById('btnUploadDocument');
    var portraitInput = document.getElementById('portraitFileInput');
    var documentInput = document.getElementById('documentFileInput');
    var portraitTagEl = document.getElementById('portraitStatusTag');
    var documentTagEl = document.getElementById('documentStatusTag');
    var ratioSel = document.getElementById('ratioPreset');
    var capStatusEl = document.getElementById('captureStatus');

    var badgeEl = null;
    var localNoteEl = null;
    var idBoxEl = null;
    var idLabelEl = null;
    var faceOvalEl = null;
    var faceLabelEl = null;
    var handIdBoxEl = null;
    var handIdLabelEl = null;

    var savedMode = 'off';
    var savedRatio = 1.585;
    try {
      var m = window.localStorage.getItem(LS_MODE_KEY);
      if (m === 'id' || m === 'handheld' || m === 'off') savedMode = m;
      var r = Number(window.localStorage.getItem(LS_RATIO_KEY));
      if (Number.isFinite(r) && r > 0) savedRatio = r;
    } catch (e) {}

    var guideState = {
      mode: savedMode,
      presetRatio: savedRatio,
      presetLabel: 'ID-1',
      ready: false,
      docReady: false,
      faceReady: false,
      edgeDensity: 0,
      skinRatio: 0,
      lumaVar: 0,
      idBoxRect: null,
      faceOvalRect: null,
      idBoxAspect: savedRatio,
      faceOvalAspect: 0.78,
      lastCapture: null,
      lastIdentityStatus: null
    };
    window.__CAPTURE_GUIDE__ = guideState;

    function getActiveVideo() {
      return window.__PROBE_VIDEO__ || document.querySelector('#videoWrap video') || null;
    }

    function setCaptureStatus(text, cls) {
      if (!capStatusEl) return;
      capStatusEl.textContent = text;
      capStatusEl.className = 'capture-status' + (cls ? ' ' + cls : '');
    }

    function syncRatioDropdown() {
      if (!ratioSel) return;
      for (var i = 0; i < ratioSel.options.length; i++) {
        if (Math.abs(Number(ratioSel.options[i].value) - guideState.presetRatio) < 0.01) {
          ratioSel.selectedIndex = i;
          guideState.presetLabel = ratioSel.options[i].text.split(' ')[0];
          return;
        }
      }
    }

    function mountOverlayDom() {
      if (!overlayEl) return;
      overlayEl.innerHTML = '';
      badgeEl = null;
      localNoteEl = null;
      idBoxEl = null;
      idLabelEl = null;
      faceOvalEl = null;
      faceLabelEl = null;
      handIdBoxEl = null;
      handIdLabelEl = null;

      if (guideState.mode === 'off') {
        overlayEl.setAttribute('data-mode', 'off');
        overlayEl.setAttribute('data-ready', 'false');
        overlayEl.removeAttribute('data-aspect');
        guideState.ready = false;
        guideState.docReady = false;
        guideState.faceReady = false;
        guideState.idBoxRect = null;
        guideState.faceOvalRect = null;
        return;
      }

      badgeEl = document.createElement('div');
      badgeEl.className = 'guide-badge';
      badgeEl.id = 'guideBadge';
      badgeEl.textContent = '请对准框内…';
      overlayEl.appendChild(badgeEl);

      if (guideState.mode === 'id') {
        idBoxEl = document.createElement('div');
        idBoxEl.className = 'guide-box';
        idBoxEl.id = 'guideIdBox';
        idBoxEl.setAttribute('data-kind', 'id-card');
        idLabelEl = document.createElement('span');
        idLabelEl.className = 'glabel';
        idLabelEl.id = 'guideIdLabel';
        idBoxEl.appendChild(idLabelEl);
        overlayEl.appendChild(idBoxEl);
      } else {
        faceOvalEl = document.createElement('div');
        faceOvalEl.className = 'guide-box oval';
        faceOvalEl.id = 'guideFaceOval';
        faceOvalEl.setAttribute('data-kind', 'face-oval');
        faceLabelEl = document.createElement('span');
        faceLabelEl.className = 'glabel';
        faceLabelEl.id = 'guideFaceLabel';
        faceOvalEl.appendChild(faceLabelEl);
        overlayEl.appendChild(faceOvalEl);

        handIdBoxEl = document.createElement('div');
        handIdBoxEl.className = 'guide-box';
        handIdBoxEl.id = 'guideHandIdBox';
        handIdBoxEl.setAttribute('data-kind', 'handheld-id');
        handIdLabelEl = document.createElement('span');
        handIdLabelEl.className = 'glabel';
        handIdLabelEl.id = 'guideHandIdLabel';
        handIdBoxEl.appendChild(handIdLabelEl);
        overlayEl.appendChild(handIdBoxEl);
      }

      localNoteEl = document.createElement('div');
      localNoteEl.className = 'guide-local-note';
      localNoteEl.id = 'guideLocalNote';
      localNoteEl.textContent = '仅本地预览 · 不进摄像头画面';
      overlayEl.appendChild(localNoteEl);
    }

    function computeLayout() {
      var v = getActiveVideo();
      if (stageEl && v && v.videoWidth > 0 && v.videoHeight > 0) {
        var sw = stageEl.getBoundingClientRect().width || 480;
        stageEl.style.height = Math.round(sw * v.videoHeight / v.videoWidth) + 'px';
      }
      if (guideState.mode === 'off') return;
      var rect = v ? v.getBoundingClientRect() : (stageEl ? stageEl.getBoundingClientRect() : { width: 480, height: 360 });
      var vw = rect.width || 480;
      var vh = rect.height || Math.round(vw * ((v && v.videoHeight) || 720) / Math.max(1, (v && v.videoWidth) || 1280));
      var ratio = guideState.presetRatio || 1.585;

      if (guideState.mode === 'id' && idBoxEl) {
        var maxW = vw * 0.78;
        var maxH = vh * 0.72;
        var bw = Math.min(maxW, maxH * ratio);
        var bh = bw / ratio;
        var bx = (vw - bw) / 2;
        var by = (vh - bh) / 2;
        idBoxEl.style.left = bx.toFixed(1) + 'px';
        idBoxEl.style.top = by.toFixed(1) + 'px';
        idBoxEl.style.width = bw.toFixed(1) + 'px';
        idBoxEl.style.height = bh.toFixed(1) + 'px';
        if (idLabelEl) idLabelEl.textContent = '证件框 (' + guideState.presetLabel + ')';
        guideState.idBoxRect = { x: bx / vw, y: by / vh, w: bw / vw, h: bh / vh, pxW: bw, pxH: bh };
        guideState.faceOvalRect = null;
        guideState.idBoxAspect = Number((bw / Math.max(1, bh)).toFixed(4));
      } else if (guideState.mode === 'handheld' && faceOvalEl && handIdBoxEl) {
        var topH = vh * (2 / 3);
        var fh = Math.min(topH * 0.80, vw * 0.50 / 0.78);
        var fw = fh * 0.78;
        var fx = (vw - fw) / 2;
        var fy = Math.max(20, (topH - fh) / 2);

        var botTop = vh * (2 / 3);
        var botH = vh - botTop;
        var dh = Math.min(botH * 0.80, (vw * 0.62) / ratio);
        var dw = dh * ratio;
        var dx = (vw - dw) / 2;
        var dy = botTop + (botH - dh) / 2;

        faceOvalEl.style.left = fx.toFixed(1) + 'px';
        faceOvalEl.style.top = fy.toFixed(1) + 'px';
        faceOvalEl.style.width = fw.toFixed(1) + 'px';
        faceOvalEl.style.height = fh.toFixed(1) + 'px';

        handIdBoxEl.style.left = dx.toFixed(1) + 'px';
        handIdBoxEl.style.top = dy.toFixed(1) + 'px';
        handIdBoxEl.style.width = dw.toFixed(1) + 'px';
        handIdBoxEl.style.height = dh.toFixed(1) + 'px';
        if (handIdLabelEl) handIdLabelEl.textContent = '手持证件 (' + guideState.presetLabel + ')';

        guideState.faceOvalRect = { x: fx / vw, y: fy / vh, w: fw / vw, h: fh / vh, pxW: fw, pxH: fh };
        guideState.idBoxRect = { x: dx / vw, y: dy / vh, w: dw / vw, h: dh / vh, pxW: dw, pxH: dh };
        guideState.faceOvalAspect = Number((fw / Math.max(1, fh)).toFixed(4));
        guideState.idBoxAspect = Number((dw / Math.max(1, dh)).toFixed(4));
      }
      if (overlayEl) {
        overlayEl.setAttribute('data-mode', guideState.mode);
        overlayEl.setAttribute('data-aspect', String(guideState.idBoxAspect));
      }
    }

    function setGuideMode(mode, persist) {
      var normalized = (mode === 'id' || mode === 'handheld') ? mode : 'off';
      guideState.mode = normalized;
      if (btnId) btnId.classList.toggle('active', normalized === 'id');
      if (btnHand) btnHand.classList.toggle('active', normalized === 'handheld');
      if (persist !== false) {
        try { window.localStorage.setItem(LS_MODE_KEY, normalized); } catch (e) {}
      }
      mountOverlayDom();
      computeLayout();
      evaluateReadiness();
    }

    function setRatioPreset(val, persist) {
      var n = Number(val);
      if (!Number.isFinite(n) || n <= 0) return;
      guideState.presetRatio = n;
      syncRatioDropdown();
      if (persist !== false) {
        try { window.localStorage.setItem(LS_RATIO_KEY, String(n)); } catch (e) {}
      }
      computeLayout();
      evaluateReadiness();
    }

    window.__SET_GUIDE_MODE__ = setGuideMode;
    window.__SET_RATIO_PRESET__ = setRatioPreset;

    var evalCanvas = document.createElement('canvas');
    evalCanvas.width = 240;
    evalCanvas.height = 180;
    var evalCtx = evalCanvas.getContext('2d', { willReadFrequently: true });

    function calcSobelEdgeDensity(data, imgW, imgH, normRect) {
      if (!normRect) return 0;
      var x0 = Math.max(1, Math.floor(normRect.x * imgW));
      var y0 = Math.max(1, Math.floor(normRect.y * imgH));
      var x1 = Math.min(imgW - 2, Math.ceil((normRect.x + normRect.w) * imgW));
      var y1 = Math.min(imgH - 2, Math.ceil((normRect.y + normRect.h) * imgH));
      if (x1 <= x0 || y1 <= y0) return 0;
      var w = x1 - x0 + 2;
      var h = y1 - y0 + 2;
      var gray = new Float32Array(w * h);
      for (var gy = 0; gy < h; gy++) {
        var sy = y0 - 1 + gy;
        for (var gx = 0; gx < w; gx++) {
          var sx = x0 - 1 + gx;
          var idx = (sy * imgW + sx) * 4;
          gray[gy * w + gx] = 0.299 * data[idx] + 0.587 * data[idx + 1] + 0.114 * data[idx + 2];
        }
      }
      var edgeCount = 0;
      var total = 0;
      for (var y = 1; y < h - 1; y++) {
        for (var x = 1; x < w - 1; x++) {
          var tl = gray[(y - 1) * w + (x - 1)], tc = gray[(y - 1) * w + x], tr = gray[(y - 1) * w + (x + 1)];
          var ml = gray[y * w + (x - 1)], mr = gray[y * w + (x + 1)];
          var bl = gray[(y + 1) * w + (x - 1)], bc = gray[(y + 1) * w + x], br = gray[(y + 1) * w + (x + 1)];
          var gxVal = -tl + tr - 2 * ml + 2 * mr - bl + br;
          var gyVal = -tl - 2 * tc - tr + bl + 2 * bc + br;
          var mag = Math.abs(gxVal) + Math.abs(gyVal);
          if (mag > 28) edgeCount++;
          total++;
        }
      }
      return total > 0 ? edgeCount / total : 0;
    }

    function calcFaceOvalMetrics(data, imgW, imgH, normRect) {
      if (!normRect) return { skinRatio: 0, lumaVar: 9999 };
      var x0 = Math.max(0, Math.floor(normRect.x * imgW));
      var y0 = Math.max(0, Math.floor(normRect.y * imgH));
      var x1 = Math.min(imgW - 1, Math.ceil((normRect.x + normRect.w) * imgW));
      var y1 = Math.min(imgH - 1, Math.ceil((normRect.y + normRect.h) * imgH));
      var cx = (x0 + x1) / 2;
      var cy = (y0 + y1) / 2;
      var rx = Math.max(1, (x1 - x0) / 2);
      var ry = Math.max(1, (y1 - y0) / 2);
      var total = 0, skin = 0, sumY = 0, sumY2 = 0;
      for (var y = y0; y <= y1; y++) {
        var dy = (y - cy) / ry;
        for (var x = x0; x <= x1; x++) {
          var dx = (x - cx) / rx;
          if (dx * dx + dy * dy > 1.0) continue;
          var idx = (y * imgW + x) * 4;
          var r = data[idx], g = data[idx + 1], b = data[idx + 2];
          var yVal = 0.299 * r + 0.587 * g + 0.114 * b;
          var cb = 128 - 0.168736 * r - 0.331264 * g + 0.5 * b;
          var cr = 128 + 0.5 * r - 0.418688 * g - 0.081312 * b;
          if (cb >= 77 && cb <= 127 && cr >= 133 && cr <= 173) skin++;
          sumY += yVal;
          sumY2 += yVal * yVal;
          total++;
        }
      }
      if (total === 0) return { skinRatio: 0, lumaVar: 9999 };
      var mean = sumY / total;
      var variance = Math.max(0, (sumY2 / total) - mean * mean);
      return { skinRatio: skin / total, lumaVar: variance };
    }

    function evaluateReadiness(sourceEl) {
      var src = sourceEl || getActiveVideo();
      if (guideState.mode === 'off' || isMetricsSamplingActive || !evalCtx || !src) return;
      if (src.tagName === 'VIDEO' && src.readyState < 2) return;
      try {
        evalCtx.drawImage(src, 0, 0, evalCanvas.width, evalCanvas.height);
        var imgData = evalCtx.getImageData(0, 0, evalCanvas.width, evalCanvas.height).data;
        var edgeDensity = calcSobelEdgeDensity(imgData, evalCanvas.width, evalCanvas.height, guideState.idBoxRect);
        guideState.edgeDensity = Number(edgeDensity.toFixed(4));
        var docReady = edgeDensity > 0.35;
        guideState.docReady = docReady;

        if (guideState.mode === 'id' && idBoxEl) {
          guideState.faceReady = false;
          guideState.skinRatio = 0;
          guideState.lumaVar = 0;
          guideState.ready = docReady;
          idBoxEl.classList.toggle('ready', docReady);
          if (badgeEl) {
            badgeEl.classList.toggle('ready', docReady);
            badgeEl.textContent = docReady
              ? '✓ 已就位'
              : '请将证件对准框内（边缘密度 ' + Math.round(edgeDensity * 100) + '%）';
          }
        } else if (guideState.mode === 'handheld' && faceOvalEl && handIdBoxEl) {
          var fm = calcFaceOvalMetrics(imgData, evalCanvas.width, evalCanvas.height, guideState.faceOvalRect);
          guideState.skinRatio = Number(fm.skinRatio.toFixed(4));
          guideState.lumaVar = Number(fm.lumaVar.toFixed(1));
          var faceReady = (fm.skinRatio > 0.25) && (fm.lumaVar < 800);
          guideState.faceReady = faceReady;
          guideState.ready = faceReady && docReady;
          faceOvalEl.classList.toggle('ready', faceReady);
          handIdBoxEl.classList.toggle('ready', docReady);
          if (faceLabelEl) faceLabelEl.textContent = faceReady ? '人脸 ✓ 已就位' : '人脸区（肤色 ' + Math.round(fm.skinRatio * 100) + '%）';
          if (handIdLabelEl) handIdLabelEl.textContent = docReady ? '手持证件 ✓ 已就位' : '手持证件（边缘 ' + Math.round(edgeDensity * 100) + '%）';
          if (badgeEl) {
            badgeEl.classList.toggle('ready', guideState.ready);
            badgeEl.textContent = guideState.ready
              ? '✓ 已就位'
              : (faceReady ? '人脸 ✓ 已就位，请举起证件' : '请将人脸与证件对准框内');
          }
        }
        if (overlayEl) {
          overlayEl.setAttribute('data-ready', guideState.ready ? 'true' : 'false');
          overlayEl.setAttribute('data-doc-ready', guideState.docReady ? 'true' : 'false');
          overlayEl.setAttribute('data-face-ready', guideState.faceReady ? 'true' : 'false');
        }
      } catch (e) {}
    }

    function countGuideOverlayPixels(rgba) {
      var hits = 0;
      for (var i = 0; i < rgba.length; i += 4) {
        var r = rgba[i], g = rgba[i + 1], b = rgba[i + 2];
        if ((r === 245 && g === 158 && b === 11) || (r === 34 && g === 197 && b === 94)) {
          hits++;
        }
      }
      return hits;
    }

    function renderKindPill(el, st) {
      if (!el) return;
      if (!st || st.state === 'idle') {
        el.textContent = '未上传';
        el.className = 'kind-pill';
        return;
      }
      if (st.state === 'running') {
        el.textContent = (st.phase === 'extracting' || st.stage === 'extracting') ? '校验中' : '生成中';
        el.className = 'kind-pill run';
        return;
      }
      if (st.state === 'done') {
        el.textContent = '完成';
        el.className = 'kind-pill ok';
        return;
      }
      el.textContent = '失败';
      el.className = 'kind-pill err';
    }

    function syncKindPills(st) {
      if (!st) return;
      if (st.byKind) {
        renderKindPill(portraitTagEl, st.byKind.portrait);
        renderKindPill(documentTagEl, st.byKind.document);
      } else if (st.kind === 'document') {
        renderKindPill(documentTagEl, st);
      } else {
        renderKindPill(portraitTagEl, st);
      }
    }

    var pollTimer = null;
    function pollIdentityJob(capW, capH, kind) {
      if (pollTimer) clearInterval(pollTimer);
      var k = (kind === 'document') ? 'document' : 'portrait';
      var prefix = (capW && capH)
        ? ('已抓拍 ' + capW + 'x' + capH)
        : (k === 'document' ? '已上传证件' : '已上传人像');
      function tick() {
        fetch('/api/camera/identity/status?kind=' + encodeURIComponent(k), { cache: 'no-store' })
          .then(function (r) { return r.json(); })
          .then(function (st) {
            guideState.lastIdentityStatus = st;
            syncKindPills(st);
            var facePart = st.facePx ? ('（人脸 ' + st.facePx + 'px）') : '（正在检测人脸…）';
            if (st.state === 'running') {
              var phaseText = st.phase === 'extracting' ? '抠取证件人像 (extracting)…' : (st.stage || '生成素材中…');
              setCaptureStatus(prefix + facePart + ' · ' + phaseText, 'warn');
            } else if (st.state === 'done') {
              clearInterval(pollTimer); pollTimer = null;
              var wNote = (st.warnings && st.warnings.length) ? (' ⚠ ' + st.warnings.join('；')) : '';
              setCaptureStatus(prefix + facePart + ' · ✓ 素材已生成' + wNote, 'ok');
            } else if (st.state === 'failed') {
              clearInterval(pollTimer); pollTimer = null;
              setCaptureStatus(prefix + facePart + ' · ✕ ' + (st.error || '生成失败'), 'err');
            }
          })
          .catch(function () {});
      }
      tick();
      pollTimer = setInterval(tick, 1200);
    }

    function triggerCapture(overrideSource) {
      // 直接从 <video> 原生尺寸抓帧，绝不经过任何带引导框覆盖层的 canvas
      var src = overrideSource || getActiveVideo();
      if (!src) {
        setCaptureStatus('尚未获取到摄像头画面，请等待画面就绪后再拍摄', 'err');
        return Promise.resolve({ ok: false, message: 'no video' });
      }
      var w = src.videoWidth || src.naturalWidth || src.width || 960;
      var h = src.videoHeight || src.naturalHeight || src.height || 720;
      var sc = document.createElement('canvas');
      sc.width = w;
      sc.height = h;
      var sctx = sc.getContext('2d');
      sctx.drawImage(src, 0, 0, w, h);
      var rawPixels = sctx.getImageData(0, 0, w, h).data;
      var guideColorPixels = countGuideOverlayPixels(rawPixels);
      var dataUrl = sc.toDataURL('image/jpeg', 0.95);
      guideState.lastCapture = { width: w, height: h, guideColorPixels: guideColorPixels, ts: Date.now() };
      setCaptureStatus('已抓拍 ' + w + 'x' + h + '（正在检测人脸…）', 'warn');
      return fetch('/api/camera/identity', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ kind: 'portrait', dataUrl: dataUrl })
      }).then(function (r) { return r.json().then(function (j) { return { ok: r.ok, status: r.status, body: j }; }); })
        .then(function (res) {
          if (!res.ok || (res.body && res.body.ok === false)) {
            setCaptureStatus('已抓拍 ' + w + 'x' + h + ' · ✕ ' + ((res.body && res.body.message) || ('HTTP ' + res.status)), 'err');
            return res;
          }
          guideState.lastIdentityStatus = res.body;
          syncKindPills(res.body);
          pollIdentityJob(w, h, 'portrait');
          return res;
        }).catch(function (err) {
          setCaptureStatus('已抓拍 ' + w + 'x' + h + ' · ✕ 提交失败：' + String(err), 'err');
          return { ok: false, error: String(err) };
        });
    }

    function bindUploadButton(btnEl, inputEl, kind) {
      if (!btnEl || !inputEl) return;
      btnEl.addEventListener('click', function () { inputEl.click(); });
      inputEl.addEventListener('change', function () {
        var file = inputEl.files && inputEl.files[0];
        inputEl.value = '';
        if (!file) return;
        var fd = new FormData();
        fd.append('kind', kind);
        fd.append('image', file, file.name || (kind + '.jpg'));
        setCaptureStatus('正在上传' + (kind === 'document' ? '证件' : '人像') + ' ' + file.name + '…', 'warn');
        fetch('/api/camera/identity', { method: 'POST', body: fd })
          .then(function (r) { return r.json().then(function (j) { return { ok: r.ok, status: r.status, body: j }; }); })
          .then(function (res) {
            if (!res.ok || (res.body && res.body.ok === false)) {
              setCaptureStatus('上传失败：' + ((res.body && res.body.message) || ('HTTP ' + res.status)), 'err');
              return;
            }
            guideState.lastIdentityStatus = res.body;
            syncKindPills(res.body);
            pollIdentityJob(0, 0, kind);
          })
          .catch(function (err) {
            setCaptureStatus('上传失败：' + String(err), 'err');
          });
      });
    }

    window.__TRIGGER_CAPTURE__ = triggerCapture;
    window.__EVALUATE_GUIDE_ON__ = evaluateReadiness;
    window.__CAPTURE_GUIDE_REFRESH__ = function () { computeLayout(); evaluateReadiness(); };

    if (btnId) btnId.addEventListener('click', function () {
      setGuideMode(guideState.mode === 'id' ? 'off' : 'id', true);
    });
    if (btnHand) btnHand.addEventListener('click', function () {
      setGuideMode(guideState.mode === 'handheld' ? 'off' : 'handheld', true);
    });
    if (ratioSel) ratioSel.addEventListener('change', function () { setRatioPreset(ratioSel.value, true); });
    if (btnCap) btnCap.addEventListener('click', function () { triggerCapture(); });
    bindUploadButton(btnUploadPortrait, portraitInput, 'portrait');
    bindUploadButton(btnUploadDocument, documentInput, 'document');

    fetch('/api/camera/identity/status', { cache: 'no-store' })
      .then(function (r) { return r.json(); })
      .then(function (st) { if (st && st.ok) syncKindPills(st); })
      .catch(function () {});

    syncRatioDropdown();
    setGuideMode(savedMode, false);
    window.addEventListener('resize', computeLayout);
    setInterval(function () { evaluateReadiness(); }, 250);
  })();
  setInterval(function () {
    publishProbeState();
    if (!isMetricsSamplingActive) diagEl.textContent = lines();
  }, 250);   // 持续刷新，抓取后到的 __CAMERA_DIAG__ 与主世界状态（采样期间跳过大文本重排）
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
  var pageParams = new URLSearchParams(location.search || '');
  function parsePosInt(raw, fallback) {
    var n = Number(raw);
    return Number.isFinite(n) && n >= 160 ? Math.round(n) : fallback;
  }
  var DEFAULT_SAMPLE_W = parsePosInt(pageParams.get('width'), 960);
  var DEFAULT_SAMPLE_H = parsePosInt(pageParams.get('height'), 720);
  var HAS_QUERY_SIZE = Boolean(pageParams.get('width') || pageParams.get('height'));
  var INITIAL_GUM_CONSTRAINTS = HAS_QUERY_SIZE
    ? { video: { width: { ideal: DEFAULT_SAMPLE_W }, height: { ideal: DEFAULT_SAMPLE_H } } }
    : { video: true };
  var kernelCfgCache = null;
  function fetchKernelConfig() {
    return fetch('/kernel-config')
      .then(function (r) { return r.json(); })
      .then(function (cfg) {
        if (cfg && cfg.width > 0 && cfg.height > 0) kernelCfgCache = cfg;
        return kernelCfgCache;
      })
      .catch(function () { return kernelCfgCache; });
  }
  fetchKernelConfig();

  navigator.mediaDevices.getUserMedia(INITIAL_GUM_CONSTRAINTS).then(function (stream) {
    var track = stream.getVideoTracks()[0];
    window.__PROBE_STREAM__ = stream;
    window.__PROBE_TRACK__ = track;
    if (!kernelCfgCache && window.__CAMERA_KERNEL__ && window.__CAMERA_KERNEL__.w > 0 && window.__CAMERA_KERNEL__.h > 0 && !HAS_QUERY_SIZE) {
      kernelCfgCache = {
        width: window.__CAMERA_KERNEL__.w,
        height: window.__CAMERA_KERNEL__.h,
        fps: window.__CAMERA_KERNEL__.fps || 30,
        source: 'window.__CAMERA_KERNEL__'
      };
    }
    postDiag('STAGE:gUM-resolved tracks=' + stream.getVideoTracks().length + ' trackReady=' + (track && track.readyState));
    var v = document.createElement('video');
    v.muted = true; v.autoplay = true; v.playsInline = true;
    v.style.cssText = 'object-fit:contain;width:100%;height:auto;max-width:100%;border:1px solid #333;border-radius:8px;display:block;background:#000';
    v.addEventListener('loadedmetadata', function () {
      if (typeof window.__CAPTURE_GUIDE_REFRESH__ === 'function') window.__CAPTURE_GUIDE_REFRESH__();
    });
    (document.getElementById('videoWrap') || document.body).appendChild(v);
    v.srcObject = stream;
    window.__PROBE_BOOT_AE_FIRST30__ = [];
    (function captureBootAe() {
      var rec = window.__PROBE_BOOT_AE_FIRST30__;
      function step() {
        if (rec.length >= 30) return;
        var k = window.__CAMERA_KERNEL__;
        if (k && k.ae && typeof k.ae.gain === 'number' && isFinite(k.ae.gain)) {
          rec.push(Math.round(k.ae.gain * 1000000) / 1000000);
        }
        if (rec.length < 30) {
          if (typeof v.requestVideoFrameCallback === 'function') {
            v.requestVideoFrameCallback(step);
          } else {
            requestAnimationFrame(step);
          }
        }
      }
      if (typeof v.requestVideoFrameCallback === 'function') {
        v.requestVideoFrameCallback(step);
      } else {
        requestAnimationFrame(step);
      }
    })();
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
      if (typeof window.__CAPTURE_GUIDE_REFRESH__ === 'function') window.__CAPTURE_GUIDE_REFRESH__();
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

        // ---- 画面真实度指标采样（FPN / 背景时域 std / 曝光漂移 / PSNR=SKIP）----
        (function initMetricsSampler() {
          var FPN_FRAMES = 60;
          var BG_STD_FRAMES = 100;
          var EXPO_FRAMES = 300;
          var BG_SIZE = 100;
          var FACE_ROI_SIZE = 100;
          var BG_MARGIN = 20;
          var CAPTURE_TIMEOUT_MS = 26000;
          var PSNR_SKIP = {
            status: 'SKIP',
            value: null,
            reason: 'camoufox.camera.realism 仅在 child 读取一次，页面无法切换，不能用两次采样冒充'
          };

          var activeRun = null;
          var queuedCmd = null;
          var lastResult = null;
          var liveStatus = {
            status: 'idle',
            reqId: null,
            framesCollected: 0,
            targetFrames: EXPO_FRAMES,
            visibilityState: document.visibilityState,
            updatedAt: new Date().toISOString()
          };

          function roundNum(val, digits) {
            if (typeof val !== 'number' || !isFinite(val)) return null;
            var p = Math.pow(10, digits);
            return Math.round(val * p) / p;
          }

          function renderMetricsPre() {
            if (!metricsEl) return;
            var view = lastResult
              ? Object.assign({}, lastResult, {
                  _live: {
                    status: liveStatus.status,
                    reqId: liveStatus.reqId,
                    framesCollected: liveStatus.framesCollected,
                    targetFrames: liveStatus.targetFrames,
                    visibilityState: document.visibilityState,
                    refreshedAt: new Date().toISOString()
                  }
                })
              : Object.assign({}, liveStatus, {
                  visibilityState: document.visibilityState,
                  psnr: PSNR_SKIP,
                  refreshedAt: new Date().toISOString()
                });
            try {
              metricsEl.textContent = JSON.stringify(view, null, 2);
            } catch (e) {}
            try {
              var setCard = function (cardId, valId, badgeId, valStr, passFlag) {
                var cardEl = document.getElementById(cardId);
                var valEl = document.getElementById(valId);
                var bEl = document.getElementById(badgeId);
                if (valEl) valEl.textContent = valStr;
                if (cardEl) {
                  cardEl.classList.remove('pass', 'fail');
                  if (passFlag === true) cardEl.classList.add('pass');
                  else if (passFlag === false) cardEl.classList.add('fail');
                }
                if (bEl) {
                  bEl.classList.remove('pass', 'fail');
                  bEl.textContent = passFlag === true ? 'PASS' : (passFlag === false ? 'FAIL' : '--');
                  if (passFlag === true) bEl.classList.add('pass');
                  else if (passFlag === false) bEl.classList.add('fail');
                }
              };
              var titleEl = document.getElementById('geomDiagTitle');
              var geomGridEl = document.getElementById('geomGrid');
              var liveGridEl = document.getElementById('liveGateGrid');
              var ob = document.getElementById('geomOverallBadge');
              var lg = lastResult && lastResult.cameraMode === 'live' && lastResult.liveGate ? lastResult.liveGate : null;
              var g = lastResult && lastResult.geometryGate ? lastResult.geometryGate : null;
              if (lg) {
                if (titleEl) titleEl.textContent = '诊断 · 实时换脸门禁 (live)';
                if (geomGridEl) geomGridEl.style.display = 'none';
                if (liveGridEl) liveGridEl.style.display = 'grid';
                setCard('liveCardFps', 'liveValFps', 'liveBadgeFps',
                  typeof lg.liveFps === 'number' ? lg.liveFps.toFixed(2) + ' fps' : 'N/A', lg.liveFpsPass);
                setCard('liveCardP95', 'liveValP95', 'liveBadgeP95',
                  typeof lg.liveE2eP95Ms === 'number' ? lg.liveE2eP95Ms.toFixed(1) + ' ms' : 'N/A', lg.liveE2eP95Pass);
                setCard('liveCardFaceRate', 'liveValFaceRate', 'liveBadgeFaceRate',
                  typeof lg.faceDetectRate === 'number' ? (lg.faceDetectRate * 100).toFixed(1) + '%' : 'N/A', lg.faceDetectRatePass);
                setCard('liveCardSeq', 'liveValSeq', 'liveBadgeSeq',
                  typeof lg.swapSeqDelta === 'number' ? ('+' + lg.swapSeqDelta + ' (' + lg.swapSeqEnd + ')') : 'N/A', lg.swapSeqPass);
                setCard('liveCardFallback', 'liveValFallback', 'liveBadgeFallback',
                  typeof lg.fallbackCount === 'number' ? String(lg.fallbackCount) : 'N/A', lg.fallbackCountPass);
                if (ob) {
                  ob.classList.remove('pass', 'fail');
                  ob.textContent = lg.pass ? 'PASS' : 'FAIL';
                  ob.classList.add(lg.pass ? 'pass' : 'fail');
                }
                var gdElLive = document.getElementById('geomDiag');
                if (gdElLive && lastResult) {
                  lastResult.diagPanelDom = gdElLive.innerText.replace(/\s+/g, ' ').trim();
                }
              } else if (g) {
                if (titleEl) titleEl.textContent = '诊断 · 几何一致性门禁';
                if (geomGridEl) geomGridEl.style.display = 'grid';
                if (liveGridEl) liveGridEl.style.display = 'none';
                setCard('geomCardBgDiff', 'geomValBgDiff', 'geomBadgeBgDiff',
                  typeof g.backgroundDiff === 'number' ? g.backgroundDiff.toFixed(4) : 'N/A', g.bgDiffPass);
                setCard('geomCardEdgeShift', 'geomValEdgeShift', 'geomBadgeEdgeShift',
                  typeof g.backgroundEdgeShiftPx === 'number' ? g.backgroundEdgeShiftPx.toFixed(3) + ' px' : 'N/A', g.edgeShiftPass);
                setCard('geomCardFaceGrad', 'geomValFaceGrad', 'geomBadgeFaceGrad',
                  typeof g.faceGradientP95 === 'number' ? g.faceGradientP95.toFixed(2) : 'N/A', g.faceGradPass);
                if (ob) {
                  ob.classList.remove('pass', 'fail');
                  ob.textContent = g.pass ? 'PASS' : 'FAIL';
                  ob.classList.add(g.pass ? 'pass' : 'fail');
                }
                var gdEl = document.getElementById('geomDiag');
                if (gdEl && lastResult) {
                  lastResult.diagPanelDom = gdEl.innerText.replace(/\s+/g, ' ').trim();
                }
              }
            } catch (e) {}
          }

          // Exact 19-comparator median-of-9 network (Paeth 1990), zero allocations
          function median9(p0, p1, p2, p3, p4, p5, p6, p7, p8) {
            var t;
            if (p1 > p2) { t = p1; p1 = p2; p2 = t; }
            if (p4 > p5) { t = p4; p4 = p5; p5 = t; }
            if (p7 > p8) { t = p7; p7 = p8; p8 = t; }
            if (p0 > p1) { t = p0; p0 = p1; p1 = t; }
            if (p3 > p4) { t = p3; p3 = p4; p4 = t; }
            if (p6 > p7) { t = p6; p6 = p7; p7 = t; }
            if (p1 > p2) { t = p1; p1 = p2; p2 = t; }
            if (p4 > p5) { t = p4; p4 = p5; p5 = t; }
            if (p7 > p8) { t = p7; p7 = p8; p8 = t; }
            if (p0 > p3) { t = p0; p0 = p3; p3 = t; }
            if (p5 > p8) { t = p5; p5 = p8; p8 = t; }
            if (p4 > p7) { t = p4; p4 = p7; p7 = t; }
            if (p3 > p6) { t = p3; p3 = p6; p6 = t; }
            if (p1 > p4) { t = p1; p1 = p4; p4 = t; }
            if (p2 > p5) { t = p2; p2 = p5; p5 = t; }
            if (p4 > p7) { t = p4; p4 = p7; p7 = t; }
            if (p4 > p2) { t = p4; p4 = p2; p2 = t; }
            if (p6 > p4) { t = p6; p6 = p4; p4 = t; }
            if (p4 > p2) { t = p4; p4 = p2; p2 = t; }
            return p4;
          }

          // Select lowest-variance 100x100 background block from top-left quadrant (read once on frame 0)
          function selectBgBlockFromQuadrant(quadGray, qx, qy, fullW, fullH) {
            var bw = Math.min(BG_SIZE, Math.max(1, qx - BG_MARGIN));
            var bh = Math.min(BG_SIZE, Math.max(1, qy - BG_MARGIN));
            if (bw > fullW) bw = fullW;
            if (bh > fullH) bh = fullH;
            var xMin = Math.min(BG_MARGIN, Math.max(0, qx - bw));
            var yMin = Math.min(BG_MARGIN, Math.max(0, qy - bh));
            var xMax = Math.max(xMin, qx - bw);
            var yMax = Math.max(yMin, qy - bh);
            var boundW = xMax + bw;
            var boundH = yMax + bh;
            var stride = boundW + 1;
            var sum = new Float64Array(stride * (boundH + 1));
            var sumSq = new Float64Array(stride * (boundH + 1));
            for (var y = 1; y <= boundH; y++) {
              var rowOff = (y - 1) * qx;
              var curRow = y * stride;
              var prevRow = (y - 1) * stride;
              var rs = 0;
              var rs2 = 0;
              for (var x = 1; x <= boundW; x++) {
                var val = quadGray[rowOff + (x - 1)];
                rs += val;
                rs2 += val * val;
                sum[curRow + x] = sum[prevRow + x] + rs;
                sumSq[curRow + x] = sumSq[prevRow + x] + rs2;
              }
            }
            var area = bw * bh;
            var bestVar = Infinity;
            var bestX = xMin;
            var bestY = yMin;
            for (var by = yMin; by <= yMax; by++) {
              var r0 = by * stride;
              var r1 = (by + bh) * stride;
              for (var bx = xMin; bx <= xMax; bx++) {
                var c0 = bx;
                var c1 = bx + bw;
                var s1 = sum[r1 + c1] - sum[r0 + c1] - sum[r1 + c0] + sum[r0 + c0];
                var s2 = sumSq[r1 + c1] - sumSq[r0 + c1] - sumSq[r1 + c0] + sumSq[r0 + c0];
                var mu = s1 / area;
                var variance = s2 / area - mu * mu;
                if (variance < 0) variance = 0;
                if (variance < bestVar) {
                  bestVar = variance;
                  bestX = bx;
                  bestY = by;
                }
              }
            }
            return {
              x: bestX,
              y: bestY,
              w: bw,
              h: bh,
              spatialVariance: roundNum(bestVar, 4),
              spatialStd: roundNum(Math.sqrt(bestVar), 4)
            };
          }

          function selectFaceRoi(w, h) {
            var fw = Math.min(FACE_ROI_SIZE, w);
            var fh = Math.min(FACE_ROI_SIZE, h);
            var fx = Math.max(0, Math.min(w - fw, Math.floor(w * 0.5 - fw * 0.5)));
            var fy = Math.max(0, Math.min(h - fh, Math.floor(h * 0.45 - fh * 0.5)));
            return { x: fx, y: fy, w: fw, h: fh };
          }

          // 256-bucket bounded histogram temporal median (no Array.sort)
          function computeTemporalMedian(frames, pixelCount) {
            var nFrames = frames.length;
            var med = new Float32Array(pixelCount);
            if (nFrames === 0) return med;
            var hist = new Uint16Array(256);
            var halfLo = (nFrames - 1) >> 1;
            var halfHi = nFrames >> 1;
            for (var p = 0; p < pixelCount; p++) {
              var minV = 255;
              var maxV = 0;
              for (var f = 0; f < nFrames; f++) {
                var v = frames[f][p];
                hist[v] += 1;
                if (v < minV) minV = v;
                if (v > maxV) maxV = v;
              }
              var acc = 0;
              var vLo = -1;
              var vHi = -1;
              for (var b = minV; b <= maxV; b++) {
                var cnt = hist[b];
                if (cnt) {
                  acc += cnt;
                  if (vLo < 0 && acc > halfLo) vLo = b;
                  if (acc > halfHi) { vHi = b; break; }
                }
              }
              for (var cb = minV; cb <= maxV; cb++) hist[cb] = 0;
              med[p] = (vLo + vHi) * 0.5;
            }
            return med;
          }

          function compute3x3ResidualStd(medImg, w, h, rx, ry, rw, rh) {
            var x0 = Math.max(1, rx + 1);
            var y0 = Math.max(1, ry + 1);
            var x1 = Math.min(w - 2, rx + rw - 2);
            var y1 = Math.min(h - 2, ry + rh - 2);
            if (x1 < x0 || y1 < y0) return { std: null, count: 0 };
            var count = 0;
            var mean = 0;
            var m2 = 0;
            for (var y = y0; y <= y1; y++) {
              var rPrev = (y - 1) * w;
              var rCur = y * w;
              var rNext = (y + 1) * w;
              for (var x = x0; x <= x1; x++) {
                var m9 = median9(
                  medImg[rPrev + x - 1], medImg[rPrev + x], medImg[rPrev + x + 1],
                  medImg[rCur + x - 1],  medImg[rCur + x],  medImg[rCur + x + 1],
                  medImg[rNext + x - 1], medImg[rNext + x], medImg[rNext + x + 1]
                );
                var res = medImg[rCur + x] - m9;
                count += 1;
                var d = res - mean;
                mean += d / count;
                m2 += d * (res - mean);
              }
            }
            var variance = count > 1 ? m2 / (count - 1) : 0;
            return { std: Math.sqrt(variance > 0 ? variance : 0), count: count };
          }

          // In-place radix-2 Cooley-Tukey FFT for power-of-2 N
          function fftRadix2(re, im) {
            var n = re.length;
            for (var i = 1, j = 0; i < n; i++) {
              var bit = n >> 1;
              for (; j & bit; bit >>= 1) j ^= bit;
              j ^= bit;
              if (i < j) {
                var tr = re[i]; re[i] = re[j]; re[j] = tr;
                var ti = im[i]; im[i] = im[j]; im[j] = ti;
              }
            }
            for (var len = 2; len <= n; len <<= 1) {
              var ang = -2 * Math.PI / len;
              var wlenRe = Math.cos(ang);
              var wlenIm = Math.sin(ang);
              for (var i2 = 0; i2 < n; i2 += len) {
                var wRe = 1, wIm = 0;
                var half = len >> 1;
                for (var k = 0; k < half; k++) {
                  var uRe = re[i2 + k], uIm = im[i2 + k];
                  var vRe = re[i2 + k + half] * wRe - im[i2 + k + half] * wIm;
                  var vIm = re[i2 + k + half] * wIm + im[i2 + k + half] * wRe;
                  re[i2 + k] = uRe + vRe;
                  im[i2 + k] = uIm + vIm;
                  re[i2 + k + half] = uRe - vRe;
                  im[i2 + k + half] = uIm - vIm;
                  var nwRe = wRe * wlenRe - wIm * wlenIm;
                  wIm = wRe * wlenIm + wIm * wlenRe;
                  wRe = nwRe;
                }
              }
            }
          }

          // Welch PSD averaged across M background sample pixels over T frames (N_fft=64, 50% overlap, Hann)
          function computeTemporalWelchPsd(series, numPixels, nFrames, fs) {
            var nfft = 64;
            var hop = 32;
            var half = nfft >> 1;
            if (!series || numPixels <= 0 || nFrames < nfft || !(fs > 0)) {
              return { status: 'insufficient_frames', frames: nFrames, pass: false };
            }
            var win = new Float64Array(nfft);
            var winNorm = 0;
            for (var i = 0; i < nfft; i++) {
              var wv = 0.5 * (1 - Math.cos((2 * Math.PI * i) / (nfft - 1)));
              win[i] = wv;
              winNorm += wv * wv;
            }
            var psd = new Float64Array(half + 1);
            var re = new Float64Array(nfft);
            var im = new Float64Array(nfft);
            var segCount = 0;
            for (var start = 0; start + nfft <= nFrames; start += hop) segCount += 1;
            if (segCount === 0) return { status: 'insufficient_frames', frames: nFrames, pass: false };
            var scale = 1 / (fs * winNorm * numPixels * segCount);
            for (var p = 0; p < numPixels; p++) {
              var base = p * EXPO_FRAMES;
              // Remove per-pixel temporal mean across all frames
              var pMean = 0;
              for (var t = 0; t < nFrames; t++) pMean += series[base + t];
              pMean /= nFrames;
              for (var s = 0; s < segCount; s++) {
                var off = s * hop;
                var segMean = 0;
                for (var n = 0; n < nfft; n++) segMean += (series[base + off + n] - pMean);
                segMean /= nfft;
                for (var n2 = 0; n2 < nfft; n2++) {
                  re[n2] = (series[base + off + n2] - pMean - segMean) * win[n2];
                  im[n2] = 0;
                }
                fftRadix2(re, im);
                for (var b = 1; b <= half; b++) {
                  var mag2 = re[b] * re[b] + im[b] * im[b];
                  psd[b] += mag2 * scale * (b < half ? 2 : 1);
                }
              }
            }

            // OLS log10(P) = c - beta * log10(f) over bins 1..half-1
            var sumX = 0, sumY = 0, sumXX = 0, sumXY = 0, fitN = 0;
            var eps = 1e-12;
            var freqsHz = [];
            var psdDb = [];
            for (var b2 = 1; b2 <= half; b2++) {
              var fHz = (b2 * fs) / nfft;
              var pVal = Math.max(eps, psd[b2]);
              freqsHz.push(roundNum(fHz, 3));
              psdDb.push(roundNum(10 * Math.log10(pVal), 3));
              if (b2 < half) {
                var lx = Math.log10(fHz);
                var ly = Math.log10(pVal);
                sumX += lx;
                sumY += ly;
                sumXX += lx * lx;
                sumXY += lx * ly;
                fitN += 1;
              }
            }
            var denom = fitN * sumXX - sumX * sumX;
            var slope = denom !== 0 ? (fitN * sumXY - sumX * sumY) / denom : 0;
            var intercept = fitN > 0 ? (sumY - slope * sumX) / fitN : 0;
            var beta = -slope;

            // Measure spike excess over 1/f power-law fit AND over local 5-bin median
            var maxSpikeDb = -Infinity;
            var peakFreqHz = null;
            var maxLocalSpikeDb = -Infinity;
            var localPeakFreqHz = null;
            var spikeAt375HzDb = null;
            var excessOverFitDb = [];
            for (var b3 = 1; b3 <= half; b3++) {
              var f3 = (b3 * fs) / nfft;
              var p3 = Math.max(eps, psd[b3]);
              var fitLog10 = intercept + slope * Math.log10(f3);
              var exDb = 10 * (Math.log10(p3) - fitLog10);
              excessOverFitDb.push(roundNum(exDb, 3));
              if (exDb > maxSpikeDb) {
                maxSpikeDb = exDb;
                peakFreqHz = f3;
              }
              if (Math.abs(f3 - 3.75) < (fs / nfft) * 0.6) {
                spikeAt375HzDb = exDb;
              }
              var nbrs = [];
              for (var nb = Math.max(1, b3 - 3); nb <= Math.min(half, b3 + 3); nb++) {
                if (nb !== b3) nbrs.push(Math.max(eps, psd[nb]));
              }
              nbrs.sort(function (a, b) { return a - b; });
              var locMed = nbrs.length ? nbrs[nbrs.length >> 1] : p3;
              var locDb = 10 * Math.log10(p3 / locMed);
              if (locDb > maxLocalSpikeDb) {
                maxLocalSpikeDb = locDb;
                localPeakFreqHz = f3;
              }
            }
            var betaPass = beta >= 0.5 && beta <= 1.2;
            var spikePass = maxSpikeDb <= 6.0 && maxLocalSpikeDb <= 6.0;
            return {
              frames: nFrames,
              pixels: numPixels,
              nfft: nfft,
              segments: segCount,
              fsHz: roundNum(fs, 2),
              beta: roundNum(beta, 4),
              maxSpikeDb: roundNum(maxSpikeDb, 3),
              peakFreqHz: roundNum(peakFreqHz, 3),
              maxLocalSpikeDb: roundNum(maxLocalSpikeDb, 3),
              localPeakFreqHz: roundNum(localPeakFreqHz, 3),
              spikeAt375HzDb: roundNum(spikeAt375HzDb, 3),
              freqsHz: freqsHz,
              psdDb: psdDb,
              excessOverFitDb: excessOverFitDb,
              betaThreshold: '0.5 - 1.2',
              spikeThreshold: '<= 6.0 dB',
              betaPass: betaPass,
              spikePass: spikePass,
              pass: Boolean(betaPass && spikePass)
            };
          }

          // Compute Y/Cb/Cr temporal noise std ratios and inter-channel RGB correlations
          function computeChromaNoiseMetrics(rgbSeries, numPixels, nFrames) {
            if (!rgbSeries || numPixels <= 0 || nFrames < 10) {
              return { status: 'insufficient_frames', frames: nFrames, pass: false };
            }
            var sumY2 = 0, sumCb2 = 0, sumCr2 = 0;
            var sumR2 = 0, sumG2 = 0, sumB2 = 0;
            var sumRG = 0, sumBG = 0, sumRB = 0;
            var total = 0;
            for (var p = 0; p < numPixels; p++) {
              var pBase = p * BG_STD_FRAMES * 3;
              var mR = 0, mG = 0, mB = 0;
              for (var t = 0; t < nFrames; t++) {
                var o = pBase + t * 3;
                mR += rgbSeries[o];
                mG += rgbSeries[o + 1];
                mB += rgbSeries[o + 2];
              }
              mR /= nFrames; mG /= nFrames; mB /= nFrames;
              for (var t2 = 0; t2 < nFrames; t2++) {
                var o2 = pBase + t2 * 3;
                var dR = rgbSeries[o2] - mR;
                var dG = rgbSeries[o2 + 1] - mG;
                var dB = rgbSeries[o2 + 2] - mB;
                var dY = 0.299 * dR + 0.587 * dG + 0.114 * dB;
                var dCb = -0.168736 * dR - 0.331264 * dG + 0.5 * dB;
                var dCr = 0.5 * dR - 0.418688 * dG - 0.081312 * dB;
                sumY2 += dY * dY;
                sumCb2 += dCb * dCb;
                sumCr2 += dCr * dCr;
                sumR2 += dR * dR;
                sumG2 += dG * dG;
                sumB2 += dB * dB;
                sumRG += dR * dG;
                sumBG += dB * dG;
                sumRB += dR * dB;
                total += 1;
              }
            }
            if (total < 2) return { status: 'insufficient_samples', frames: nFrames, pass: false };
            var stdY = Math.sqrt(sumY2 / total);
            var stdCb = Math.sqrt(sumCb2 / total);
            var stdCr = Math.sqrt(sumCr2 / total);
            var cbToY = stdY > 1e-6 ? (stdCb / stdY) : null;
            var crToY = stdY > 1e-6 ? (stdCr / stdY) : null;
            var corrRG = (sumR2 > 1e-9 && sumG2 > 1e-9) ? (sumRG / Math.sqrt(sumR2 * sumG2)) : null;
            var corrBG = (sumB2 > 1e-9 && sumG2 > 1e-9) ? (sumBG / Math.sqrt(sumB2 * sumG2)) : null;
            var corrRB = (sumR2 > 1e-9 && sumB2 > 1e-9) ? (sumRB / Math.sqrt(sumR2 * sumB2)) : null;
            var cbPass = cbToY !== null && cbToY >= 0.35 && cbToY <= 0.75;
            var crPass = crToY !== null && crToY >= 0.35 && crToY <= 0.75;
            var rgPass = corrRG !== null && corrRG >= 0.25 && corrRG <= 0.70;
            var bgPass = corrBG !== null && corrBG >= 0.25 && corrBG <= 0.70;
            return {
              frames: nFrames,
              pixels: numPixels,
              stdY: roundNum(stdY, 4),
              stdCb: roundNum(stdCb, 4),
              stdCr: roundNum(stdCr, 4),
              cbToY: roundNum(cbToY, 4),
              crToY: roundNum(crToY, 4),
              corrRG: roundNum(corrRG, 4),
              corrBG: roundNum(corrBG, 4),
              corrRB: roundNum(corrRB, 4),
              ratioThreshold: '0.35 - 0.75',
              corrThreshold: '0.25 - 0.70',
              cbPass: cbPass,
              crPass: crPass,
              rgPass: rgPass,
              bgPass: bgPass,
              pass: Boolean(cbPass && crPass && rgPass && bgPass)
            };
          }

          // Select 3 static spatially-smooth 32x32 native patches across Dark/Mid/Bright tiers outside face box
          function selectLumaTierPatches(fullGray, w, h) {
            var ps = 32;
            var tiers = [
              { name: 'dark', lo: 20, hi: 80, best: null },
              { name: 'mid', lo: 90, hi: 145, best: null },
              { name: 'bright', lo: 160, hi: 238, best: null }
            ];
            var step = 16;
            for (var y = 16; y + ps <= h - 16; y += step) {
              for (var x = 16; x + ps <= w - 16; x += step) {
                var cx = x + ps * 0.5;
                var cy = y + ps * 0.5;
                // Exclude central face motion box
                if (cx >= w * 0.28 && cx <= w * 0.72 && cy >= h * 0.15) continue;
                var s1 = 0, s2 = 0, cnt = 0;
                for (var py = y; py < y + ps; py += 2) {
                  var row = py * w;
                  for (var px = x; px < x + ps; px += 2) {
                    var val = fullGray[row + px];
                    s1 += val;
                    s2 += val * val;
                    cnt += 1;
                  }
                }
                var mu = s1 / cnt;
                var spVar = Math.max(0, s2 / cnt - mu * mu);
                for (var ti = 0; ti < tiers.length; ti++) {
                  var tr = tiers[ti];
                  if (mu >= tr.lo && mu < tr.hi) {
                    if (!tr.best || spVar < tr.best.spVar) {
                      tr.best = { name: tr.name, x: x, y: y, w: ps, h: ps, initMean: roundNum(mu, 2), spVar: roundNum(spVar, 3) };
                    }
                  }
                }
              }
            }
            return tiers.map(function (t) { return t.best; });
          }

          function computePoissonGaussianMetrics(pgStates) {
            if (!pgStates || pgStates.length < 3) {
              return { status: 'missing_tiers', pass: false };
            }
            var pts = [];
            for (var i = 0; i < pgStates.length; i++) {
              var st = pgStates[i];
              if (!st || st.count < 10) continue;
              var nPx = st.rect.w * st.rect.h;
              var denom = st.count - 1;
              var vars = [];
              var meanSum = 0;
              for (var p = 0; p < nPx; p++) {
                vars.push(Math.max(0, st.m2[p] / denom));
                meanSum += st.rawMeanSum[p] / st.count;
              }
              vars.sort(function (a, b) { return a - b; });
              var medVar = vars[vars.length >> 1];
              pts.push({
                tier: st.rect.name,
                rect: { x: st.rect.x, y: st.rect.y, w: st.rect.w, h: st.rect.h },
                meanLuma: roundNum(meanSum / nPx, 2),
                medVar: roundNum(medVar, 4),
                medStd: roundNum(Math.sqrt(medVar), 4),
                frames: st.count
              });
            }
            if (pts.length < 3) {
              return { status: 'insufficient_tiers', tiers: pts, pass: false };
            }
            var sx = 0, sy = 0, sxx = 0, sxy = 0;
            for (var k = 0; k < pts.length; k++) {
              var x = pts[k].meanLuma;
              var y = pts[k].medVar;
              sx += x; sy += y; sxx += x * x; sxy += x * y;
            }
            var n = pts.length;
            var den = n * sxx - sx * sx;
            var slopeA = den !== 0 ? (n * sxy - sx * sy) / den : 0;
            var interceptB = (sy - slopeA * sx) / n;
            var yMean = sy / n;
            var ssTot = 0, ssRes = 0;
            for (var k2 = 0; k2 < n; k2++) {
              var pred = slopeA * pts[k2].meanLuma + interceptB;
              var err = pts[k2].medVar - pred;
              ssRes += err * err;
              var dy2 = pts[k2].medVar - yMean;
              ssTot += dy2 * dy2;
            }
            var r2 = ssTot > 1e-12 ? (1 - ssRes / ssTot) : 0;
            var sqrtB = interceptB > 0 ? Math.sqrt(interceptB) : 0;
            var aPass = slopeA > 0;
            var r2Pass = r2 >= 0.80;
            var bPass = sqrtB >= 0.4 && sqrtB <= 1.0;
            return {
              tiers: pts,
              slopeA: roundNum(slopeA, 6),
              interceptB: roundNum(interceptB, 4),
              readNoiseSqrtB: roundNum(sqrtB, 4),
              r2: roundNum(r2, 4),
              aThreshold: '> 0',
              r2Threshold: '>= 0.80',
              sqrtBThreshold: '0.4 - 1.0',
              aPass: aPass,
              r2Pass: r2Pass,
              bPass: bPass,
              pass: Boolean(aPass && r2Pass && bPass)
            };
          }

          // 2D Radial Power Spectrum on 256x256 center crop to verify optical MTF roll-off (0.25..0.45 Nyquist)
          function computeRadialMtfRollOff(fullGray, w, h) {
            var N = 256;
            if (!fullGray || w < N || h < N) {
              return { status: 'too_small', pass: false };
            }
            var x0 = (w - N) >> 1;
            var y0 = (h - N) >> 1;
            var win = new Float64Array(N);
            for (var i = 0; i < N; i++) win[i] = 0.5 * (1 - Math.cos((2 * Math.PI * i) / (N - 1)));
            var mean = 0;
            for (var y = 0; y < N; y++) {
              var row = (y0 + y) * w + x0;
              for (var x = 0; x < N; x++) mean += fullGray[row + x];
            }
            mean /= (N * N);

            var re = new Float64Array(N * N);
            var im = new Float64Array(N * N);
            var rowRe = new Float64Array(N);
            var rowIm = new Float64Array(N);
            for (var y2 = 0; y2 < N; y2++) {
              var srcRow = (y0 + y2) * w + x0;
              var wy = win[y2];
              for (var x2 = 0; x2 < N; x2++) {
                rowRe[x2] = (fullGray[srcRow + x2] - mean) * wy * win[x2];
                rowIm[x2] = 0;
              }
              fftRadix2(rowRe, rowIm);
              var dstRow = y2 * N;
              for (var x3 = 0; x3 < N; x3++) {
                re[dstRow + x3] = rowRe[x3];
                im[dstRow + x3] = rowIm[x3];
              }
            }
            var colRe = new Float64Array(N);
            var colIm = new Float64Array(N);
            for (var x4 = 0; x4 < N; x4++) {
              for (var y3 = 0; y3 < N; y3++) {
                colRe[y3] = re[y3 * N + x4];
                colIm[y3] = im[y3 * N + x4];
              }
              fftRadix2(colRe, colIm);
              for (var y4 = 0; y4 < N; y4++) {
                re[y4 * N + x4] = colRe[y4];
                im[y4 * N + x4] = colIm[y4];
              }
            }
            // Radial bins across 0.25..0.45 cycles/pixel (0.50 = Nyquist)
            var nBins = 6;
            var fMin = 0.25, fMax = 0.45;
            var sums = new Float64Array(nBins);
            var cnts = new Uint32Array(nBins);
            var halfN = N >> 1;
            for (var fy = 0; fy < N; fy++) {
              var ky = fy <= halfN ? fy : fy - N;
              for (var fx = 0; fx < N; fx++) {
                var kx = fx <= halfN ? fx : fx - N;
                var fr = Math.hypot(kx, ky) / N;
                if (fr < fMin || fr >= fMax) continue;
                var bi = Math.min(nBins - 1, Math.floor(((fr - fMin) / (fMax - fMin)) * nBins));
                var idx = fy * N + fx;
                sums[bi] += re[idx] * re[idx] + im[idx] * im[idx];
                cnts[bi] += 1;
              }
            }
            var bandDb = [];
            var bandFreq = [];
            for (var b = 0; b < nBins; b++) {
              var fCenter = fMin + ((b + 0.5) / nBins) * (fMax - fMin);
              bandFreq.push(roundNum(fCenter, 3));
              var pMean = cnts[b] > 0 ? Math.max(1e-12, sums[b] / cnts[b]) : 1e-12;
              bandDb.push(roundNum(10 * Math.log10(pMean), 2));
            }
            var maxUpStepDb = -Infinity;
            var monotone = true;
            for (var b2 = 1; b2 < nBins; b2++) {
              var dDb = bandDb[b2] - bandDb[b2 - 1];
              if (dDb > maxUpStepDb) maxUpStepDb = dDb;
              if (dDb > 0.25) monotone = false;
            }
            var totalDropDb = bandDb[0] - bandDb[nBins - 1];
            return {
              patchSize: N,
              bandFreqNyq: bandFreq,
              bandDb: bandDb,
              totalDropDb: roundNum(totalDropDb, 2),
              maxUpStepDb: roundNum(maxUpStepDb, 2),
              monotone: Boolean(monotone && totalDropDb > 1.5),
              pass: Boolean(monotone && totalDropDb > 1.5)
            };
          }

          // Geometry Gate helper: compute Face ROI (x 0.30..0.70, y 0.20..0.80) Sobel magnitude p95
          function computeFaceGradientP95(rgba, fw, fh) {
            var gray = new Float32Array(fw * fh);
            for (var i = 0, j = 0; i < gray.length; i++, j += 4) {
              gray[i] = 0.299 * rgba[j] + 0.587 * rgba[j + 1] + 0.114 * rgba[j + 2];
            }
            var mags = [];
            for (var y = 1; y < fh - 1; y++) {
              var r0 = (y - 1) * fw;
              var r1 = y * fw;
              var r2 = (y + 1) * fw;
              for (var x = 1; x < fw - 1; x++) {
                var gx = -gray[r0 + x - 1] + gray[r0 + x + 1]
                  - 2 * gray[r1 + x - 1] + 2 * gray[r1 + x + 1]
                  - gray[r2 + x - 1] + gray[r2 + x + 1];
                var gy = -gray[r0 + x - 1] - 2 * gray[r0 + x] - gray[r0 + x + 1]
                  + gray[r2 + x - 1] + 2 * gray[r2 + x] + gray[r2 + x + 1];
                mags.push(Math.hypot(gx, gy));
              }
            }
            if (mags.length === 0) return null;
            mags.sort(function (a, b) { return a - b; });
            var idx = Math.min(mags.length - 1, Math.floor(0.95 * (mags.length - 1)));
            return mags[idx];
          }

          // Geometry Gate helper: compute vertical Sobel column energy in background (top 20% U left 25%)
          function computeBgEdgePeakCol(topRgba, topW, topH, leftRgba, leftW, leftH, anchorX) {
            var colE = new Float64Array(topW);
            var colC = new Uint32Array(topW);
            // Top 20% strip (full width, excluding 4px borders, stride 2 rows)
            for (var y = 4; y < topH - 2; y += 2) {
              var r0 = (y - 1) * topW * 4;
              var r1 = y * topW * 4;
              var r2 = (y + 1) * topW * 4;
              for (var x = 4; x < topW - 4; x++) {
                var xl = (x - 1) * 4, xr = (x + 1) * 4;
                var y0l = 0.299 * topRgba[r0 + xl] + 0.587 * topRgba[r0 + xl + 1] + 0.114 * topRgba[r0 + xl + 2];
                var y0r = 0.299 * topRgba[r0 + xr] + 0.587 * topRgba[r0 + xr + 1] + 0.114 * topRgba[r0 + xr + 2];
                var y1l = 0.299 * topRgba[r1 + xl] + 0.587 * topRgba[r1 + xl + 1] + 0.114 * topRgba[r1 + xl + 2];
                var y1r = 0.299 * topRgba[r1 + xr] + 0.587 * topRgba[r1 + xr + 1] + 0.114 * topRgba[r1 + xr + 2];
                var y2l = 0.299 * topRgba[r2 + xl] + 0.587 * topRgba[r2 + xl + 1] + 0.114 * topRgba[r2 + xl + 2];
                var y2r = 0.299 * topRgba[r2 + xr] + 0.587 * topRgba[r2 + xr + 1] + 0.114 * topRgba[r2 + xr + 2];
                var gx = Math.abs((y0r - y0l) + 2 * (y1r - y1l) + (y2r - y2l));
                colE[x] += gx;
                colC[x] += 1;
              }
            }
            // Left 25% strip below top 20% (stride 4 rows)
            for (var ly = 2; ly < leftH - 4; ly += 4) {
              var lr0 = (ly - 1) * leftW * 4;
              var lr1 = ly * leftW * 4;
              var lr2 = (ly + 1) * leftW * 4;
              for (var lx = 4; lx < leftW - 4; lx++) {
                var lxl = (lx - 1) * 4, lxr = (lx + 1) * 4;
                var ly0l = 0.299 * leftRgba[lr0 + lxl] + 0.587 * leftRgba[lr0 + lxl + 1] + 0.114 * leftRgba[lr0 + lxl + 2];
                var ly0r = 0.299 * leftRgba[lr0 + lxr] + 0.587 * leftRgba[lr0 + lxr + 1] + 0.114 * leftRgba[lr0 + lxr + 2];
                var ly1l = 0.299 * leftRgba[lr1 + lxl] + 0.587 * leftRgba[lr1 + lxl + 1] + 0.114 * leftRgba[lr1 + lxl + 2];
                var ly1r = 0.299 * leftRgba[lr1 + lxr] + 0.587 * leftRgba[lr1 + lxr + 1] + 0.114 * leftRgba[lr1 + lxr + 2];
                var ly2l = 0.299 * leftRgba[lr2 + lxl] + 0.587 * leftRgba[lr2 + lxl + 1] + 0.114 * leftRgba[lr2 + lxl + 2];
                var ly2r = 0.299 * leftRgba[lr2 + lxr] + 0.587 * leftRgba[lr2 + lxr + 1] + 0.114 * leftRgba[lr2 + lxr + 2];
                var lgx = Math.abs((ly0r - ly0l) + 2 * (ly1r - ly1l) + (ly2r - ly2l));
                colE[lx] += lgx;
                colC[lx] += 1;
              }
            }
            var xLo = 4, xHi = topW - 5;
            if (typeof anchorX === 'number' && isFinite(anchorX)) {
              xLo = Math.max(4, Math.floor(anchorX) - 60);
              xHi = Math.min(topW - 5, Math.ceil(anchorX) + 60);
            }
            var bestX = xLo;
            var bestVal = -1;
            for (var cx3 = xLo; cx3 <= xHi; cx3++) {
              var meanE = colC[cx3] > 0 ? (colE[cx3] / colC[cx3]) : 0;
              if (meanE > bestVal) {
                bestVal = meanE;
                bestX = cx3;
              }
            }
            // Parabolic subpixel refinement
            var subX = bestX;
            if (bestX > xLo && bestX < xHi) {
              var eL = colC[bestX - 1] > 0 ? colE[bestX - 1] / colC[bestX - 1] : 0;
              var eC = bestVal;
              var eR = colC[bestX + 1] > 0 ? colE[bestX + 1] / colC[bestX + 1] : 0;
              var denomP = eL - 2 * eC + eR;
              if (Math.abs(denomP) > 1e-6) {
                var delta = 0.5 * (eL - eR) / denomP;
                if (delta > -0.5 && delta < 0.5) subX = bestX + delta;
              }
            }
            return { x: subX, energy: bestVal };
          }

          function swapPreviewStream(newStream) {
            var prevStream = window.__PROBE_STREAM__;
            window.__PROBE_STREAM__ = newStream;
            var newTrack = newStream && newStream.getVideoTracks ? newStream.getVideoTracks()[0] : null;
            if (newTrack) {
              window.__PROBE_TRACK__ = newTrack;
              liveProbeState.trackLabel = String(newTrack.label || '');
              liveProbeState.settings = typeof newTrack.getSettings === 'function' ? newTrack.getSettings() : null;
              liveProbeState.caps = typeof newTrack.getCapabilities === 'function' ? newTrack.getCapabilities() : null;
              publishProbeState();
            }
            v.srcObject = newStream;
            try { v.play().catch(function () {}); } catch (e) {}
            if (prevStream && prevStream !== newStream) {
              try {
                prevStream.getTracks().forEach(function (t) { try { t.stop(); } catch (e) {} });
              } catch (e) {}
            }
          }

          function restoreDefaultCameraConstraints() {
            return navigator.mediaDevices.getUserMedia({ video: true }).then(function (defStream) {
              var defTrack = defStream.getVideoTracks()[0];
              var defSettings = defTrack && typeof defTrack.getSettings === 'function' ? defTrack.getSettings() : null;
              swapPreviewStream(defStream);
              return { ok: true, settings: defSettings };
            }).catch(function (err) {
              return { ok: false, error: String(err) };
            });
          }

          function waitForVideoDims(videoEl, expectW, expectH, maxWaitMs) {
            return new Promise(function (resolve) {
              var start = performance.now();
              function check() {
                if (videoEl.readyState >= 2 && videoEl.videoWidth > 0 && videoEl.videoHeight > 0) {
                  if ((!expectW || videoEl.videoWidth === expectW) && (!expectH || videoEl.videoHeight === expectH)) {
                    resolve();
                    return;
                  }
                }
                if (performance.now() - start >= maxWaitMs) {
                  resolve();
                  return;
                }
                setTimeout(check, 30);
              }
              check();
            });
          }

          function startMetricsRound(reqId, isAuto, opts) {
            var reqW = parsePosInt(opts && opts.width, DEFAULT_SAMPLE_W);
            var reqH = parsePosInt(opts && opts.height, DEFAULT_SAMPLE_H);
            if (activeRun) {
              if (activeRun.isAuto && !isAuto) {
                activeRun.cancel();
              } else {
                if (reqId) queuedCmd = { reqId: reqId, width: reqW, height: reqH };
                return;
              }
            }

            var cancelled = false;
            var finished = false;
            var frameHandle = null;
            var timeoutId = null;
            var useRvfc = typeof v.requestVideoFrameCallback === 'function';
            var fpnBgFrames = [];
            var fpnFaceFrames = [];
            var prnuPatchFrames = [];
            var prnuRect = null;
            var prnuCanvas = null;
            var prnuCtx = null;
            var bgRect = null;
            var faceRect = null;
            var bgMean = null;
            var bgM2 = null;
            var bgCount = 0;
            var PSD_GRID = 8;
            var PSD_PIXELS = PSD_GRID * PSD_GRID;
            var psdSeries = new Float32Array(PSD_PIXELS * EXPO_FRAMES);
            var psdCoords = null;
            var psdFrames = 0;
            var CHROMA_GRID = 16;
            var CHROMA_PIXELS = CHROMA_GRID * CHROMA_GRID;
            var chromaSeries = new Float32Array(CHROMA_PIXELS * BG_STD_FRAMES * 3);
            var chromaCoords = null;
            var chromaFrames = 0;
            var pgStates = null;
            var pgCanvas = null;
            var pgCtx = null;
            var vignetteObs = null;
            var mtfObs = null;
            var focusScaleMin = Infinity;
            var focusScaleMax = -Infinity;
            var focusScalePrev = null;
            var focusMaxStepPct = 0;
            var focusSamples = 0;
            // Runtime Geometry Gate state (backgroundDiff, backgroundEdgeShiftPx, faceGradientP95)
            var geoW = 120, geoH = 90;
            var geoCanvas = null, geoCtx = null;
            var geoMaskIdx = null;
            var geoRefBg = null;
            var geoDiffSum = 0, geoDiffMax = 0, geoDiffCount = 0;
            var edgeTopCanvas = null, edgeTopCtx = null, edgeTopH = 0;
            var edgeLeftCanvas = null, edgeLeftCtx = null, edgeLeftW = 0, edgeLeftH = 0;
            var edgeAnchorX = null;
            var edgeMinX = Infinity, edgeMaxX = -Infinity, edgeSamples = 0;
            var faceGradCanvas = null, faceGradCtx = null, faceGradRect = null;
            var faceGradVals = [];
            var liveStartSeq = Number((window.__CAMERA_KERNEL__ && window.__CAMERA_KERNEL__.liveLastSeq) || 0);
            var liveHealthSnap = null;
            try {
              fetch('/api/camera/live/health', { cache: 'no-store' })
                .then(function (r) { return r.ok ? r.json() : null; })
                .then(function (h) { if (h && h.ok) liveHealthSnap = h; })
                .catch(function () {});
            } catch (e) {}
            var lumaSeq = new Float64Array(EXPO_FRAMES);
            var lumaCount = 0;
            var warmupRemaining = 0;
            var sampleTrackSettings = null;
            var constraintFallback = null;
            var w = reqW;
            var h = reqH;
            var lumaW = 60;
            var lumaH = 45;
            var lumaPixels = 2700;
            var lumaCanvas = null;
            var lumaCtx = null;
            var bgCanvas = null;
            var bgCtx = null;
            var faceCanvas = null;
            var faceCtx = null;
            var cfgSnapshot = kernelCfgCache ? Object.assign({}, kernelCfgCache) : null;

            var AE_FIRST_N = 30;
            var aeGainFirst30 = [];
            var aeAllCount = 0, aeAllMean = 0, aeAllM2 = 0, aeAllMaxAbsDev = 0;
            var aeAllMin = Infinity, aeAllMax = -Infinity;
            var aePostCount = 0, aePostMean = 0, aePostM2 = 0, aePostMaxAbsDev = 0;
            var aePostMin = Infinity, aePostMax = -Infinity;
            var aeLastSnap = null;
            var startVisibility = document.visibilityState;
            var wasHidden = (startVisibility !== 'visible');
            var tFirst = 0;
            var tLast = 0;
            var workMsSum = 0;
            var firstPresentedFrames = null;
            var lastPresentedFrames = null;

            function onVisChange() {
              if (document.visibilityState !== 'visible') wasHidden = true;
            }
            document.addEventListener('visibilitychange', onVisChange);

            function cleanupListeners() {
              isMetricsSamplingActive = false;
              document.removeEventListener('visibilitychange', onVisChange);
              if (timeoutId !== null) {
                clearTimeout(timeoutId);
                timeoutId = null;
              }
              if (frameHandle !== null) {
                try {
                  if (useRvfc && typeof v.cancelVideoFrameCallback === 'function') {
                    v.cancelVideoFrameCallback(frameHandle);
                  } else if (!useRvfc) {
                    cancelAnimationFrame(frameHandle);
                  }
                } catch (e) {}
                frameHandle = null;
              }
            }

            var runObj = {
              reqId: reqId || null,
              isAuto: Boolean(isAuto),
              cancel: function () {
                if (finished || cancelled) return;
                cancelled = true;
                cleanupListeners();
                fpnBgFrames = null;
                fpnFaceFrames = null;
                prnuPatchFrames = null;
                bgMean = null;
                bgM2 = null;
                psdSeries = null;
                chromaSeries = null;
                pgStates = null;
                if (activeRun === runObj) activeRun = null;
                restoreDefaultCameraConstraints();
              }
            };
            activeRun = runObj;
            isMetricsSamplingActive = true;
            liveStatus = {
              status: 'sampling',
              reqId: reqId || null,
              requestedSize: reqW + 'x' + reqH,
              framesCollected: 0,
              targetFrames: EXPO_FRAMES,
              visibilityState: document.visibilityState,
              updatedAt: new Date().toISOString()
            };

            function finalize(timedOut) {
              if (finished || cancelled) return;
              finished = true;
              cleanupListeners();
              if (activeRun === runObj) activeRun = null;

              var tComputeStart = performance.now();
              var endVisibility = document.visibilityState;
              if (endVisibility !== 'visible') wasHidden = true;
              var durationMs = (lumaCount > 1 && tLast > tFirst) ? (tLast - tFirst) : 0;
              var effectiveFps = durationMs > 0 ? ((lumaCount - 1) * 1000) / durationMs : 0;

              // 1) FPN: 60-frame temporal median -> 3x3 median residual std (100x100 bg block + 100x100 face ROI)
              var fpnBgStd = null;
              var fpnFaceStd = null;
              var fpnUsed = fpnBgFrames ? fpnBgFrames.length : 0;
              if (fpnUsed > 0 && bgRect) {
                var bgPixels = bgRect.w * bgRect.h;
                var medBg = computeTemporalMedian(fpnBgFrames, bgPixels);
                fpnBgStd = compute3x3ResidualStd(medBg, bgRect.w, bgRect.h, 0, 0, bgRect.w, bgRect.h).std;
                medBg = null;
              }
              if (fpnFaceFrames && fpnFaceFrames.length > 0 && faceRect) {
                var facePixels = faceRect.w * faceRect.h;
                var medFace = computeTemporalMedian(fpnFaceFrames, facePixels);
                fpnFaceStd = compute3x3ResidualStd(medFace, faceRect.w, faceRect.h, 0, 0, faceRect.w, faceRect.h).std;
                medFace = null;
              }
              // Fixed-anchor 64x64 PRNU spatial residual patch for cross-session / cross-device NCC
              var prnuPatch = null;
              if (prnuPatchFrames && prnuPatchFrames.length > 0 && prnuRect) {
                var pPx = prnuRect.w * prnuRect.h;
                var medPrnu = computeTemporalMedian(prnuPatchFrames, pPx);
                var iw = prnuRect.w - 2;
                var ih = prnuRect.h - 2;
                var qBytes = new Uint8Array(iw * ih);
                var pIdx2 = 0;
                for (var py2 = 1; py2 <= ih; py2++) {
                  var rp0 = (py2 - 1) * prnuRect.w;
                  var rp1 = py2 * prnuRect.w;
                  var rp2 = (py2 + 1) * prnuRect.w;
                  for (var px3 = 1; px3 <= iw; px3++) {
                    var m9p = median9(
                      medPrnu[rp0 + px3 - 1], medPrnu[rp0 + px3], medPrnu[rp0 + px3 + 1],
                      medPrnu[rp1 + px3 - 1], medPrnu[rp1 + px3], medPrnu[rp1 + px3 + 1],
                      medPrnu[rp2 + px3 - 1], medPrnu[rp2 + px3], medPrnu[rp2 + px3 + 1]
                    );
                    var rv = Math.max(-127, Math.min(127, Math.round((medPrnu[rp1 + px3] - m9p) * 10)));
                    qBytes[pIdx2++] = rv & 0xff;
                  }
                }
                var binStr = '';
                for (var bi = 0; bi < qBytes.length; bi++) binStr += String.fromCharCode(qBytes[bi]);
                prnuPatch = {
                  x: prnuRect.x,
                  y: prnuRect.y,
                  w: prnuRect.w,
                  h: prnuRect.h,
                  frames: prnuPatchFrames.length,
                  deviceId: (sampleTrackSettings && sampleTrackSettings.deviceId) || null,
                  seed: (window.__CAMERA_KERNEL__ && window.__CAMERA_KERNEL__.prnuSeed) || null,
                  q10B64: btoa(binStr)
                };
                medPrnu = null;
              }
              fpnBgFrames = null;
              fpnFaceFrames = null;
              prnuPatchFrames = null;

              // 2) Background 100x100 per-channel temporal std (Welford)
              var bgR = null, bgG = null, bgB = null, bgMeanStd = null, bgRmsStd = null;
              if (bgRect && bgM2 && bgCount >= 2) {
                var nPx = bgRect.w * bgRect.h;
                var denom = bgCount - 1;
                var sumR = 0, sumG = 0, sumB = 0, sumVarAll = 0;
                for (var pi = 0; pi < nPx; pi++) {
                  var off3 = pi * 3;
                  var vr = bgM2[off3] / denom;
                  var vg = bgM2[off3 + 1] / denom;
                  var vb = bgM2[off3 + 2] / denom;
                  sumR += Math.sqrt(vr > 0 ? vr : 0);
                  sumG += Math.sqrt(vg > 0 ? vg : 0);
                  sumB += Math.sqrt(vb > 0 ? vb : 0);
                  sumVarAll += (vr > 0 ? vr : 0) + (vg > 0 ? vg : 0) + (vb > 0 ? vb : 0);
                }
                bgR = sumR / nPx;
                bgG = sumG / nPx;
                bgB = sumB / nPx;
                bgMeanStd = (bgR + bgG + bgB) / 3;
                bgRmsStd = Math.sqrt(sumVarAll / (nPx * 3));
              }
              bgMean = null;
              bgM2 = null;

              // 3) Exposure 300-frame downsampled global luminance mean sequence
              var expoMean = null, expoStd = null, expoRelStdPct = null, expoMaxDevPct = null;
              var expoMin = null, expoMax = null;
              if (lumaCount >= 2) {
                var em = 0, em2 = 0, lo = Infinity, hi = -Infinity;
                for (var li = 0; li < lumaCount; li++) {
                  var lv = lumaSeq[li];
                  if (lv < lo) lo = lv;
                  if (lv > hi) hi = lv;
                  var dl = lv - em;
                  em += dl / (li + 1);
                  em2 += dl * (lv - em);
                }
                var evar = em2 / (lumaCount - 1);
                expoMean = em;
                expoStd = Math.sqrt(evar > 0 ? evar : 0);
                expoMin = lo;
                expoMax = hi;
                var maxAbsDev = Math.max(Math.abs(hi - em), Math.abs(lo - em));
                expoRelStdPct = em > 0 ? (expoStd / em) * 100 : 0;
                expoMaxDevPct = em > 0 ? (maxAbsDev / em) * 100 : 0;
              }

              // 4) AE closed-loop gain stats (first 30 points + post-convergence std & |gain-1|)
              var aePostStd = aePostCount >= 2 ? Math.sqrt(Math.max(0, aePostM2 / (aePostCount - 1))) : (aePostCount === 1 ? 0 : null);
              var aePostStdPct = aePostStd !== null ? aePostStd * 100 : null;
              var aePostMaxAbsDevPct = aePostCount >= 1 ? aePostMaxAbsDev * 100 : null;
              var aeAllStd = aeAllCount >= 2 ? Math.sqrt(Math.max(0, aeAllM2 / (aeAllCount - 1))) : (aeAllCount === 1 ? 0 : null);
              var aeAllStdPct = aeAllStd !== null ? aeAllStd * 100 : null;
              var aeAllMaxAbsDevPct = aeAllCount >= 1 ? aeAllMaxAbsDev * 100 : null;
              var aeStdPass = aePostStdPct !== null && aePostStdPct <= 1.0 + 1e-9;
              var aeDevPass = aePostMaxAbsDevPct !== null && aePostMaxAbsDevPct <= 2.2 + 1e-9 && aeAllMaxAbsDevPct !== null && aeAllMaxAbsDevPct <= 2.2 + 1e-9;
              var aePass = Boolean(aePostCount >= 2 && aeStdPass && aeDevPass);

              // 5) Temporal Welch PSD (1/f slope beta & spectral spike detection across 300 frames)
              var temporalPsd = computeTemporalWelchPsd(psdSeries, PSD_PIXELS, psdFrames, effectiveFps > 1 ? effectiveFps : 30);
              psdSeries = null;

              // 6) Chroma noise (Y/Cb/Cr ratios & inter-channel RGB correlations)
              var chromaNoise = computeChromaNoiseMetrics(chromaSeries, CHROMA_PIXELS, chromaFrames);
              chromaSeries = null;

              // 7) Poisson-Gaussian 3-tier luminance noise model fit
              var poissonGaussian = computePoissonGaussianMetrics(pgStates);
              pgStates = null;

              // 8) Lens vignette (optical ratio & AE ROI attenuation + observed corner/center)
              var kVig = (window.__CAMERA_KERNEL__ && window.__CAMERA_KERNEL__.vignette) || null;
              var vigOptRatio = kVig && typeof kVig.cornerCenterRatio === 'number' ? kVig.cornerCenterRatio : null;
              var vigAeAtten = kVig && typeof kVig.aeRoiAttenPct === 'number' ? kVig.aeRoiAttenPct : null;
              var vigRatioPass = vigOptRatio !== null && vigOptRatio >= 0.85 && vigOptRatio <= 0.93;
              var vigAePass = vigAeAtten !== null && vigAeAtten < 1.5;
              var vignette = {
                active: Boolean(kVig && kVig.active),
                strength: kVig ? kVig.strength : null,
                cornerCenterRatio: vigOptRatio,
                aeRoiAttenPct: vigAeAtten,
                observedCornerCenterRatio: vignetteObs ? vignetteObs.observedCornerCenterRatio : null,
                observedCorners: vignetteObs ? vignetteObs.corners : null,
                observedCenter: vignetteObs ? vignetteObs.center : null,
                ratioThreshold: '0.85 - 0.93',
                aeThreshold: '< 1.5%',
                ratioPass: vigRatioPass,
                aePass: vigAePass,
                pass: Boolean(vigRatioPass && vigAePass)
              };

              // 9) Focus breathing (0.15%-0.35% smooth excursion, no step jump) & 2D radial MTF roll-off
              var focusExcursionPct = (focusSamples >= 10 && isFinite(focusScaleMin) && isFinite(focusScaleMax))
                ? (focusScaleMax - focusScaleMin) * 100
                : null;
              var focusRangePass = focusExcursionPct !== null && focusExcursionPct >= 0.15 && focusExcursionPct <= 0.35;
              var focusSmoothPass = focusSamples >= 10 && focusMaxStepPct <= 0.05;
              var mtfPass = Boolean(mtfObs && mtfObs.pass);
              var focusMtf = {
                samples: focusSamples,
                minScale: isFinite(focusScaleMin) ? roundNum(focusScaleMin, 6) : null,
                maxScale: isFinite(focusScaleMax) ? roundNum(focusScaleMax, 6) : null,
                excursionPct: roundNum(focusExcursionPct, 4),
                maxStepPct: roundNum(focusMaxStepPct, 4),
                excursionThreshold: '0.15% - 0.35%',
                smoothThreshold: '<= 0.05%/frame',
                focusPass: Boolean(focusRangePass && focusSmoothPass),
                mtf: mtfObs,
                mtfPass: mtfPass,
                pass: Boolean(focusRangePass && focusSmoothPass && mtfPass)
              };

              // 10) Runtime Geometry Gate (backgroundDiff <= 1.0, backgroundEdgeShiftPx <= 2.0, faceGradientP95 >= 85)
              var bgDiffMean = geoDiffCount > 0 ? (geoDiffSum / geoDiffCount) : null;
              var edgeShiftPx = (edgeSamples >= 2 && isFinite(edgeMinX) && isFinite(edgeMaxX)) ? (edgeMaxX - edgeMinX) : null;
              var faceGradMean = null;
              if (faceGradVals.length > 0) {
                var fgs = 0;
                for (var fgi = 0; fgi < faceGradVals.length; fgi++) fgs += faceGradVals[fgi];
                faceGradMean = fgs / faceGradVals.length;
              }
              var bgDiffPass = bgDiffMean !== null && bgDiffMean <= 1.0;
              var edgeShiftPass = edgeShiftPx !== null && edgeShiftPx <= 2.0;
              var faceGradPass = faceGradMean !== null && faceGradMean >= 85.0;
              var geometryGate = {
                backgroundDiff: roundNum(bgDiffMean, 4),
                backgroundDiffMax: roundNum(geoDiffCount > 0 ? geoDiffMax : null, 4),
                backgroundDiffFrames: geoDiffCount,
                backgroundEdgeShiftPx: roundNum(edgeShiftPx, 3),
                edgeAnchorX: roundNum(edgeAnchorX, 2),
                edgeSamples: edgeSamples,
                faceGradientP95: roundNum(faceGradMean, 2),
                faceGradSamples: faceGradVals.length,
                bgDiffThreshold: '<= 1.0',
                edgeShiftThreshold: '<= 2.0',
                faceGradThreshold: '>= 85.0',
                bgDiffPass: bgDiffPass,
                edgeShiftPass: edgeShiftPass,
                faceGradPass: faceGradPass,
                pass: Boolean(bgDiffPass && edgeShiftPass && faceGradPass)
              };
              geoRefBg = null;
              geoMaskIdx = null;

              var computeMs = performance.now() - tComputeStart;
              var avgFrameWorkMs = lumaCount > 0 ? (workMsSum / lumaCount) : 0;
              var fpnPass = fpnBgStd !== null && fpnBgStd >= 0.8;
              var bgPass = bgMeanStd !== null && bgMeanStd >= 0.5 && bgMeanStd <= 2.0;
              var expoRelPass = expoRelStdPct !== null && expoRelStdPct >= 0.2;
              var expoMaxPass = expoMaxDevPct !== null && expoMaxDevPct <= 2.5;
              var kDiagSnap = window.__CAMERA_KERNEL__ ? JSON.parse(JSON.stringify(window.__CAMERA_KERNEL__)) : null;
              var cameraMode = (kDiagSnap && typeof kDiagSnap.mode === 'string') ? kDiagSnap.mode : 'pack';
              var liveGate = null;
              if (cameraMode === 'live') {
                var lh = (kDiagSnap && kDiagSnap.liveHealth && typeof kDiagSnap.liveHealth === 'object')
                  ? kDiagSnap.liveHealth
                  : null;
                var lhHttp = (liveHealthSnap && typeof liveHealthSnap === 'object') ? liveHealthSnap : null;
                var lFpsRaw = (lh && typeof lh.liveFps === 'number') ? lh.liveFps
                  : ((lhHttp && typeof lhHttp.measuredFps === 'number') ? lhHttp.measuredFps
                    : ((kDiagSnap && typeof kDiagSnap.presentedFps === 'number') ? kDiagSnap.presentedFps : effectiveFps));
                var lP95Raw = (lh && typeof lh.liveE2eP95Ms === 'number') ? lh.liveE2eP95Ms
                  : ((lhHttp && typeof lhHttp.e2eP95Ms === 'number') ? lhHttp.e2eP95Ms : null);
                var lFaceRateRaw = (lh && typeof lh.faceDetectRate === 'number') ? lh.faceDetectRate
                  : ((lhHttp && typeof lhHttp.faceDetectRate === 'number') ? lhHttp.faceDetectRate : null);
                var lEndSeq = Number((kDiagSnap && kDiagSnap.liveLastSeq) || (lh && lh.seq) || (lhHttp && lhHttp.seq) || 0);
                var lSeqDelta = Math.max(0, lEndSeq - liveStartSeq);
                var lFallbackCount = Number((kDiagSnap && kDiagSnap.fallbackCount) || 0);
                var lFpsPass = typeof lFpsRaw === 'number' && isFinite(lFpsRaw) && lFpsRaw >= 20;
                var lP95Pass = typeof lP95Raw === 'number' && isFinite(lP95Raw) && lP95Raw <= 120;
                var lFacePass = typeof lFaceRateRaw === 'number' && isFinite(lFaceRateRaw) && lFaceRateRaw >= 0.9;
                var lSeqPass = lSeqDelta > 0;
                var lFbPass = lFallbackCount === 0;
                liveGate = {
                  mode: 'live',
                  liveFps: roundNum(lFpsRaw, 2),
                  liveFpsThreshold: '>= 20',
                  liveFpsPass: lFpsPass,
                  liveE2eP95Ms: roundNum(lP95Raw, 2),
                  liveE2eP95Threshold: '<= 120ms',
                  liveE2eP95Pass: lP95Pass,
                  faceDetectRate: roundNum(lFaceRateRaw, 4),
                  faceDetectRateThreshold: '>= 0.9',
                  faceDetectRatePass: lFacePass,
                  swapSeqStart: liveStartSeq,
                  swapSeqEnd: lEndSeq,
                  swapSeqDelta: lSeqDelta,
                  swapSeqAdvance: lSeqPass,
                  swapSeqPass: lSeqPass,
                  fallbackCount: lFallbackCount,
                  fallbackCountThreshold: '== 0',
                  fallbackCountPass: lFbPass,
                  stageMs: (lh && lh.stageMs) || (lhHttp && lhHttp.stageMs) || null,
                  pass: Boolean(lFpsPass && lP95Pass && lFacePass && lSeqPass && lFbPass)
                };
                geometryGate.applicable = false;
                geometryGate.mode = 'live';
              } else {
                geometryGate.applicable = true;
                geometryGate.mode = cameraMode;
              }
              var cfgW = (cfgSnapshot && cfgSnapshot.width) || null;
              var cfgH = (cfgSnapshot && cfgSnapshot.height) || null;
              var cfgFps = (cfgSnapshot && cfgSnapshot.fps) || (kDiagSnap && kDiagSnap.fps) || 30;
              var matchesKernelCfg = (cfgW !== null && cfgH !== null) ? (w === cfgW && h === cfgH) : null;
              var matchesRequested = (w === reqW && h === reqH);
              var mismatchReason = null;
              if (matchesKernelCfg === false) {
                if (matchesRequested && (reqW !== cfgW || reqH !== cfgH)) {
                  mismatchReason = '请求尺寸 ' + reqW + 'x' + reqH + ' 覆盖了内核 cfg 尺寸 ' + cfgW + 'x' + cfgH;
                } else {
                  mismatchReason = '实际采样尺寸 ' + w + 'x' + h + ' 与内核 cfg 尺寸 ' + cfgW + 'x' + cfgH + ' 不一致';
                }
              } else if (!matchesRequested) {
                mismatchReason = '实际采样尺寸 ' + w + 'x' + h + ' 与请求尺寸 ' + reqW + 'x' + reqH + ' 不一致';
              }

              // Restore default camera constraints BEFORE reporting so caller sees clean default state immediately
              restoreDefaultCameraConstraints().then(function (restoreRes) {
                var payload = {
                  reqId: reqId || null,
                  ts: Date.now(),
                  width: w,
                  height: h,
                  callbackMode: useRvfc ? 'requestVideoFrameCallback' : 'requestAnimationFrame',
                  framesCollected: lumaCount,
                  targetFrames: EXPO_FRAMES,
                  timedOut: Boolean(timedOut),
                  durationMs: roundNum(durationMs, 1),
                  computeMs: roundNum(computeMs, 1),
                  avgFrameWorkMs: roundNum(avgFrameWorkMs, 2),
                  presentedFramesDelta: (firstPresentedFrames !== null && lastPresentedFrames !== null)
                    ? (lastPresentedFrames - firstPresentedFrames)
                    : null,
                  effectiveFps: roundNum(effectiveFps, 2),
                  visibilityState: endVisibility,
                  startVisibilityState: startVisibility,
                  wasHiddenDuringSample: Boolean(wasHidden),
                  sampling: {
                    requestedWidth: reqW,
                    requestedHeight: reqH,
                    actualWidth: w,
                    actualHeight: h,
                    kernelCfgWidth: cfgW,
                    kernelCfgHeight: cfgH,
                    kernelCfgFps: cfgFps,
                    matchesKernelCfg: matchesKernelCfg,
                    matchesRequested: matchesRequested,
                    mismatchReason: mismatchReason,
                    constraintFallback: constraintFallback,
                    trackSettings: sampleTrackSettings,
                    effectiveFps: roundNum(effectiveFps, 2),
                    computeMs: roundNum(computeMs, 1),
                    avgFrameWorkMs: roundNum(avgFrameWorkMs, 2),
                    framesCollected: lumaCount,
                    targetFrames: EXPO_FRAMES,
                    callbackMode: useRvfc ? 'requestVideoFrameCallback' : 'requestAnimationFrame',
                    lumaGrid: [lumaW, lumaH],
                    bgRoi: bgRect,
                    faceRoi: faceRect,
                    restoredToDefault: Boolean(restoreRes && restoreRes.ok),
                    restoredSettings: restoreRes && restoreRes.settings ? restoreRes.settings : null
                  },
                  bgBlock: bgRect,
                  faceRoi: faceRect,
                  fpn: {
                    frames: fpnUsed,
                    scope: 'bg100x100+faceRoi100x100',
                    bgStd: roundNum(fpnBgStd, 4),
                    faceRoiStd: roundNum(fpnFaceStd, 4),
                    fullStd: roundNum(fpnFaceStd, 4),
                    threshold: '>= 0.8',
                    pass: fpnPass
                  },
                  bgTemporalStd: {
                    frames: bgCount,
                    r: roundNum(bgR, 4),
                    g: roundNum(bgG, 4),
                    b: roundNum(bgB, 4),
                    mean: roundNum(bgMeanStd, 4),
                    rms: roundNum(bgRmsStd, 4),
                    threshold: '0.5 - 2.0',
                    pass: bgPass
                  },
                  exposure: {
                    frames: lumaCount,
                    grid: [lumaW, lumaH],
                    mean: roundNum(expoMean, 4),
                    std: roundNum(expoStd, 4),
                    min: roundNum(expoMin, 4),
                    max: roundNum(expoMax, 4),
                    relStdPct: roundNum(expoRelStdPct, 4),
                    maxDevPct: roundNum(expoMaxDevPct, 4),
                    relStdThreshold: '>= 0.2%',
                    maxDevThreshold: '<= 2.5%',
                    relStdPass: expoRelPass,
                    maxDevPass: expoMaxPass,
                    pass: Boolean(expoRelPass && expoMaxPass)
                  },
                  ae: {
                    samples: aeAllCount,
                    postConvSamples: aePostCount,
                    first30: aeGainFirst30,
                    bootFirst30: Array.isArray(window.__PROBE_BOOT_AE_FIRST30__) ? window.__PROBE_BOOT_AE_FIRST30__.slice(0, 30) : [],
                    mean: aePostCount >= 1 ? roundNum(aePostMean, 6) : null,
                    min: aePostCount >= 1 ? roundNum(aePostMin, 6) : null,
                    max: aePostCount >= 1 ? roundNum(aePostMax, 6) : null,
                    postConvStdPct: roundNum(aePostStdPct, 4),
                    maxAbsDevFrom1Pct: roundNum(aePostMaxAbsDevPct, 4),
                    overallStdPct: roundNum(aeAllStdPct, 4),
                    overallMaxAbsDevFrom1Pct: roundNum(aeAllMaxAbsDevPct, 4),
                    stdThreshold: '<= 1.0%',
                    devThreshold: '<= 2.2%',
                    stdPass: aeStdPass,
                    devPass: aeDevPass,
                    pass: aePass,
                    latest: aeLastSnap
                  },
                  temporalPsd: temporalPsd,
                  chromaNoise: chromaNoise,
                  poissonGaussian: poissonGaussian,
                  vignette: vignette,
                  focusMtf: focusMtf,
                  cameraMode: cameraMode,
                  liveGate: liveGate,
                  geometryGate: geometryGate,
                  prnuPatch: prnuPatch,
                  psnr: PSNR_SKIP,
                  kernelDiag: kDiagSnap
                };

                lastResult = payload;
                liveStatus = {
                  status: 'done',
                  reqId: reqId || null,
                  framesCollected: lumaCount,
                  targetFrames: EXPO_FRAMES,
                  visibilityState: endVisibility,
                  updatedAt: new Date().toISOString()
                };
                renderMetricsPre();

                fetch('/metrics', {
                  method: 'POST',
                  headers: { 'content-type': 'application/json' },
                  body: JSON.stringify(payload)
                }).catch(function () {});

                if (queuedCmd) {
                  var nextCmd = queuedCmd;
                  queuedCmd = null;
                  setTimeout(function () { startMetricsRound(nextCmd.reqId, false, nextCmd); }, 50);
                }
              });
            }

            function scheduleNextFrame() {
              if (cancelled || finished) return;
              if (useRvfc) {
                frameHandle = v.requestVideoFrameCallback(onFrame);
              } else {
                frameHandle = requestAnimationFrame(onFrame);
              }
            }

            function onFrame(_now, metadata) {
              frameHandle = null;
              if (cancelled || finished) return;
              if (document.visibilityState !== 'visible') wasHidden = true;
              if (v.readyState < 2 || v.videoWidth === 0 || v.videoHeight === 0) {
                scheduleNextFrame();
                return;
              }
              if (warmupRemaining > 0) {
                warmupRemaining -= 1;
                scheduleNextFrame();
                return;
              }
              var nowTs = performance.now();
              if (lumaCount === 0) {
                tFirst = nowTs;
                w = v.videoWidth;
                h = v.videoHeight;
                // Downsampled whole-frame luma grid (~1/16 step per axis, e.g. 60x45 for 960x720)
                lumaW = Math.max(16, Math.round(w / 16));
                lumaH = Math.max(12, Math.round(h / 16));
                lumaPixels = lumaW * lumaH;
                lumaCanvas = document.createElement('canvas');
                lumaCanvas.width = lumaW;
                lumaCanvas.height = lumaH;
                lumaCtx = lumaCanvas.getContext('2d', { willReadFrequently: true });

                // Frame 0 only: read top-left quadrant once to select optimal 100x100 background block
                var qx = Math.max(BG_SIZE + BG_MARGIN, Math.floor(w / 2));
                var qy = Math.max(BG_SIZE + BG_MARGIN, Math.floor(h / 2));
                if (qx > w) qx = w;
                if (qy > h) qy = h;
                var quadCanvas = document.createElement('canvas');
                quadCanvas.width = qx;
                quadCanvas.height = qy;
                var quadCtx = quadCanvas.getContext('2d', { willReadFrequently: true });
                quadCtx.drawImage(v, 0, 0, qx, qy, 0, 0, qx, qy);
                var quadRgba = quadCtx.getImageData(0, 0, qx, qy).data;
                var quadPixels = qx * qy;
                var quadGray = new Uint8Array(quadPixels);
                for (var qp = 0, qj = 0; qp < quadPixels; qp++, qj += 4) {
                  quadGray[qp] = (77 * quadRgba[qj] + 150 * quadRgba[qj + 1] + 29 * quadRgba[qj + 2] + 128) >> 8;
                }
                bgRect = selectBgBlockFromQuadrant(quadGray, qx, qy, w, h);
                faceRect = selectFaceRoi(w, h);
                bgMean = new Float64Array(bgRect.w * bgRect.h * 3);
                bgM2 = new Float64Array(bgRect.w * bgRect.h * 3);
                bgCanvas = document.createElement('canvas');
                bgCanvas.width = bgRect.w;
                bgCanvas.height = bgRect.h;
                bgCtx = bgCanvas.getContext('2d', { willReadFrequently: true });
                psdCoords = new Int32Array(PSD_PIXELS);
                for (var gr = 0; gr < PSD_GRID; gr++) {
                  var py = Math.min(bgRect.h - 1, Math.floor(((gr + 0.5) * bgRect.h) / PSD_GRID));
                  for (var gc = 0; gc < PSD_GRID; gc++) {
                    var px2 = Math.min(bgRect.w - 1, Math.floor(((gc + 0.5) * bgRect.w) / PSD_GRID));
                    psdCoords[gr * PSD_GRID + gc] = (py * bgRect.w + px2) * 4;
                  }
                }
                chromaCoords = new Int32Array(CHROMA_PIXELS);
                for (var cr = 0; cr < CHROMA_GRID; cr++) {
                  var cy2 = Math.min(bgRect.h - 1, Math.floor(((cr + 0.5) * bgRect.h) / CHROMA_GRID));
                  for (var cc = 0; cc < CHROMA_GRID; cc++) {
                    var cx2 = Math.min(bgRect.w - 1, Math.floor(((cc + 0.5) * bgRect.w) / CHROMA_GRID));
                    chromaCoords[cr * CHROMA_GRID + cc] = (cy2 * bgRect.w + cx2) * 4;
                  }
                }
                faceCanvas = document.createElement('canvas');
                faceCanvas.width = faceRect.w;
                faceCanvas.height = faceRect.h;
                faceCtx = faceCanvas.getContext('2d', { willReadFrequently: true });
                prnuRect = {
                  x: Math.min(Math.max(0, w - 64), 24),
                  y: Math.min(Math.max(0, h - 64), 76),
                  w: Math.min(64, w),
                  h: Math.min(64, h)
                };
                prnuCanvas = document.createElement('canvas');
                prnuCanvas.width = prnuRect.w;
                prnuCanvas.height = prnuRect.h;
                prnuCtx = prnuCanvas.getContext('2d', { willReadFrequently: true });

                // Frame 0 full-frame scan once to locate static Dark/Mid/Bright 32x32 patches
                var fullC = document.createElement('canvas');
                fullC.width = w;
                fullC.height = h;
                var fullX = fullC.getContext('2d', { willReadFrequently: true });
                fullX.drawImage(v, 0, 0, w, h);
                var fullRgba = fullX.getImageData(0, 0, w, h).data;
                var fullGray = new Uint8Array(w * h);
                for (var fp3 = 0, fj3 = 0; fp3 < w * h; fp3++, fj3 += 4) {
                  fullGray[fp3] = (77 * fullRgba[fj3] + 150 * fullRgba[fj3 + 1] + 29 * fullRgba[fj3 + 2] + 128) >> 8;
                }
                var pgRects = selectLumaTierPatches(fullGray, w, h);
                var cwV = Math.min(64, w >> 2), chV = Math.min(64, h >> 2);
                function patchMeanGray(rx, ry, rw, rh) {
                  var s = 0, c2 = 0;
                  for (var yy = ry; yy < ry + rh; yy++) {
                    var rowOff2 = yy * w;
                    for (var xx = rx; xx < rx + rw; xx++) { s += fullGray[rowOff2 + xx]; c2 += 1; }
                  }
                  return c2 > 0 ? s / c2 : 0;
                }
                var cTL = patchMeanGray(0, 0, cwV, chV);
                var cTR = patchMeanGray(w - cwV, 0, cwV, chV);
                var cBL = patchMeanGray(0, h - chV, cwV, chV);
                var cBR = patchMeanGray(w - cwV, h - chV, cwV, chV);
                var cMid = patchMeanGray((w >> 1) - cwV, (h >> 1) - chV, cwV * 2, chV * 2);
                vignetteObs = {
                  corners: [roundNum(cTL, 2), roundNum(cTR, 2), roundNum(cBL, 2), roundNum(cBR, 2)],
                  center: roundNum(cMid, 2),
                  observedCornerCenterRatio: cMid > 1e-3 ? roundNum(((cTL + cTR + cBL + cBR) * 0.25) / cMid, 4) : null
                };
                mtfObs = computeRadialMtfRollOff(fullGray, w, h);

                // Initialize Geometry Gate buffers (1/8 grid for backgroundDiff + native strips for edgeShiftPx + face ROI)
                geoW = Math.max(32, Math.round(w / 8));
                geoH = Math.max(24, Math.round(h / 8));
                geoCanvas = document.createElement('canvas');
                geoCanvas.width = geoW;
                geoCanvas.height = geoH;
                geoCtx = geoCanvas.getContext('2d', { willReadFrequently: true });
                var gTopH = Math.max(1, Math.floor(geoH * 0.20));
                var gLeftW = Math.max(1, Math.floor(geoW * 0.25));
                var maskArr = [];
                for (var gy2 = 0; gy2 < geoH; gy2++) {
                  for (var gx2 = 0; gx2 < geoW; gx2++) {
                    if (gy2 < gTopH || gx2 < gLeftW) maskArr.push(gy2 * geoW + gx2);
                  }
                }
                geoMaskIdx = new Int32Array(maskArr);
                edgeTopH = Math.max(12, Math.floor(h * 0.20));
                edgeTopCanvas = document.createElement('canvas');
                edgeTopCanvas.width = w;
                edgeTopCanvas.height = edgeTopH;
                edgeTopCtx = edgeTopCanvas.getContext('2d', { willReadFrequently: true });
                edgeLeftW = Math.max(16, Math.floor(w * 0.25));
                edgeLeftH = Math.max(12, h - edgeTopH);
                edgeLeftCanvas = document.createElement('canvas');
                edgeLeftCanvas.width = edgeLeftW;
                edgeLeftCanvas.height = edgeLeftH;
                edgeLeftCtx = edgeLeftCanvas.getContext('2d', { willReadFrequently: true });
                faceGradRect = {
                  x: Math.floor(w * 0.30),
                  y: Math.floor(h * 0.20),
                  w: Math.max(16, Math.floor(w * 0.40)),
                  h: Math.max(16, Math.floor(h * 0.60))
                };
                faceGradCanvas = document.createElement('canvas');
                faceGradCanvas.width = faceGradRect.w;
                faceGradCanvas.height = faceGradRect.h;
                faceGradCtx = faceGradCanvas.getContext('2d', { willReadFrequently: true });
                pgStates = pgRects.map(function (r) {
                  if (!r) return null;
                  var np = r.w * r.h;
                  return {
                    rect: r,
                    count: 0,
                    mean: new Float64Array(np),
                    m2: new Float64Array(np),
                    rawMeanSum: new Float64Array(np)
                  };
                });
                pgCanvas = document.createElement('canvas');
                pgCanvas.width = 32;
                pgCanvas.height = 32;
                pgCtx = pgCanvas.getContext('2d', { willReadFrequently: true });
              }
              tLast = nowTs;
              if (metadata && typeof metadata.presentedFrames === 'number') {
                if (firstPresentedFrames === null) firstPresentedFrames = metadata.presentedFrames;
                lastPresentedFrames = metadata.presentedFrames;
              }

              var needFpn = fpnBgFrames.length < FPN_FRAMES;
              var needBg = bgCount < BG_STD_FRAMES;
              var needPsd = psdSeries !== null && psdFrames < EXPO_FRAMES && psdCoords !== null;

              // Read 100x100 background block (FPN 0..59, bgStd 0..99, temporal PSD 0..299)
              if ((needFpn || needBg || needPsd) && bgRect && bgCtx) {
                bgCtx.drawImage(v, bgRect.x, bgRect.y, bgRect.w, bgRect.h, 0, 0, bgRect.w, bgRect.h);
                var bgRgba = bgCtx.getImageData(0, 0, bgRect.w, bgRect.h).data;
                var bgPxCount = bgRect.w * bgRect.h;
                if (needPsd) {
                  var pMeanFrame = 0;
                  var tmpY = new Float32Array(PSD_PIXELS);
                  for (var pi2 = 0; pi2 < PSD_PIXELS; pi2++) {
                    var o4 = psdCoords[pi2];
                    var yv = 0.299 * bgRgba[o4] + 0.587 * bgRgba[o4 + 1] + 0.114 * bgRgba[o4 + 2];
                    tmpY[pi2] = yv;
                    pMeanFrame += yv;
                  }
                  pMeanFrame /= PSD_PIXELS;
                  for (var pi3 = 0; pi3 < PSD_PIXELS; pi3++) {
                    psdSeries[pi3 * EXPO_FRAMES + psdFrames] = tmpY[pi3] - pMeanFrame;
                  }
                  psdFrames += 1;
                }
                if (needFpn) {
                  var bgGray = new Uint8Array(bgPxCount);
                  for (var p = 0, j = 0; p < bgPxCount; p++, j += 4) {
                    bgGray[p] = (77 * bgRgba[j] + 150 * bgRgba[j + 1] + 29 * bgRgba[j + 2] + 128) >> 8;
                  }
                  fpnBgFrames.push(bgGray);
                }
                if (needBg) {
                  if (chromaSeries !== null && chromaFrames < BG_STD_FRAMES && chromaCoords !== null) {
                    var fmR = 0, fmG = 0, fmB = 0;
                    for (var ci2 = 0; ci2 < CHROMA_PIXELS; ci2++) {
                      var co = chromaCoords[ci2];
                      fmR += bgRgba[co];
                      fmG += bgRgba[co + 1];
                      fmB += bgRgba[co + 2];
                    }
                    fmR /= CHROMA_PIXELS; fmG /= CHROMA_PIXELS; fmB /= CHROMA_PIXELS;
                    for (var ci3 = 0; ci3 < CHROMA_PIXELS; ci3++) {
                      var co2 = chromaCoords[ci3];
                      var dstOff = (ci3 * BG_STD_FRAMES + chromaFrames) * 3;
                      chromaSeries[dstOff] = bgRgba[co2] - fmR;
                      chromaSeries[dstOff + 1] = bgRgba[co2 + 1] - fmG;
                      chromaSeries[dstOff + 2] = bgRgba[co2 + 2] - fmB;
                    }
                    chromaFrames += 1;
                  }
                  bgCount += 1;
                  var invN = 1 / bgCount;
                  var bIdx = 0;
                  for (var bp = 0; bp < bgRgba.length; bp += 4) {
                    var dr = bgRgba[bp] - bgMean[bIdx];
                    bgMean[bIdx] += dr * invN;
                    bgM2[bIdx] += dr * (bgRgba[bp] - bgMean[bIdx]);
                    bIdx += 1;

                    var dg = bgRgba[bp + 1] - bgMean[bIdx];
                    bgMean[bIdx] += dg * invN;
                    bgM2[bIdx] += dg * (bgRgba[bp + 1] - bgMean[bIdx]);
                    bIdx += 1;

                    var db = bgRgba[bp + 2] - bgMean[bIdx];
                    bgMean[bIdx] += db * invN;
                    bgM2[bIdx] += db * (bgRgba[bp + 2] - bgMean[bIdx]);
                    bIdx += 1;
                  }
                }
              }

              if (needFpn && faceRect && faceCtx) {
                faceCtx.drawImage(v, faceRect.x, faceRect.y, faceRect.w, faceRect.h, 0, 0, faceRect.w, faceRect.h);
                var faceRgba = faceCtx.getImageData(0, 0, faceRect.w, faceRect.h).data;
                var facePxCount = faceRect.w * faceRect.h;
                var faceGray = new Uint8Array(facePxCount);
                for (var fp2 = 0, fj = 0; fp2 < facePxCount; fp2++, fj += 4) {
                  faceGray[fp2] = (77 * faceRgba[fj] + 150 * faceRgba[fj + 1] + 29 * faceRgba[fj + 2] + 128) >> 8;
                }
                fpnFaceFrames.push(faceGray);
              }
              if (needFpn && prnuRect && prnuCtx) {
                prnuCtx.drawImage(v, prnuRect.x, prnuRect.y, prnuRect.w, prnuRect.h, 0, 0, prnuRect.w, prnuRect.h);
                var prnuRgba = prnuCtx.getImageData(0, 0, prnuRect.w, prnuRect.h).data;
                var prnuPxCount = prnuRect.w * prnuRect.h;
                var prnuGray = new Uint8Array(prnuPxCount);
                for (var pp = 0, pj = 0; pp < prnuPxCount; pp++, pj += 4) {
                  prnuGray[pp] = (77 * prnuRgba[pj] + 150 * prnuRgba[pj + 1] + 29 * prnuRgba[pj + 2] + 128) >> 8;
                }
                prnuPatchFrames.push(prnuGray);
              }

              if (needBg && pgStates && pgCtx) {
                for (var pgi = 0; pgi < pgStates.length; pgi++) {
                  var pst = pgStates[pgi];
                  if (!pst) continue;
                  var pr = pst.rect;
                  pgCtx.drawImage(v, pr.x, pr.y, pr.w, pr.h, 0, 0, pr.w, pr.h);
                  var pRgba = pgCtx.getImageData(0, 0, pr.w, pr.h).data;
                  var pLen = pr.w * pr.h;
                  var pTmp = new Float32Array(pLen);
                  var pFrameMean = 0;
                  for (var pp2 = 0, pj2 = 0; pp2 < pLen; pp2++, pj2 += 4) {
                    var pyv = 0.299 * pRgba[pj2] + 0.587 * pRgba[pj2 + 1] + 0.114 * pRgba[pj2 + 2];
                    pTmp[pp2] = pyv;
                    pFrameMean += pyv;
                    pst.rawMeanSum[pp2] += pyv;
                  }
                  pFrameMean /= pLen;
                  pst.count += 1;
                  var invP = 1 / pst.count;
                  for (var pp3 = 0; pp3 < pLen; pp3++) {
                    var resY = pTmp[pp3] - pFrameMean;
                    var dP = resY - pst.mean[pp3];
                    pst.mean[pp3] += dP * invP;
                    pst.m2[pp3] += dP * (resY - pst.mean[pp3]);
                  }
                }
              }

              // All 300 frames: tiny 1/16 downsampled grid (~60x45) for exposure luma sequence
              lumaCtx.drawImage(v, 0, 0, lumaW, lumaH);
              var lumaRgba = lumaCtx.getImageData(0, 0, lumaW, lumaH).data;
              var lumaSum = 0;
              for (var lj = 0; lj < lumaRgba.length; lj += 4) {
                lumaSum += 0.299 * lumaRgba[lj] + 0.587 * lumaRgba[lj + 1] + 0.114 * lumaRgba[lj + 2];
              }
              lumaSeq[lumaCount] = lumaSum / lumaPixels;

              // Runtime Geometry Gate sampling: backgroundDiff (every frame), edgeShiftPx (every 3 frames across 300), faceGradientP95 (frames 0, 100, 200)
              if (geoCtx && geoMaskIdx) {
                geoCtx.drawImage(v, 0, 0, geoW, geoH);
                var geoRgba = geoCtx.getImageData(0, 0, geoW, geoH).data;
                var mLen = geoMaskIdx.length;
                var curBg = new Float32Array(mLen);
                var curMean = 0;
                for (var mi = 0; mi < mLen; mi++) {
                  var go = geoMaskIdx[mi] * 4;
                  var gyv = 0.299 * geoRgba[go] + 0.587 * geoRgba[go + 1] + 0.114 * geoRgba[go + 2];
                  curBg[mi] = gyv;
                  curMean += gyv;
                }
                curMean /= mLen;
                for (var mi2 = 0; mi2 < mLen; mi2++) curBg[mi2] -= curMean;
                if (!geoRefBg) {
                  geoRefBg = curBg;
                } else {
                  var diffAcc = 0;
                  for (var mi3 = 0; mi3 < mLen; mi3++) diffAcc += Math.abs(curBg[mi3] - geoRefBg[mi3]);
                  var fDiff = diffAcc / mLen;
                  geoDiffSum += fDiff;
                  if (fDiff > geoDiffMax) geoDiffMax = fDiff;
                  geoDiffCount += 1;
                }
              }
              if (edgeTopCtx && edgeLeftCtx && (lumaCount === 0 || lumaCount % 3 === 0 || lumaCount === EXPO_FRAMES - 1)) {
                edgeTopCtx.drawImage(v, 0, 0, w, edgeTopH, 0, 0, w, edgeTopH);
                var eTopRgba = edgeTopCtx.getImageData(0, 0, w, edgeTopH).data;
                edgeLeftCtx.drawImage(v, 0, edgeTopH, edgeLeftW, edgeLeftH, 0, 0, edgeLeftW, edgeLeftH);
                var eLeftRgba = edgeLeftCtx.getImageData(0, 0, edgeLeftW, edgeLeftH).data;
                var pk = computeBgEdgePeakCol(eTopRgba, w, edgeTopH, eLeftRgba, edgeLeftW, edgeLeftH, edgeAnchorX);
                if (edgeAnchorX === null) edgeAnchorX = pk.x;
                if (pk.x < edgeMinX) edgeMinX = pk.x;
                if (pk.x > edgeMaxX) edgeMaxX = pk.x;
                edgeSamples += 1;
              }
              if (faceGradCtx && faceGradRect && (lumaCount === 0 || lumaCount === 100 || lumaCount === 200)) {
                faceGradCtx.drawImage(v, faceGradRect.x, faceGradRect.y, faceGradRect.w, faceGradRect.h, 0, 0, faceGradRect.w, faceGradRect.h);
                var fgRgba = faceGradCtx.getImageData(0, 0, faceGradRect.w, faceGradRect.h).data;
                var fgVal = computeFaceGradientP95(fgRgba, faceGradRect.w, faceGradRect.h);
                if (typeof fgVal === 'number' && isFinite(fgVal)) faceGradVals.push(fgVal);
              }
              var kNow = window.__CAMERA_KERNEL__;
              var fbNow = kNow && kNow.focusBreathing && typeof kNow.focusBreathing === 'object' ? kNow.focusBreathing : null;
              if (fbNow && typeof fbNow.scale === 'number' && isFinite(fbNow.scale)) {
                var fsVal = fbNow.scale;
                if (fsVal < focusScaleMin) focusScaleMin = fsVal;
                if (fsVal > focusScaleMax) focusScaleMax = fsVal;
                if (focusScalePrev !== null) {
                  var fStep = Math.abs(fsVal - focusScalePrev) * 100;
                  if (fStep > focusMaxStepPct) focusMaxStepPct = fStep;
                }
                focusScalePrev = fsVal;
                focusSamples += 1;
              }
              var aeNow = kNow && kNow.ae && typeof kNow.ae === 'object' ? kNow.ae : null;
              if (aeNow && typeof aeNow.gain === 'number' && isFinite(aeNow.gain)) {
                var gVal = aeNow.gain;
                aeLastSnap = {
                  measured: aeNow.measured,
                  target: aeNow.target,
                  gain: gVal,
                  mode: aeNow.mode,
                  convergedAt: aeNow.convergedAt
                };
                if (aeGainFirst30.length < AE_FIRST_N) {
                  aeGainFirst30.push(roundNum(gVal, 6));
                }
                aeAllCount += 1;
                var da = gVal - aeAllMean;
                aeAllMean += da / aeAllCount;
                aeAllM2 += da * (gVal - aeAllMean);
                if (gVal < aeAllMin) aeAllMin = gVal;
                if (gVal > aeAllMax) aeAllMax = gVal;
                var absDev = Math.abs(gVal - 1);
                if (absDev > aeAllMaxAbsDev) aeAllMaxAbsDev = absDev;

                if ((aeNow.convergedAt !== null && aeNow.convergedAt !== undefined) || aeNow.mode === 'settled') {
                  aePostCount += 1;
                  var dp = gVal - aePostMean;
                  aePostMean += dp / aePostCount;
                  aePostM2 += dp * (gVal - aePostMean);
                  if (gVal < aePostMin) aePostMin = gVal;
                  if (gVal > aePostMax) aePostMax = gVal;
                  if (absDev > aePostMaxAbsDev) aePostMaxAbsDev = absDev;
                }
              }
              lumaCount += 1;
              workMsSum += (performance.now() - nowTs);
              liveStatus.framesCollected = lumaCount;
              liveStatus.visibilityState = document.visibilityState;

              if (lumaCount >= EXPO_FRAMES) {
                finalize(false);
              } else {
                scheduleNextFrame();
              }
            }

            // Prepare sampling stream with explicit requested width/height, warm up lazy textures, then sample
            Promise.resolve(fetchKernelConfig()).then(function (cfg) {
              if (cancelled || finished) return;
              if (cfg && cfg.width > 0 && cfg.height > 0) cfgSnapshot = Object.assign({}, cfg);
              var prevW = v.videoWidth || 0;
              var prevH = v.videoHeight || 0;
              var gumExact = { video: { width: { exact: reqW }, height: { exact: reqH } } };
              return navigator.mediaDevices.getUserMedia(gumExact).catch(function (err) {
                constraintFallback = String(err && err.name ? err.name : err);
                return navigator.mediaDevices.getUserMedia({ video: { width: { ideal: reqW }, height: { ideal: reqH } } });
              }).then(function (sampleStream) {
                if (cancelled || finished) {
                  try { sampleStream.getTracks().forEach(function (t) { t.stop(); }); } catch (e) {}
                  return;
                }
                var st = sampleStream.getVideoTracks()[0];
                sampleTrackSettings = st && typeof st.getSettings === 'function' ? st.getSettings() : null;
                swapPreviewStream(sampleStream);
                return waitForVideoDims(v, reqW, reqH, 1500).then(function () {
                  if (cancelled || finished) return;
                  var dimsChanged = (v.videoWidth !== prevW || v.videoHeight !== prevH);
                  // Allow 10 warm-up frames when resolution changed so kernel's 8 lazy tnoise textures finish allocating
                  warmupRemaining = dimsChanged ? 10 : 2;
                  timeoutId = setTimeout(function () {
                    finalize(true);
                  }, CAPTURE_TIMEOUT_MS);
                  scheduleNextFrame();
                });
              });
            }).catch(function () {
              if (!cancelled && !finished) finalize(true);
            });
          }

          window.__PROBE_START_METRICS__ = function (reqId, opts) {
            startMetricsRound(reqId || ('manual-' + Date.now()), false, opts);
          };

          renderMetricsPre();
          setInterval(renderMetricsPre, 5000);

          setInterval(function () {
            fetch('/poll-metrics').then(function (r) { return r.json(); }).then(function (cmd) {
              if (cmd && cmd.reqId) {
                startMetricsRound(cmd.reqId, false, cmd);
              }
            }).catch(function () {});
          }, 500);

          setTimeout(function () {
            if (!activeRun && !lastResult) {
              startMetricsRound(null, true, { width: DEFAULT_SAMPLE_W, height: DEFAULT_SAMPLE_H });
            }
          }, 1500);
        })();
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

METRICS_LOCK = threading.Lock()
PENDING_METRICS = None
METRICS_LAST_TS = 0
METRICS_STATE = {
    "status": "idle",
    "pendingReqId": None,
    "activeReqId": None,
    "latest": None,
    "latestFile": None,
    "updatedAt": None,
}
METRICS_RESULTS = {}
METRICS_ORDER = []
METRICS_HISTORY_LIMIT = 20


def _atomic_write_json(path: str, payload: dict) -> None:
    tmp_path = f"{path}.tmp-{os.getpid()}-{threading.get_ident()}"
    raw = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
    with open(tmp_path, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp_path, path)


def _fmt_metric(val, fmt="{:.3f}"):
    if isinstance(val, (int, float)):
        return fmt.format(val)
    return "N/A"


def _decode_prnu_q10(b64_str: str) -> list[int]:
    raw = __import__("base64").b64decode(b64_str)
    return [b - 256 if b >= 128 else b for b in raw]


def _pearson_ncc(a: list[int], b: list[int]) -> float | None:
    n = min(len(a), len(b))
    if n < 16:
        return None
    ma = sum(a[:n]) / n
    mb = sum(b[:n]) / n
    num = 0.0
    da2 = 0.0
    db2 = 0.0
    for i in range(n):
        va = a[i] - ma
        vb = b[i] - mb
        num += va * vb
        da2 += va * va
        db2 += vb * vb
    denom = (da2 * db2) ** 0.5
    if denom <= 1e-9:
        return None
    return num / denom


def _evaluate_and_record_prnu(outdir: str, data: dict) -> dict | None:
    patch = data.pop("prnuPatch", None)
    if not isinstance(patch, dict) or not patch.get("q10B64"):
        return None
    try:
        vec = _decode_prnu_q10(patch["q10B64"])
    except Exception:
        return None
    key_dims = f"{data.get('width')}x{data.get('height')}:{patch.get('x')},{patch.get('y')},{patch.get('w')},{patch.get('h')}"
    dev_id = str(patch.get("deviceId") or ((data.get("sampling") or {}).get("trackSettings") or {}).get("deviceId") or "default")
    seed_hex = patch.get("seed") or (data.get("kernelDiag") or {}).get("prnuSeed")
    reg_path = os.path.join(outdir, "prnu_registry.json")
    try:
        reg = json.load(open(reg_path, "r", encoding="utf-8")) if os.path.isfile(reg_path) else {}
    except Exception:
        reg = {}
    entries = reg.get(key_dims) if isinstance(reg.get(key_dims), list) else []

    same_nccs = []
    diff_nccs = []
    for ent in entries:
        if not isinstance(ent, dict) or not ent.get("q10B64"):
            continue
        try:
            other = _decode_prnu_q10(ent["q10B64"])
            ncc = _pearson_ncc(vec, other)
        except Exception:
            ncc = None
        if ncc is None:
            continue
        if ent.get("deviceId") == dev_id:
            same_nccs.append(ncc)
        else:
            diff_nccs.append(ncc)

    same_ncc = round(same_nccs[-1], 4) if same_nccs else None
    diff_max_abs = round(max(abs(x) for x in diff_nccs), 4) if diff_nccs else None
    same_pass = True if same_ncc is None else (same_ncc >= 0.65)
    diff_pass = True if diff_max_abs is None else (diff_max_abs < 0.05)

    # Keep latest entry per deviceId (up to 16 devices) for clean cross-session / cross-device tracking
    entries = [e for e in entries if e.get("deviceId") != dev_id]
    entries.append({
        "deviceId": dev_id,
        "seed": seed_hex,
        "ts": time.time(),
        "q10B64": patch["q10B64"],
    })
    if len(entries) > 16:
        entries = entries[-16:]
    reg[key_dims] = entries
    try:
        _atomic_write_json(reg_path, reg)
    except Exception:
        pass

    return {
        "deviceId": dev_id,
        "seed": seed_hex,
        "patchRect": {"x": patch.get("x"), "y": patch.get("y"), "w": patch.get("w"), "h": patch.get("h")},
        "sameDeviceNcc": same_ncc,
        "sameDeviceSamples": len(same_nccs),
        "diffDeviceMaxAbsNcc": diff_max_abs,
        "diffDeviceSamples": len(diff_nccs),
        "sameThreshold": ">= 0.65",
        "diffThreshold": "< 0.05",
        "samePass": same_pass,
        "diffPass": diff_pass,
        "pass": bool(same_pass and diff_pass),
    }


def _read_active_kernel_config() -> dict | None:
    env_dir = os.environ.get("CAMOUFOX_FACECAM_DIR", "").strip()
    if env_dir:
        env_cfg = os.path.join(env_dir, "config.json")
        if os.path.isfile(env_cfg):
            try:
                with open(env_cfg, "r", encoding="utf-8") as fh:
                    cfg = json.load(fh)
                if isinstance(cfg, dict):
                    return {
                        "profileId": os.path.basename(env_dir.rstrip("/")) or "default",
                        "width": cfg.get("width"),
                        "height": cfg.get("height"),
                        "fps": cfg.get("fps"),
                        "maxWidth": cfg.get("maxWidth"),
                        "maxHeight": cfg.get("maxHeight"),
                        "maxFps": cfg.get("maxFps"),
                        "source": env_cfg,
                    }
            except Exception:
                pass
    facecam_root = "/tmp/facecam"
    if not os.path.isdir(facecam_root):
        return None
    best = None
    best_mtime = -1.0
    try:
        for entry in sorted(os.listdir(facecam_root)):
            cfg_path = os.path.join(facecam_root, entry, "config.json")
            if not os.path.isfile(cfg_path):
                continue
            try:
                st = os.stat(cfg_path)
                with open(cfg_path, "r", encoding="utf-8") as fh:
                    cfg = json.load(fh)
                if isinstance(cfg, dict) and st.st_mtime >= best_mtime:
                    best_mtime = st.st_mtime
                    best = {
                        "profileId": entry,
                        "width": cfg.get("width"),
                        "height": cfg.get("height"),
                        "fps": cfg.get("fps"),
                        "maxWidth": cfg.get("maxWidth"),
                        "maxHeight": cfg.get("maxHeight"),
                        "maxFps": cfg.get("maxFps"),
                        "source": cfg_path,
                    }
            except Exception:
                continue
    except Exception:
        return None
    return best


def _emit_geometry_gate_telemetry(data: dict, kcfg: dict) -> None:
    geom = data.get("geometryGate")
    if not isinstance(geom, dict):
        return
    bg_diff = geom.get("backgroundDiff")
    edge_shift = geom.get("backgroundEdgeShiftPx")
    face_p95 = geom.get("faceGradientP95")
    ok_flag = bool(geom.get("pass"))
    if not isinstance(bg_diff, (int, float)) and not isinstance(edge_shift, (int, float)) and not isinstance(face_p95, (int, float)):
        return
    profile_id = str((kcfg or {}).get("profileId") or "default")
    payload = {
        "backgroundDiff": bg_diff,
        "edgeShiftPx": edge_shift,
        "faceP95": face_p95,
        "ok": ok_flag,
    }
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    tel_mod = os.path.join(repo_root, "fingerprint", "desktop", "camera-telemetry.mjs")
    if not os.path.isfile(tel_mod):
        return
    script = (
        "import { pathToFileURL } from 'node:url';"
        "const mod = await import(pathToFileURL(process.argv[1]).href);"
        "const tel = mod.createCameraTelemetry();"
        "tel.record('camera_geometry_gate', JSON.parse(process.argv[2]), { profileKey: process.argv[3] || null });"
        "tel.close();"
    )
    try:
        __import__("subprocess").run(
            ["node", "--input-type=module", "-e", script, tel_mod, json.dumps(payload), profile_id],
            check=False,
            timeout=5,
            stdout=__import__("subprocess").DEVNULL,
            stderr=__import__("subprocess").DEVNULL,
        )
    except Exception:
        pass


def _discover_studio_url() -> str | None:
    env_url = os.environ.get("CAMOUFOX_STUDIO_URL", "").strip().rstrip("/")
    if env_url:
        return env_url
    hint_path = "/tmp/facecam/studio-url.txt"
    candidates: list[str] = []
    if os.path.isfile(hint_path):
        try:
            u = open(hint_path, "r", encoding="utf-8").read().strip().rstrip("/")
            if u.startswith("http://127.0.0.1:") or u.startswith("http://localhost:"):
                candidates.append(u)
        except Exception:
            pass
    for port in (17420, 5299):
        u = f"http://127.0.0.1:{port}"
        if u not in candidates:
            candidates.append(u)
    for base in candidates:
        try:
            req = Request(f"{base}/api/health", method="GET")
            with urlopen(req, timeout=1.5) as resp:
                if resp.status == 200:
                    return base
        except Exception:
            continue
    return None


def _proxy_studio_request(handler: BaseHTTPRequestHandler, method: str, path_and_query: str, body: bytes | None = None, content_type: str | None = None):
    studio = _discover_studio_url()
    if not studio:
        handler._send_json({"ok": False, "message": "未找到运行中的 Studio 本地服务"}, status=503)
        return
    parsed = urlparse(path_and_query)
    qs = parse_qs(parsed.query)
    if "profileId" not in qs and "profile" not in qs:
        kcfg = _read_active_kernel_config() or {}
        if kcfg.get("profileId"):
            qs["profileId"] = [str(kcfg["profileId"])]
    query_str = urlencode(qs, doseq=True)
    target = f"{studio}{parsed.path}" + (f"?{query_str}" if query_str else "")
    headers = {}
    if content_type:
        headers["Content-Type"] = content_type
    req = Request(target, data=body, headers=headers, method=method)
    try:
        with urlopen(req, timeout=30) as resp:
            raw = resp.read()
            handler.send_response(resp.status)
            handler.send_header("Content-Type", resp.headers.get("Content-Type") or "application/json; charset=utf-8")
            handler.send_header("Content-Length", str(len(raw)))
            handler.end_headers()
            handler.wfile.write(raw)
    except HTTPError as exc:
        raw = exc.read()
        handler.send_response(exc.code)
        handler.send_header("Content-Type", exc.headers.get("Content-Type") or "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(raw)))
        handler.end_headers()
        handler.wfile.write(raw)
    except URLError as exc:
        handler._send_json({"ok": False, "message": f"转发 Studio 服务失败: {exc}"}, status=502)


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send_json(self, obj: dict, status: int = 200) -> None:
        out = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_GET(self):
        global PENDING_SNAP, PENDING_METRICS
        parsed = urlparse(self.path)
        if parsed.path == '/api/camera/identity/status':
            _proxy_studio_request(self, 'GET', self.path)
            return
        if parsed.path == '/kernel-config':
            cfg = _read_active_kernel_config() or {}
            self._send_json(cfg)
            return
        if parsed.path == '/poll-metrics':
            with METRICS_LOCK:
                cmd = PENDING_METRICS
                PENDING_METRICS = None
                if cmd is not None:
                    METRICS_STATE["status"] = "running"
                    METRICS_STATE["pendingReqId"] = None
                    METRICS_STATE["activeReqId"] = cmd.get("reqId")
                    METRICS_STATE["updatedAt"] = time.time()
            self._send_json(cmd or {})
            return
        if parsed.path == '/metrics-status':
            qs = parse_qs(parsed.query)
            req_id = (qs.get("reqId") or [None])[0]
            with METRICS_LOCK:
                resp = {
                    "status": METRICS_STATE["status"],
                    "pendingReqId": METRICS_STATE["pendingReqId"],
                    "activeReqId": METRICS_STATE["activeReqId"],
                    "latestFile": METRICS_STATE["latestFile"],
                    "latest": METRICS_STATE["latest"],
                    "updatedAt": METRICS_STATE["updatedAt"],
                }
                if req_id:
                    resp["reqId"] = req_id
                    resp["matched"] = METRICS_RESULTS.get(req_id)
            self._send_json(resp)
            return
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
        if self.path.startswith('/api/camera/live/health'):
            try:
                with urllib.request.urlopen('http://127.0.0.1:18765/health', timeout=0.5) as r:
                    raw = r.read()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
            except Exception as e:
                self._send_json({"ok": False, "error": str(e)}, status=503)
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
        global PENDING_SNAP, PENDING_METRICS, METRICS_LAST_TS
        parsed = urlparse(self.path)
        if parsed.path == '/api/camera/identity':
            n = int(self.headers.get('content-length') or 0)
            raw_body = self.rfile.read(n) if n > 0 else b""
            _proxy_studio_request(self, 'POST', self.path, body=raw_body, content_type=self.headers.get('content-type'))
            return
        if parsed.path == '/request-metrics':
            n = int(self.headers.get('content-length') or 0)
            raw_body = self.rfile.read(n) if n > 0 else b"{}"
            try:
                body = json.loads(raw_body or b"{}")
            except Exception:
                body = {}
            req_id = str(body.get("reqId") or f"m-{int(time.time() * 1000)}")
            qs = parse_qs(parsed.query)
            raw_w = body.get("width") if body.get("width") is not None else (qs.get("width") or [None])[0]
            raw_h = body.get("height") if body.get("height") is not None else (qs.get("height") or [None])[0]
            try:
                req_w = int(raw_w) if raw_w is not None and int(raw_w) >= 160 else 960
            except Exception:
                req_w = 960
            try:
                req_h = int(raw_h) if raw_h is not None and int(raw_h) >= 120 else 720
            except Exception:
                req_h = 720
            cmd = {"reqId": req_id, "width": req_w, "height": req_h, "requestedAt": time.time()}
            with METRICS_LOCK:
                PENDING_METRICS = cmd
                METRICS_STATE["status"] = "queued"
                METRICS_STATE["pendingReqId"] = req_id
                METRICS_STATE["updatedAt"] = time.time()
            self._send_json({"ok": True, "reqId": req_id, "queued": cmd})
            return
        if parsed.path == '/metrics':
            n = int(self.headers.get('content-length') or 0)
            raw_body = self.rfile.read(n) if n > 0 else b"{}"
            try:
                data = json.loads(raw_body or b"{}")
            except Exception as exc:
                self._send_json({"ok": False, "err": f"invalid json: {exc}"}, status=400)
                return
            if not isinstance(data, dict):
                self._send_json({"ok": False, "err": "metrics payload must be a JSON object"}, status=400)
                return
            if "psnr" not in data:
                data["psnr"] = {
                    "status": "SKIP",
                    "value": None,
                    "reason": "camoufox.camera.realism 仅在 child 读取一次，页面无法切换，不能用两次采样冒充",
                }
            # Ensure authoritative kernel cfg dimensions & mismatch metadata are always recorded in sampling
            kcfg = _read_active_kernel_config() or {}
            sampling = data.get("sampling")
            if not isinstance(sampling, dict):
                sampling = {}
                data["sampling"] = sampling
            actual_w = sampling.get("actualWidth") or data.get("width")
            actual_h = sampling.get("actualHeight") or data.get("height")
            cfg_w = sampling.get("kernelCfgWidth") or kcfg.get("width")
            cfg_h = sampling.get("kernelCfgHeight") or kcfg.get("height")
            cfg_fps = sampling.get("kernelCfgFps") or kcfg.get("fps")
            req_w = sampling.get("requestedWidth") or actual_w
            req_h = sampling.get("requestedHeight") or actual_h
            sampling["actualWidth"] = actual_w
            sampling["actualHeight"] = actual_h
            sampling["kernelCfgWidth"] = cfg_w
            sampling["kernelCfgHeight"] = cfg_h
            if cfg_fps is not None:
                sampling["kernelCfgFps"] = cfg_fps
            sampling["requestedWidth"] = req_w
            sampling["requestedHeight"] = req_h
            matches_cfg = (cfg_w is not None and cfg_h is not None and actual_w == cfg_w and actual_h == cfg_h)
            matches_req = (req_w is not None and req_h is not None and actual_w == req_w and actual_h == req_h)
            sampling["matchesKernelCfg"] = matches_cfg
            sampling["matchesRequested"] = matches_req
            if not matches_cfg and cfg_w is not None and cfg_h is not None:
                if matches_req and (req_w != cfg_w or req_h != cfg_h):
                    sampling["mismatchReason"] = f"请求尺寸 {req_w}x{req_h} 覆盖了内核 cfg 尺寸 {cfg_w}x{cfg_h}"
                else:
                    sampling["mismatchReason"] = f"实际采样尺寸 {actual_w}x{actual_h} 与内核 cfg 尺寸 {cfg_w}x{cfg_h} 不一致"
            elif not matches_req:
                sampling["mismatchReason"] = f"实际采样尺寸 {actual_w}x{actual_h} 与请求尺寸 {req_w}x{req_h} 不一致"
            else:
                sampling["mismatchReason"] = None
            sampling.setdefault("effectiveFps", data.get("effectiveFps"))
            sampling.setdefault("computeMs", data.get("computeMs"))
            sampling.setdefault("avgFrameWorkMs", data.get("avgFrameWorkMs"))
            prnu_eval = _evaluate_and_record_prnu(ARGS.outdir, data)
            if prnu_eval is not None:
                data["prnu"] = prnu_eval
            _emit_geometry_gate_telemetry(data, kcfg)
            with METRICS_LOCK:
                ts_ms = int(time.time() * 1000)
                if ts_ms <= METRICS_LAST_TS:
                    ts_ms = METRICS_LAST_TS + 1
                METRICS_LAST_TS = ts_ms
            out_file = os.path.join(ARGS.outdir, f"metrics-{ts_ms}.json")
            data["savedAt"] = time.time()
            data["file"] = out_file
            _atomic_write_json(out_file, data)

            req_id = data.get("reqId")
            with METRICS_LOCK:
                METRICS_STATE["latest"] = data
                METRICS_STATE["latestFile"] = out_file
                METRICS_STATE["updatedAt"] = time.time()
                if req_id and METRICS_STATE["activeReqId"] == req_id:
                    METRICS_STATE["activeReqId"] = None
                if PENDING_METRICS is None and METRICS_STATE["activeReqId"] is None:
                    METRICS_STATE["status"] = "done"
                if req_id:
                    if req_id not in METRICS_RESULTS:
                        METRICS_ORDER.append(req_id)
                    METRICS_RESULTS[req_id] = data
                    while len(METRICS_ORDER) > METRICS_HISTORY_LIMIT:
                        old_id = METRICS_ORDER.pop(0)
                        METRICS_RESULTS.pop(old_id, None)

            fpn = data.get("fpn") or {}
            bg_ts = data.get("bgTemporalStd") or {}
            expo = data.get("exposure") or {}
            ae = data.get("ae") or {}
            psnr_status = (data.get("psnr") or {}).get("status", "SKIP")
            print(
                f"[metrics] file={out_file} "
                f"fpn_bg={_fmt_metric(fpn.get('bgStd'))} "
                f"fpn_full={_fmt_metric(fpn.get('fullStd'))} "
                f"bg_tstd={_fmt_metric(bg_ts.get('mean'))} "
                f"ae_std={_fmt_metric(ae.get('postConvStdPct'))}% "
                f"ae_dev={_fmt_metric(ae.get('maxAbsDevFrom1Pct'))}% "
                f"expo_rstd={_fmt_metric(expo.get('relStdPct'))}% "
                f"psnr={psnr_status} "
                f"fps={_fmt_metric(data.get('effectiveFps'), '{:.2f}')} "
                f"vis={data.get('visibilityState')} "
                f"hidden={data.get('wasHiddenDuringSample')}",
                flush=True,
            )
            self._send_json({"ok": True, "reqId": req_id, "file": out_file})
            return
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
