/**
 * Camoufox 摄像头接入（图片 / 帧源两种模式）
 *
 * 设计边界（与本仓库审计对齐）：
 *   - enumerateDevices 一律不碰 → Camoufox 的 mediaDevices:* 原生伪造继续生效，
 *     coherence-auditor 检查的 enumerateDevicesNative 仍然为 true。
 *   - 只覆盖 navigator.mediaDevices.getUserMedia，返回 canvas.captureStream()。
 *
 * 三种来源：
 *   image   上传的一张图 → 叠加呼吸/微晃/曝气/噪声，避免"死图"被时序检测抓到
 *   frames  远端帧源（服务端 /frame.jpg），H.264 或 MJPEG 流也可用 /stream.*
 *   off     不接入（默认）
 *
 * 每条环境单独配置，存 camera/inject/sources.json：
 *   { "profiles": { "<环境名>": { "mode": "image", "image": "data:image/jpeg;base64,...", ... } },
 *     "default":  { ... } }
 * 用 `node camera/inject/set-source.mjs --profile NAME --image face.jpg` 写入。
 */

// 仅在 Node 侧使用（Camoufox 启动器），浏览器里不会导入本模块
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

export const DEFAULTS = Object.freeze({
    mode: 'off',
    fps: 30,
    width: 1280,
    height: 720,
    label: 'FaceTime HD Camera',
    deviceId: 'default'
});

function safePositiveInt(v, fallback, max = 7680) {
    let n = Number.NaN;
    try {
        n = typeof v === 'symbol' ? Number.NaN : Number(v);
    } catch {
        n = Number.NaN;
    }
    if (!Number.isFinite(n) || n < 1) return fallback;
    return Math.min(max, Math.max(1, Math.round(n)));
}

function safeFiniteNum(v, fallback) {
    let n = Number.NaN;
    try {
        n = typeof v === 'symbol' ? Number.NaN : Number(v);
    } catch {
        n = Number.NaN;
    }
    return Number.isFinite(n) ? n : fallback;
}

function safeStr(v, fallback = '') {
    if (v === null || v === undefined) return fallback;
    if (typeof v === 'string') return v;
    if (typeof v === 'number' || typeof v === 'boolean' || typeof v === 'bigint') return String(v);
    return fallback;
}

function normalizeCameraMode(v, fallback = DEFAULTS.mode) {
    const m = safeStr(v, fallback).trim().toLowerCase();
    return m || fallback;
}

const MOTION = `
  // 静态图也要"活"：呼吸缩放 + 两轴慢漂 + 曝光呼吸 + 逐帧噪声
  const t0 = performance.now();

  // ---- 手势状态严格保留在闭包内部（绝不向页面 window 暴露全局变量） ----
  const G = { yaw: 0, pitch: 0, mouth: 0 };          // 当前值
  const G_TARGET = { yaw: 0, pitch: 0, mouth: 0 };   // 目标值
  const G_UNTIL = { yaw: 0, pitch: 0, mouth: 0 };    // 归零时刻
  const IDLE = { yaw: 0, pitch: 0, mouth: 0 };

  function gestureSet(key, value, holdMs) {
    G_TARGET[key] = value;
    G_UNTIL[key] = performance.now() + holdMs;
  }

  function applyGesture(action, ms) {
    const hold = Number(ms) > 0 ? Number(ms) : 900;
    switch (String(action)) {
      case 'left':   gestureSet('yaw', 0.35, hold); break;
      case 'right':  gestureSet('yaw', -0.35, hold); break;
      case 'turn':   gestureSet('yaw', 0.75, hold); break;
      case 'up':     gestureSet('pitch', -0.30, hold); break;
      case 'down':   gestureSet('pitch', 0.30, hold); break;
      case 'nod':    gestureSet('pitch', 0.30, hold); break;
      case 'shake':  gestureSet('yaw', 0.35, hold); break;
      case 'mouth':  gestureSet('mouth', 1.0, hold); break;
      case 'reset':  G_TARGET.yaw = G_TARGET.pitch = G_TARGET.mouth = 0; break;
      default: return false;
    }
    return true;
  }
  void applyGesture;

  function stepGesture() {
    const now = performance.now();
    for (const k of ['yaw', 'pitch', 'mouth']) {
      if (G_UNTIL[k] && now > G_UNTIL[k]) {
        G_UNTIL[k] = 0;
        G_TARGET[k] = IDLE[k];
      }
      G[k] += (G_TARGET[k] - G[k]) * 0.22;   // 平滑逼近，肉眼是自然摆动
    }
  }
  function paintImage() {
    if (!IMG || !IMG.width || !IMG.height) return;
    const t = (performance.now() - t0) / 1000;
    const breath = 1 + 0.0035 * Math.sin(2 * Math.PI * t / 4.2);
    const dx = 2.6 * Math.sin(2 * Math.PI * t / 7.3);
    const dy = 1.8 * Math.sin(2 * Math.PI * t / 9.1);
    const rot = 0.30 * Math.sin(2 * Math.PI * t / 11.7) * Math.PI / 180;
    const expo = 1 + 0.012 * Math.sin(2 * Math.PI * t / 5.9);
    const drawTarget = uCtx || ctx;
    const srcCanvas = uCanvas || canvas;

    drawTarget.save();
    drawTarget.fillStyle = '#000';
    drawTarget.fillRect(0, 0, canvas.width, canvas.height);
    stepGesture();
    const yaw = G.yaw, pitch = G.pitch;

    // 底图：只有轻微呼吸/漂移（镜头本身），不做左右平移——左右是"转头"不是"挪图"
    drawTarget.translate(canvas.width / 2 + dx * 0.35, canvas.height / 2 + dy * 0.35);
    drawTarget.rotate(rot * 0.35);
    drawTarget.scale(breath, breath);
    const s = Math.max(canvas.width / IMG.width, canvas.height / IMG.height);
    const w = IMG.width * s, h = IMG.height * s;
    drawTarget.globalAlpha = Math.min(1, expo);
    drawTarget.drawImage(IMG, -w / 2, -h / 2, w, h);
    drawTarget.restore();

    // 人脸局部形变：以 CFG.face 框为中心做 yaw/pitch，羽化后融回底图
    const mkCanvas = (cw, ch) => {
      const raw = document.createElement('canvas');
      const el = raw.wrappedJSObject || raw;
      raw.width = cw; raw.height = ch;
      if (el !== raw) { try { el.width = cw; el.height = ch; } catch (e) {} }
      return el;
    };
    if (Math.abs(yaw) > 0.01 || Math.abs(pitch) > 0.01) {
      const F = CFG.face;
      const fw = F.w * canvas.width, fh = F.h * canvas.height;
      const pad = 1.3;
      const sw = Math.min(canvas.width, fw * pad), sh = Math.min(canvas.height, fh * pad);
      const fx = Math.max(0, Math.min(canvas.width - sw, F.cx * canvas.width - sw / 2));
      const fy = Math.max(0, Math.min(canvas.height - sh, F.cy * canvas.height - sh / 2));
      if (sw > 8 && sh > 8) {
        const pw0 = Math.round(sw), ph0 = Math.round(sh);
        const patch = mkCanvas(pw0, ph0);
        patch.getContext('2d').drawImage(srcCanvas, fx, fy, sw, sh);

        // 羽化权重（椭圆 + blur），只保留 alpha
        const weight = mkCanvas(pw0, ph0);
        const wctx = weight.getContext('2d');
        wctx.filter = 'blur(14px)';
        wctx.fillStyle = '#fff';
        wctx.beginPath();
        wctx.ellipse(patch.width / 2, patch.height / 2, patch.width * 0.44, patch.height * 0.44, 0, 0, Math.PI * 2);
        wctx.fill();

        // yaw: 水平压扁 + 反向位移；pitch: 垂直压扁 + 上下位移；再叠一点旋转
        const gx = 1 - Math.abs(yaw) * 0.42;
        const gy = 1 - Math.abs(pitch) * 0.30;
        const ox = -yaw * fw * 0.16;
        const oy = pitch * fh * 0.14;
        const warped = mkCanvas(pw0, ph0);
        const wp = warped.getContext('2d');
        wp.translate(patch.width / 2 + ox, patch.height / 2 + oy);
        wp.rotate(yaw * 0.10);
        wp.scale(gx, gy);
        wp.drawImage(patch, -patch.width / 2, -patch.height / 2, patch.width, patch.height);
        wp.setTransform(1, 0, 0, 1, 0, 0);
        wp.globalCompositeOperation = 'destination-in';
        wp.drawImage(weight, 0, 0);

        drawTarget.drawImage(warped, fx, fy, sw, sh);
      }
    }

    if (G.mouth > 0.02) {
      // 下半脸（嘴部区域）纵向拉伸，配合椭圆软遮罩，近似张嘴
      const mw = canvas.width * 0.34;
      const mh = canvas.height * 0.22;
      const mx = canvas.width / 2 - mw / 2;
      const my = canvas.height * 0.58;
      const open = 1 + G.mouth * 0.16;
      const patch = mkCanvas(Math.round(mw), Math.round(mh));
      const pctx = patch.getContext('2d');
      if (pctx) {
        pctx.drawImage(srcCanvas, mx, my, mw, mh, 0, 0, mw, mh);
        drawTarget.save();
        drawTarget.beginPath();
        drawTarget.ellipse(mx + mw / 2, my + mh / 2, mw / 2, (mh * open) / 2, 0, 0, Math.PI * 2);
        drawTarget.clip();
        drawTarget.drawImage(patch, 0, 0, patch.width, patch.height,
                      mx, my + (mh - mh * open) / 2, mw, mh * open);
        drawTarget.restore();
      }
    }

    // 噪声：预生成贴图 + overlay 混合。绝不逐像素跑循环——720p 每帧 90 万像素会把页面拖死。
        // 噪声已移除：要真实画面，不加合成颗粒
    if (typeof markDrawn === 'function') markDrawn(IMG.width, IMG.height);
  }
  setInterval(paintImage, Math.max(16, Math.round(1000 / CFG.fps)));
  paintImage();
`;

export function buildInitSource(cfg) {
    const c = cfg && typeof cfg === 'object' ? { ...DEFAULTS, ...cfg } : { ...DEFAULTS };
    const safeMode = normalizeCameraMode(c.mode, DEFAULTS.mode);
    const safeFps = safePositiveInt(c.fps, DEFAULTS.fps, 30);
    const safeWidth = safePositiveInt(c.width, DEFAULTS.width, 1280);
    const safeHeight = safePositiveInt(c.height, DEFAULTS.height, 720);
    const safeLabel = safeStr(c.label, DEFAULTS.label) || DEFAULTS.label;
    const safeDeviceId = safeStr(c.deviceId, DEFAULTS.deviceId) || DEFAULTS.deviceId;
    const safeNoise = safeFiniteNum(c.noise ?? 2.0, 2.0);
    const rawFace = c.face && typeof c.face === 'object' ? c.face : null;
    const safeFace = rawFace
        ? {
              cx: Math.min(0.95, Math.max(0.05, safeFiniteNum(rawFace.cx, 0.5))),
              cy: Math.min(0.95, Math.max(0.05, safeFiniteNum(rawFace.cy, 0.42))),
              w: Math.min(0.9, Math.max(0.08, safeFiniteNum(rawFace.w, 0.34))),
              h: Math.min(0.9, Math.max(0.08, safeFiniteNum(rawFace.h, 0.44)))
          }
        : { cx: 0.5, cy: 0.42, w: 0.34, h: 0.44 };
    const isImage = safeMode === 'image' && typeof c.image === 'string' && c.image.length > 0;
    const isFrames = safeMode === 'frames' && typeof c.url === 'string' && c.url.length > 0;
    const isPack = safeMode === 'pack' && c.pack && Array.isArray(c.pack.idle) && c.pack.idle.length > 0;
    return `
(() => {
  const CFG = ${JSON.stringify({ fps: safeFps, width: safeWidth, height: safeHeight, label: safeLabel, deviceId: safeDeviceId, face: safeFace })};
  const MODE = ${JSON.stringify(isPack ? 'pack' : (isImage ? 'image' : (isFrames ? 'frames' : 'off')))};
  if (MODE === 'off') return;
  const pw = window.wrappedJSObject || window;
  const isWrapped = Boolean(window.wrappedJSObject);
  const existingMdGum = (pw.MediaDevices && pw.MediaDevices.prototype)
    ? pw.MediaDevices.prototype.getUserMedia
    : ((pw.navigator && pw.navigator.mediaDevices) ? pw.navigator.mediaDevices.getUserMedia : null);
  if (typeof existingMdGum === 'function' && existingMdGum.name === 'bound then') return;

  // 诊断对象严格保留在闭包内部（绝不向页面 window/pw 写入任何自定义属性）
  const diag = {
    mode: MODE,
    armed: false,
    hasMD: Boolean(pw.navigator && pw.navigator.mediaDevices),
    hasPrototype: Boolean(pw.MediaDevices && pw.MediaDevices.prototype),
    hasCapture: false,
    src: ${JSON.stringify(isFrames ? c.url : (isImage ? 'data:image' : null))},
    url: ${JSON.stringify(isFrames ? c.url : (isImage ? 'data:image' : null))},
    canvasSize: CFG.width + 'x' + CFG.height,
    firstFetchOk: false,
    framesDrawn: 0,
    lastStatus: null,
    bytes: null,
    fetchError: null,
    error: null
  };

  const fail = (msg) => {
    diag.error = String(msg);
    diag.armed = false;
  };

  const markDrawn = (w, h) => {
    try {
      diag.framesDrawn = (Number(diag.framesDrawn) || 0) + 1;
      if (!diag.firstFetchOk) diag.firstFetchOk = true;
      if (w && h) diag.bytes = w + 'x' + h;
      diag.fetchError = null;
    } catch (e) {}
  };

  // 1. 准备纯离屏画布（绝不挂载到 document.documentElement / body，避免 DOM 节点指纹泄漏）
  const canvas = document.createElement('canvas');
  canvas.width = Math.max(16, Number(CFG.width) || 1280);
  canvas.height = Math.max(16, Number(CFG.height) || 720);
  diag.canvasSize = canvas.width + 'x' + canvas.height;
  const ctx = canvas.getContext('2d', { alpha: false, desynchronized: true });
  if (!ctx) {
    fail('canvas 2d context unavailable');
    return;
  }

  // 2. 跨 Camoufox Juggler Xray 沙箱向页面主世界安装 CSP 免疫的 getUserMedia 覆盖：
  //    用页面 realm 原生 bind(Promise.prototype.then, captureStream) 每次返回全新 live MediaStream，
  //    不依赖 eval/Function，不被 script-src 'none' 拦截，且永不回落原生 AVFoundation/TCC。
  const uCanvas = canvas.wrappedJSObject || canvas;
  try {
    if (uCanvas !== canvas) {
      uCanvas.width = canvas.width;
      uCanvas.height = canvas.height;
    }
  } catch (e) {}
  // Xray 关键：必须用解包后的画布取 2d 上下文，否则画在包装对象上、采集读页面对象 → 永远黑帧
  const uCtx = (() => {
    try {
      const c = uCanvas.getContext ? uCanvas.getContext('2d', { alpha: false, desynchronized: true }) : null;
      return c || ctx;
    } catch (e) { return ctx; }
  })();
  uCtx.fillStyle = '#000';
  uCtx.fillRect(0, 0, CFG.width, CFG.height);
  // 沙箱 realm 里 pw.HTMLCanvasElement 可能取不到，任何裸访问都会抛断整个注入
  const pageCapture = (() => {
    const candidates = [
      () => pw.HTMLCanvasElement && pw.HTMLCanvasElement.prototype && pw.HTMLCanvasElement.prototype.captureStream,
      () => window.HTMLCanvasElement && window.HTMLCanvasElement.prototype && window.HTMLCanvasElement.prototype.captureStream,
      () => uCanvas.captureStream,
      () => canvas.captureStream
    ];
    for (const get of candidates) {
      try {
        const fn = get();
        if (typeof fn === 'function') return fn.bind(uCanvas, CFG.fps);
      } catch (e) { /* 试下一个来源 */ }
    }
    return null;
  })();
  diag.hasCapture = Boolean(pageCapture);
  diag.probe = {
    isWrapped: Boolean(window.wrappedJSObject),
    sameWin: pw === window,
    hasCtor: Boolean(pw.HTMLCanvasElement),
    protoCap: (() => { try { return typeof pw.HTMLCanvasElement.prototype.captureStream; } catch (e) { return 'throw:' + e.message; } })(),
    instCap: (() => { try { return typeof uCanvas.captureStream; } catch (e) { return 'throw:' + e.message; } })(),
    uCanvasIsCanvas: (() => { try { return uCanvas instanceof pw.HTMLCanvasElement; } catch (e) { return 'throw'; } })()
  };
  if (!pageCapture) {
    fail('HTMLCanvasElement.captureStream unavailable in page realm');
    return;
  }

  let armed = false;
  try {
    const pageResolved = pw.Promise.resolve();
    const pageBoundGum = pw.Promise.prototype.then.bind(pageResolved, pageCapture);

    const defPageProp = (obj, prop, value) => {
      if (!obj) return false;
      try {
        const desc = isWrapped ? new pw.Object() : {};
        desc.value = value;
        desc.configurable = true;
        desc.writable = true;
        desc.enumerable = true;
        pw.Object.defineProperty(obj, prop, desc);
        return true;
      } catch (e) {
        try { obj[prop] = value; return true; } catch (_) { return false; }
      }
    };

    // 记录覆盖前原生引用，用于装完后强制读回校验（杜绝静默失败）
    const hasMdProto = Boolean(pw.MediaDevices && pw.MediaDevices.prototype);
    const origProtoGum = hasMdProto ? pw.MediaDevices.prototype.getUserMedia : null;
    const origInstGum = (pw.navigator && pw.navigator.mediaDevices) ? pw.navigator.mediaDevices.getUserMedia : null;

    // 2a. 原型级覆盖 MediaDevices.prototype.getUserMedia（绝不在 navigator.mediaDevices 实例上定义自有属性）
    if (hasMdProto) {
      defPageProp(pw.MediaDevices.prototype, 'getUserMedia', pageBoundGum);
    } else if (pw.navigator && pw.navigator.mediaDevices) {
      // 兜底：仅当 MediaDevices.prototype 缺失（如极简单测 mock）时才写实例属性
      try { defPageProp(pw.navigator.mediaDevices, 'getUserMedia', pageBoundGum); } catch (e) {}
    }

    // 2c. 装完强制读回校验
    const protoNow = hasMdProto ? pw.MediaDevices.prototype.getUserMedia : null;
    const instNow = (pw.navigator && pw.navigator.mediaDevices) ? pw.navigator.mediaDevices.getUserMedia : null;
    const protoOk = Boolean(protoNow && protoNow === pageBoundGum && protoNow !== origProtoGum);
    const instOk = (!pw.navigator || !pw.navigator.mediaDevices)
      ? protoOk
      : Boolean(instNow && instNow === pageBoundGum && instNow !== origInstGum);
    armed = Boolean(protoOk || instOk);
    diag.protoOk = protoOk;
    diag.instOk = instOk;
    diag.armed = armed;

    // 2d. 仅在 Navigator.prototype 上覆盖旧版回调式 getUserMedia / mozGetUserMedia / webkitGetUserMedia，
    //     绝不向 navigator 实例写入自有属性
    let legacyPageGum = undefined;
    try {
      const makeLegacy = pw.Function('cap', 'return function(c,ok,err){try{Promise.resolve().then(cap).then(ok,err);}catch(e){if(typeof err==="function")err(e);}};');
      legacyPageGum = makeLegacy(pageCapture);
    } catch (e) {
      // 严格 CSP 禁用 Function 时，直接置 undefined 彻底阻断旧接口落到原生采集
      legacyPageGum = undefined;
    }
    const navProto = (pw.Navigator && pw.Navigator.prototype) ? pw.Navigator.prototype : null;
    for (const legacyName of ['getUserMedia', 'mozGetUserMedia', 'webkitGetUserMedia']) {
      try {
        if (navProto && (legacyName in navProto)) {
          defPageProp(navProto, legacyName, legacyPageGum);
        } else if (!navProto && pw.navigator && Object.prototype.hasOwnProperty.call(pw.navigator, legacyName)) {
          defPageProp(pw.navigator, legacyName, legacyPageGum);
        }
      } catch (e) {}
    }

    // 2e. 若处于 Juggler 隔离沙箱且沙箱拥有独立 MediaDevices.prototype，同步仅在原型级覆盖沙箱侧 getUserMedia
    if (isWrapped) {
      try {
        const localCapture = canvas.captureStream.bind(canvas, CFG.fps);
        const localGum = Promise.prototype.then.bind(Promise.resolve(), localCapture);
        const pwMdProto = (pw.MediaDevices && pw.MediaDevices.prototype) ? pw.MediaDevices.prototype : null;
        if (typeof MediaDevices !== 'undefined' && MediaDevices.prototype && MediaDevices.prototype !== pwMdProto) {
          Object.defineProperty(MediaDevices.prototype, 'getUserMedia', { value: localGum, configurable: true, writable: true, enumerable: true });
        } else if (!pwMdProto && navigator && navigator.mediaDevices && navigator.mediaDevices !== (pw.navigator && pw.navigator.mediaDevices)) {
          Object.defineProperty(navigator.mediaDevices, 'getUserMedia', { value: localGum, configurable: true, writable: true, enumerable: true });
        }
      } catch (e) {}
    }

  } catch (e) {
    diag.error = 'FATAL: ' + (e && e.message ? e.message : String(e));
  }
  diag.armed = armed;
  if (!armed) {
    fail('getUserMedia read-back verification failed (hasMD=' + diag.hasMD + ', hasPrototype=' + diag.hasPrototype + ')');
  }

  ${isImage ? `
  const IMG = new Image();
  const NOISE = ${safeNoise};
  ${MOTION}
  IMG.onload = () => { paintImage(); };
  IMG.onerror = () => { diag.fetchError = 'image data URL decode failed'; };
  IMG.src = ${JSON.stringify(c.image)};
  ` : ''}

  ${isPack ? `
  const PACK = ${JSON.stringify(c.pack || {})};
  const packImgs = {};
  function decodePack(name) {
    if (packImgs[name]) return packImgs[name];
    const list = PACK[name] || [];
    packImgs[name] = list.map((b64) => {
      const im = new Image();
      im.src = 'data:image/jpeg;base64,' + b64;
      return im;
    });
    return packImgs[name];
  }
  let curAction = null, actionStarted = 0;
  const idleFrames = decodePack('idle');
  let idleIdx = 0;
  uCtx.fillStyle = '#000';
  uCtx.fillRect(0, 0, CFG.width, CFG.height);
  function triggerPackGesture(action) {
    const frames = decodePack(action);
    if (!frames.length) return false;
    curAction = action;
    actionStarted = performance.now();
    return true;
  }
  void triggerPackGesture;
  setInterval(function () {
    let frame = null;
    if (curAction) {
      const frames = decodePack(curAction);
      const per = 60;                                       // 每帧约 60ms
      const idx = Math.floor((performance.now() - actionStarted) / per);
      if (idx >= frames.length) { curAction = null; } else { frame = frames[idx]; }
    }
    if (!frame && idleFrames.length) {
      idleIdx = (idleIdx + 1) % idleFrames.length;
      frame = idleFrames[idleIdx];
    }
    if (frame && frame.complete !== false) {
      try { uCtx.drawImage(frame, 0, 0, CFG.width, CFG.height); } catch (e) {}
    }
  }, 33);
  ` : ''}

  ${isFrames ? `
  const NOISE = 0;
  const SRC = ${JSON.stringify(c.url)};
  let pulling = false;
  async function pullViaFetch() {
    const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    const timer = ctrl ? setTimeout(() => ctrl.abort(), 4000) : null;
    try {
      const res = await fetch(SRC, { cache: 'no-store', mode: 'cors', ...(ctrl ? { signal: ctrl.signal } : {}) });
      diag.lastStatus = res.status;
      if (!res.ok) throw new Error('HTTP ' + res.status);
      return await res.blob();
    } finally {
      if (timer !== null) clearTimeout(timer);
    }
  }
  async function pull() {
    if (pulling) return;
    pulling = true;
    try {
      const blob = await pullViaFetch();
      if (blob && blob.size > 0) {
        const bmp = await createImageBitmap(blob);
        try {
          uCtx.drawImage(bmp, 0, 0, CFG.width, CFG.height);
          markDrawn(bmp.width, bmp.height);
        } finally {
          if (bmp.close) bmp.close();
        }
      }
    } catch (e) {
      diag.fetchError = String(e && e.message ? e.message : e).slice(0, 160);
    } finally {
      pulling = false;
    }
  }
  pull();
  setInterval(pull, Math.max(16, Math.round(1000 / CFG.fps)));
  ` : ''}
})();
`;
}

/** 读取 sources.json（本目录）。任何异常都返回 null，不影响启动。 */
function readSources() {
    try {
        if (typeof process === 'undefined' || !process.versions?.node) return null;
        return JSON.parse(readFileSync(fileURLToPath(new URL('./sources.json', import.meta.url)), 'utf8'));
    } catch (e) {
        return null;
    }
}

/**
 * 解析某个环境的摄像头来源。优先级：
 *   1. 环境变量 CAMERA_INJECT_URL（frames 模式，临时调试用）
 *   2. sources.json 的 profiles[<环境名>]
 *   3. sources.json 的 default
 *   4. 关闭
 * @param {object} [env]
 * @param {string} [profileName]
 */
export function resolveCameraOptions(env = typeof process !== 'undefined' ? process.env : {}, profileName) {
    const pick = (src) => src && typeof src === 'object' && ({
        mode: normalizeCameraMode(src.mode, DEFAULTS.mode),
        url: typeof src.url === 'string' ? src.url : undefined,
        liveUrl: typeof src.liveUrl === 'string' ? src.liveUrl : undefined,
        swapUrl: typeof src.swapUrl === 'string' ? src.swapUrl : undefined,
        liveCapture: src.liveCapture,
        sourceFace: typeof src.sourceFace === 'string' ? src.sourceFace : undefined,
        image: typeof src.image === 'string' ? src.image : undefined,
        noise: src.noise !== undefined ? safeFiniteNum(src.noise, 2.0) : undefined,
        fps: safePositiveInt(src.fps, DEFAULTS.fps, 30),
        width: safePositiveInt(src.width, DEFAULTS.width, 1280),
        height: safePositiveInt(src.height, DEFAULTS.height, 720),
        label: safeStr(src.label, DEFAULTS.label) || DEFAULTS.label,
        deviceId: safeStr(src.deviceId, DEFAULTS.deviceId) || DEFAULTS.deviceId
    });

    const envUrl = safeStr(env?.CAMERA_INJECT_URL, '').trim();
    if (envUrl) {
        return { ...pick({ mode: 'frames', url: envUrl }), url: envUrl,
            fps: safePositiveInt(env?.CAMERA_INJECT_FPS, DEFAULTS.fps, 30) };
    }
    const sources = readSources();
    const keys = Array.isArray(profileName)
        ? profileName.filter((k) => typeof k === 'string' && k.trim())
        : (typeof profileName === 'string' && profileName.trim() ? [profileName] : []);
    let explicitHit = null;
    for (const k of keys) {
        if (sources?.profiles && Object.prototype.hasOwnProperty.call(sources.profiles, k)) {
            explicitHit = sources.profiles[k];
            break;
        }
    }
    const hit = explicitHit || sources?.default || null;
    const cfg = pick(hit);
    if (!cfg || cfg.mode === 'off') return null;
    if (cfg.mode === 'image' && !cfg.image) return null;
    if (cfg.mode === 'frames' && !cfg.url) return null;
    return cfg;
}

const bridgedContexts = new WeakSet();
const injectedPages = new WeakSet();

/**
 * 把注入脚本挂到 Playwright 的 BrowserContext 上（context 级，先于页面脚本执行）。
 * frames 模式下同步通过 context.exposeFunction 注册宿主机 Node 侧拉帧桥，
 * 绕开浏览器代理隔离（SOCKS5/netd）、RFC1918 端口扫描拦截、HTTPS Mixed-Content 与 connect-src CSP。
 * @returns {Promise<boolean>} 是否挂载成功
 */
export async function installCameraInjection(context, options) {
    if (!context || typeof context.addInitScript !== 'function') return false;
    const cfg = options || resolveCameraOptions();
    const cfgMode = cfg && typeof cfg === 'object' ? normalizeCameraMode(cfg.mode, 'off') : 'off';
    if (!cfg || cfgMode === 'off') return false;
    if (cfgMode !== 'image' && cfgMode !== 'frames' && cfgMode !== 'pack') return false;
    if (cfgMode === 'image' && (typeof cfg.image !== 'string' || !cfg.image.length)) return false;
    if (cfgMode === 'frames' && (typeof cfg.url !== 'string' || !cfg.url.length)) return false;
    if (cfgMode === 'pack' && (!cfg.pack || !Array.isArray(cfg.pack.idle) || !cfg.pack.idle.length)) return false;
    if (cfgMode === 'frames' && typeof cfg.url === 'string' && cfg.url && typeof context.route === 'function' && !bridgedContexts.has(context)) {
        bridgedContexts.add(context);
        const bridgeFps = safePositiveInt(cfg.fps, DEFAULTS.fps, 30);
        const minIntervalMs = Math.max(15, Math.floor(1000 / bridgeFps) - 5);
        let cached = null;
        let cachedAt = 0;
        let inflight = null;
        const fetchFrame = async () => {
            const now = Date.now();
            if (cached && now - cachedAt < minIntervalMs) return cached;
            if (inflight) return inflight;
            inflight = (async () => {
                try {
                    const res = await fetch(cfg.url, {
                        cache: 'no-store',
                        signal: AbortSignal.timeout(3000)
                    });
                    if (!res.ok) return { ok: false, status: res.status };
                    const body = Buffer.from(await res.arrayBuffer());
                    if (!body.length) return { ok: false, status: res.status };
                    const pkt = {
                        ok: true,
                        status: res.status,
                        contentType: res.headers.get('content-type') || 'image/jpeg',
                        body
                    };
                    cached = pkt;
                    cachedAt = Date.now();
                    return pkt;
                } catch {
                    return { ok: false, status: 502 };
                } finally {
                    inflight = null;
                }
            })();
            return inflight;
        };
        try {
            // Proxy frame fetches via Playwright network routing (zero page globals exposed on window)
            await context.route(cfg.url, async (route) => {
                const pkt = await fetchFrame();
                if (!pkt || !pkt.ok || !pkt.body) {
                    await route.fulfill({
                        status: pkt?.status || 502,
                        headers: { 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
                        body: Buffer.alloc(0)
                    });
                    return;
                }
                await route.fulfill({
                    status: pkt.status || 200,
                    contentType: pkt.contentType,
                    headers: { 'access-control-allow-origin': '*', 'cache-control': 'no-store' },
                    body: pkt.body
                });
            });
        } catch {
            /* 某些受限上下文不允许 route 时回落到页面内 fetch */
        }
    }
    const initSrc = buildInitSource(cfg);
    await context.addInitScript({ content: initSrc });
    // 兜底：若 persistentContext 启动瞬间已从 sessionstore 恢复旧页（早于 addInitScript 注册），补注入一次
    if (typeof context.pages === 'function') {
        await Promise.all(context.pages().map((p) => {
            try {
                if (p && !p.isClosed?.() && typeof p.evaluate === 'function' && !injectedPages.has(p)) {
                    injectedPages.add(p);
                    return p.evaluate((code) => { (0, eval)(code); }, initSrc).catch(() => {});
                }
            } catch { /* ignore */ }
            return Promise.resolve();
        }));
    }
    return true;
}

/**
 * Firefox 侧 prefs：不得全局开启 media.navigator.permission.disabled / permissions.default.camera=1，
 * 否则 Firefox 会自动关闭 WebRTC mDNS 隐藏并泄漏宿主机局域网/TUN IP，且导致媒体权限自检异常。
 * 本模块通过 getUserMedia -> canvas.captureStream() 在 JS 层直接返回流，无需放开全局摄像头权限。
 */
export function cameraFirefoxPrefs() {
    return {};
}
