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

const MOTION = `
  // 静态图也要"活"：呼吸缩放 + 两轴慢漂 + 曝光呼吸 + 逐帧噪声
  const t0 = performance.now();

  // ---- 手势：左右/上下/摇头/转头/张嘴，由页面外（Studio 后端）通过 __CAMERA_GESTURE__ 触发 ----
  const G = { yaw: 0, pitch: 0, mouth: 0 };          // 当前值
  const G_TARGET = { yaw: 0, pitch: 0, mouth: 0 };   // 目标值
  const G_UNTIL = { yaw: 0, pitch: 0, mouth: 0 };    // 归零时刻
  const IDLE = { yaw: 0, pitch: 0, mouth: 0 };

  function gestureSet(key, value, holdMs) {
    G_TARGET[key] = value;
    G_UNTIL[key] = performance.now() + holdMs;
  }

  window.__CAMERA_GESTURE__ = function (action, ms) {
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
  };
  window.__CAMERA_GESTURE_STATE__ = G;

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
    if (!IMG) return;
    const t = (performance.now() - t0) / 1000;
    const breath = 1 + 0.0035 * Math.sin(2 * Math.PI * t / 4.2);
    const dx = 2.6 * Math.sin(2 * Math.PI * t / 7.3);
    const dy = 1.8 * Math.sin(2 * Math.PI * t / 9.1);
    const rot = 0.30 * Math.sin(2 * Math.PI * t / 11.7) * Math.PI / 180;
    const expo = 1 + 0.012 * Math.sin(2 * Math.PI * t / 5.9);

    ctx.save();
    ctx.fillStyle = '#000';
    ctx.fillRect(0, 0, canvas.width, canvas.height);
    stepGesture();
    const yaw = G.yaw, pitch = G.pitch;

    // 底图：只有轻微呼吸/漂移（镜头本身），不做左右平移——左右是"转头"不是"挪图"
    ctx.translate(canvas.width / 2 + dx * 0.35, canvas.height / 2 + dy * 0.35);
    ctx.rotate(rot * 0.35);
    ctx.scale(breath, breath);
    const s = Math.max(canvas.width / IMG.width, canvas.height / IMG.height);
    const w = IMG.width * s, h = IMG.height * s;
    ctx.globalAlpha = Math.min(1, expo);
    ctx.drawImage(IMG, -w / 2, -h / 2, w, h);
    ctx.restore();

    // 人脸局部形变：以 CFG.face 框为中心做 yaw/pitch，羽化后融回底图
    if (Math.abs(yaw) > 0.01 || Math.abs(pitch) > 0.01) {
      const F = CFG.face;
      const fw = F.w * canvas.width, fh = F.h * canvas.height;
      const pad = 1.3;
      const sw = Math.min(canvas.width, fw * pad), sh = Math.min(canvas.height, fh * pad);
      const fx = Math.max(0, Math.min(canvas.width - sw, F.cx * canvas.width - sw / 2));
      const fy = Math.max(0, Math.min(canvas.height - sh, F.cy * canvas.height - sh / 2));
      if (sw > 8 && sh > 8) {
        const patch = document.createElement('canvas');
        patch.width = Math.round(sw); patch.height = Math.round(sh);
        patch.getContext('2d').drawImage(canvas, fx, fy, sw, sh);

        // 羽化权重（椭圆 + blur），只保留 alpha
        const weight = document.createElement('canvas');
        weight.width = patch.width; weight.height = patch.height;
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
        const warped = document.createElement('canvas');
        warped.width = patch.width; warped.height = patch.height;
        const wp = warped.getContext('2d');
        wp.translate(patch.width / 2 + ox, patch.height / 2 + oy);
        wp.rotate(yaw * 0.10);
        wp.scale(gx, gy);
        wp.drawImage(patch, -patch.width / 2, -patch.height / 2, patch.width, patch.height);
        wp.setTransform(1, 0, 0, 1, 0, 0);
        wp.globalCompositeOperation = 'destination-in';
        wp.drawImage(weight, 0, 0);

        ctx.drawImage(warped, fx, fy, sw, sh);
      }
    }

    if (G.mouth > 0.02) {
      // 下半脸（嘴部区域）纵向拉伸，配合椭圆软遮罩，近似张嘴
      const mw = canvas.width * 0.34;
      const mh = canvas.height * 0.22;
      const mx = canvas.width / 2 - mw / 2;
      const my = canvas.height * 0.58;
      const open = 1 + G.mouth * 0.16;
      const patch = document.createElement('canvas');
      patch.width = Math.round(mw);
      patch.height = Math.round(mh);
      const pctx = patch.getContext('2d');
      if (pctx) {
        pctx.drawImage(canvas, mx, my, mw, mh, 0, 0, mw, mh);
        ctx.save();
        ctx.beginPath();
        ctx.ellipse(mx + mw / 2, my + mh / 2, mw / 2, (mh * open) / 2, 0, 0, Math.PI * 2);
        ctx.clip();
        ctx.drawImage(patch, 0, 0, patch.width, patch.height,
                      mx, my + (mh - mh * open) / 2, mw, mh * open);
        ctx.restore();
      }
    }

    // 噪声：预生成贴图 + overlay 混合。绝不逐像素跑循环——720p 每帧 90 万像素会把页面拖死。
        // 噪声已移除：要真实画面，不加合成颗粒
  }
  setInterval(paintImage, Math.max(16, Math.round(1000 / CFG.fps)));
  paintImage();
`;

export function buildInitSource(cfg) {
    const c = { ...DEFAULTS, ...cfg };
    const isImage = c.mode === 'image' && typeof c.image === 'string' && c.image.length > 0;
    const isFrames = c.mode === 'frames' && typeof c.url === 'string' && c.url.length > 0;
    return `
(() => {
  const CFG = ${JSON.stringify({ fps: c.fps, width: c.width, height: c.height, label: c.label, deviceId: c.deviceId, face: c.face || { cx: 0.5, cy: 0.42, w: 0.34, h: 0.44 } })};
  const MODE = ${JSON.stringify(isImage ? 'image' : (isFrames ? 'frames' : 'off'))};
  if (MODE === 'off') return;
  if (window.__CAMERA_INJECTED__) return;
  window.__CAMERA_INJECTED__ = true;

  const md = navigator.mediaDevices;
  if (!md || typeof md.getUserMedia !== 'function') return;

  const canvas = document.createElement('canvas');
  canvas.width = CFG.width;
  canvas.height = CFG.height;
  // 关键：Firefox 里游离 canvas 的 captureStream 不推进帧，必须挂进文档（隐藏、1px、不可见）
  canvas.setAttribute('aria-hidden', 'true');
  canvas.style.cssText = 'position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0;pointer-events:none;';
  (document.documentElement || document.body).appendChild(canvas);
  const ctx = canvas.getContext('2d', { alpha: false, desynchronized: true });
  ctx.fillStyle = '#000';
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  let stream = null;
  function cameraStream() {
    if (!stream) stream = canvas.captureStream(CFG.fps);
    return stream;
  }

  const origGetUserMedia = md.getUserMedia.bind(md);
  md.getUserMedia = function (constraints) {
    if (constraints && constraints.video) {
      try { return Promise.resolve(cameraStream()); } catch (e) { /* 落到原生 */ }
    }
    return origGetUserMedia(constraints);
  };

  ${isImage ? `
  const IMG = new Image();
  const NOISE = ${Number(c.noise ?? 2.0)};
  IMG.onload = () => { paintImage(); };
  IMG.src = ${JSON.stringify(c.image)};
  ${MOTION}
  ` : ''}

  ${isFrames ? `
  const NOISE = 0;
  const SRC = ${JSON.stringify(c.url)};
  let pulling = false;
  async function pull() {
    if (pulling) return;
    pulling = true;
    try {
      const res = await fetch(SRC, { cache: 'no-store', mode: 'cors' });
      if (res.ok) {
        const bmp = await createImageBitmap(await res.blob());
        ctx.drawImage(bmp, 0, 0, canvas.width, canvas.height);
        if (bmp.close) bmp.close();
      }
    } catch (e) { /* 单帧失败保留上一帧 */ } finally { pulling = false; }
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
    const num = (v, f) => {
        const n = Number(v);
        return Number.isFinite(n) && n > 0 ? Math.round(n) : f;
    };
    const pick = (src) => src && ({
        mode: src.mode || DEFAULTS.mode,
        url: src.url,
        image: src.image,
        noise: src.noise,
        fps: num(src.fps, DEFAULTS.fps),
        width: num(src.width, DEFAULTS.width),
        height: num(src.height, DEFAULTS.height),
        label: src.label || DEFAULTS.label,
        deviceId: src.deviceId || DEFAULTS.deviceId
    });

    if (env?.CAMERA_INJECT_URL) {
        return { ...pick({ mode: 'frames', url: env.CAMERA_INJECT_URL }), url: env.CAMERA_INJECT_URL,
            fps: num(env.CAMERA_INJECT_FPS, DEFAULTS.fps) };
    }
    const sources = readSources();
    const hit = (profileName && sources?.profiles?.[profileName]) || sources?.default || null;
    const cfg = pick(hit);
    if (!cfg || cfg.mode === 'off') return null;
    if (cfg.mode === 'image' && !cfg.image) return null;
    if (cfg.mode === 'frames' && !cfg.url) return null;
    return cfg;
}

/**
 * 把注入脚本挂到 Playwright 的 BrowserContext 上（context 级，先于页面脚本执行）。
 * @returns {Promise<boolean>} 是否挂载成功
 */
export async function installCameraInjection(context, options) {
    if (!context || typeof context.addInitScript !== 'function') return false;
    const cfg = options || resolveCameraOptions();
    if (!cfg || cfg.mode === 'off') return false;
    await context.addInitScript({ content: buildInitSource(cfg) });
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
