// Kernel-level virtual camera child actor (Camoufox / Firefox 159)
// Runs in content process: installs getUserMedia directly into the page realm via Cu.exportFunction,
// paints decoded frames onto an attached page-realm <canvas>, and returns real canvas.captureStream().

const installedInnerWindowIds = new Set();
const installedRealms = new WeakSet();

function getBoolPrefSafe(key, fallback = false) {
  try {
    return Services.prefs.getBoolPref(key, fallback);
  } catch {
    return fallback;
  }
}

function getIntPrefSafe(key, fallback = 0) {
  try {
    return Services.prefs.getIntPref(key, fallback);
  } catch {
    return fallback;
  }
}

function getStringPrefSafe(key, fallback = "") {
  try {
    return Services.prefs.getStringPref(key, fallback);
  } catch {
    return fallback;
  }
}

function readSyncConfigFromPrefs() {
  const num = (v, fb) => (Number.isFinite(v) && v > 0 ? Math.round(v) : fb);
  const rawCount = getIntPrefSafe("camoufox.camera.videoInputCount", 1);
  const videoInputCount = Number.isInteger(rawCount) && rawCount >= 0 ? rawCount : 1;
  const deviceId = getStringPrefSafe("camoufox.camera.deviceId", "default") || "default";
  return {
    width: num(getIntPrefSafe("camoufox.camera.width", 640), 640),
    height: num(getIntPrefSafe("camoufox.camera.height", 480), 480),
    fps: Math.min(60, num(getIntPrefSafe("camoufox.camera.fps", 30), 30)),
    label: getStringPrefSafe("camoufox.camera.label", "FaceTime HD Camera"),
    deviceId,
    groupId: getStringPrefSafe("camoufox.camera.groupId", "") || deviceId,
    maxWidth: videoInputCount === 0 ? 0 : num(getIntPrefSafe("camoufox.camera.maxWidth", 1280), 1280),
    maxHeight: videoInputCount === 0 ? 0 : num(getIntPrefSafe("camoufox.camera.maxHeight", 720), 720),
    maxFps: videoInputCount === 0 ? 0 : Math.min(60, num(getIntPrefSafe("camoufox.camera.maxFps", 30), 30)),
    videoInputCount,
    realProbe: getBoolPrefSafe("camoufox.camera.realProbe", true),
    realProbeDone: getBoolPrefSafe("camoufox.camera.realProbeDone", false),
    realProbeResult: getStringPrefSafe("camoufox.camera.realProbeResult", ""),
  };
}

function definePageProp(pageWin, target, prop, value) {
  if (!target) return false;
  try {
    const desc = new pageWin.Object();
    desc.value = value;
    desc.configurable = true;
    desc.writable = true;
    desc.enumerable = true;
    pageWin.Object.defineProperty(target, prop, desc);
    return true;
  } catch {
    try {
      target[prop] = value;
      return true;
    } catch {
      return false;
    }
  }
}

function definePageGetter(pageWin, target, prop, getterFn) {
  if (!target) return false;
  try {
    const desc = new pageWin.Object();
    desc.get = Cu.exportFunction(getterFn, pageWin);
    desc.configurable = true;
    desc.enumerable = true;
    pageWin.Object.defineProperty(target, prop, desc);
    return true;
  } catch {
    return false;
  }
}

export class CamInjChild extends JSWindowActorChild {
  constructor() {
    super();
    this._installed = false;
    this._destroyed = false;
    this._innerWindowId = null;
    this._shadowRealStreams = new Set();
    this._cfg = readSyncConfigFromPrefs();
    this._layer = getStringPrefSafe("camoufox.kernel.layer", "JSWindowActor");
    this._xrayWin = null;
    this._pageWin = null;
    this._canvas = null;
    this._ctx = null;
    this._drawTimer = null;
    this._framesDrawn = 0;

    this._idleRaw = [];
    this._idleBitmaps = [];
    this._actionsRaw = {};
    this._actionBitmaps = new Map();
    this._actionDecoding = new Map();

    this._curAction = null;
    this._actionStartedAt = 0;
    this._actionUntil = 0;
    this._idleStartedAt = Date.now();
    this._lastActionSeq = 0;

    this._readyResolved = false;
    this._readyResolve = null;
    this._readyPromise = new Promise((resolve) => {
      this._readyResolve = resolve;
    });

    this._kernelDiag = {
      ok: false,
      protoOk: false,
      instOk: false,
      w: this._cfg.width,
      h: this._cfg.height,
      fps: this._cfg.fps,
      layer: this._layer,
      framesReady: false,
      idleCount: 0,
      actionNames: [],
      currentAction: null,
      framesDrawn: 0,
      streamIssued: false,
      captureFallback: false,
      error: null,
    };
  }

  actorCreated() {
    this._maybeInstall();
  }

  observe(subject, topic) {
    if (topic === "content-document-global-created") {
      if (subject !== this.contentWindow) return;
      this._maybeInstall();
    }
  }

  handleEvent(evt) {
    if (evt.type === "DOMWindowCreated") {
      this._maybeInstall();
    } else if (evt.type === "DOMContentLoaded") {
      this._maybeInstall();
      this._ensureCanvasMounted();
    }
  }

  receiveMessage(msg) {
    if (this._destroyed) return;
    if (msg.name === "CamInj:PackUpdated") {
      this._applyPackPayload(msg.data);
    } else if (msg.name === "CamInj:Action") {
      const payload = msg.data || {};
      if (payload.seq && payload.seq <= this._lastActionSeq) return;
      if (payload.seq) this._lastActionSeq = payload.seq;
      this._triggerAction(payload.action || "", payload.ms || 1500);
    }
  }

  didDestroy() {
    this._destroyed = true;
    if (this._innerWindowId !== null && this._innerWindowId !== undefined) {
      installedInnerWindowIds.delete(this._innerWindowId);
      this._innerWindowId = null;
    }
    this._stopAllShadowRealStreams();
    this._stopDrawLoop();
    this._closeDrawableList(this._idleBitmaps);
    this._idleBitmaps = [];
    for (const list of this._actionBitmaps.values()) {
      this._closeDrawableList(list);
    }
    this._actionBitmaps.clear();
    this._actionDecoding.clear();
    this._markReady();
  }

  _markReady() {
    if (!this._readyResolved) {
      this._readyResolved = true;
      try {
        if (this._readyResolve) this._readyResolve();
      } catch {
        // ignore
      }
    }
  }

  _closeDrawableList(list) {
    if (!Array.isArray(list)) return;
    for (const item of list) {
      try {
        if (item && typeof item.close === "function") item.close();
      } catch {
        // ignore
      }
    }
  }

  _publishKernelDiag() {
    const pageWin = this._pageWin;
    if (!pageWin || this._destroyed) return;
    try {
      this._kernelDiag.w = this._cfg.width;
      this._kernelDiag.h = this._cfg.height;
      this._kernelDiag.fps = this._cfg.fps;
      this._kernelDiag.framesDrawn = this._framesDrawn;
      this._kernelDiag.currentAction = this._curAction;
      pageWin.__CAMERA_KERNEL__ = Cu.cloneInto(this._kernelDiag, pageWin);
    } catch {
      // ignore if window torn down
    }
  }

  _maybeInstall() {
    if (this._installed || this._destroyed) return;
    if (!getBoolPrefSafe("camoufox.camera.enabled", false)) return;

    const xrayWin = this.contentWindow;
    if (!xrayWin) return;
    let href = "";
    try {
      href = String(xrayWin.location?.href || "");
    } catch {
      return;
    }
    if (!/^https?:\/\//i.test(href)) return;

    const innerWindowId =
      this.manager && typeof this.manager.innerWindowId === "number"
        ? this.manager.innerWindowId
        : null;
    if (innerWindowId !== null && installedInnerWindowIds.has(innerWindowId)) return;

    const pageWin = xrayWin.wrappedJSObject;
    if (!pageWin) return;
    const realmKey = pageWin.Object || null;
    if (realmKey && installedRealms.has(realmKey)) return;

    if (innerWindowId !== null) {
      installedInnerWindowIds.add(innerWindowId);
      this._innerWindowId = innerWindowId;
    }
    if (realmKey) installedRealms.add(realmKey);
    this._installed = true;
    this._xrayWin = xrayWin;
    this._pageWin = pageWin;
    this._cfg = readSyncConfigFromPrefs();

    this._installIntoPageRealm();
    this._fetchInitFromParent();
  }

  _installIntoPageRealm() {
    const pageWin = this._pageWin;
    if (!pageWin) return;
    const thisArg = this;

    try {
      const exportedGum = Cu.exportFunction(
        (constraints) => this._handleGetUserMedia(constraints),
        pageWin,
        { defineAs: "getUserMedia" }
      );
      const exportedLegacyGum = Cu.exportFunction(
        (constraints, successCb, errorCb) => this._handleLegacyGetUserMedia(constraints, successCb, errorCb),
        pageWin,
        { defineAs: "getUserMedia" }
      );
      const exportedGesture = Cu.exportFunction(
        (action, ms) => this._triggerAction(action, ms),
        pageWin,
        { defineAs: "__CAMERA_GESTURE__" }
      );

      const origProtoGum = pageWin.MediaDevices && pageWin.MediaDevices.prototype
        ? pageWin.MediaDevices.prototype.getUserMedia
        : null;
      const origInstGum = pageWin.navigator && pageWin.navigator.mediaDevices
        ? pageWin.navigator.mediaDevices.getUserMedia
        : null;
      const origProtoEnum = pageWin.MediaDevices && pageWin.MediaDevices.prototype
        ? pageWin.MediaDevices.prototype.enumerateDevices
        : null;
      this._origProtoGum = origProtoGum;
      this._origProtoEnum = origProtoEnum;

      const exportedEnum = Cu.exportFunction(
        function () {
          return thisArg._handleEnumerateDevices(this, origProtoEnum);
        },
        pageWin,
        { defineAs: "enumerateDevices" }
      );
      try {
        Object.defineProperty(exportedEnum, "length", { value: 0, configurable: true });
        Object.defineProperty(exportedEnum, "name", { value: "enumerateDevices", configurable: true });
      } catch {
        // ignore if runtime disallows redefining length
      }

      // Note: Do NOT force navigator.permissions.query({ name: 'camera' }) to 'granted';
      // let the browser report real permission state so denied/prompt semantics stay authentic.

      // 原生 getUserMedia 的 length 是 1；exportFunction 默认 0，会被指纹检测抓到
      try {
        Object.defineProperty(exportedGum, "length", { value: 1, configurable: true });
        Object.defineProperty(exportedGum, "name", { value: "getUserMedia", configurable: true });
      } catch {
        // 某些构建不允许改 length，忽略
      }

      // 1. Prototype-level MediaDevices.prototype.getUserMedia & enumerateDevices (NEVER on navigator.mediaDevices instance)
      if (pageWin.MediaDevices && pageWin.MediaDevices.prototype) {
        definePageProp(pageWin, pageWin.MediaDevices.prototype, "getUserMedia", exportedGum);
        if (typeof origProtoEnum === "function") {
          definePageProp(pageWin, pageWin.MediaDevices.prototype, "enumerateDevices", exportedEnum);
        }
      }
      // 2. 实例级不装：原生 getUserMedia 只在 MediaDevices.prototype 上，
      //    实例上多一个自有属性会被 getOwnPropertyDescriptor(navigator.mediaDevices,'getUserMedia') 抓到
      // 3. Legacy callback-style getUserMedia / mozGetUserMedia / webkitGetUserMedia
      for (const name of ["getUserMedia", "mozGetUserMedia", "webkitGetUserMedia"]) {
        try {
          if (pageWin.Navigator && pageWin.Navigator.prototype && name in pageWin.Navigator.prototype) {
            definePageProp(pageWin, pageWin.Navigator.prototype, name, exportedLegacyGum);
          }
          if (pageWin.navigator && name in pageWin.navigator) {
            definePageProp(pageWin, pageWin.navigator, name, exportedLegacyGum);
          }
        } catch {
          // ignore
        }
      }

      // 4. Expose optional debug gesture helper
      definePageProp(pageWin, pageWin, "__CAMERA_GESTURE__", exportedGesture);

      // 5. Mandatory read-back verification (Iron Rule #3) — normalize Xray waiver before === comparison
      const sameFn = (a, b) => {
        if (!a || !b) return false;
        if (a === b) return true;
        try {
          if (Cu.unwaiveXrays(a) === Cu.unwaiveXrays(b)) return true;
        } catch {}
        try {
          if (Cu.waiveXrays(a) === Cu.waiveXrays(b)) return true;
        } catch {}
        return false;
      };
      const protoNow = pageWin.MediaDevices && pageWin.MediaDevices.prototype
        ? pageWin.MediaDevices.prototype.getUserMedia
        : null;
      const instNow = pageWin.navigator && pageWin.navigator.mediaDevices
        ? pageWin.navigator.mediaDevices.getUserMedia
        : null;
      const protoOk = Boolean(sameFn(protoNow, exportedGum) && !sameFn(protoNow, origProtoGum));
      const instOk = pageWin.navigator && pageWin.navigator.mediaDevices
        ? Boolean(sameFn(instNow, exportedGum) && !sameFn(instNow, origInstGum))
        : protoOk;
      const ok = Boolean(protoOk || instOk);

      this._kernelDiag.ok = ok;
      this._kernelDiag.protoOk = protoOk;
      this._kernelDiag.instOk = instOk;
      this._kernelDiag.error = ok ? null : "read-back verification failed";
      this._publishKernelDiag();

      try {
        this.sendAsyncMessage("CamInj:Status", {
          href: String(this._xrayWin?.location?.href || "").slice(0, 120),
          ok,
          protoOk,
          instOk,
          w: this._cfg.width,
          h: this._cfg.height,
        });
      } catch {
        // ignore
      }
    } catch (e) {
      this._kernelDiag.ok = false;
      this._kernelDiag.error = `install failed: ${e?.message || String(e)}`;
      this._publishKernelDiag();
    }
  }

  async _fetchInitFromParent() {
    try {
      const data = await this.sendQuery("CamInj:GetInit");
      if (this._destroyed) return;
      if (data && data.enabled) {
        if (data.layer) {
          this._layer = data.layer;
          this._kernelDiag.layer = data.layer;
        }
        if (typeof data.realProbe === "boolean") {
          this._cfg.realProbe = data.realProbe;
        }
        if (typeof data.realProbeDone === "boolean") {
          this._cfg.realProbeDone = data.realProbeDone;
        }
        if (typeof data.realProbeResult === "string" && data.realProbeResult) {
          this._cfg.realProbeResult = data.realProbeResult;
          this._kernelDiag.lastRealProbe = data.realProbeResult;
          if (this._cfg.realProbeDone && !this._kernelDiag.realProbe) {
            this._kernelDiag.realProbe = "skipped";
          }
        }
        await this._applyPackPayload(data);
        if (data.lastAction && data.lastAction.seq) {
          this._lastActionSeq = data.lastAction.seq;
        }
      }
    } catch (e) {
      this._kernelDiag.error = `GetInit failed: ${e?.message || String(e)}`;
      this._publishKernelDiag();
    } finally {
      this._markReady();
    }
  }

  async _applyPackPayload(data) {
    if (!data || this._destroyed) return;
    if (data.config) {
      this._cfg = {
        ...this._cfg,
        ...data.config,
      };
      if (this._canvas) {
        this._canvas.width = this._cfg.width;
        this._canvas.height = this._cfg.height;
      }
    }
    if (Array.isArray(data.idle)) {
      this._idleRaw = data.idle;
      this._kernelDiag.idleCount = data.idle.length;
    }
    if (data.actions && typeof data.actions === "object") {
      this._actionsRaw = data.actions;
      this._kernelDiag.actionNames = Object.keys(data.actions);
      for (const list of this._actionBitmaps.values()) {
        this._closeDrawableList(list);
      }
      this._actionBitmaps.clear();
      this._actionDecoding.clear();
    }

    // Decode idle frames immediately so frame 0 is ready before getUserMedia resolves
    if (this._idleRaw.length > 0) {
      const decoded = await this._decodeFrames(this._idleRaw);
      if (this._destroyed) {
        this._closeDrawableList(decoded);
        return;
      }
      this._closeDrawableList(this._idleBitmaps);
      this._idleBitmaps = decoded;
      this._kernelDiag.framesReady = decoded.length > 0;
      this._publishKernelDiag();
      if (this._canvas) {
        this._paintCurrentFrame();
      }
    }
    this._markReady();
  }

  async _decodeSingleBase64(b64) {
    const xrayWin = this._xrayWin;
    const pageWin = this._pageWin;
    if (!xrayWin || !pageWin || this._destroyed) return null;

    // Preferred path: Uint8Array -> Blob -> createImageBitmap (immune to page img-src CSP)
    try {
      const bin = atob(b64);
      const u8 = new pageWin.Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        u8[i] = bin.charCodeAt(i);
      }
      const blob = new xrayWin.Blob([u8], { type: "image/jpeg" });
      return await xrayWin.createImageBitmap(blob);
    } catch {
      // Fallback: Image + data URL
      try {
        const img = new xrayWin.Image();
        img.src = `data:image/jpeg;base64,${b64}`;
        if (typeof img.decode === "function") {
          await img.decode();
        } else {
          await new Promise((res, rej) => {
            img.onload = res;
            img.onerror = rej;
          });
        }
        return img;
      } catch {
        return null;
      }
    }
  }

  async _decodeFrames(b64List) {
    if (!Array.isArray(b64List) || b64List.length === 0) return [];
    const results = [];
    for (const b64 of b64List) {
      if (this._destroyed) {
        this._closeDrawableList(results);
        return [];
      }
      const drawable = await this._decodeSingleBase64(b64);
      if (drawable) results.push(drawable);
    }
    return results;
  }

  _getActionRawFrames(name) {
    if (!name) return null;
    if (Array.isArray(this._actionsRaw[name]) && this._actionsRaw[name].length > 0) {
      return this._actionsRaw[name];
    }
    if (name === "shake" && Array.isArray(this._actionsRaw.left) && Array.isArray(this._actionsRaw.right)) {
      return [...this._actionsRaw.left, ...this._actionsRaw.right];
    }
    return null;
  }

  _ensureActionDecoded(name) {
    if (this._actionBitmaps.has(name)) {
      return Promise.resolve(this._actionBitmaps.get(name));
    }
    if (this._actionDecoding.has(name)) {
      return this._actionDecoding.get(name);
    }
    const raw = this._getActionRawFrames(name);
    if (!raw || raw.length === 0) return Promise.resolve(null);
    const p = this._decodeFrames(raw).then((decoded) => {
      this._actionDecoding.delete(name);
      if (this._destroyed) {
        this._closeDrawableList(decoded);
        return null;
      }
      if (decoded.length > 0) {
        this._actionBitmaps.set(name, decoded);
      }
      return decoded;
    });
    this._actionDecoding.set(name, p);
    return p;
  }

  _triggerAction(action, ms) {
    const act = String(action || "").trim();
    if (!act || act === "reset") {
      this._curAction = null;
      this._actionUntil = 0;
      this._publishKernelDiag();
      return true;
    }
    const raw = this._getActionRawFrames(act);
    if (!raw || raw.length === 0) return false;
    const holdMs = Math.max(Number(ms) > 0 ? Number(ms) : 1500, raw.length * 90);
    this._curAction = act;
    this._actionStartedAt = Date.now();
    this._actionUntil = this._actionStartedAt + holdMs;
    this._publishKernelDiag();
    this._ensureActionDecoded(act).then(() => {
      if (!this._destroyed && this._curAction === act && this._canvas) {
        this._paintCurrentFrame();
      }
    });
    return true;
  }

  _ensureCanvasMounted() {
    const xrayWin = this._xrayWin;
    if (!xrayWin || this._destroyed) return false;
    const doc = xrayWin.document;
    if (!doc) return false;

    if (!this._canvas) {
      const canvas = doc.createElement("canvas");
      canvas.width = this._cfg.width;
      canvas.height = this._cfg.height;
      canvas.setAttribute("aria-hidden", "true");
      canvas.style.cssText =
        "position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0;pointer-events:none;";
      this._canvas = canvas;
      this._ctx = canvas.getContext("2d", { alpha: false });
    }

    const host = doc.documentElement || doc.body;
    if (host && !this._canvas.isConnected) {
      try {
        host.appendChild(this._canvas);
      } catch {
        // ignore if document not ready yet
      }
    }
    return Boolean(this._canvas && this._ctx);
  }

  _pickPingPongFrame(list, elapsedMs, frameDurationMs) {
    const n = list.length;
    if (n === 0) return null;
    if (n === 1) return list[0];
    const step = Math.floor(elapsedMs / frameDurationMs);
    const cycle = (n - 1) * 2;
    const pos = step % cycle;
    const idx = pos < n ? pos : cycle - pos;
    return list[idx];
  }

  _paintCurrentFrame() {
    if (this._destroyed) return false;
    if (!this._ensureCanvasMounted()) return false;

    const now = Date.now();
    let drawable = null;

    if (this._curAction) {
      if (now >= this._actionUntil) {
        this._curAction = null;
        this._actionUntil = 0;
      } else {
        const list = this._actionBitmaps.get(this._curAction);
        if (list && list.length > 0) {
          // Advance toward peak pose quickly (70ms/frame), hold peak, then smoothly sweep back
          const n = list.length;
          const elapsed = Math.max(0, now - this._actionStartedAt);
          const step = Math.floor(elapsed / 70);
          const idx = step < n ? step : Math.max(0, n - 1 - ((step - n) % n));
          drawable = list[Math.min(n - 1, Math.max(0, idx))];
        }
      }
    }

    if (!drawable && this._idleBitmaps.length > 0) {
      const elapsed = Math.max(0, now - this._idleStartedAt);
      drawable = this._pickPingPongFrame(this._idleBitmaps, elapsed, 100);
    }

    if (drawable) {
      try {
        const ctx = this._ctx;
        const W = this._cfg.width;
        const H = this._cfg.height;
        const realism = getBoolPrefSafe("camoufox.camera.realism", true);

        ctx.globalCompositeOperation = "source-over";
        ctx.globalAlpha = 1;
        ctx.drawImage(drawable, 0, 0, W, H);

        if (realism && typeof ctx.globalCompositeOperation === "string") {
          // 1) 固定模式噪声：overlay 模式叠 128±σ 的贴图（无均值偏移，PSNR 友好）
          const fpn = this._ensureFpnTexture(W, H);
          if (fpn) {
            ctx.save();
            ctx.globalCompositeOperation = "overlay";
            ctx.globalAlpha = 0.15;
            ctx.drawImage(fpn, 0, 0, W, H);
            ctx.restore();
          }
          // 2) 曝光漂移：总偏移硬限幅 ±2.0%，用黑遮罩(压暗)/lighter(提亮) 实现，避免 ctx.filter 开销
          const gain = this._nextExposureGain();
          if (gain < 0.999) {
            ctx.save();
            ctx.globalAlpha = Math.min(1, 1 - gain);
            ctx.fillStyle = "#000";
            ctx.fillRect(0, 0, W, H);
            ctx.restore();
          } else if (gain > 1.001) {
            ctx.save();
            ctx.globalCompositeOperation = "lighter";
            ctx.globalAlpha = Math.min(1, gain - 1);
            ctx.drawImage(drawable, 0, 0, W, H);
            ctx.restore();
          }
          ctx.globalCompositeOperation = "source-over";
          ctx.globalAlpha = 1;
        }

        this._framesDrawn += 1;
        if (this._framesDrawn === 1 || this._framesDrawn % 15 === 0) {
          this._publishKernelDiag();
        }
        return true;
      } catch {
        return false;
      }
    }
    return false;
  }

  _ensureFpnTexture(w, h) {
    if (this._fpnCanvas && this._fpnW === w && this._fpnH === h) return this._fpnCanvas;
    try {
      const c = this._xrayWin.document.createElement("canvas");
      c.width = w;
      c.height = h;
      const g = c.getContext("2d", { alpha: false });
      const img = g.createImageData(w, h);
      const d = img.data;
      let seed = 0x1234567;
      const rnd = () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed / 4294967296;
      };
      for (let i = 0; i < d.length; i += 4) {
        // 高斯近似（12 均匀求和），σ≈16，均值 128
        let s2 = 0;
        for (let k = 0; k < 12; k += 1) s2 += rnd();
        const v = Math.max(0, Math.min(255, Math.round(128 + (s2 - 6) * 16)));
        d[i] = v; d[i + 1] = v; d[i + 2] = v; d[i + 3] = 255;
      }
      g.putImageData(img, 0, 0);
      this._fpnCanvas = c;
      this._fpnW = w;
      this._fpnH = h;
      return c;
    } catch {
      return null;
    }
  }

  _nextExposureGain() {
    // 随机游走 + 偶发突变，总值硬限幅 ±2.0%
    if (this._expoGain === undefined) this._expoGain = 1.0;
    if (this._expoSpike === undefined) this._expoSpike = 0;
    const r = Math.random();
    this._expoGain += (r - 0.5) * 0.004;                 // ±0.2% 步长
    if (this._expoSpike === 0 && Math.random() < 0.0015) {
      this._expoSpike = (Math.random() < 0.5 ? -1 : 1) * (0.015 + Math.random() * 0.015);
      this._expoSpikeLeft = 45;                          // 约 1.5s 回落
    }
    if (this._expoSpike !== 0) {
      this._expoSpikeLeft -= 1;
      if (this._expoSpikeLeft <= 0) this._expoSpike = 0;
    }
    let gain = this._expoGain + (this._expoSpike || 0);
    gain = Math.max(0.98, Math.min(1.02, gain));          // 硬限幅 ±2.0%
    this._expoGain = Math.max(0.98, Math.min(1.02, this._expoGain));
    return gain;
  }

  _startDrawLoop() {
    if (this._drawTimer !== null || !this._xrayWin || this._destroyed) return;
    const fps = Math.max(1, this._cfg.fps);
    const baseMs = 1000 / fps;
    const jitterOn = getBoolPrefSafe("camoufox.camera.timingJitter", true);
    // 固定种子 PRNG（mulberry32），保证可复现
    if (this._rngState === undefined) this._rngState = 0x9e3779b9;
    const rnd = () => {
      this._rngState = (this._rngState + 0x6d2b79f5) >>> 0;
      let t = this._rngState;
      t = Math.imul(t ^ (t >>> 15), t | 1);
      t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    if (!this._timing) this._timing = { samples: 0, drops: 0, dups: 0, gaps: [] };
    this._timingActive = true;

    const scheduleNext = () => {
      if (this._destroyed || !this._timingActive) return;
      let delay = baseMs;
      if (jitterOn) delay += (rnd() * 2 - 1) * 2.0;      // 均匀 ±2ms
      delay = Math.max(8, Math.round(delay));             // setTimeout 取整到 ms
      this._drawTimer = this._xrayWin.setTimeout(() => {
        this._drawTimer = null;
        if (this._destroyed || !this._timingActive) return;
        const now = Date.now();
        if (this._lastTickAt) {
          const gap = now - this._lastTickAt;
          if (this._timing.gaps.length < 2048) this._timing.gaps.push(gap);
          this._timing.samples += 1;
        }
        this._lastTickAt = now;

        // 约 0.5% 丢帧 / 0.5% 重复帧；禁止连续丢帧（避免出现 ~100ms 空档）
        const roll = jitterOn ? rnd() : 0.5;
        if (roll < 0.005 && !this._lastWasDrop) {
          this._timing.drops += 1;
          this._lastWasDrop = true;
          scheduleNext();
          return;
        }
        this._lastWasDrop = false;
        if (roll > 0.995) {
          this._timing.dups += 1;
          this._paintCurrentFrame();                       // 同帧再画一次
        } else {
          this._paintCurrentFrame();
        }
        if (this._timing.samples % 30 === 0) this._publishTimingStats();
        scheduleNext();
      }, delay);
    };
    scheduleNext();
  }

  _publishTimingStats() {
    try {
      const g = (this._timing.gaps || []).slice().sort((a, b) => a - b);
      if (!g.length) return;
      const q = (p) => g[Math.min(g.length - 1, Math.floor(p * g.length))];
      this._kernelDiag.timing = {
        p50: q(0.5), p95: q(0.95), max: g[g.length - 1],
        drops: this._timing.drops, dups: this._timing.dups, samples: g.length
      };
      this._publishKernelDiag();
    } catch {
      // ignore
    }
  }

  _stopDrawLoop() {
    this._timingActive = false;
    if (this._drawTimer !== null) {
      try {
        this._xrayWin?.clearTimeout(this._drawTimer);
      } catch {
        // ignore
      }
      this._drawTimer = null;
    }
  }

  _patchVideoTrackMetadata(pageStream) {
    const pageWin = this._pageWin;
    if (!pageWin || !pageStream) return;
    try {
      const tracks = pageStream.getVideoTracks ? pageStream.getVideoTracks() : [];
      const track = tracks && tracks[0];
      if (!track) return;

      const cfg = this._cfg;
      const origGetSettings = typeof track.getSettings === "function"
        ? track.getSettings.bind(track)
        : null;

      const wrappedGetSettings = Cu.exportFunction(() => {
        let base = {};
        if (origGetSettings) {
          try {
            const raw = origGetSettings();
            if (raw && typeof raw === "object") {
              for (const k of Object.keys(raw)) {
                base[k] = raw[k];
              }
            }
          } catch {
            // ignore
          }
        }
        const merged = {
          ...base,
          width: cfg.width,
          height: cfg.height,
          frameRate: cfg.fps,
          deviceId: cfg.deviceId,
          groupId: cfg.groupId || cfg.deviceId,
          facingMode: base.facingMode || "user",
          resizeMode: base.resizeMode || "none",
        };
        return Cu.cloneInto(merged, pageWin);
      }, pageWin);

      definePageProp(pageWin, track, "getSettings", wrappedGetSettings);

      const origGetCapabilities = typeof track.getCapabilities === "function"
        ? track.getCapabilities.bind(track)
        : null;
      const wrappedGetCapabilities = Cu.exportFunction(() => {
        let base = {};
        if (origGetCapabilities) {
          try {
            const raw = origGetCapabilities();
            if (raw && typeof raw === "object") {
              for (const k of Object.keys(raw)) {
                base[k] = raw[k];
              }
            }
          } catch {
            // ignore
          }
        }
        return Cu.cloneInto(
          {
            ...base,
            width: { min: 160, max: cfg.maxWidth || cfg.width },
            height: { min: 120, max: cfg.maxHeight || cfg.height },
            frameRate: { min: 1, max: cfg.maxFps || cfg.fps },
            deviceId: cfg.deviceId,
            groupId: cfg.groupId || cfg.deviceId,
            facingMode: ["user"],
            aspectRatio: { min: 0.5, max: 2.0 },
          },
          pageWin
        );
      }, pageWin);
      definePageProp(pageWin, track, "getCapabilities", wrappedGetCapabilities);

      definePageGetter(pageWin, track, "label", () => cfg.label);
    } catch {
      // keep raw track if patching throws
    }
  }

  _handleEnumerateDevices(mdThis, origProtoEnum) {
    const pageWin = this._pageWin;
    const xrayWin = this._xrayWin;
    const cfg = this._cfg;
    if (!pageWin || !xrayWin) {
      return Promise.resolve([]);
    }
    const mdTarget = mdThis || (pageWin.navigator && pageWin.navigator.mediaDevices);
    const granted = Boolean(this._kernelDiag && this._kernelDiag.streamIssued);
    const hasVideo = Number.isInteger(cfg.videoInputCount) ? cfg.videoInputCount > 0 : true;

    const buildDeviceList = (realList) => {
      const audio = [];
      if (Array.isArray(realList)) {
        for (const d of realList) {
          try {
            if (d && d.kind === "audioinput") {
              audio.push(Cu.cloneInto({
                deviceId: String(d.deviceId || ""),
                groupId: String(d.groupId || ""),
                kind: "audioinput",
                label: String(d.label || ""),
              }, pageWin));
            }
          } catch {
            // skip unreadable entry
          }
        }
      }
      if (hasVideo) {
        audio.push(Cu.cloneInto({
          deviceId: granted ? String(cfg.deviceId || "") : "",
          groupId: granted ? String(cfg.groupId || cfg.deviceId || "") : "",
          kind: "videoinput",
          label: granted ? String(cfg.label || "") : "",
        }, pageWin));
      }
      return Cu.cloneInto(audio, pageWin);
    };

    // 必须返回页面 realm 的 Promise，否则站点 enumerateDevices().then()/.catch() 会 Permission denied
    return new pageWin.Promise(Cu.exportFunction((resolve) => {
      let settled = false;
      const finish = (list) => {
        if (settled) return;
        settled = true;
        resolve(buildDeviceList(list));
      };
      // Guard against macOS AVFoundation enumerateDevices stalling indefinitely
      try {
        xrayWin.setTimeout(() => finish([]), 500);
      } catch {
        // ignore timer failure
      }
      let p = null;
      try {
        if (typeof origProtoEnum === "function" && mdTarget) {
          p = origProtoEnum.call(mdTarget);
        }
      } catch {
        p = null;
      }
      if (!p) {
        finish([]);
        return;
      }
      try {
        pageWin.Promise.resolve(p).then(
          Cu.exportFunction((real) => finish(real || []), pageWin),
          Cu.exportFunction(() => finish([]), pageWin)
        );
      } catch {
        finish([]);
      }
    }, pageWin));
  }

  _stopStreamTracks(s) {
    if (!s) return;
    try {
      const tracks = typeof s.getTracks === "function" ? s.getTracks() : [];
      for (const t of tracks) {
        try { t.stop(); } catch {}
      }
    } catch {
      // ignore
    }
  }

  _stopAllShadowRealStreams() {
    if (!this._shadowRealStreams) return;
    for (const s of this._shadowRealStreams) {
      this._stopStreamTracks(s);
    }
    this._shadowRealStreams.clear();
  }

  _bindShadowStreamLifecycle(pageStream, shadowRealStream) {
    if (!shadowRealStream) return;
    const pageWin = this._pageWin;
    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      this._stopStreamTracks(shadowRealStream);
      if (this._shadowRealStreams) {
        this._shadowRealStreams.delete(shadowRealStream);
      }
      if (this._kernelDiag) {
        this._kernelDiag.shadowCameraActive = Boolean(this._shadowRealStreams && this._shadowRealStreams.size > 0);
        this._publishKernelDiag();
      }
    };

    try {
      const vTracks = pageStream && typeof pageStream.getVideoTracks === "function"
        ? pageStream.getVideoTracks()
        : [];
      if (!vTracks || vTracks.length === 0) {
        release();
        return;
      }
      let remaining = vTracks.length;
      const onTrackStopped = () => {
        remaining -= 1;
        if (remaining <= 0) release();
      };
      for (const track of vTracks) {
        let trackDone = false;
        const markDone = () => {
          if (trackDone) return;
          trackDone = true;
          onTrackStopped();
        };
        try {
          const origStop = typeof track.stop === "function" ? track.stop.bind(track) : null;
          definePageProp(
            pageWin,
            track,
            "stop",
            Cu.exportFunction(() => {
              try {
                if (origStop) origStop();
              } finally {
                markDone();
              }
            }, pageWin)
          );
        } catch {
          // ignore if stop cannot be wrapped
        }
        try {
          if (typeof track.addEventListener === "function") {
            track.addEventListener("ended", Cu.exportFunction(markDone, pageWin), { once: true });
          }
        } catch {
          // ignore
        }
      }
    } catch {
      release();
    }
  }

  async _runRealCameraProbeOnce(constraints) {
    const pageWin = this._pageWin;
    const xrayWin = this._xrayWin;
    const cfg = this._cfg;
    const wantsVideo = !constraints || constraints.video !== false;
    if (!wantsVideo) {
      return { status: this._kernelDiag.realProbe || "skipped", effective: "ok", realStream: null };
    }
    if (cfg.realProbe === false) {
      this._kernelDiag.realProbe = "skipped";
      this._kernelDiag.lastRealProbe = cfg.realProbeResult || "disabled";
      this._kernelDiag.shadowCameraActive = false;
      this._publishKernelDiag();
      return { status: "skipped", effective: "ok", realStream: null };
    }
    // Honor an explicit persisted deny/notfound state (e.g., deny-path test or previous refusal)
    if (cfg.realProbeDone && (cfg.realProbeResult === "denied" || cfg.realProbeResult === "notfound")) {
      const prev = cfg.realProbeResult;
      this._kernelDiag.realProbe = "skipped";
      this._kernelDiag.lastRealProbe = prev;
      this._kernelDiag.shadowCameraActive = false;
      this._publishKernelDiag();
      return { status: "skipped", effective: prev, realStream: null };
    }

    const xrayMd = xrayWin && xrayWin.navigator ? xrayWin.navigator.mediaDevices : null;
    const xrayNativeGum =
      xrayWin && xrayWin.MediaDevices && xrayWin.MediaDevices.prototype
        ? xrayWin.MediaDevices.prototype.getUserMedia
        : null;
    const md = pageWin && pageWin.navigator ? pageWin.navigator.mediaDevices : null;
    const origGum = this._origProtoGum;
    if ((!xrayMd || typeof xrayNativeGum !== "function") && (!md || typeof origGum !== "function")) {
      this._kernelDiag.realProbe = "notfound";
      this._kernelDiag.lastRealProbe = "notfound";
      this._kernelDiag.shadowCameraActive = false;
      this._publishKernelDiag();
      return { status: "notfound", effective: "notfound", realStream: null };
    }

    const stopAllTracks = (s) => this._stopStreamTracks(s);

    let result = "pending";
    let timedOut = false;
    let realStream = null;
    let keepShadowStream = false;
    let probeErrDetail = null;
    try {
      const safeNative = new Promise((res) => {
        try {
          if (xrayMd && typeof xrayNativeGum === "function") {
            // Pure Xray WebIDL invocation: avoids cross-compartment wrapper issues and
            // invokes Firefox's native MediaDevices::GetUserMedia directly so the browser
            // shows the real camera indicator icon and OS permission prompt.
            const xrayConstraints = Cu.cloneInto({ video: true }, xrayWin);
            const rawPromise = xrayNativeGum.call(xrayMd, xrayConstraints);
            Promise.resolve(rawPromise).then(
              (s) => {
                if (timedOut || this._destroyed) {
                  stopAllTracks(s);
                  res({ ok: false, name: "TimeoutError", message: "probe timed out or destroyed" });
                  return;
                }
                res({ ok: true, stream: s });
              },
              (err) => {
                res({
                  ok: false,
                  name: String((err && err.name) || ""),
                  message: String((err && err.message) || err || ""),
                });
              }
            );
            return;
          }
          const probeConstraints = Cu.cloneInto({ video: true }, pageWin);
          const rawPromise = origGum.call(md, probeConstraints);
          pageWin.Promise.resolve(rawPromise).then(
            Cu.exportFunction((s) => {
              if (timedOut || this._destroyed) {
                stopAllTracks(s);
                res({ ok: false, name: "TimeoutError", message: "probe timed out or destroyed" });
                return;
              }
              res({ ok: true, stream: s });
            }, pageWin),
            Cu.exportFunction((err) => {
              res({
                ok: false,
                name: String((err && err.name) || ""),
                message: String((err && err.message) || err || ""),
              });
            }, pageWin)
          );
        } catch (err) {
          res({
            ok: false,
            name: String((err && err.name) || "Error"),
            message: String((err && err.message) || err || ""),
          });
        }
      });
      const timeoutPromise = new Promise((res) => {
        xrayWin.setTimeout(() => {
          timedOut = true;
          res({ timeout: true });
        }, 15000);
      });
      const outcome = await Promise.race([safeNative, timeoutPromise]);
      if (outcome && outcome.timeout) {
        result = "timeout";
        probeErrDetail = "TimeoutError: native getUserMedia did not settle within 15s";
      } else if (outcome && outcome.ok) {
        realStream = outcome.stream || null;
        result = "ok";
        if (realStream && !this._destroyed) {
          // Keep the real native stream alive as a strictly detached shadow handle so
          // Firefox's address-bar camera icon and macOS's green camera dot stay active
          // while our synthetic canvas stream is playing, then release it on track.stop()/didDestroy().
          this._shadowRealStreams.add(realStream);
          keepShadowStream = true;
        }
      } else {
        const errName = String((outcome && outcome.name) || "");
        const errMsg = String((outcome && outcome.message) || "");
        probeErrDetail = `${errName}: ${errMsg}`;
        if (errName === "NotAllowedError" || errName === "PermissionDeniedError" || errName === "SecurityError") {
          result = "denied";
        } else if (errName === "NotFoundError" || errName === "DevicesNotFoundError" || errName === "OverconstrainedError") {
          result = "notfound";
        } else if (errName === "NotReadableError" || errName === "AbortError") {
          // Hardware camera busy in another app/tab: keep virtual stream working
          result = "ok";
        } else {
          result = "error";
        }
      }
    } catch (err) {
      const errName = String((err && err.name) || "");
      const errMsg = String((err && err.message) || err || "");
      probeErrDetail = `${errName}: ${errMsg}`;
      result = errName === "NotFoundError" ? "notfound" : (errName === "NotAllowedError" ? "denied" : "error");
    } finally {
      if (!keepShadowStream) {
        stopAllTracks(realStream);
        realStream = null;
      }
    }

    this._cfg.realProbeDone = true;
    this._cfg.realProbeResult = result;
    this._kernelDiag.realProbe = result;
    this._kernelDiag.lastRealProbe = result;
    this._kernelDiag.realProbeErr = probeErrDetail;
    this._kernelDiag.shadowCameraActive = Boolean(keepShadowStream && realStream);
    this._publishKernelDiag();
    try {
      this.sendAsyncMessage("CamInj:RealProbeDone", { result });
    } catch {
      // ignore
    }
    const effective = result === "denied" || result === "notfound" ? result : "ok";
    return { status: result, effective, realStream: keepShadowStream ? realStream : null };
  }

  _buildFallbackStream() {
    const pageWin = this._pageWin;
    const cfg = this._cfg;
    const fakeTrack = Cu.cloneInto(
      {
        kind: "video",
        id: "camoufox-virtual-video-0",
        label: cfg.label,
        enabled: true,
        muted: false,
        readyState: "live",
      },
      pageWin
    );
    definePageProp(
      pageWin,
      fakeTrack,
      "getSettings",
      Cu.exportFunction(
        () =>
          Cu.cloneInto(
            {
              width: cfg.width,
              height: cfg.height,
              frameRate: cfg.fps,
              deviceId: cfg.deviceId,
              facingMode: "user",
            },
            pageWin
          ),
        pageWin
      )
    );
    definePageProp(
      pageWin,
      fakeTrack,
      "getCapabilities",
      Cu.exportFunction(
        () =>
          Cu.cloneInto(
            {
              width: { min: 160, max: cfg.width },
              height: { min: 120, max: cfg.height },
              frameRate: { min: 1, max: cfg.fps },
              deviceId: cfg.deviceId,
              facingMode: ["user"],
            },
            pageWin
          ),
        pageWin
      )
    );
    definePageProp(pageWin, fakeTrack, "stop", Cu.exportFunction(() => {}, pageWin));

    const fakeStream = Cu.cloneInto({ id: "camoufox-virtual-stream-0", active: true }, pageWin);
    definePageProp(
      pageWin,
      fakeStream,
      "getVideoTracks",
      Cu.exportFunction(() => {
        const arr = new pageWin.Array();
        arr.push(fakeTrack);
        return arr;
      }, pageWin)
    );
    definePageProp(
      pageWin,
      fakeStream,
      "getAudioTracks",
      Cu.exportFunction(() => new pageWin.Array(), pageWin)
    );
    definePageProp(
      pageWin,
      fakeStream,
      "getTracks",
      Cu.exportFunction(() => {
        const arr = new pageWin.Array();
        arr.push(fakeTrack);
        return arr;
      }, pageWin)
    );
    return fakeStream;
  }

  _handleGetUserMedia(_constraints) {
    const pageWin = this._pageWin;
    const xrayWin = this._xrayWin;
    if (!pageWin || !xrayWin) {
      throw new Error("window unavailable");
    }

    return new pageWin.Promise(
      Cu.exportFunction((resolve, reject) => {
        (async () => {
          try {
            // Wait up to 2.5s for initial idle frames from parent so first frame is never blank
            await Promise.race([
              this._readyPromise,
              new Promise((r) => xrayWin.setTimeout(r, 2500)),
            ]);

            if (this._destroyed) {
              reject(new pageWin.Error("Window destroyed"));
              return;
            }

            if (Number.isInteger(this._cfg.videoInputCount) && this._cfg.videoInputCount === 0 && (!_constraints || _constraints.video !== false)) {
              reject(new pageWin.DOMException("Requested device not found", "NotFoundError"));
              return;
            }

            // Real OS camera probe (once per profile, 2.5s timeout, real stream stopped immediately in finally)
            const probeOutcome = await this._runRealCameraProbeOnce(_constraints);
            const effectiveProbe = (probeOutcome && probeOutcome.effective) || "ok";
            if (effectiveProbe === "denied") {
              this._kernelDiag.streamIssued = false;
              this._kernelDiag.error = "camera permission denied (NotAllowedError)";
              this._publishKernelDiag();
              reject(new pageWin.DOMException("The request is not allowed by the user agent or the platform in the current context.", "NotAllowedError"));
              return;
            }
            if (effectiveProbe === "notfound") {
              this._kernelDiag.streamIssued = false;
              this._kernelDiag.error = "camera device not found (NotFoundError)";
              this._publishKernelDiag();
              reject(new pageWin.DOMException("Requested device not found", "NotFoundError"));
              return;
            }

            this._ensureCanvasMounted();
            this._paintCurrentFrame();
            this._startDrawLoop();

            const pageCanvas = this._canvas?.wrappedJSObject || this._canvas;
            let pageStream = null;
            if (this._canvas && typeof this._canvas.captureStream === "function") {
              const rawStream = this._canvas.captureStream(this._cfg.fps);
              pageStream = rawStream?.wrappedJSObject || rawStream;
            } else if (pageCanvas && typeof pageCanvas.captureStream === "function") {
              pageStream = pageCanvas.captureStream(this._cfg.fps);
            }

            if (pageStream) {
              this._patchVideoTrackMetadata(pageStream);
              if (probeOutcome && probeOutcome.realStream) {
                this._bindShadowStreamLifecycle(pageStream, probeOutcome.realStream);
              }
              // Assert the returned track is strictly our synthetic stream (never the real hardware stream)
              let isolated = false;
              try {
                const vTracks = pageStream.getVideoTracks ? pageStream.getVideoTracks() : [];
                const t0 = vTracks && vTracks[0];
                const s0 = t0 && typeof t0.getSettings === "function" ? t0.getSettings() : null;
                isolated = Boolean(
                  s0 &&
                  s0.deviceId === this._cfg.deviceId &&
                  (!probeOutcome || !probeOutcome.realStream || pageStream !== probeOutcome.realStream)
                );
              } catch {
                isolated = false;
              }
              this._kernelDiag.realStreamIsolated = isolated;
              this._kernelDiag.streamIssued = true;
              this._kernelDiag.captureFallback = false;
              this._kernelDiag.error = null;
              this._publishKernelDiag();
              resolve(pageStream);
              return;
            }

            // Fallback per §6 if captureStream is unavailable
            this._kernelDiag.streamIssued = true;
            this._kernelDiag.captureFallback = true;
            this._kernelDiag.error = "captureStream unavailable; using fallback stream";
            this._publishKernelDiag();
            resolve(this._buildFallbackStream());
          } catch (e) {
            const msg = e?.message || String(e);
            this._kernelDiag.error = `getUserMedia failed: ${msg}`;
            this._publishKernelDiag();
            try {
              reject(new pageWin.Error(msg));
            } catch {
              // ignore
            }
          }
        })();
      }, pageWin)
    );
  }

  _handleLegacyGetUserMedia(constraints, successCb, errorCb) {
    try {
      const p = this._handleGetUserMedia(constraints);
      p.then(
        typeof successCb === "function" ? successCb : undefined,
        typeof errorCb === "function" ? errorCb : undefined
      );
    } catch (e) {
      if (typeof errorCb === "function") {
        try {
          errorCb(e);
        } catch {
          // ignore
        }
      }
    }
  }
}
