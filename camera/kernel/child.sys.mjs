// Kernel-level virtual camera child actor (Camoufox / Firefox 159)
// Runs in content process: installs getUserMedia directly into the page realm via Cu.exportFunction,
// paints decoded frames onto an attached page-realm <canvas>, and returns real canvas.captureStream().

const installedInnerWindowIds = new Set();
const installedRealms = new WeakSet();
const patchedTrackProtos = new WeakSet();
const virtualTrackMeta = new WeakMap();
const virtualTrackStopHooks = new WeakMap();
const patchedDeviceInfoProtos = new WeakSet();
const syntheticDeviceInfoMeta = new WeakMap();

function normalizePageObjKey(obj) {
  if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return null;
  try {
    if (typeof Cu !== "undefined" && typeof Cu.unwaiveXrays === "function") {
      return Cu.unwaiveXrays(obj);
    }
  } catch {
    // ignore
  }
  return obj.wrappedJSObject || obj;
}

function setWeakMeta(map, obj, value) {
  if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return;
  try { map.set(obj, value); } catch {}
  const norm = normalizePageObjKey(obj);
  if (norm && norm !== obj) {
    try { map.set(norm, value); } catch {}
  }
}

function getWeakMeta(map, obj) {
  if (!obj || (typeof obj !== "object" && typeof obj !== "function")) return undefined;
  let hit;
  try { hit = map.get(obj); } catch {}
  if (hit !== undefined) return hit;
  const norm = normalizePageObjKey(obj);
  if (norm && norm !== obj) {
    try { return map.get(norm); } catch {}
  }
  return undefined;
}

function alignExportedFnMeta(fn, name, length) {
  try {
    if (typeof length === "number") {
      Object.defineProperty(fn, "length", { value: length, configurable: true });
    }
    if (typeof name === "string") {
      Object.defineProperty(fn, "name", { value: name, configurable: true });
    }
  } catch {
    // ignore if runtime disallows redefining length/name
  }
  return fn;
}
const MAX_IDLE_DECODED_FRAMES = 16;
const MAX_CACHED_ACTIONS = 2;
const MAX_DECODED_FRAMES_TOTAL = 80;
const MAX_DECODED_BYTES = 350 * 1024 * 1024;
const DECODE_CONCURRENCY = 8;
const EXPECTED_ACTION_NAMES = Object.freeze(["blink", "down", "left", "mouth", "nod", "right", "turn", "up"]);
const PAINT_STALL_MS = 400;
const WATCHDOG_INTERVAL_MS = 250;
const RAF_RECOVER_CONSECUTIVE = 3;
const LIVE_FALLBACK_TIMEOUT_MS = 3000;
const MEM_WATCHDOG_RSS_SAMPLE_MS = 4000;
const MEM_SOFT_INFLIGHT = 4;
const MEM_HARD_INFLIGHT = 16;
const MEM_SOFT_EST_BYTES = 256 * 1024 * 1024;
const MEM_SOFT_RSS_BYTES = 1536 * 1024 * 1024;
const MEM_HARD_RSS_BYTES = 3072 * 1024 * 1024;
const MEM_SOFT_RECOVER_EST_BYTES = 200 * 1024 * 1024;
const MEM_SOFT_RECOVER_RSS_BYTES = 1280 * 1024 * 1024;
const MEM_HARD_CLOSE_FAIL_STREAK = 3;
const LIVE_SOFT_THROTTLE_FPS = 15;
const LIVE_HARD_FALLBACK_WIDTH = 640;
const LIVE_HARD_FALLBACK_HEIGHT = 360;
const DIAG_PUBLISH_MIN_INTERVAL_MS = 250;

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

function safeNum(v) {
  if (typeof v === "symbol") return NaN;
  try {
    return Number(v);
  } catch {
    return NaN;
  }
}

function safeStr(v) {
  if (v === null || v === undefined || typeof v === "symbol") return "";
  try {
    return String(v);
  } catch {
    return "";
  }
}

// ---- 稳定设备标识派生：与真机同形态（64 位小写 hex）----
function fnv1a32(str, seed) {
  let h = seed >>> 0;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h >>> 0;
}

function deriveHex64(input) {
  let out = "";
  for (let i = 0; i < 8; i++) {
    const seed = (0x811c9dc5 ^ Math.imul(i + 1, 0x9e3779b9)) >>> 0;
    out += fnv1a32(`${input}|${i}`, seed).toString(16).padStart(8, "0");
  }
  return out;
}

function isHex64(v) {
  return typeof v === "string" && /^[0-9a-f]{64}$/.test(v);
}

// ---- 机型摄像头规格表（用于让 deviceId/分辨率上限/机型三者自洽）----
// 关键：maxWidth/maxHeight/maxFps 必须与该机型真实摄像头一致，否则"规格与硬件不符"本身是特征。
const DEVICE_MODELS = Object.freeze({
  // 720p 级（2019 及更早 MacBook Pro/Air、Intel 机型）
  "MacBookPro16,1": { label: "FaceTime HD Camera", maxWidth: 1280, maxHeight: 720, maxFps: 30 },
  "MacBookPro16,2": { label: "FaceTime HD Camera", maxWidth: 1280, maxHeight: 720, maxFps: 30 },
  "MacBookPro15,1": { label: "FaceTime HD Camera", maxWidth: 1280, maxHeight: 720, maxFps: 30 },
  "MacBookAir8,1": { label: "FaceTime HD Camera", maxWidth: 1280, maxHeight: 720, maxFps: 30 },
  "MacBookAir10,1": { label: "FaceTime HD Camera", maxWidth: 1280, maxHeight: 720, maxFps: 30 },
});

function resolveDeviceModel(rawModel) {
  const key = String(rawModel || "").trim();
  return key && DEVICE_MODELS[key] ? { key, ...DEVICE_MODELS[key] } : null;
}

function readSyncConfigFromPrefs() {
  const num = (v, fb) => (Number.isFinite(v) && v >= 1 ? Math.round(v) : fb);
  const rawCount = getIntPrefSafe("camoufox.camera.videoInputCount", 1);
  const videoInputCount = Number.isInteger(rawCount) && rawCount >= 0 ? rawCount : 1;
  const cfgModel = resolveDeviceModel(getStringPrefSafe("camoufox.camera.deviceModel", ""));
  const cfgLabel = getStringPrefSafe("camoufox.camera.label", cfgModel ? cfgModel.label : "FaceTime HD Camera") || "FaceTime HD Camera";
  const cfgProfile = (getStringPrefSafe("camoufox.camera.profile", "") || "").trim() || "default";
  const rawDeviceId = (getStringPrefSafe("camoufox.camera.deviceId", "") || "").trim();
  const deviceId = isHex64(rawDeviceId) ? rawDeviceId : deriveHex64(`camoufox-dev|${cfgLabel}|${cfgProfile}`);
  const rawModePref = getStringPrefSafe("camoufox.camera.mode", "pack").trim().toLowerCase();
  const mode = rawModePref === "off" ? "off" : (rawModePref === "live" ? "live" : "pack");
  const liveCapture = getStringPrefSafe("camoufox.camera.liveCapture", "daemon") === "browser" ? "browser" : "daemon";
  const swapUrl = getStringPrefSafe("camoufox.camera.swapUrl", "http://127.0.0.1:18765/swap") || "http://127.0.0.1:18765/swap";
  return {
    mode,
    liveCapture,
    swapUrl,
    width: num(getIntPrefSafe("camoufox.camera.width", 640), 640),
    height: num(getIntPrefSafe("camoufox.camera.height", 480), 480),
    fps: Math.min(30, num(getIntPrefSafe("camoufox.camera.fps", 30), 30)),
    label: getStringPrefSafe("camoufox.camera.label", "FaceTime HD Camera"),
    deviceId,
    groupId: (() => {
      const raw = (getStringPrefSafe("camoufox.camera.groupId", "") || "").trim();
      const gid = isHex64(raw) ? raw : deriveHex64(`camoufox-grp|${cfgLabel}|${cfgProfile}`);
      return gid === deviceId ? deriveHex64(`camoufox-grp2|${cfgLabel}|${cfgProfile}`) : gid;
    })(),
    maxWidth: videoInputCount === 0 ? 0 : Math.min(1280, num(getIntPrefSafe("camoufox.camera.maxWidth", 1280), 1280)),
    maxHeight: videoInputCount === 0 ? 0 : Math.min(720, num(getIntPrefSafe("camoufox.camera.maxHeight", 720), 720)),
    maxFps: videoInputCount === 0 ? 0 : Math.min(30, num(getIntPrefSafe("camoufox.camera.maxFps", 30), 30)),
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
    this._drawTimerKind = null;
    this._drawRafId = null;
    this._watchdogTimer = null;
    this._watchdogTimerKind = null;
    this._rafProbeId = null;
    this._visChangeHandler = null;
    this._blurHandler = null;
    this._focusHandler = null;
    this._windowBlurred = false;
    this._lastPacingSwitch = null;
    this._lastDrawable = null;
    this._framesDrawn = 0;
    this._canvasResizes = 0;
    this._paintSkips = 0;
    this._lastPaintAt = 0;
    this._inPaint = false;

    this._outWidth = this._cfg.width;
    this._outHeight = this._cfg.height;
    this._outFps = this._cfg.fps;
    this._constraintsApplied = false;
    this._lastAppliedConstraints = {};
    this._resetPacingCb = null;
    this._nextPaintDueMs = null;
    this._audioDeviceInfo = null;

    // Closed-loop AE state (A2, Option B: scene-following target ±0.5%, hard clamp ±2.2%, decimated every 6 frames)
    this._aeFrameCounter = 0;
    this._aeGain = 1.0;
    this._aeAppliedGain = 1.0;
    this._aePrevLuma = null;
    this._aeSceneMean = null;
    this._aeStartedAt = null;
    this._aeFastUntil = 0;
    this._aeConvergedAt = null;
    this._aeStableFrames = 0;
    this._aeDitherState = 0x51a7c3d1;

    this._paintPerfSamples = [];
    this._paintPerfSum = 0;
    this._paintPerfCount = 0;

    this._focusStartedAt = null;
    this._focusLastScale = 1.0;
    this._focusMinScale = Infinity;
    this._focusMaxScale = -Infinity;
    this._focusMaxStep = 0;

    // Temporal 1/f pink noise state (aperiodic white bank + AR(1) pink state)
    this._tnoiseCanvases = null;
    this._tnoiseW = 0;
    this._tnoiseH = 0;
    this._tnoiseCursor = 0;
    this._tnoisePinkCanvas = null;
    this._tnoisePinkCtx = null;
    this._tnoiseRngState = 0x6c8e9cf5;

    this._idleRaw = [];
    this._idleBitmaps = [];
    this._actionsRaw = {};
    this._actionBitmaps = new Map();
    this._actionDecoding = new Map();
    this._decodeEvictions = 0;

    // Live faceswap stream state (drop-oldest single-slot decode queue + graceful pack fallback)
    this._configuredMode = this._cfg.mode === "live" ? "live" : "pack";
    this._mode = this._configuredMode;
    this._effectiveMode = this._configuredMode;
    this._liveCapture = this._cfg.liveCapture === "browser" ? "browser" : "daemon";
    this._liveModeEnteredAt = this._configuredMode === "live" ? Date.now() : 0;
    this._liveLastFrameAt = 0;
    this._liveLastError = null;
    this._liveFallbackReason = null;
    this._fallbackCount = 0;
    this._liveHealth = null;
    this._lastReportedEffectiveMode = null;
    this._lastReportedFallbackReason = null;

    this._liveBitmap = null;
    this._liveBitmapSeq = 0;
    this._liveStageCanvases = [null, null];
    this._liveStageCtxs = [null, null];
    this._liveFrontIdx = -1;
    this._liveFrontCanvas = null;
    this._liveFrontW = 0;
    this._liveFrontH = 0;
    this._livePendingFrame = null;
    this._liveDecoding = false;
    this._liveDecodeTripped = false;
    this._liveDecodeMinIntervalMs = 0;
    this._liveLastDecodeAt = 0;
    this._liveSubscribed = false;
    this._activeVideoTracks = new Set();
    this._liveFramesReceived = 0;
    this._liveFramesDecoded = 0;
    this._liveFramesDropped = 0;
    this._liveLastSeq = 0;
    this._liveLastDrawnSeq = 0;
    this._livePresentTimes = [];
    this._liveBmpCreated = 0;
    this._liveBmpClosed = 0;
    this._liveBmpCloseFailed = 0;
    this._liveBmpLastCloseError = null;
    this._liveBmpClosedSet = new WeakSet();
    this._activeActorsSize = null;
    this._subscribedActorsSize = null;
    this._parentRssBytes = 0;
    this._lastLiveTelemetryAt = 0;
    this._lastDiagPublishAt = 0;
    this._lastRssSampleAt = 0;
    this._lastRssBytes = 0;
    this._lastWatchdogCheckAt = 0;
    this._prevCloseFailedForWatchdog = 0;
    this._closeFailGrowthStreak = 0;
    this._memWatchdog = {
      level: "normal",
      reason: null,
      rssMB: 0,
      estBytesMB: 0,
      inFlight: 0,
      closeFailed: 0,
      liveFpsCap: null,
      tripped: false,
      softCount: 0,
      hardCount: 0,
      updatedAt: 0,
    };

    // Plan B: browser-side isolated native camera capture -> POST /swap
    this._browserCapRunning = false;
    this._browserCapVideo = null;
    this._browserCapCanvas = null;
    this._browserCapCtx = null;
    this._browserCapSeq = 0;
    this._browserCapRtts = [];
    this._browserCapSwapped = 0;

    this._curAction = null;
    this._actionStartedAt = 0;
    this._actionUntil = 0;
    this._idleStartedAt = Date.now();
    this._lastActionSeq = 0;
    this._pendingAction = null;

    this._readyResolved = false;
    this._readyResolve = null;
    this._readyPromise = new Promise((resolve) => {
      this._readyResolve = resolve;
    });

    this._kernelDiag = {
      ok: false,
      protoOk: false,
      instOk: false,
      mode: this._effectiveMode,
      configuredMode: this._configuredMode,
      liveCapture: this._liveCapture,
      liveFallbackReason: null,
      liveLastFrameAgeMs: null,
      fallbackCount: 0,
      liveHealth: null,
      presentedFps: 0,
      liveFramesReceived: 0,
      liveFramesDecoded: 0,
      liveFramesDropped: 0,
      liveLastSeq: 0,
      liveBmpCreated: 0,
      liveBmpClosed: 0,
      liveBmpCloseFailed: 0,
      liveBmpInFlight: 0,
      liveBmpLastCloseError: null,
      activeActorsSize: null,
      subscribedActorsSize: null,
      watchdog: null,
      browserCaptureStats: null,
      w: this._cfg.width,
      h: this._cfg.height,
      fps: this._cfg.fps,
      layer: this._layer,
      framesReady: false,
      idleCount: 0,
      actionNames: [],
      assetsPartial: false,
      missingActions: [],
      currentAction: null,
      actionTriggerCount: 0,
      lastAction: null,
      lastActionAt: null,
      framesDrawn: 0,
      lastPaintAt: 0,
      canvasResizes: 0,
      paintSkips: 0,
      pacing: "raf",
      pacingSwitches: 0,
      lastPacingSwitch: null,
      streamIssued: false,
      captureFallback: false,
      error: null,
      fpnError: null,
      prnuSeed: null,
      vignette: null,
      focusBreathing: null,
      ae: null,
      paintPerf: null,
      decodeCache: { decoded: 0, bytesMB: 0, evictions: 0 },
      lastActionDecodeMs: null,
      contentAspect: null,
      canvasAspect: null,
      requested: null,
      applied: null,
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

  _debugAction(event, detail = {}) {
    if (!getBoolPrefSafe("camoufox.camera.debugAction", false)) return;
    try {
      this.sendAsyncMessage("CamInj:ActionDebug", {
        event,
        innerWindowId: this._innerWindowId,
        managerInnerWindowId: this.manager && typeof this.manager.innerWindowId === "number"
          ? this.manager.innerWindowId
          : null,
        href: String(this._xrayWin?.location?.href || "").slice(0, 140),
        installed: this._installed,
        destroyed: this._destroyed,
        ...detail,
      });
    } catch {
      // ignore
    }
  }

  receiveMessage(msg) {
    if (this._destroyed) return;
    if (msg.name === "CamInj:LiveFrame") {
      this._configuredMode = "live";
      this._mode = "live";
      if (!this._liveModeEnteredAt) this._liveModeEnteredAt = Date.now();
      this._liveLastError = null;
      if (!this._installed) {
        this._maybeInstall(true);
      }
      if (msg.data && typeof msg.data.activeActorsSize === "number") {
        this._activeActorsSize = msg.data.activeActorsSize;
      }
      if (msg.data && typeof msg.data.subscribedActorsSize === "number") {
        this._subscribedActorsSize = msg.data.subscribedActorsSize;
      }
      // Only decode live frames in actors that actually own an active camera stream
      if (msg.data && msg.data.bytes && (this._liveSubscribed || this._kernelDiag.streamIssued || this._timingActive)) {
        this._enqueueLiveFrame(msg.data);
      }
    } else if (msg.name === "CamInj:LiveStatus") {
      const st = msg.data || {};
      if (typeof st.activeActorsSize === "number") {
        this._activeActorsSize = st.activeActorsSize;
      }
      if (typeof st.subscribedActorsSize === "number") {
        this._subscribedActorsSize = st.subscribedActorsSize;
      }
      if (typeof st.parentRssBytes === "number" && st.parentRssBytes > 0) {
        this._parentRssBytes = st.parentRssBytes;
      }
      if (st.connected) {
        this._liveLastError = null;
      } else if (st.error) {
        this._liveLastError = String(st.error);
      }
      this._evaluateLiveState(Date.now());
      this._publishKernelDiag(true);
    } else if (msg.name === "CamInj:LiveHealth") {
      if (msg.data && typeof msg.data === "object") {
        if (typeof msg.data.activeActorsSize === "number") {
          this._activeActorsSize = msg.data.activeActorsSize;
        }
        if (typeof msg.data.subscribedActorsSize === "number") {
          this._subscribedActorsSize = msg.data.subscribedActorsSize;
        }
        if (typeof msg.data.parentRssBytes === "number" && msg.data.parentRssBytes > 0) {
          this._parentRssBytes = msg.data.parentRssBytes;
        }
        this._liveHealth = msg.data;
        this._publishKernelDiag(true);
      }
    } else if (msg.name === "CamInj:PackUpdated") {
      if (!this._installed && msg.data?.enabled) {
        this._maybeInstall(true);
      }
      if (this._installed) {
        void this._applyPackPayload(msg.data).catch(() => {});
      }
    } else if (msg.name === "CamInj:GetDiag") {
      this._publishKernelDiag(true);
      return { ...this._kernelDiag };
    } else if (msg.name === "CamInj:Action") {
      const payload = msg.data || {};
      const prevSeq = this._lastActionSeq;
      const curBefore = this._curAction;
      if (payload.seq && payload.seq <= this._lastActionSeq) {
        this._debugAction("receive_action_deduped", {
          payload,
          lastActionSeq: prevSeq,
          curActionBefore: curBefore,
          reason: "seq_lte_lastActionSeq",
        });
        return;
      }
      if (payload.seq) this._lastActionSeq = payload.seq;
      const actName = String(payload.action || "").trim();
      const actMs = payload.ms || 1500;
      let ok = false;
      if (!actName || actName === "reset") {
        this._pendingAction = null;
        ok = this._triggerAction(actName, actMs);
      } else if (!this._readyResolved && Object.keys(this._actionsRaw || {}).length === 0) {
        this._pendingAction = { action: actName, ms: actMs, seq: payload.seq || 0, ts: payload.ts || 0, at: Date.now() };
        this._debugAction("receive_action_deferred", {
          payload,
          prevSeq,
          lastActionSeq: this._lastActionSeq,
          reason: "actions_not_loaded_yet",
        });
        return;
      } else {
        ok = this._triggerAction(actName, actMs);
      }
      if (ok) {
        try {
          this.sendAsyncMessage("CamInj:ActionApplied", {
            action: actName || "reset",
            seq: payload.seq || 0,
            ts: payload.ts || 0,
            ok: true,
            currentAction: this._curAction,
            actionTriggerCount: this._kernelDiag.actionTriggerCount || 0,
            lastActionAt: this._kernelDiag.lastActionAt ?? null,
            hasActiveCamera: Boolean(this._kernelDiag.streamIssued || this._drawRafId !== null || this._drawTimer !== null),
          });
        } catch {
          // ignore if actor torn down
        }
      }
      this._debugAction("receive_action", {
        payload,
        prevSeq,
        lastActionSeq: this._lastActionSeq,
        curActionBefore: curBefore,
        curActionAfter: this._curAction,
        triggerOk: ok,
      });
    }
  }

  didDestroy() {
    this._destroyed = true;
    if (this._innerWindowId !== null && this._innerWindowId !== undefined) {
      installedInnerWindowIds.delete(this._innerWindowId);
      this._innerWindowId = null;
    }
    this._setLiveSubscribed(false);
    this._activeVideoTracks.clear();
    this._stopBrowserCapture();
    this._stopAllShadowRealStreams();
    this._stopDrawLoop();
    this._livePendingFrame = null;
    if (this._liveBitmap) {
      this._closeLiveBmpTracked(this._liveBitmap, "didDestroy_liveBitmap");
    }
    this._liveBitmap = null;
    this._releaseLiveStagingCanvases();
    const strayLast = this._lastDrawable;
    const strayLastIsPack = Boolean(
      strayLast &&
      (this._idleBitmaps.includes(strayLast) ||
        Array.from(this._actionBitmaps.values()).some((l) => Array.isArray(l) && l.includes(strayLast)))
    );
    this._lastDrawable = null;
    this._tnoiseCanvases = null;
    this._fpnCanvas = null;
    this._fpnW = 0;
    this._fpnH = 0;
    this._fpnDeviceId = null;
    this._vignetteCanvas = null;
    this._vignetteW = 0;
    this._vignetteH = 0;
    this._vignetteStats = null;
    this._focusStartedAt = null;
    this._focusLastScale = 1.0;
    this._focusMinScale = Infinity;
    this._focusMaxScale = -Infinity;
    this._focusMaxStep = 0;
    this._closeDrawableList(this._idleBitmaps);
    this._idleBitmaps = [];
    for (const list of this._actionBitmaps.values()) {
      this._closeDrawableList(list);
    }
    this._actionBitmaps.clear();
    this._actionDecoding.clear();
    if (strayLast && !strayLastIsPack && typeof strayLast.close === "function") {
      this._closeLiveBmpTracked(strayLast, "didDestroy_lastDrawable");
    }
    if (this._canvas) {
      try {
        this._canvas.width = 0;
        this._canvas.height = 0;
      } catch {}
    }
    this._canvas = null;
    this._ctx = null;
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
      if (item && item === this._lastDrawable) {
        this._lastDrawable = null;
      }
      try {
        if (item && typeof item.close === "function") item.close();
      } catch {
        // ignore
      }
    }
  }

  _countDrawableBytes(list) {
    if (!Array.isArray(list)) return 0;
    let bytes = 0;
    const fallbackW = this._outWidth || this._cfg.width || 960;
    const fallbackH = this._outHeight || this._cfg.height || 720;
    for (const item of list) {
      if (!item) continue;
      const w = Number(item.width || item.naturalWidth) || fallbackW;
      const h = Number(item.height || item.naturalHeight) || fallbackH;
      bytes += w * h * 4;
    }
    return bytes;
  }

  _totalDecodedFrames() {
    let count = Array.isArray(this._idleBitmaps) ? this._idleBitmaps.length : 0;
    for (const list of this._actionBitmaps.values()) {
      if (Array.isArray(list)) count += list.length;
    }
    return count;
  }

  _updateAssetsDiag() {
    const actionsRaw = this._actionsRaw && typeof this._actionsRaw === "object" ? this._actionsRaw : {};
    const missing = EXPECTED_ACTION_NAMES.filter(
      (name) => !Array.isArray(actionsRaw[name]) || actionsRaw[name].length === 0
    );
    this._kernelDiag.missingActions = missing;
    this._kernelDiag.assetsPartial = missing.length > 0 || !Array.isArray(this._idleRaw) || this._idleRaw.length === 0;
  }

  _updateDecodeCacheDiag(publish = false) {
    let decoded = Array.isArray(this._idleBitmaps) ? this._idleBitmaps.length : 0;
    let totalBytes = this._countDrawableBytes(this._idleBitmaps);
    for (const list of this._actionBitmaps.values()) {
      if (Array.isArray(list)) {
        decoded += list.length;
        totalBytes += this._countDrawableBytes(list);
      }
    }
    this._kernelDiag.decodeCache = {
      decoded,
      bytesMB: Number((totalBytes / (1024 * 1024)).toFixed(2)),
      evictions: this._decodeEvictions,
    };
    if (publish) this._publishKernelDiag();
    return this._kernelDiag.decodeCache;
  }

  _touchActionCache(name, list) {
    if (this._actionBitmaps.has(name)) {
      this._actionBitmaps.delete(name);
    }
    this._actionBitmaps.set(name, list);
  }

  _totalDecodedBytes() {
    let bytes = this._countDrawableBytes(this._idleBitmaps);
    for (const list of this._actionBitmaps.values()) {
      bytes += this._countDrawableBytes(list);
    }
    return bytes;
  }

  _evictActionCacheIfNeeded(protectedName = null) {
    const isProtected = (k) => k === this._curAction || (protectedName && k === protectedName);
    while (
      this._actionBitmaps.size > MAX_CACHED_ACTIONS ||
      (this._totalDecodedFrames() > MAX_DECODED_FRAMES_TOTAL && this._actionBitmaps.size > 1) ||
      (this._totalDecodedBytes() > MAX_DECODED_BYTES && this._actionBitmaps.size > 1)
    ) {
      let victimKey = null;
      for (const k of this._actionBitmaps.keys()) {
        if (!isProtected(k)) {
          victimKey = k;
          break;
        }
      }
      if (!victimKey) break;
      const victimList = this._actionBitmaps.get(victimKey);
      this._actionBitmaps.delete(victimKey);
      this._closeDrawableList(victimList);
      this._decodeEvictions += 1;
    }
  }

  _computePresentedFps(now = Date.now()) {
    const arr = this._livePresentTimes;
    if (!arr || arr.length < 2) return 0;
    // Prune timestamps older than 2s window
    const cutoff = now - 2000;
    while (arr.length > 2 && arr[0] < cutoff) {
      arr.shift();
    }
    if (arr.length < 2) return 0;
    const dt = arr[arr.length - 1] - arr[0];
    if (dt <= 0) return 0;
    return Number((((arr.length - 1) * 1000) / dt).toFixed(2));
  }

  _evaluateLiveState(now = Date.now()) {
    if (this._configuredMode !== "live") {
      this._effectiveMode = "pack";
      this._mode = "pack";
      this._liveFallbackReason = null;
      return null;
    }
    if (this._liveDecodeTripped) {
      this._effectiveMode = "live-fallback";
      this._mode = "live-fallback";
      this._liveFallbackReason = `mem_watchdog_hard: ${this._memWatchdog?.reason || "tripped"}`;
      return this._liveLastFrameAt > 0 ? Math.max(0, now - this._liveLastFrameAt) : 0;
    }
    if (!this._liveModeEnteredAt) {
      this._liveModeEnteredAt = now;
    }
    const refTs = this._liveLastFrameAt > 0 ? this._liveLastFrameAt : this._liveModeEnteredAt;
    const ageMs = Math.max(0, now - refTs);

    const prevEffective = this._effectiveMode;
    if (this._liveLastFrameAt > 0 && ageMs < LIVE_FALLBACK_TIMEOUT_MS) {
      this._effectiveMode = "live";
      this._mode = "live";
      this._liveFallbackReason = null;
    } else if (
      ageMs >= LIVE_FALLBACK_TIMEOUT_MS ||
      (this._liveLastFrameAt === 0 && this._liveLastError && ageMs >= 1000)
    ) {
      this._effectiveMode = "live-fallback";
      this._mode = "live-fallback";
      this._liveFallbackReason = this._liveLastError
        ? `daemon_unreachable: ${this._liveLastError}`
        : `live_frame_timeout_${LIVE_FALLBACK_TIMEOUT_MS}ms`;
      if (prevEffective !== "live-fallback") {
        this._fallbackCount += 1;
      }
    } else {
      this._effectiveMode = "live";
      this._mode = "live";
      this._liveFallbackReason = null;
    }

    if (
      this._effectiveMode !== this._lastReportedEffectiveMode ||
      this._liveFallbackReason !== this._lastReportedFallbackReason
    ) {
      this._lastReportedEffectiveMode = this._effectiveMode;
      this._lastReportedFallbackReason = this._liveFallbackReason;
      try {
        this.sendAsyncMessage("CamInj:Status", {
          mode: this._effectiveMode,
          configuredMode: this._configuredMode,
          liveCapture: this._liveCapture,
          liveFallbackReason: this._liveFallbackReason,
          liveLastFrameAgeMs: ageMs,
          presentedFps: this._computePresentedFps(now),
        });
      } catch {
        // ignore if actor torn down
      }
    }
    return ageMs;
  }

  _stopBrowserCapture() {
    this._browserCapRunning = false;
    if (this._browserCapVideo) {
      try {
        this._browserCapVideo.pause();
        this._browserCapVideo.srcObject = null;
      } catch {}
      this._browserCapVideo = null;
    }
    this._browserCapCanvas = null;
    this._browserCapCtx = null;
  }

  async _startBrowserCapture(pageStream, existingRealStream = null) {
    if (this._destroyed || this._browserCapRunning) return;
    const xrayWin = this._xrayWin;
    if (!xrayWin || !xrayWin.document) return;

    const capW = Math.min(1280, Math.max(320, this._outWidth || this._cfg.width || 640));
    const capH = Math.min(720, Math.max(240, this._outHeight || this._cfg.height || 480));
    let realStream = existingRealStream || null;

    if (!realStream) {
      const xrayMd = xrayWin.navigator ? xrayWin.navigator.mediaDevices : null;
      const xrayNativeGum =
        xrayWin.MediaDevices && xrayWin.MediaDevices.prototype
          ? xrayWin.MediaDevices.prototype.getUserMedia
          : null;
      if (!xrayMd || typeof xrayNativeGum !== "function") {
        this._liveLastError = "browser_native_gum_unavailable";
        this._evaluateLiveState(Date.now());
        this._publishKernelDiag();
        return;
      }
      try {
        const c = Cu.cloneInto(
          { video: { width: { ideal: capW }, height: { ideal: capH }, frameRate: { ideal: 30 } }, audio: false },
          xrayWin
        );
        realStream = await xrayNativeGum.call(xrayMd, c);
      } catch (e) {
        this._liveLastError = `browser_camera_denied: ${String(e?.name || e?.message || e)}`;
        this._evaluateLiveState(Date.now());
        this._publishKernelDiag();
        return;
      }
      if (this._destroyed) {
        this._stopStreamTracks(realStream);
        return;
      }
      this._shadowRealStreams.add(realStream);
      this._bindShadowStreamLifecycle(pageStream, realStream);
    }

    // Also stop capture loop when pageStream's video track stops
    try {
      const vTracks = pageStream && typeof pageStream.getVideoTracks === "function" ? pageStream.getVideoTracks() : [];
      for (const tr of vTracks) {
        if (tr && typeof tr.addEventListener === "function") {
          tr.addEventListener("ended", Cu.exportFunction(() => this._stopBrowserCapture(), this._pageWin), { once: true });
        }
      }
    } catch {}

    const video = xrayWin.document.createElement("video");
    video.muted = true;
    video.playsInline = true;
    video.srcObject = realStream;
    const capCanvas = xrayWin.document.createElement("canvas");
    capCanvas.width = capW;
    capCanvas.height = capH;
    const capCtx = capCanvas.getContext("2d", { alpha: false });
    if (!capCtx) {
      this._liveLastError = "browser_capture_canvas_unavailable";
      return;
    }

    this._browserCapVideo = video;
    this._browserCapCanvas = capCanvas;
    this._browserCapCtx = capCtx;
    this._browserCapRunning = true;

    try {
      await video.play();
    } catch (e) {
      this._liveLastError = `browser_video_play_failed: ${String(e?.message || e)}`;
      this._stopBrowserCapture();
      return;
    }

    const targetIntervalMs = Math.max(20, Math.floor(1000 / Math.max(1, this._outFps || 30)));
    const swapUrl = this._cfg.swapUrl || "http://127.0.0.1:18765/swap";

    const loop = async () => {
      while (this._browserCapRunning && !this._destroyed) {
        const t0 = Date.now();
        if (video.readyState < 2 || !video.videoWidth || !video.videoHeight) {
          await new Promise((r) => xrayWin.setTimeout(r, 20));
          continue;
        }
        try {
          capCtx.drawImage(video, 0, 0, capW, capH);
          const blob = await new Promise((res) => {
            try {
              capCanvas.toBlob((b) => res(b), "image/jpeg", 0.80);
            } catch {
              res(null);
            }
          });
          if (!blob || !this._browserCapRunning || this._destroyed) {
            await new Promise((r) => xrayWin.setTimeout(r, 20));
            continue;
          }
          const ab = await blob.arrayBuffer();
          const bytes = new Uint8Array(ab);
          this._browserCapSeq += 1;
          const seq = this._browserCapSeq;
          const reply = await this.sendQuery("CamInj:SwapFrame", { seq, bytes, swapUrl });
          if (!this._browserCapRunning || this._destroyed) break;

          if (reply && reply.ok && reply.bytes) {
            const rtt = Date.now() - t0;
            this._liveLastError = null;
            this._browserCapSwapped += 1;
            this._browserCapRtts.push(rtt);
            if (this._browserCapRtts.length > 90) this._browserCapRtts.shift();
            const sorted = this._browserCapRtts.slice().sort((a, b) => a - b);
            const p50 = sorted[Math.floor(sorted.length * 0.5)] || 0;
            const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))] || 0;
            this._kernelDiag.browserCaptureStats = {
              framesSwapped: this._browserCapSwapped,
              rttP50Ms: p50,
              rttP95Ms: p95,
              lastSwapMs: reply.swapMs || 0,
              captureSize: `${capW}x${capH}`,
            };
            this._enqueueLiveFrame({ seq: reply.seq || seq, bytes: reply.bytes });
            const sleepMs = Math.max(0, targetIntervalMs - rtt);
            if (sleepMs > 0) {
              await new Promise((r) => xrayWin.setTimeout(r, sleepMs));
            }
          } else {
            this._liveLastError = String(reply?.error || "swap_failed");
            this._evaluateLiveState(Date.now());
            this._publishKernelDiag();
            await new Promise((r) => xrayWin.setTimeout(r, 400));
          }
        } catch (e) {
          this._liveLastError = String(e?.message || e);
          this._evaluateLiveState(Date.now());
          this._publishKernelDiag();
          await new Promise((r) => xrayWin.setTimeout(r, 400));
        }
      }
    };
    void loop();
  }

  _setLiveSubscribed(flag) {
    const next = Boolean(flag);
    if (this._liveSubscribed === next) return;
    this._liveSubscribed = next;
    try {
      this.sendAsyncMessage("CamInj:LiveSubscribe", { subscribed: next });
    } catch {
      // ignore if actor torn down
    }
  }

  _ensureLiveStagingSlot(idx, w, h) {
    if (this._destroyed || (idx !== 0 && idx !== 1)) return null;
    const targetW = Math.max(1, Math.round(Number(w) || this._outWidth || this._cfg.width || 1280));
    const targetH = Math.max(1, Math.round(Number(h) || this._outHeight || this._cfg.height || 720));
    let canvas = this._liveStageCanvases[idx];
    let ctx = this._liveStageCtxs[idx];
    if (!canvas) {
      const doc = this._xrayWin?.document || this._pageWin?.document;
      if (!doc || typeof doc.createElement !== "function") return null;
      canvas = doc.createElement("canvas");
      canvas.width = targetW;
      canvas.height = targetH;
      ctx = canvas.getContext("2d", { alpha: false });
      if (!ctx) return null;
      this._liveStageCanvases[idx] = canvas;
      this._liveStageCtxs[idx] = ctx;
    } else if (canvas.width !== targetW || canvas.height !== targetH) {
      canvas.width = targetW;
      canvas.height = targetH;
    }
    return { canvas, ctx };
  }

  _releaseLiveStagingCanvases() {
    for (let i = 0; i < this._liveStageCanvases.length; i += 1) {
      const c = this._liveStageCanvases[i];
      if (c) {
        try {
          c.width = 0;
          c.height = 0;
        } catch {}
      }
      this._liveStageCanvases[i] = null;
      this._liveStageCtxs[i] = null;
    }
    this._liveFrontIdx = -1;
    this._liveFrontCanvas = null;
    this._liveFrontW = 0;
    this._liveFrontH = 0;
  }

  _closeLiveBmpTracked(bmp, site = "unknown") {
    if (!bmp) return false;
    if (this._liveBmpClosedSet && this._liveBmpClosedSet.has(bmp)) return true;
    if (typeof bmp.close !== "function") {
      this._liveBmpCloseFailed += 1;
      this._liveBmpLastCloseError = `${site}: close_not_function (type=${typeof bmp.close})`;
      return false;
    }
    try {
      bmp.close();
      if (this._liveBmpClosedSet) this._liveBmpClosedSet.add(bmp);
      this._liveBmpClosed += 1;
      return true;
    } catch (e) {
      this._liveBmpCloseFailed += 1;
      this._liveBmpLastCloseError = `${site}: ${e?.name || "Error"}: ${e?.message || String(e)}`;
      return false;
    }
  }

  _getLiveBmpInFlight() {
    return Math.max(0, (this._liveBmpCreated || 0) - (this._liveBmpClosed || 0));
  }

  _estimateLiveAndDecodeBytes() {
    let bytes = this._totalDecodedBytes();
    const w = this._liveFrontW || this._outWidth || this._cfg.width || 1280;
    const h = this._liveFrontH || this._outHeight || this._cfg.height || 720;
    const frameBytes = Math.max(1, w) * Math.max(1, h) * 4;
    bytes += this._getLiveBmpInFlight() * frameBytes;
    for (const c of this._liveStageCanvases) {
      if (c && c.width > 0 && c.height > 0) {
        bytes += c.width * c.height * 4;
      }
    }
    return bytes;
  }

  _sampleProcessRssBytes(now = Date.now(), force = false) {
    if (!force && now - (this._lastRssSampleAt || 0) < MEM_WATCHDOG_RSS_SAMPLE_MS) {
      return this._lastRssBytes || 0;
    }
    this._lastRssSampleAt = now;
    let rss = 0;
    if (typeof this._rssOverrideBytes === "number" && Number.isFinite(this._rssOverrideBytes) && this._rssOverrideBytes >= 0) {
      rss = this._rssOverrideBytes;
    } else {
      try {
        if (typeof Cc !== "undefined" && typeof Ci !== "undefined" && Cc["@mozilla.org/memory-reporter-manager;1"]) {
          const mgr = Cc["@mozilla.org/memory-reporter-manager;1"].getService(Ci.nsIMemoryReporterManager);
          const fast = Number(mgr?.residentFast || mgr?.resident || 0);
          if (Number.isFinite(fast) && fast > 0) rss = fast;
        }
      } catch {
        // ignore if memory reporter unavailable
      }
      if (this._parentRssBytes > rss) {
        rss = this._parentRssBytes;
      }
    }
    this._lastRssBytes = rss;
    return rss;
  }

  _evictInactiveActionCaches() {
    let evicted = 0;
    for (const [k, list] of Array.from(this._actionBitmaps.entries())) {
      if (k === this._curAction) continue;
      this._actionBitmaps.delete(k);
      this._closeDrawableList(list);
      this._decodeEvictions += 1;
      evicted += 1;
    }
    if (evicted > 0) {
      this._updateDecodeCacheDiag(false);
    }
    return evicted;
  }

  _releaseAllDecodeCachesForHardWatchdog() {
    this._livePendingFrame = null;
    if (this._liveBitmap) {
      this._closeLiveBmpTracked(this._liveBitmap, "watchdog_hard");
      this._liveBitmap = null;
    }
    this._releaseLiveStagingCanvases();
    const strayLast = this._lastDrawable;
    const strayLastIsPack = Boolean(
      strayLast &&
      (this._idleBitmaps.includes(strayLast) ||
        Array.from(this._actionBitmaps.values()).some((l) => Array.isArray(l) && l.includes(strayLast)))
    );
    this._lastDrawable = null;
    for (const list of this._actionBitmaps.values()) {
      this._closeDrawableList(list);
    }
    this._actionBitmaps.clear();
    this._actionDecoding.clear();
    this._closeDrawableList(this._idleBitmaps);
    this._idleBitmaps = [];
    if (strayLast && !strayLastIsPack && typeof strayLast.close === "function") {
      this._closeLiveBmpTracked(strayLast, "watchdog_hard_last");
    }
    this._tnoiseCanvases = null;
    this._fpnCanvas = null;
    this._vignetteCanvas = null;
    this._updateDecodeCacheDiag(false);
  }

  _checkMemoryWatchdog(now = Date.now(), { forceRss = false } = {}) {
    if (this._destroyed) return this._memWatchdog;
    const inFlight = this._getLiveBmpInFlight();
    const estBytes = this._estimateLiveAndDecodeBytes();
    const rssBytes = this._sampleProcessRssBytes(now, forceRss);
    const closeFailed = this._liveBmpCloseFailed || 0;

    if (closeFailed > this._prevCloseFailedForWatchdog) {
      this._closeFailGrowthStreak += 1;
      this._prevCloseFailedForWatchdog = closeFailed;
    } else if (closeFailed === 0) {
      this._closeFailGrowthStreak = 0;
    }

    const hardReasons = [];
    if (inFlight > MEM_HARD_INFLIGHT) hardReasons.push(`inflight>${MEM_HARD_INFLIGHT}(${inFlight})`);
    if (this._closeFailGrowthStreak >= MEM_HARD_CLOSE_FAIL_STREAK) {
      hardReasons.push(`close_failed_growing(${closeFailed})`);
    }
    if (rssBytes > MEM_HARD_RSS_BYTES) {
      hardReasons.push(`rss>${(MEM_HARD_RSS_BYTES / (1024 * 1024 * 1024)).toFixed(1)}GB(${(rssBytes / (1024 * 1024)).toFixed(0)}MB)`);
    }

    const softReasons = [];
    if (inFlight > MEM_SOFT_INFLIGHT) softReasons.push(`inflight>${MEM_SOFT_INFLIGHT}(${inFlight})`);
    if (estBytes > MEM_SOFT_EST_BYTES) {
      softReasons.push(`est>${Math.round(MEM_SOFT_EST_BYTES / (1024 * 1024))}MB(${(estBytes / (1024 * 1024)).toFixed(0)}MB)`);
    }
    if (rssBytes > MEM_SOFT_RSS_BYTES) {
      softReasons.push(`rss>${(MEM_SOFT_RSS_BYTES / (1024 * 1024 * 1024)).toFixed(1)}GB(${(rssBytes / (1024 * 1024)).toFixed(0)}MB)`);
    }

    const prevLevel = this._memWatchdog.level;
    let nextLevel = prevLevel;
    let reason = this._memWatchdog.reason;

    if (hardReasons.length > 0 || this._liveDecodeTripped) {
      nextLevel = "hard";
      reason = hardReasons.length > 0 ? hardReasons.join(",") : (reason || "tripped");
      const firstTrip = !this._liveDecodeTripped;
      this._liveDecodeTripped = true;
      this._liveDecodeMinIntervalMs = Math.floor(1000 / LIVE_SOFT_THROTTLE_FPS);
      if (firstTrip || prevLevel !== "hard") {
        this._memWatchdog.hardCount += 1;
        this._releaseAllDecodeCachesForHardWatchdog();
        this._effectiveMode = "live-fallback";
        this._mode = "live-fallback";
        this._liveFallbackReason = `mem_watchdog_hard: ${reason}`;
        this._fallbackCount += 1;
        // Degrade resolution to <= 640x360 and fallback to pack
        const degradedW = Math.min(this._outWidth || LIVE_HARD_FALLBACK_WIDTH, LIVE_HARD_FALLBACK_WIDTH);
        const degradedH = Math.min(this._outHeight || LIVE_HARD_FALLBACK_HEIGHT, LIVE_HARD_FALLBACK_HEIGHT);
        if (degradedW !== this._outWidth || degradedH !== this._outHeight) {
          this._outWidth = degradedW;
          this._outHeight = degradedH;
          if (this._canvas) {
            this._resizeCanvasIfNeeded(degradedW, degradedH, false);
          }
        }
      }
    } else if (softReasons.length > 0) {
      nextLevel = "soft";
      reason = softReasons.join(",");
      if (prevLevel !== "soft") {
        this._memWatchdog.softCount += 1;
      }
      if (this._livePendingFrame) {
        this._livePendingFrame = null;
        this._liveFramesDropped += 1;
      }
      this._evictInactiveActionCaches();
      this._liveDecodeMinIntervalMs = Math.floor(1000 / LIVE_SOFT_THROTTLE_FPS);
    } else if (
      prevLevel === "soft" &&
      inFlight <= 2 &&
      estBytes < MEM_SOFT_RECOVER_EST_BYTES &&
      rssBytes < MEM_SOFT_RECOVER_RSS_BYTES
    ) {
      nextLevel = "normal";
      reason = null;
      this._liveDecodeMinIntervalMs = 0;
    } else if (prevLevel === "normal") {
      reason = null;
      this._liveDecodeMinIntervalMs = 0;
    }

    this._memWatchdog.level = nextLevel;
    this._memWatchdog.reason = reason;
    this._memWatchdog.rssMB = Number((rssBytes / (1024 * 1024)).toFixed(1));
    this._memWatchdog.estBytesMB = Number((estBytes / (1024 * 1024)).toFixed(1));
    this._memWatchdog.inFlight = inFlight;
    this._memWatchdog.closeFailed = closeFailed;
    this._memWatchdog.liveFpsCap = this._liveDecodeMinIntervalMs > 0 ? LIVE_SOFT_THROTTLE_FPS : null;
    this._memWatchdog.tripped = Boolean(this._liveDecodeTripped);
    this._memWatchdog.updatedAt = now;

    if (nextLevel !== prevLevel) {
      this._publishKernelDiag(true);
      this._maybeReportLiveTelemetry(now, true);
    }
    return this._memWatchdog;
  }

  _maybeReportLiveTelemetry(now = Date.now(), force = false) {
    if (!force && now - (this._lastLiveTelemetryAt || 0) < 1000) return;
    this._lastLiveTelemetryAt = now;
    this._publishKernelDiag(true);
    try {
      this.sendAsyncMessage("CamInj:Status", {
        mode: this._effectiveMode,
        configuredMode: this._configuredMode,
        liveCapture: this._liveCapture,
        liveFallbackReason: this._liveFallbackReason,
        liveLastFrameAgeMs: this._liveLastFrameAt > 0 ? Math.max(0, now - this._liveLastFrameAt) : null,
        presentedFps: this._computePresentedFps(now),
        liveBmpCreated: this._liveBmpCreated,
        liveBmpClosed: this._liveBmpClosed,
        liveBmpCloseFailed: this._liveBmpCloseFailed,
        liveBmpInFlight: this._getLiveBmpInFlight(),
        liveBmpLastCloseError: this._liveBmpLastCloseError,
        activeActorsSize: this._activeActorsSize,
        subscribedActorsSize: this._subscribedActorsSize,
        watchdog: { ...this._memWatchdog },
      });
    } catch {
      // ignore if actor torn down
    }
  }

  _enqueueLiveFrame(frame) {
    if (this._destroyed || !frame || !frame.bytes) return;
    if (this._liveDecodeTripped) {
      this._liveFramesDropped += 1;
      return;
    }
    this._liveFramesReceived += 1;
    const seq = Number(frame.seq || 0);
    if (seq > 0 && seq <= this._liveLastSeq) {
      return;
    }
    if (this._liveDecodeMinIntervalMs > 0 && this._liveLastDecodeAt > 0) {
      const now = Date.now();
      if (now - this._liveLastDecodeAt < this._liveDecodeMinIntervalMs) {
        this._liveFramesDropped += 1;
        return;
      }
    }
    if (this._livePendingFrame) {
      this._liveFramesDropped += 1;
    }
    this._livePendingFrame = frame;
    if (!this._liveDecoding) {
      this._drainLiveDecode();
    }
  }

  async _drainLiveDecode() {
    if (this._liveDecoding || this._destroyed || this._liveDecodeTripped) return;
    this._liveDecoding = true;
    try {
      while (!this._destroyed && !this._liveDecodeTripped && this._livePendingFrame) {
        const now = Date.now();
        if (now - (this._lastWatchdogCheckAt || 0) >= WATCHDOG_INTERVAL_MS) {
          this._lastWatchdogCheckAt = now;
          this._checkMemoryWatchdog(now);
          if (this._liveDecodeTripped) break;
        }
        const frame = this._livePendingFrame;
        this._livePendingFrame = null;
        const xrayWin = this._xrayWin;
        const pageWin = this._pageWin;
        if (!xrayWin || !pageWin) {
          break;
        }
        const rawBytes = frame.bytes;
        const localU8 = rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes);
        let bmp = null;
        try {
          const u8 = typeof Cu !== "undefined" && typeof Cu.cloneInto === "function"
            ? Cu.cloneInto(localU8, xrayWin)
            : new pageWin.Uint8Array(localU8);
          const blob = new xrayWin.Blob([u8], { type: "image/jpeg" });
          bmp = await xrayWin.createImageBitmap(blob);
          if (bmp) {
            this._liveBmpCreated += 1;
          }
          if (!bmp || this._destroyed || this._liveDecodeTripped) {
            continue;
          }
          const bw = Number(bmp.width || bmp.naturalWidth || this._outWidth || this._cfg.width || 1280);
          const bh = Number(bmp.height || bmp.naturalHeight || this._outHeight || this._cfg.height || 720);
          const backIdx = this._liveFrontIdx === 0 ? 1 : 0;
          const stage = this._ensureLiveStagingSlot(backIdx, bw, bh);
          if (stage && stage.ctx && stage.canvas) {
            stage.ctx.globalCompositeOperation = "copy";
            stage.ctx.drawImage(bmp, 0, 0, bw, bh);
            stage.ctx.globalCompositeOperation = "source-over";
            // Atomic front/back pointer flip; bmp is closed immediately in finally so inFlight stays <= 1
            this._liveFrontIdx = backIdx;
            this._liveFrontCanvas = stage.canvas;
            this._liveFrontW = bw;
            this._liveFrontH = bh;
            this._liveBitmapSeq = Number(frame.seq || (this._liveBitmapSeq + 1));
            this._liveLastSeq = this._liveBitmapSeq;
            const decodedAt = Date.now();
            this._liveLastDecodeAt = decodedAt;
            this._liveLastFrameAt = decodedAt;
            this._liveLastError = null;
            this._liveFramesDecoded += 1;
            this._kernelDiag.framesReady = true;
            this._evaluateLiveState(decodedAt);
            this._maybeReportLiveTelemetry(decodedAt);
            if (this._canvas && this._framesDrawn === 0) {
              this._paintCurrentFrame(false);
            }
            this._markReady();
          }
        } catch (e) {
          this._liveLastError = `live_decode_failed: ${e?.message || String(e)}`;
        } finally {
          if (bmp) {
            this._closeLiveBmpTracked(bmp, "drain_finally");
            bmp = null;
          }
        }
      }
    } finally {
      this._liveDecoding = false;
    }
  }

  _publishKernelDiag(force = false) {
    const pageWin = this._pageWin;
    if (!pageWin || this._destroyed) return;
    const now = Date.now();
    if (!force && this._framesDrawn > 3 && now - (this._lastDiagPublishAt || 0) < DIAG_PUBLISH_MIN_INTERVAL_MS) {
      return;
    }
    this._lastDiagPublishAt = now;
    try {
      const ageMs = this._evaluateLiveState(now);
      this._kernelDiag.mode = this._effectiveMode || "pack";
      this._kernelDiag.configuredMode = this._configuredMode || "pack";
      this._kernelDiag.liveCapture = this._liveCapture || "daemon";
      this._kernelDiag.liveFallbackReason = this._liveFallbackReason || null;
      this._kernelDiag.liveLastFrameAgeMs = ageMs;
      this._kernelDiag.fallbackCount = this._fallbackCount || 0;
      this._kernelDiag.liveHealth = this._liveHealth || null;
      this._kernelDiag.presentedFps = this._computePresentedFps(now);
      this._kernelDiag.liveFramesReceived = this._liveFramesReceived;
      this._kernelDiag.liveFramesDecoded = this._liveFramesDecoded;
      this._kernelDiag.liveFramesDropped = this._liveFramesDropped;
      this._kernelDiag.liveLastSeq = this._liveLastSeq;
      this._kernelDiag.liveBmpCreated = this._liveBmpCreated;
      this._kernelDiag.liveBmpClosed = this._liveBmpClosed;
      this._kernelDiag.liveBmpCloseFailed = this._liveBmpCloseFailed;
      this._kernelDiag.liveBmpInFlight = this._getLiveBmpInFlight();
      this._kernelDiag.liveBmpLastCloseError = this._liveBmpLastCloseError;
      this._kernelDiag.activeActorsSize = this._activeActorsSize;
      this._kernelDiag.subscribedActorsSize = this._subscribedActorsSize;
      this._kernelDiag.watchdog = { ...this._memWatchdog };
      this._kernelDiag.w = this._outWidth || this._cfg.width;
      this._kernelDiag.h = this._outHeight || this._cfg.height;
      this._kernelDiag.fps = this._outFps || this._cfg.fps;
      this._kernelDiag.framesDrawn = this._framesDrawn;
      this._kernelDiag.lastPaintAt = this._lastPaintAt;
      this._kernelDiag.canvasResizes = this._canvasResizes;
      this._kernelDiag.paintSkips = this._paintSkips;
      this._kernelDiag.pacing = this._timing?.pacing || this._kernelDiag.pacing || "raf";
      this._kernelDiag.pacingSwitches = this._timing?.pacingSwitches || 0;
      this._kernelDiag.lastPacingSwitch = this._lastPacingSwitch;
      this._kernelDiag.currentAction = this._curAction;
      // Diagnostic state stays strictly inside privileged actor scope (never written onto page window)
    } catch {
      // ignore if window torn down
    }
  }

  getKernelDiag() {
    this._publishKernelDiag(true);
    return { ...this._kernelDiag };
  }

  _maybeInstall(forceEnabled = false) {
    if (this._installed || this._destroyed) return;
    if (getStringPrefSafe("camoufox.camera.mode", "").trim().toLowerCase() === "off") return;
    if (!forceEnabled && !getBoolPrefSafe("camoufox.camera.enabled", false)) return;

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
      // 3. Legacy callback-style getUserMedia / mozGetUserMedia / webkitGetUserMedia:
      //    patch Navigator.prototype ONLY (never pollute own properties on pageWin.navigator).
      const navProto = pageWin.Navigator && pageWin.Navigator.prototype ? pageWin.Navigator.prototype : null;
      for (const name of ["getUserMedia", "mozGetUserMedia", "webkitGetUserMedia"]) {
        try {
          const onProto = Boolean(navProto && name in navProto);
          const ownOnNav = Boolean(
            !navProto &&
            pageWin.navigator &&
            Object.prototype.hasOwnProperty.call(pageWin.navigator, name)
          );
          if (!onProto && !ownOnNav) continue;
          const exportedLegacy = alignExportedFnMeta(
            Cu.exportFunction(
              function (constraints, successCb, errorCb) {
                return thisArg._handleLegacyGetUserMedia(constraints, successCb, errorCb);
              },
              pageWin,
              { defineAs: name }
            ),
            name,
            3
          );
          if (onProto) {
            definePageProp(pageWin, navProto, name, exportedLegacy);
          } else if (ownOnNav) {
            definePageProp(pageWin, pageWin.navigator, name, exportedLegacy);
          }
        } catch {
          // ignore
        }
      }

      // 4. Gestures are triggered exclusively via privileged CamInj:Action actor IPC (never exposed on page window).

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
          this._lastActionSeq = Math.max(this._lastActionSeq, data.lastAction.seq);
        }
        this._debugAction("get_init_applied", {
          actionNames: Object.keys(this._actionsRaw || {}),
          lastActionSeq: this._lastActionSeq,
          initLastAction: data.lastAction || null,
        });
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
      const nextMode = (data.config.mode === "live" || data.mode === "live") ? "live" : "pack";
      const nextCap = (data.config.liveCapture === "browser" || data.liveCapture === "browser") ? "browser" : "daemon";
      this._configuredMode = nextMode;
      this._liveCapture = nextCap;
      if (nextMode === "live" && !this._liveModeEnteredAt) {
        this._liveModeEnteredAt = Date.now();
      }
      if (data.liveError) {
        this._liveLastError = String(data.liveError);
      }
      if (typeof data.activeActorsSize === "number") {
        this._activeActorsSize = data.activeActorsSize;
      }
      if (typeof data.subscribedActorsSize === "number") {
        this._subscribedActorsSize = data.subscribedActorsSize;
      }
      if (typeof data.parentRssBytes === "number" && data.parentRssBytes > 0) {
        this._parentRssBytes = data.parentRssBytes;
      }
      if (data.liveHealth && typeof data.liveHealth === "object") {
        this._liveHealth = data.liveHealth;
      }
      this._evaluateLiveState(Date.now());
      const merged = {
        ...this._cfg,
        ...data.config,
        mode: nextMode,
        liveCapture: nextCap,
      };
      // Defensive clamp against out-of-range config.json dimensions (e.g. width=100000)
      // 与 bootstrap 的 CAP_MAX_* 保持一致（1280×720@30）
      const rawMaxW = safeNum(merged.maxWidth);
      const rawMaxH = safeNum(merged.maxHeight);
      const capW = Math.max(160, Math.min(1280, Number.isFinite(rawMaxW) && rawMaxW >= 1 ? Math.round(rawMaxW) : 1280));
      const capH = Math.max(120, Math.min(720, Number.isFinite(rawMaxH) && rawMaxH >= 1 ? Math.round(rawMaxH) : 720));
      const rawW = safeNum(merged.width);
      const rawH = safeNum(merged.height);
      const clampedW = Math.max(160, Math.min(capW, Number.isFinite(rawW) && rawW >= 1 ? Math.round(rawW) : 640));
      const clampedH = Math.max(120, Math.min(capH, Number.isFinite(rawH) && rawH >= 1 ? Math.round(rawH) : 480));
      if (clampedW !== rawW || clampedH !== rawH) {
        this._kernelDiag.configClamped = {
          requested: [rawW, rawH],
          applied: [clampedW, clampedH],
          cap: [capW, capH],
        };
      } else {
        this._kernelDiag.configClamped = null;
      }
      const rawCount =
        merged.videoInputCount === undefined ||
        merged.videoInputCount === null ||
        merged.videoInputCount === "" ||
        typeof merged.videoInputCount === "boolean"
          ? NaN
          : safeNum(merged.videoInputCount);
      const isZeroCamera = Number.isInteger(rawCount) && rawCount === 0;
      merged.videoInputCount = Number.isInteger(rawCount) && rawCount >= 0 ? rawCount : 1;
      merged.width = clampedW;
      merged.height = clampedH;
      merged.maxWidth = isZeroCamera ? 0 : capW;
      merged.maxHeight = isZeroCamera ? 0 : capH;
      const rawMaxFps = safeNum(merged.maxFps);
      const capFps = Math.max(1, Math.min(30, Number.isFinite(rawMaxFps) && rawMaxFps >= 1 ? Number(rawMaxFps.toFixed(4)) : 30));
      merged.maxFps = isZeroCamera ? 0 : capFps;
      const rawFps = safeNum(merged.fps);
      merged.fps = Math.max(1, Math.min(capFps, Number.isFinite(rawFps) && rawFps >= 1 ? Number(rawFps.toFixed(4)) : 30));
      this._cfg = merged;
      if (!this._constraintsApplied) {
        this._outWidth = this._cfg.width;
        this._outHeight = this._cfg.height;
        this._outFps = this._cfg.fps;
        if (this._canvas) {
          this._resizeCanvasIfNeeded(this._outWidth, this._outHeight, true);
        }
      }
    }
    if (this._configuredMode === "live") {
      if (data.liveFrame && data.liveFrame.bytes && (this._liveSubscribed || this._kernelDiag.streamIssued || this._timingActive)) {
        this._enqueueLiveFrame(data.liveFrame);
      }
      if (this._liveFrontCanvas || this._liveBitmap || data.liveFrame) {
        this._kernelDiag.framesReady = true;
      }
      // Continue decoding idle pack frames below so fallback to pack is 0ms instantaneous (zero blank/green frame)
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
      this._updateDecodeCacheDiag(false);
      if (this._pendingAction) {
        const pending = this._pendingAction;
        this._pendingAction = null;
        if (Date.now() - pending.at < 5000) {
          const pendingOk = this._triggerAction(pending.action, pending.ms);
          if (pendingOk) {
            try {
              this.sendAsyncMessage("CamInj:ActionApplied", {
                action: pending.action || "reset",
                seq: pending.seq || 0,
                ts: pending.ts || 0,
                ok: true,
                currentAction: this._curAction,
                actionTriggerCount: this._kernelDiag.actionTriggerCount || 0,
                lastActionAt: this._kernelDiag.lastActionAt ?? null,
                hasActiveCamera: Boolean(this._kernelDiag.streamIssued || this._drawRafId !== null || this._drawTimer !== null),
              });
            } catch {
              // ignore
            }
          }
        }
      }
    }
    this._updateAssetsDiag();

    // Decode idle frames ONLY (capped <= 16) so frame 0 is ready fast; actions decode on-demand via LRU cache
    if (this._idleRaw.length > 0) {
      const idleSlice = this._idleRaw.length > MAX_IDLE_DECODED_FRAMES
        ? this._idleRaw.slice(0, MAX_IDLE_DECODED_FRAMES)
        : this._idleRaw;
      const decoded = await this._decodeFrames(idleSlice);
      if (this._destroyed) {
        this._closeDrawableList(decoded);
        return;
      }
      const prevIdle = this._idleBitmaps;
      this._idleBitmaps = decoded;
      this._kernelDiag.framesReady = decoded.length > 0;
      if (decoded.length === 0) {
        this._kernelDiag.error = `idle frame decode failed: 0/${this._idleRaw.length} valid frames`;
      } else if (typeof this._kernelDiag.error === "string" && (this._kernelDiag.error.startsWith("idle frame decode failed") || this._kernelDiag.error === "no_frame")) {
        this._kernelDiag.error = null;
      }
      this._updateAssetsDiag();
      this._updateDecodeCacheDiag(false);
      this._publishKernelDiag();
      if (Array.isArray(prevIdle) && prevIdle.includes(this._lastDrawable)) {
        this._lastDrawable = null;
      }
      if (this._canvas) {
        this._paintCurrentFrame(true);
      }
      this._closeDrawableList(prevIdle);
    } else if (this._canvas && this._framesDrawn === 0) {
      this._paintCurrentFrame(true);
    }
    this._markReady();
  }

  async _decodeSingleBase64(b64) {
    const xrayWin = this._xrayWin;
    const pageWin = this._pageWin;
    if (!xrayWin || !pageWin || this._destroyed) return null;

    // Preferred path: Uint8Array -> Blob -> createImageBitmap (immune to page img-src CSP)
    let mime = "image/jpeg";
    try {
      const bin = atob(b64);
      // 嗅探真实图片格式：硬编码 image/jpeg 会让 PNG/WebP 帧静默解码失败（黑屏）
      {
        const c0 = bin.charCodeAt(0), c1 = bin.charCodeAt(1), c2 = bin.charCodeAt(2), c3 = bin.charCodeAt(3);
        if (c0 === 0x89 && c1 === 0x50 && c2 === 0x4e && c3 === 0x47) mime = "image/png";
        else if (c0 === 0x52 && c1 === 0x49 && c2 === 0x46 && c3 === 0x46) mime = "image/webp";
      }
      const localU8 = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) {
        localU8[i] = bin.charCodeAt(i);
      }
      const u8 = typeof Cu !== "undefined" && typeof Cu.cloneInto === "function"
        ? Cu.cloneInto(localU8, xrayWin)
        : new pageWin.Uint8Array(localU8);
      const blob = new xrayWin.Blob([u8], { type: mime });
      return await xrayWin.createImageBitmap(blob);
    } catch {
      // Fallback: Image + data URL
      try {
        const img = new xrayWin.Image();
        img.src = `data:${mime};base64,${b64}`;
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

  async _decodeFrames(b64List, concurrency = DECODE_CONCURRENCY, { yieldBetweenFrames = false } = {}) {
    if (!Array.isArray(b64List) || b64List.length === 0) return [];
    const n = b64List.length;
    const slots = new Array(n).fill(null);
    const workerCount = Math.max(1, Math.min(Number(concurrency) || 1, n));
    let cursor = 0;
    const yieldFrame = () => {
      if (!yieldBetweenFrames || !this._xrayWin || typeof this._xrayWin.setTimeout !== "function") {
        return Promise.resolve();
      }
      return new Promise((r) => this._xrayWin.setTimeout(r, 0));
    };
    const worker = async () => {
      while (true) {
        if (this._destroyed) return;
        const idx = cursor;
        if (idx >= n) return;
        cursor += 1;
        if (yieldBetweenFrames && idx > 0) {
          await yieldFrame();
          if (this._destroyed) return;
        }
        const drawable = await this._decodeSingleBase64(b64List[idx]);
        if (this._destroyed) {
          if (drawable && typeof drawable.close === "function") {
            try { drawable.close(); } catch {}
          }
          return;
        }
        slots[idx] = drawable || null;
      }
    };
    await Promise.all(Array.from({ length: workerCount }, () => worker()));
    if (this._destroyed) {
      this._closeDrawableList(slots.filter(Boolean));
      return [];
    }
    return slots.filter(Boolean);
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
      const cached = this._actionBitmaps.get(name);
      this._touchActionCache(name, cached);
      this._kernelDiag.lastActionDecodeMs = 0;
      this._updateDecodeCacheDiag(false);
      return Promise.resolve(cached);
    }
    if (this._actionDecoding.has(name)) {
      return this._actionDecoding.get(name);
    }
    const raw = this._getActionRawFrames(name);
    if (!raw || raw.length === 0) return Promise.resolve(null);
    const decodeStartedAt = Date.now();
    // While live draw loop is running, decode actions with low concurrency + macrotask yield
    // so main-thread JPEG atob/copy work never starves rAF / rVFC frame pacing.
    const liveStreaming = Boolean(this._timingActive);
    const p = this._decodeFrames(
      raw,
      liveStreaming ? 2 : DECODE_CONCURRENCY,
      { yieldBetweenFrames: liveStreaming }
    ).then((decoded) => {
      this._actionDecoding.delete(name);
      if (this._destroyed) {
        this._closeDrawableList(decoded);
        return null;
      }
      if (decoded.length > 0) {
        this._touchActionCache(name, decoded);
        this._evictActionCacheIfNeeded(name);
        this._kernelDiag.lastActionDecodeMs = Date.now() - decodeStartedAt;
        this._updateDecodeCacheDiag(true);
      }
      return decoded;
    });
    this._actionDecoding.set(name, p);
    return p;
  }

  _triggerAction(action, ms) {
    const act = String(action || "").trim();
    const curBefore = this._curAction;
    const now = Date.now();
    if (!act || act === "reset") {
      this._curAction = null;
      this._actionUntil = 0;
      this._publishKernelDiag();
      this._debugAction("trigger_action", {
        action: act,
        ms,
        curActionBefore: curBefore,
        curActionAfter: this._curAction,
        actionStartedAt: this._actionStartedAt,
        actionUntil: this._actionUntil,
        now,
        reason: "reset_or_empty",
      });
      return true;
    }
    const raw = this._getActionRawFrames(act);
    const hasRaw = Boolean(raw && raw.length > 0);
    const hasBitmaps = this._actionBitmaps.has(act);
    if (!hasRaw) {
      this._debugAction("trigger_action", {
        action: act,
        ms,
        curActionBefore: curBefore,
        curActionAfter: this._curAction,
        actionStartedAt: this._actionStartedAt,
        actionUntil: this._actionUntil,
        now,
        hasRaw,
        rawLen: 0,
        hasBitmaps,
        availableActions: Object.keys(this._actionsRaw || {}),
        reason: "missing_raw_frames",
      });
      return false;
    }
    const holdMs = Math.max(Number(ms) > 0 ? Number(ms) : 1500, raw.length * 90);
    this._curAction = act;
    this._actionStartedAt = now;
    this._actionUntil = now + holdMs;
    this._kernelDiag.actionTriggerCount = (this._kernelDiag.actionTriggerCount || 0) + 1;
    this._kernelDiag.lastAction = act;
    this._kernelDiag.lastActionAt = now;
    this._publishKernelDiag();
    const alreadyDecoded = hasBitmaps;
    const hasActiveCamera = Boolean(this._kernelDiag.streamIssued || this._drawRafId !== null || this._drawTimer !== null);
    this._debugAction("trigger_action", {
      action: act,
      ms,
      holdMs,
      curActionBefore: curBefore,
      curActionAfter: this._curAction,
      actionStartedAt: this._actionStartedAt,
      actionUntil: this._actionUntil,
      now,
      hasRaw,
      rawLen: raw.length,
      hasBitmaps,
      hasCanvas: Boolean(this._canvas),
      hasActiveCamera,
      reason: "set",
    });
    if (!hasActiveCamera) {
      return true;
    }
    this._ensureActionDecoded(act).then((decoded) => {
      this._debugAction("action_decoded", {
        action: act,
        decodedLen: Array.isArray(decoded) ? decoded.length : 0,
        alreadyDecoded,
        curAction: this._curAction,
        hasCanvas: Boolean(this._canvas),
        actionStartedAt: this._actionStartedAt,
        actionUntil: this._actionUntil,
        now: Date.now(),
      });
      if (!this._destroyed && this._curAction === act && this._canvas) {
        if (!alreadyDecoded) {
          const decodedAt = Date.now();
          this._actionStartedAt = decodedAt;
          this._actionUntil = decodedAt + holdMs;
        }
        if (!this._timingActive) {
          this._paintCurrentFrame();
        }
      }
    });
    return true;
  }

  _isDrawableUsable(d) {
    if (!d) return false;
    try {
      const w = Number(d.width || d.naturalWidth || 0);
      const h = Number(d.height || d.naturalHeight || 0);
      return Number.isFinite(w) && Number.isFinite(h) && w > 0 && h > 0;
    } catch {
      return false;
    }
  }

  _firstUsableIdle() {
    if (!Array.isArray(this._idleBitmaps)) return null;
    for (const item of this._idleBitmaps) {
      if (this._isDrawableUsable(item)) return item;
    }
    return null;
  }

  _resizeCanvasIfNeeded(w, h, repaint = true) {
    if (!this._canvas || this._destroyed) return false;
    const targetW = Math.max(1, Math.round(Number(w) || this._outWidth || this._cfg.width || 640));
    const targetH = Math.max(1, Math.round(Number(h) || this._outHeight || this._cfg.height || 480));
    if (this._canvas.width === targetW && this._canvas.height === targetH) {
      return false;
    }
    this._canvas.width = targetW;
    this._canvas.height = targetH;
    this._canvasResizes += 1;
    if (repaint && !this._inPaint) {
      this._paintCurrentFrame(true);
    }
    return true;
  }

  _ensureCanvasMounted() {
    const xrayWin = this._xrayWin;
    if (!xrayWin || this._destroyed) return false;
    const doc = xrayWin.document;
    if (!doc) return false;

    if (!this._canvas) {
      const canvas = doc.createElement("canvas");
      canvas.width = this._outWidth || this._cfg.width;
      canvas.height = this._outHeight || this._cfg.height;
      canvas.setAttribute("aria-hidden", "true");
      canvas.style.cssText =
        "position:fixed;left:-9999px;top:0;width:1px;height:1px;opacity:0;pointer-events:none;";
      this._canvas = canvas;
      this._ctx = canvas.getContext("2d", { alpha: false, willReadFrequently: true });
    } else {
      const targetW = this._outWidth || this._cfg.width;
      const targetH = this._outHeight || this._cfg.height;
      this._resizeCanvasIfNeeded(targetW, targetH, false);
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

  _paintBlackFallback(ctx, W, H) {
    this._paintSkips += 1;
    try {
      ctx.globalCompositeOperation = "source-over";
      ctx.globalAlpha = 1;
      ctx.fillStyle = "#000";
      ctx.fillRect(0, 0, W, H);
    } catch {
      // ignore
    }
    this._lastPaintAt = Date.now();
    if (!this._kernelDiag.error || this._kernelDiag.error === "no_frame") {
      this._kernelDiag.error = "no_frame";
    }
    this._publishKernelDiag();
  }

  _paintCurrentFrame(holdFrame = false) {
    if (this._destroyed) return false;
    if (!this._ensureCanvasMounted()) return false;

    this._inPaint = true;
    try {
      const now = Date.now();
      this._evaluateLiveState(now);
      const liveDrawable = this._liveFrontCanvas || this._liveBitmap;
      const isLive = this._effectiveMode === "live" && !this._liveDecodeTripped && this._isDrawableUsable(liveDrawable);
      let drawable = holdFrame && this._isDrawableUsable(this._lastDrawable) ? this._lastDrawable : null;

      if (isLive) {
        drawable = liveDrawable;
      } else {
        if (!drawable && this._curAction) {
          if (now >= this._actionUntil) {
            const expiredAct = this._curAction;
            const prevStartedAt = this._actionStartedAt;
            const prevUntil = this._actionUntil;
            this._curAction = null;
            this._actionUntil = 0;
            this._debugAction("paint_action_expired", {
              curActionBefore: expiredAct,
              curActionAfter: this._curAction,
              actionStartedAt: prevStartedAt,
              actionUntil: prevUntil,
              now,
              framesDrawn: this._framesDrawn,
              reason: "now_gte_actionUntil",
            });
          } else {
            const list = this._actionBitmaps.get(this._curAction);
            if (list && list.length > 0) {
              // Wall-clock ping-pong playback: action duration never drifts with targetFps,
              // and short clips smoothly cycle/ping-pong to fill the full hold window at targetFps.
              const elapsed = Math.max(0, now - this._actionStartedAt);
              const cand = this._pickPingPongFrame(list, elapsed, 1000 / 30);
              if (this._isDrawableUsable(cand)) drawable = cand;
            } else {
              if (!this._actionDecoding.has(this._curAction)) {
                this._ensureActionDecoded(this._curAction);
              }
              if (this._isDrawableUsable(this._lastDrawable)) {
                drawable = this._lastDrawable;
              }
            }
          }
        }

        if (!drawable && this._idleBitmaps.length > 0) {
          const elapsed = Math.max(0, now - this._idleStartedAt);
          const cand = this._pickPingPongFrame(this._idleBitmaps, elapsed, 100);
          if (this._isDrawableUsable(cand)) drawable = cand;
        }
        if (!drawable && this._isDrawableUsable(this._lastDrawable)) {
          drawable = this._lastDrawable;
        }
        if (!drawable) {
          drawable = this._firstUsableIdle();
        }
      }

      const ctx = this._ctx;
      const W = this._outWidth || this._cfg.width;
      const H = this._outHeight || this._cfg.height;
      const perf = this._xrayWin?.performance || globalThis.performance;
      const tPaintStart = perf && typeof perf.now === "function" ? perf.now() : Date.now();
      let realismMs = 0;

      if (drawable) {
        // Live frames already carry authentic webcam AE/FPN/noise/motion blur; skip synthetic realism overlays
        const realism = !isLive && getBoolPrefSafe("camoufox.camera.realism", true);
        const focusScale = realism ? this._nextFocusBreathingScale(now) : 1.0;
        let activeDrawable = drawable;
        let drewBase = false;
        for (let attempt = 0; attempt < 2; attempt += 1) {
          try {
            ctx.globalCompositeOperation = "source-over";
            ctx.globalAlpha = 1;
            this._drawCover(ctx, activeDrawable, W, H, focusScale);
            drewBase = true;
            break;
          } catch {
            if (attempt === 0 && !isLive) {
              const fb = this._firstUsableIdle();
              if (fb && fb !== activeDrawable) {
                activeDrawable = fb;
                continue;
              }
            }
            break;
          }
        }

        if (drewBase) {
          const prevLast = this._lastDrawable;
          this._lastDrawable = activeDrawable;
          if (
            prevLast &&
            prevLast !== activeDrawable &&
            prevLast !== this._liveBitmap &&
            prevLast !== this._liveFrontCanvas &&
            typeof prevLast.close === "function" &&
            !this._idleBitmaps.includes(prevLast) &&
            !Array.from(this._actionBitmaps.values()).some((l) => Array.isArray(l) && l.includes(prevLast))
          ) {
            this._closeLiveBmpTracked(prevLast, "paint_replace");
          }
          if (!isLive || this._liveBitmapSeq !== this._liveLastDrawnSeq) {
            this._liveLastDrawnSeq = this._liveBitmapSeq;
            this._livePresentTimes.push(now);
            if (this._livePresentTimes.length > 90) {
              this._livePresentTimes.shift();
            }
          }
          try {
            if (realism && typeof ctx.globalCompositeOperation === "string") {
              const tRealismStart = perf && typeof perf.now === "function" ? perf.now() : Date.now();
              // 1) 应用当前闭环 AE 曝光增益（硬限幅 ±3%；整数 1:1 叠加避免 CPU Skia 重复双线性重采样）
              const gain = this._aeAppliedGain;
              if (gain < 0.9995) {
                ctx.save();
                ctx.globalAlpha = Math.min(1, 1 - gain);
                ctx.fillStyle = "#000";
                ctx.fillRect(0, 0, W, H);
                ctx.restore();
              } else if (gain > 1.0005) {
                ctx.save();
                ctx.globalCompositeOperation = "lighter";
                ctx.globalAlpha = Math.min(1, gain - 1);
                this._drawCover(ctx, activeDrawable, W, H, 1.0);
                ctx.restore();
              }
              ctx.globalCompositeOperation = "source-over";
              ctx.globalAlpha = 1;

              // 2) 闭环 AE 测光（每 6 帧测一次光，防 rAF 30fps 下过冲）→ 计算下一帧增益并写入 diag.ae
              this._aeFrameCounter = (this._aeFrameCounter || 0) + 1;
              if (this._aeFrameCounter === 1 || this._aeFrameCounter % 6 === 0) {
                const measuredLuma = this._measureCenterRoiLuma(ctx, W, H);
                this._aeAppliedGain = this._nextExposureGain(measuredLuma, now);
              }

              // 3) 固定模式噪声 (A1)：overlay 模式叠 128±σ 的页面 realm 贴图（无均值偏移）
              const fpn = this._ensureFpnTexture(W, H);
              if (fpn) {
                ctx.save();
                ctx.globalCompositeOperation = "overlay";
                ctx.globalAlpha = 0.15;
                ctx.drawImage(fpn, 0, 0, W, H);
                ctx.restore();
              }

              // 4) 亮度相关 Poisson-Gaussian 时域 1/f 噪声 (A3-PG)：
              //    a) 散粒噪声：multiply 令噪声幅值随亮度 I 线性增长，随后 lighter 精确补回均值（0 亮度偏移）
              //    b) 读出噪声：source-over 叠加亮度无关暗部基底，保持 1/f 频谱与 Y/Cb/Cr 色度结构
              const tstep = this._stepTemporalPinkNoise(W, H);
              if (tstep) {
                const SHOT_ALPHA = 0.068;
                const READ_PINK_ALPHA = 0.026;
                const READ_WHITE_ALPHA = 0.007;
                ctx.save();
                if (tstep.pink) {
                  ctx.globalCompositeOperation = "multiply";
                  ctx.globalAlpha = SHOT_ALPHA;
                  ctx.drawImage(tstep.pink, 0, 0, W, H);

                  ctx.globalCompositeOperation = "lighter";
                  ctx.globalAlpha = Math.min(1, 0.498039 * SHOT_ALPHA * Math.max(0.5, gain));
                  this._drawCover(ctx, activeDrawable, W, H, 1.0);

                  ctx.globalCompositeOperation = "source-over";
                  ctx.globalAlpha = READ_PINK_ALPHA;
                  ctx.drawImage(tstep.pink, 0, 0, W, H);
                }
                if (tstep.white) {
                  ctx.globalCompositeOperation = "source-over";
                  ctx.globalAlpha = READ_WHITE_ALPHA;
                  ctx.drawImage(tstep.white, tstep.wx, tstep.wy, W, H, 0, 0, W, H);
                }
                ctx.restore();
              }

              // 5) 镜头径向暗角 (A5)：预生成静态 cos⁴/r³ 光学暗角掩膜（multiply 叠加，四角衰减 ~11.5%，中心 AE ROI < 0.5%）
              const vig = this._ensureVignetteTexture(W, H);
              if (vig) {
                ctx.save();
                ctx.globalCompositeOperation = "multiply";
                ctx.globalAlpha = 1;
                ctx.drawImage(vig, 0, 0, W, H);
                ctx.restore();
              }

              ctx.globalCompositeOperation = "source-over";
              ctx.globalAlpha = 1;
              realismMs = (perf && typeof perf.now === "function" ? perf.now() : Date.now()) - tRealismStart;
            }

            const totalPaintMs = (perf && typeof perf.now === "function" ? perf.now() : Date.now()) - tPaintStart;
            if (Number.isFinite(totalPaintMs) && totalPaintMs >= 0) {
              const samples = this._paintPerfSamples || (this._paintPerfSamples = []);
              samples.push(totalPaintMs);
              if (samples.length > 120) samples.shift();
              this._paintPerfCount = (this._paintPerfCount || 0) + 1;
              // Skip first 16 warmup frames when computing steady-state avg
              if (this._paintPerfCount > 16) {
                const steadySum = samples.reduce((a, b) => a + b, 0);
                const sorted = samples.slice().sort((a, b) => a - b);
                const p95 = sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * 0.95))];
                this._kernelDiag.paintPerf = {
                  avgMs: Number((steadySum / samples.length).toFixed(3)),
                  p95Ms: Number(p95.toFixed(3)),
                  lastMs: Number(totalPaintMs.toFixed(3)),
                  realismMs: Number(realismMs.toFixed(3)),
                  samples: samples.length,
                };
              }
            }

            this._framesDrawn += 1;
            this._lastPaintAt = Date.now();
            if (this._kernelDiag.error === "no_frame") {
              this._kernelDiag.error = null;
            }
            this._publishKernelDiag();
            return true;
          } catch {
            this._paintBlackFallback(ctx, W, H);
            return false;
          }
        }
      }

      this._paintBlackFallback(ctx, W, H);
      return false;
    } finally {
      this._inPaint = false;
    }
  }

  _computeCoverRect(frameW, frameH, W, H) {
    const fw = Number(frameW);
    const fh = Number(frameH);
    const cw = Number(W);
    const ch = Number(H);
    if (!Number.isFinite(fw) || !Number.isFinite(fh) || fw <= 0 || fh <= 0 || !Number.isFinite(cw) || !Number.isFinite(ch) || cw <= 0 || ch <= 0) {
      const fallbackAspect = Number.isFinite(cw) && Number.isFinite(ch) && ch > 0 ? Number((cw / ch).toFixed(4)) : null;
      return { dx: 0, dy: 0, drawW: cw || 0, drawH: ch || 0, contentAspect: fallbackAspect, canvasAspect: fallbackAspect, cropped: false };
    }
    const rawContentAspect = fw / fh;
    const rawCanvasAspect = cw / ch;
    const contentAspect = Number(rawContentAspect.toFixed(4));
    const canvasAspect = Number(rawCanvasAspect.toFixed(4));
    if (Math.abs(rawContentAspect - rawCanvasAspect) / Math.max(rawContentAspect, 1e-6) >= 0.01) {
      const scale = Math.max(cw / fw, ch / fh);
      const drawW = fw * scale;
      const drawH = fh * scale;
      const dx = (cw - drawW) / 2;
      const dy = (ch - drawH) / 2;
      return { dx, dy, drawW, drawH, contentAspect, canvasAspect, cropped: true };
    }
    return { dx: 0, dy: 0, drawW: cw, drawH: ch, contentAspect, canvasAspect, cropped: false };
  }

  _nextFocusBreathingScale(now = Date.now()) {
    // Smooth micro focus-breathing zoom (0.22% peak-to-peak, desynced from 7.5s AE period, zero step jumps)
    if (this._focusStartedAt === null || this._focusStartedAt === undefined) {
      this._focusStartedAt = now;
    }
    if (!Number.isFinite(this._focusMinScale) && this._focusMinScale !== Infinity) {
      this._focusMinScale = Infinity;
    }
    if (!Number.isFinite(this._focusMaxScale) && this._focusMaxScale !== -Infinity) {
      this._focusMaxScale = -Infinity;
    }
    if (!Number.isFinite(this._focusMaxStep)) {
      this._focusMaxStep = 0;
    }
    const dt = Math.max(0, now - this._focusStartedAt);
    // Two incommensurate slow periods (5.1s and 8.7s) -> smooth aperiodic AF micro-hunt
    const w1 = Math.sin((dt / 5100) * Math.PI * 2);
    const w2 = Math.sin((dt / 8700) * Math.PI * 2 + 1.3);
    // Range approx [-1, 1] -> map into [1.0002, 1.0024] (excursion ~0.22%, always >= 1 so zero black border)
    const norm = 0.65 * w1 + 0.35 * w2;
    const scale = 1.0013 + 0.0011 * norm;
    const step = Math.abs(scale - (this._focusLastScale || 1.0));
    if (this._focusMinScale !== Infinity && step > this._focusMaxStep) {
      this._focusMaxStep = step;
    }
    this._focusLastScale = scale;
    if (scale < this._focusMinScale) this._focusMinScale = scale;
    if (scale > this._focusMaxScale) this._focusMaxScale = scale;
    this._kernelDiag.focusBreathing = {
      active: true,
      scale: Number(scale.toFixed(6)),
      minScale: Number(this._focusMinScale.toFixed(6)),
      maxScale: Number(this._focusMaxScale.toFixed(6)),
      excursionPct: Number(((this._focusMaxScale - this._focusMinScale) * 100).toFixed(4)),
      maxStepPct: Number((this._focusMaxStep * 100).toFixed(4)),
    };
    return scale;
  }

  _drawCover(ctx, drawable, W, H, extraScale = 1.0) {
    const frameW = Number(drawable.width || drawable.naturalWidth || W);
    const frameH = Number(drawable.height || drawable.naturalHeight || H);
    const rect = this._computeCoverRect(frameW, frameH, W, H);
    this._kernelDiag.contentAspect = rect.contentAspect;
    this._kernelDiag.canvasAspect = rect.canvasAspect;
    const s = Number.isFinite(extraScale) && extraScale > 0.99 && extraScale < 1.02 ? extraScale : 1.0;
    if (Math.abs(s - 1.0) > 1e-6) {
      const sw = rect.drawW * s;
      const sh = rect.drawH * s;
      const sdx = rect.dx - (sw - rect.drawW) * 0.5;
      const sdy = rect.dy - (sh - rect.drawH) * 0.5;
      const prevQual = ctx.imageSmoothingQuality;
      try { ctx.imageSmoothingQuality = "low"; } catch {}
      ctx.drawImage(drawable, sdx, sdy, sw, sh);
      try { if (prevQual) ctx.imageSmoothingQuality = prevQual; } catch {}
    } else {
      ctx.drawImage(drawable, rect.dx, rect.dy, rect.drawW, rect.drawH);
    }
    return rect;
  }

  _measureCenterRoiLuma(ctx, w, h) {
    try {
      const x0 = Math.max(0, Math.floor(w * 0.30));
      const x1 = Math.min(w, Math.ceil(w * 0.70));
      const y0 = Math.max(0, Math.floor(h * 0.20));
      const y1 = Math.min(h, Math.ceil(h * 0.75));
      const rw = Math.max(1, x1 - x0);
      const rh = Math.max(1, y1 - y0);
      const data = ctx.getImageData(x0, y0, rw, rh).data;
      let sum = 0;
      let count = 0;
      for (let y = 0; y < rh; y += 8) {
        const rowOff = y * rw * 4;
        for (let x = 0; x < rw; x += 8) {
          const i = rowOff + x * 4;
          sum += 0.299 * data[i] + 0.587 * data[i + 1] + 0.114 * data[i + 2];
          count += 1;
        }
      }
      if (count <= 0) return null;
      return sum / (count * 255);
    } catch {
      return null;
    }
  }

  _hashDeviceSeed(deviceId, salt = 0x811c9dc5) {
    const str = String(deviceId || "default");
    let h = (salt >>> 0) || 0x811c9dc5;
    for (let i = 0; i < str.length; i += 1) {
      h ^= str.charCodeAt(i);
      h = Math.imul(h, 16777619) >>> 0;
    }
    // Murmur3 fmix32 avalanche so similar deviceIds produce uncorrelated PRNU patterns
    h ^= h >>> 16;
    h = Math.imul(h, 0x85ebca6b) >>> 0;
    h ^= h >>> 13;
    h = Math.imul(h, 0xc2b2ae35) >>> 0;
    h ^= h >>> 16;
    return (h >>> 0) || 0x1234567;
  }

  _createPageImageData(localBuf, w, h) {
    const xrayWin = this._xrayWin;
    const pageWin = this._pageWin;
    if (!xrayWin || !pageWin) return null;
    // Clone pixel buffer into content realm in a single native copy instead of writing millions of
    // elements across a Cross-Compartment Wrapper proxy (which stalls main thread for ~6s at 720p).
    const clonedBuf = typeof Cu !== "undefined" && typeof Cu.cloneInto === "function"
      ? Cu.cloneInto(localBuf, xrayWin)
      : new pageWin.Uint8ClampedArray(localBuf);
    if (typeof xrayWin.ImageData === "function") {
      return new xrayWin.ImageData(clonedBuf, w, h);
    }
    return new pageWin.ImageData(clonedBuf, w, h);
  }

  _ensureFpnTexture(w, h) {
    const devKey = String(this._cfg?.deviceId || getStringPrefSafe("camoufox.camera.deviceId", "default") || "default");
    if (this._fpnCanvas && this._fpnW === w && this._fpnH === h && this._fpnDeviceId === devKey) {
      return this._fpnCanvas;
    }
    const pageWin = this._pageWin;
    const xrayWin = this._xrayWin;
    if (!pageWin || !xrayWin || !xrayWin.document) {
      const msg = "fpn window/document unavailable";
      if (this._kernelDiag.fpnError !== msg) {
        this._kernelDiag.fpnError = msg;
        this._publishKernelDiag();
      }
      return null;
    }
    try {
      const c = xrayWin.document.createElement("canvas");
      c.width = w;
      c.height = h;
      const g = c.getContext("2d", { alpha: false });
      if (!g) {
        throw new Error("fpn 2d context unavailable");
      }
      const n = w * h * 4;
      const buf = new Uint8ClampedArray(n);
      let seed = this._hashDeviceSeed(devKey, 0x517cc1b7);
      const seedHex = seed.toString(16).padStart(8, "0");
      const rnd = () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed / 4294967296;
      };
      // Subtle column-ADC & row fixed-pattern streaks (CMOS sensor signature, zero-mean)
      const colBias = new Float32Array(w);
      let colSum = 0;
      for (let x = 0; x < w; x += 1) {
        const v = (rnd() + rnd() + rnd() + rnd() - 2) * (Math.sqrt(3) * 2.2);
        colBias[x] = v;
        colSum += v;
      }
      const colMean = colSum / w;
      for (let x = 0; x < w; x += 1) colBias[x] -= colMean;

      const rowBias = new Float32Array(h);
      let rowSum = 0;
      for (let y = 0; y < h; y += 1) {
        const v = (rnd() + rnd() + rnd() + rnd() - 2) * (Math.sqrt(3) * 1.4);
        rowBias[y] = v;
        rowSum += v;
      }
      const rowMean = rowSum / h;
      for (let y = 0; y < h; y += 1) rowBias[y] -= rowMean;

      // Half-res chroma PRNU grids (simulates Bayer CFA / 4:2:0 spatial chroma correlation)
      const cw = (w >> 1) + 2;
      const ch = (h >> 1) + 2;
      const cbGrid = new Float32Array(cw * ch);
      const crGrid = new Float32Array(cw * ch);
      const chromaScale = Math.sqrt(3) * 16 * 0.42;
      for (let ci = 0; ci < cbGrid.length; ci += 1) {
        cbGrid[ci] = (rnd() + rnd() + rnd() + rnd() - 2) * chromaScale;
        crGrid[ci] = (rnd() + rnd() + rnd() + rnd() - 2) * chromaScale;
      }
      const lumaScale = 16;
      const pxCount = w * h;
      const drArr = new Float32Array(pxCount);
      const dgArr = new Float32Array(pxCount);
      const dbArr = new Float32Array(pxCount);
      let sumR = 0, sumG = 0, sumB = 0;
      let pIdx = 0;
      for (let y = 0; y < h; y += 1) {
        const cy = y >> 1;
        const fy = (y & 1) * 0.5;
        const r0 = cy * cw;
        const r1 = (cy + 1) * cw;
        const rb = rowBias[y];
        for (let x = 0; x < w; x += 1) {
          // 高斯近似（12 均匀求和），σ_Y≈16 + 行列 FPN + 双线性 2x2 色度 PRNU
          let s2 = 0;
          for (let k = 0; k < 12; k += 1) s2 += rnd();
          const dy = (s2 - 6) * lumaScale + colBias[x] + rb;
          const cx = x >> 1;
          const fx = (x & 1) * 0.5;
          const cb = (cbGrid[r0 + cx] * (1 - fx) + cbGrid[r0 + cx + 1] * fx) * (1 - fy)
            + (cbGrid[r1 + cx] * (1 - fx) + cbGrid[r1 + cx + 1] * fx) * fy;
          const cr = (crGrid[r0 + cx] * (1 - fx) + crGrid[r0 + cx + 1] * fx) * (1 - fy)
            + (crGrid[r1 + cx] * (1 - fx) + crGrid[r1 + cx + 1] * fx) * fy;
          const dr = dy + 1.402 * cr;
          const dg = dy - 0.344136 * cb - 0.714136 * cr;
          const db = dy + 1.772 * cb;
          drArr[pIdx] = dr; dgArr[pIdx] = dg; dbArr[pIdx] = db;
          sumR += dr; sumG += dg; sumB += db;
          pIdx += 1;
        }
      }
      // Strict zero-mean normalization so PRNU never biases AE ROI luma
      const mR = sumR / pxCount;
      const mG = sumG / pxCount;
      const mB = sumB / pxCount;
      for (let p = 0, o = 0; p < pxCount; p += 1, o += 4) {
        buf[o] = Math.max(0, Math.min(255, Math.round(128 + drArr[p] - mR)));
        buf[o + 1] = Math.max(0, Math.min(255, Math.round(128 + dgArr[p] - mG)));
        buf[o + 2] = Math.max(0, Math.min(255, Math.round(128 + dbArr[p] - mB)));
        buf[o + 3] = 255;
      }
      const img = this._createPageImageData(buf, w, h);
      g.putImageData(img, 0, 0);
      this._fpnCanvas = c;
      this._fpnW = w;
      this._fpnH = h;
      this._fpnDeviceId = devKey;
      this._kernelDiag.prnuSeed = seedHex;
      if (this._kernelDiag.fpnError !== null) {
        this._kernelDiag.fpnError = null;
        this._publishKernelDiag();
      }
      return c;
    } catch (e) {
      const msg = e?.message || String(e);
      if (this._kernelDiag.fpnError !== msg) {
        this._kernelDiag.fpnError = msg;
        this._publishKernelDiag();
      }
      return null;
    }
  }

  _ensureVignetteTexture(w, h) {
    if (this._vignetteCanvas && this._vignetteW === w && this._vignetteH === h) {
      return this._vignetteCanvas;
    }
    const pageWin = this._pageWin;
    const xrayWin = this._xrayWin;
    if (!pageWin || !xrayWin || !xrayWin.document) return null;
    try {
      // Build radial optical falloff mask at exact 1:1 WxH (avoids Skia software scaler overhead)
      // Resolution-proportional 8% corner patches + STRENGTH=0.125 -> all 4 corners/center ≈ 0.901 (strictly 0.89-0.92) across 160x120..1920x1080
      const c = xrayWin.document.createElement("canvas");
      c.width = w;
      c.height = h;
      const g = c.getContext("2d", { alpha: false });
      if (!g) return null;
      const buf = new Uint8ClampedArray(w * h * 4);
      const cx = (w - 1) * 0.5;
      const cy = (h - 1) * 0.5;
      const invCx = cx > 0 ? 1 / cx : 0;
      const invCy = cy > 0 ? 1 / cy : 0;
      const STRENGTH = 0.125;
      const cw = Math.max(8, Math.round(w * 0.08));
      const ch = Math.max(6, Math.round(h * 0.08));
      const aeX0 = Math.floor(w * 0.30), aeX1 = Math.ceil(w * 0.70);
      const aeY0 = Math.floor(h * 0.20), aeY1 = Math.ceil(h * 0.75);
      const midX0 = Math.floor(w * 0.5 - cw), midX1 = Math.ceil(w * 0.5 + cw);
      const midY0 = Math.floor(h * 0.5 - ch), midY1 = Math.ceil(h * 0.5 + ch);

      const cSum = [0, 0, 0, 0];
      const cCnt = [0, 0, 0, 0];
      let centerSum = 0, centerCnt = 0;
      let aeSum = 0, aeCnt = 0;
      let o = 0;
      for (let y = 0; y < h; y += 1) {
        const ny = (y - cy) * invCy;
        const ny2 = ny * ny;
        const inTop = y < ch;
        const inBot = y >= h - ch;
        const inMidY = y >= midY0 && y < midY1;
        const inAeY = y >= aeY0 && y < aeY1;
        for (let x = 0; x < w; x += 1) {
          const nx = (x - cx) * invCx;
          const r2 = (nx * nx + ny2) * 0.5;
          const r = Math.sqrt(r2);
          const falloff = Math.max(0.75, Math.min(1, 1 - STRENGTH * r2 * r));
          const v = Math.round(falloff * 255);
          buf[o] = v; buf[o + 1] = v; buf[o + 2] = v; buf[o + 3] = 255;
          o += 4;
          const normV = v / 255;
          if (inTop && x < cw) { cSum[0] += normV; cCnt[0] += 1; }
          else if (inTop && x >= w - cw) { cSum[1] += normV; cCnt[1] += 1; }
          else if (inBot && x < cw) { cSum[2] += normV; cCnt[2] += 1; }
          else if (inBot && x >= w - cw) { cSum[3] += normV; cCnt[3] += 1; }
          if (inMidY && x >= midX0 && x < midX1) {
            centerSum += normV;
            centerCnt += 1;
          }
          if (inAeY && x >= aeX0 && x < aeX1) {
            aeSum += normV;
            aeCnt += 1;
          }
        }
      }
      const img = this._createPageImageData(buf, w, h);
      g.putImageData(img, 0, 0);
      const centerMean = centerCnt > 0 ? centerSum / centerCnt : 1;
      const denomCenter = Math.max(1e-6, centerMean);
      const cornersRatio = cSum.map((s, idx) => Number(((cCnt[idx] > 0 ? s / cCnt[idx] : 1) / denomCenter).toFixed(4)));
      const meanCornerRatio = Number((cornersRatio.reduce((a, b) => a + b, 0) / 4).toFixed(4));
      const aeMean = aeCnt > 0 ? aeSum / aeCnt : 1;
      this._vignetteCanvas = c;
      this._vignetteW = w;
      this._vignetteH = h;
      this._vignetteStats = {
        active: true,
        strength: STRENGTH,
        cornerCenterRatio: meanCornerRatio,
        cornersRatio,
        aeRoiAttenPct: Number(((1 - aeMean) * 100).toFixed(3)),
      };
      this._kernelDiag.vignette = this._vignetteStats;
      return c;
    } catch {
      return null;
    }
  }

  _tnoiseNextRand() {
    this._tnoiseRngState = ((this._tnoiseRngState || 0x6c8e9cf5) + 0x6d2b79f5) >>> 0;
    let t = this._tnoiseRngState;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  _buildWhiteNoiseTile(tw, th, seedInit, sigma = 46) {
    const pageWin = this._pageWin;
    const xrayWin = this._xrayWin;
    if (!pageWin || !xrayWin || !xrayWin.document) return null;
    try {
      const c = xrayWin.document.createElement("canvas");
      c.width = tw;
      c.height = th;
      const g = c.getContext("2d", { alpha: false });
      if (!g) return null;
      const n = tw * th * 4;
      const buf = new Uint8ClampedArray(n);
      let seed = seedInit >>> 0;
      const rnd = () => {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        return seed / 4294967296;
      };
      // Y/Cb/Cr decoupled noise: full-res luma + 2x2 bilinear chroma (Bayer/4:2:0 correlation)
      // Bilinear interpolation of half-res grid reduces std by ~sqrt(9/16)=0.75, so compensate by 1/0.75
      const cw = (tw >> 1) + 2;
      const ch = (th >> 1) + 2;
      const cbGrid = new Float32Array(cw * ch);
      const crGrid = new Float32Array(cw * ch);
      const scaleY = Math.sqrt(3) * sigma;
      const scaleCb = Math.sqrt(3) * sigma * 0.34;
      const scaleCr = Math.sqrt(3) * sigma * 0.48;
      for (let ci = 0; ci < cbGrid.length; ci += 1) {
        cbGrid[ci] = (rnd() + rnd() + rnd() + rnd() - 2) * scaleCb;
        crGrid[ci] = (rnd() + rnd() + rnd() + rnd() - 2) * scaleCr;
      }
      let i = 0;
      for (let y = 0; y < th; y += 1) {
        const cy = y >> 1;
        const fy = (y & 1) * 0.5;
        const r0 = cy * cw;
        const r1 = (cy + 1) * cw;
        for (let x = 0; x < tw; x += 1) {
          const dy = (rnd() + rnd() + rnd() + rnd() - 2) * scaleY;
          const cx = x >> 1;
          const fx = (x & 1) * 0.5;
          const cb = (cbGrid[r0 + cx] * (1 - fx) + cbGrid[r0 + cx + 1] * fx) * (1 - fy)
            + (cbGrid[r1 + cx] * (1 - fx) + cbGrid[r1 + cx + 1] * fx) * fy;
          const cr = (crGrid[r0 + cx] * (1 - fx) + crGrid[r0 + cx + 1] * fx) * (1 - fy)
            + (crGrid[r1 + cx] * (1 - fx) + crGrid[r1 + cx + 1] * fx) * fy;
          buf[i] = Math.max(0, Math.min(255, Math.round(128 + dy + 1.402 * cr)));
          buf[i + 1] = Math.max(0, Math.min(255, Math.round(128 + dy - 0.344136 * cb - 0.714136 * cr)));
          buf[i + 2] = Math.max(0, Math.min(255, Math.round(128 + dy + 1.772 * cb)));
          buf[i + 3] = 255;
          i += 4;
        }
      }
      const img = this._createPageImageData(buf, tw, th);
      g.putImageData(img, 0, 0);
      return c;
    } catch {
      return null;
    }
  }

  _stepTemporalPinkNoise(w, h) {
    const POOL_SIZE = 6;
    const PAD = 64;
    const AR1_ALPHA = 0.18;
    const SEEDS = [
      0x2468ace1, 0x3579bdf3, 0x468ace15,
      0x579bdf27, 0x68ace139, 0x79bdf24b,
    ];
    if (!this._tnoiseCanvases || this._tnoiseW !== w || this._tnoiseH !== h) {
      this._tnoiseCanvases = new Array(POOL_SIZE).fill(null);
      this._tnoiseW = w;
      this._tnoiseH = h;
      this._tnoiseCursor = 0;
      this._tnoisePinkCanvas = null;
      this._tnoisePinkCtx = null;
    }

    // Lazily allocate 1 oversized (w+PAD)x(h+PAD) white tile per frame until pool is full
    if (this._tnoiseCursor < POOL_SIZE && !this._tnoiseCanvases[this._tnoiseCursor]) {
      const tile = this._buildWhiteNoiseTile(w + PAD, h + PAD, SEEDS[this._tnoiseCursor], 46);
      if (tile) {
        this._tnoiseCanvases[this._tnoiseCursor] = tile;
      }
      this._tnoiseCursor += 1;
    }

    const ready = [];
    for (let i = 0; i < POOL_SIZE; i += 1) {
      if (this._tnoiseCanvases[i]) ready.push(this._tnoiseCanvases[i]);
    }
    if (ready.length === 0) return null;

    const pickCrop = () => ({
      idx: Math.floor(this._tnoiseNextRand() * ready.length),
      x: Math.floor(this._tnoiseNextRand() * (PAD + 1)),
      y: Math.floor(this._tnoiseNextRand() * (PAD + 1)),
    });
    const wPick = pickCrop();
    let pPick = pickCrop();
    if (pPick.idx === wPick.idx && pPick.x === wPick.x && pPick.y === wPick.y) {
      pPick.x = (pPick.x + 17) % (PAD + 1);
      pPick.y = (pPick.y + 29) % (PAD + 1);
    }

    // Initialize or step AR(1) pink-noise state canvas via GPU source-over blend
    const xrayWin = this._xrayWin;
    if (!this._tnoisePinkCanvas && xrayWin && xrayWin.document) {
      try {
        const pc = xrayWin.document.createElement("canvas");
        pc.width = w;
        pc.height = h;
        const pg = pc.getContext("2d", { alpha: false });
        if (pg) {
          pg.globalCompositeOperation = "source-over";
          pg.globalAlpha = 1;
          pg.drawImage(ready[pPick.idx], pPick.x, pPick.y, w, h, 0, 0, w, h);
          this._tnoisePinkCanvas = pc;
          this._tnoisePinkCtx = pg;
        }
      } catch {
        this._tnoisePinkCanvas = null;
        this._tnoisePinkCtx = null;
      }
    } else if (this._tnoisePinkCtx) {
      const pg = this._tnoisePinkCtx;
      pg.globalCompositeOperation = "source-over";
      pg.globalAlpha = AR1_ALPHA;
      pg.drawImage(ready[pPick.idx], pPick.x, pPick.y, w, h, 0, 0, w, h);
      pg.globalAlpha = 1;
    }

    return {
      white: ready[wPick.idx],
      wx: wPick.x,
      wy: wPick.y,
      pink: this._tnoisePinkCanvas,
    };
  }

  _nextTemporalNoiseTexture(w, h) {
    const step = this._stepTemporalPinkNoise(w, h);
    return step ? (step.pink || step.white) : null;
  }

  _nextExposureGain(measured, now = Date.now()) {
    // Option B: 闭环 AE 目标跟随场景均值 ±0.5%，整体硬限幅 ±2.2%
    const AE_GAIN_CLAMP = 0.022;     // 硬限幅 ±2.2%
    const TARGET_BREATHE = 0.005;    // 跟随场景均值 ±0.5%
    const BREATHE_PERIOD_MS = 7500;  // ~7.5s 平滑呼吸周期（300 帧 ≈ 2 周期）
    const KP = 0.08;
    const DEADBAND = 0.001;          // 相对死区 0.1%
    const SETTLE_BAND = 0.005;       // 0.5% 内判定停稳
    const NORMAL_MAX_STEP = 0.005;   // 0.5%/帧
    const FAST_MAX_STEP = 0.03;      // 3%/帧
    const FAST_DELTA_TRIG = 0.08;    // 单帧 |ΔL| > 8%
    const FAST_HOLD_MS = 1000;       // 快速档保持 1s
    const GAIN_MIN = 1 - AE_GAIN_CLAMP;
    const GAIN_MAX = 1 + AE_GAIN_CLAMP;
    const DITHER_AMP = 0.0005;       // 停稳 0.05% 微抖

    if (this._aeGain === undefined) this._aeGain = 1.0;
    if (this._aeDitherState === undefined) this._aeDitherState = 0x51a7c3d1;
    if (this._aeStartedAt === null || this._aeStartedAt === undefined) this._aeStartedAt = now;

    const nextDither = () => {
      this._aeDitherState = (Math.imul(this._aeDitherState, 1664525) + 1013904223) >>> 0;
      return ((this._aeDitherState / 4294967296) * 2 - 1) * DITHER_AMP;
    };

    const validLuma = typeof measured === "number" && Number.isFinite(measured);
    if (!validLuma) {
      const clamped = Math.max(GAIN_MIN, Math.min(GAIN_MAX, this._aeGain));
      const fallbackTarget = this._aeSceneMean !== null ? this._aeSceneMean : 0.48;
      this._kernelDiag.ae = {
        measured: null,
        target: Number(fallbackTarget.toFixed(5)),
        gain: Number(clamped.toFixed(6)),
        mode: this._aeConvergedAt !== null ? "settled" : "normal",
        convergedAt: this._aeConvergedAt,
      };
      return clamped;
    }

    // 还原当前未增益场景均值并用慢速 EMA 跟踪，防止增益反馈造成漂移
    const applied = this._aeAppliedGain > 0.1 ? this._aeAppliedGain : 1.0;
    const rawLuma = measured / applied;
    if (this._aeSceneMean === null || !Number.isFinite(this._aeSceneMean)) {
      this._aeSceneMean = rawLuma;
    } else {
      const emaAlpha = Math.abs(rawLuma - this._aeSceneMean) > FAST_DELTA_TRIG ? 0.15 : 0.015;
      this._aeSceneMean += emaAlpha * (rawLuma - this._aeSceneMean);
    }

    if (this._aePrevLuma !== null && Math.abs(measured - this._aePrevLuma) > FAST_DELTA_TRIG) {
      this._aeFastUntil = now + FAST_HOLD_MS;
      this._aeConvergedAt = null;
      this._aeStableFrames = 0;
    }
    this._aePrevLuma = measured;

    const phase = ((now - this._aeStartedAt) / BREATHE_PERIOD_MS) * Math.PI * 2;
    const target = this._aeSceneMean * (1 + TARGET_BREATHE * Math.sin(phase));

    const inFast = now < this._aeFastUntil;
    const maxStep = inFast ? FAST_MAX_STEP : NORMAL_MAX_STEP;
    const relErr = (target - measured) / Math.max(0.05, this._aeSceneMean);

    if (Math.abs(relErr) > DEADBAND) {
      const rawStep = KP * relErr;
      const step = Math.max(-maxStep, Math.min(maxStep, rawStep));
      this._aeGain = Math.max(GAIN_MIN, Math.min(GAIN_MAX, this._aeGain + step));
    }

    let mode = inFast ? "fast" : "normal";
    if (!inFast) {
      if (this._aeConvergedAt !== null) {
        mode = "settled";
      } else if (Math.abs(relErr) <= SETTLE_BAND) {
        this._aeStableFrames = (this._aeStableFrames || 0) + 1;
        if (this._aeStableFrames >= 3) {
          mode = "settled";
          this._aeConvergedAt = now;
        }
      } else {
        this._aeStableFrames = 0;
      }
    } else {
      this._aeStableFrames = 0;
    }

    let outGain = this._aeGain;
    if (mode === "settled") {
      outGain = Math.max(GAIN_MIN, Math.min(GAIN_MAX, outGain + nextDither()));
    } else {
      outGain = Math.max(GAIN_MIN, Math.min(GAIN_MAX, outGain));
    }

    this._kernelDiag.ae = {
      measured: Number(measured.toFixed(5)),
      target: Number(target.toFixed(5)),
      sceneMean: Number(this._aeSceneMean.toFixed(5)),
      gain: Number(outGain.toFixed(6)),
      clampPct: Number((AE_GAIN_CLAMP * 100).toFixed(2)),
      mode,
      convergedAt: this._aeConvergedAt,
    };
    return outGain;
  }

  _startDrawLoop() {
    if (this._drawRafId !== null || this._drawTimer !== null || !this._xrayWin || this._destroyed) return;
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
    const isDocumentHidden = () => {
      try {
        return Boolean(this._xrayWin && this._xrayWin.document && this._xrayWin.document.hidden === true);
      } catch {
        return false;
      }
    };
    const hasRaf = typeof this._xrayWin.requestAnimationFrame === "function";
    const initialPacing = !hasRaf || isDocumentHidden() || this._windowBlurred ? "timeout" : "raf";

    if (!this._timing) {
      this._timing = {
        samples: 0,
        drops: 0,
        dups: 0,
        gaps: [],
        vsyncMs: 1000 / 60,
        presentedFps: 0,
        rafCount: 0,
        presentedCount: 0,
        recentPaintTs: [],
        pacing: initialPacing,
        hiddenSwitches: 0,
        pacingSwitches: 0,
      };
    } else {
      this._timing.pacing = initialPacing;
      if (typeof this._timing.hiddenSwitches !== "number") this._timing.hiddenSwitches = 0;
      if (typeof this._timing.pacingSwitches !== "number") this._timing.pacingSwitches = 0;
    }
    this._timingActive = true;
    this._lastPaintAt = Date.now();
    if (this._canvas) {
      this._paintCurrentFrame(true);
    }
    const perfNow = () => (this._xrayWin?.performance?.now ? this._xrayWin.performance.now() : Date.now());
    let rafStalled = false;
    let consecutiveRaf = 0;
    let lastProbeTs = null;

    const cancelRafProbe = () => {
      if (this._rafProbeId !== null) {
        try {
          this._xrayWin?.cancelAnimationFrame(this._rafProbeId);
        } catch {
          // ignore
        }
        this._rafProbeId = null;
      }
      consecutiveRaf = 0;
      lastProbeTs = null;
    };

    const cancelWatchdog = () => {
      if (this._watchdogTimer !== null) {
        try {
          if (this._watchdogTimerKind === "nsITimer" && typeof this._watchdogTimer.cancel === "function") {
            this._watchdogTimer.cancel();
          } else {
            this._xrayWin?.clearTimeout(this._watchdogTimer);
          }
        } catch {
          // ignore
        }
        this._watchdogTimer = null;
        this._watchdogTimerKind = null;
      }
    };

    const cancelScheduledTick = () => {
      if (this._drawRafId !== null) {
        try {
          this._xrayWin?.cancelAnimationFrame(this._drawRafId);
        } catch {
          // ignore
        }
        this._drawRafId = null;
      }
      if (this._drawTimer !== null) {
        try {
          if (this._drawTimerKind === "nsITimer" && typeof this._drawTimer.cancel === "function") {
            this._drawTimer.cancel();
          } else {
            this._xrayWin?.clearTimeout(this._drawTimer);
          }
        } catch {
          // ignore
        }
        this._drawTimer = null;
        this._drawTimerKind = null;
      }
    };

    const scheduleWatchdog = () => {
      if (this._destroyed || !this._timingActive || !this._xrayWin) return;
      cancelWatchdog();
      try {
        if (typeof Cc !== "undefined" && typeof Ci !== "undefined" && Cc["@mozilla.org/timer;1"]) {
          const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
          this._watchdogTimer = timer;
          this._watchdogTimerKind = "nsITimer";
          timer.initWithCallback(
            {
              notify: () => {
                if (this._watchdogTimer === timer) {
                  this._watchdogTimer = null;
                  this._watchdogTimerKind = null;
                }
                onWatchdogTick();
              },
            },
            WATCHDOG_INTERVAL_MS,
            Ci.nsITimer.TYPE_ONE_SHOT
          );
          return;
        }
      } catch {
        // fall back to window.setTimeout
      }
      if (!this._xrayWin || this._destroyed) return;
      this._watchdogTimerKind = "winTimeout";
      this._watchdogTimer = this._xrayWin.setTimeout(() => {
        this._watchdogTimer = null;
        this._watchdogTimerKind = null;
        onWatchdogTick();
      }, WATCHDOG_INTERVAL_MS);
    };

    const scheduleOneShot = (delayMs, cb) => {
      const clampedDelay = Math.max(4, Math.round(delayMs));
      // 优先使用特权 Ci.nsITimer，避免 Firefox 后台标签对 window.setTimeout 施加 1000ms 节流
      try {
        if (typeof Cc !== "undefined" && typeof Ci !== "undefined" && Cc["@mozilla.org/timer;1"]) {
          const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
          this._drawTimer = timer;
          this._drawTimerKind = "nsITimer";
          timer.initWithCallback(
            {
              notify: () => {
                if (this._drawTimer === timer) {
                  this._drawTimer = null;
                  this._drawTimerKind = null;
                }
                cb();
              },
            },
            clampedDelay,
            Ci.nsITimer.TYPE_ONE_SHOT
          );
          return;
        }
      } catch {
        // fall back to window.setTimeout
      }
      if (!this._xrayWin || this._destroyed) return;
      this._drawTimerKind = "winTimeout";
      this._drawTimer = this._xrayWin.setTimeout(() => {
        this._drawTimer = null;
        this._drawTimerKind = null;
        cb();
      }, clampedDelay);
    };

    const recordPaintedFrame = (paintTs) => {
      this._lastPaintAt = Date.now();
      if (this._lastPaintTs !== undefined && this._lastPaintTs !== null) {
        const gap = Number((paintTs - this._lastPaintTs).toFixed(2));
        if (gap >= 0 && gap < 5000) {
          if (this._timing.gaps.length >= 2048) this._timing.gaps.shift();
          this._timing.gaps.push(gap);
          this._timing.samples += 1;
        }
      }
      this._lastPaintTs = paintTs;
      this._timing.presentedCount += 1;
      const recent = this._timing.recentPaintTs;
      recent.push(paintTs);
      if (recent.length > 90) recent.shift();
      if (recent.length >= 2) {
        const spanMs = recent[recent.length - 1] - recent[0];
        if (spanMs > 0) {
          this._timing.presentedFps = ((recent.length - 1) * 1000) / spanMs;
        }
      }
      const curFps = Math.max(1, Number(this._outFps) || Number(this._cfg.fps) || 30);
      const publishEvery = Math.max(5, Math.min(15, Math.round(curFps / 2)));
      if (this._timing.presentedCount % publishEvery === 0) {
        this._publishTimingStats();
      }
    };

    let nextTimeoutDeadline = 0;

    const onTimeoutTick = () => {
      if (this._destroyed || !this._timingActive || !this._xrayWin) return;
      if (hasRaf && !isDocumentHidden() && !this._windowBlurred && this._rafProbeId === null) {
        startRafProbe();
      }

      const targetFps = Math.max(1, Number(this._outFps) || Number(this._cfg.fps) || 30);
      const targetPeriodMs = 1000 / targetFps;
      const now = perfNow();
      if (!nextTimeoutDeadline || now - nextTimeoutDeadline > Math.max(250, targetPeriodMs * 3)) {
        nextTimeoutDeadline = now + targetPeriodMs;
      } else {
        nextTimeoutDeadline += targetPeriodMs;
      }

      const roll = jitterOn ? rnd() : 0.5;
      // 偶发丢帧：跳过 1 个 vsync 等效时长（~16.67ms），比例 0.3% <= 0.5%
      if (roll < 0.003 && !this._lastWasDrop) {
        this._timing.drops += 1;
        this._lastWasDrop = true;
        nextTimeoutDeadline += Math.max(4, this._timing.vsyncMs || (1000 / 60));
        scheduleOneShot(nextTimeoutDeadline - perfNow(), onTimeoutTick);
        return;
      }
      this._lastWasDrop = false;

      const paintTs = perfNow();
      if (roll > 0.995) {
        this._timing.dups += 1;
        this._paintCurrentFrame(true);
      } else {
        this._paintCurrentFrame(false);
      }
      recordPaintedFrame(paintTs);
      scheduleOneShot(nextTimeoutDeadline - perfNow(), onTimeoutTick);
    };

    const onVsync = (rafTs) => {
      this._drawRafId = null;
      if (this._destroyed || !this._timingActive || !this._xrayWin) return;
      if (isDocumentHidden()) {
        switchPacing("timeout", "hidden");
        return;
      }
      this._drawRafId = this._xrayWin.requestAnimationFrame(onVsync);

      const nowMs = (typeof rafTs === "number" && Number.isFinite(rafTs)) ? rafTs : perfNow();
      if (this._lastRafTs !== null) {
        const dt = nowMs - this._lastRafTs;
        if (dt >= 4 && dt <= 40) {
          this._timing.vsyncMs = this._timing.vsyncMs * 0.9 + dt * 0.1;
        }
      }
      this._lastRafTs = nowMs;
      this._timing.rafCount += 1;
      this._vsyncCount += 1;

      const targetFps = Math.max(1, Number(this._outFps) || Number(this._cfg.fps) || 30);
      const targetPeriodMs = 1000 / targetFps;
      const vsyncMs = Math.max(4, this._timing.vsyncMs || (1000 / 60));

      if (this._nextPaintDueMs === null || this._nextPaintDueMs === undefined) {
        this._nextPaintDueMs = nowMs;
      }
      // Phase-accumulator check: fires on the closest vsync to targetPeriodMs
      // so arbitrary targetFps (10/15/24/25/29.97/30/60) matches requested rate without integer-step rounding drift.
      if (nowMs + vsyncMs * 0.45 < this._nextPaintDueMs) {
        return;
      }

      const roll = jitterOn ? rnd() : 0.5;
      // 偶发丢帧：跳过 1 个 vsync，比例 0.3% <= 0.5%，禁止连续丢帧
      if (roll < 0.003 && !this._lastWasDrop) {
        this._timing.drops += 1;
        this._lastWasDrop = true;
        this._nextPaintDueMs = Math.max(this._nextPaintDueMs, nowMs) + vsyncMs;
        return;
      }
      this._lastWasDrop = false;
      if (nowMs - this._nextPaintDueMs > Math.max(250, targetPeriodMs * 3)) {
        this._nextPaintDueMs = nowMs + targetPeriodMs;
      } else {
        this._nextPaintDueMs += targetPeriodMs;
      }

      // 同一 vsync 内的微小前移抖动（<=0.4ms），只改变帧内绘制先后
      if (jitterOn) {
        const intraDelayMs = rnd() * 0.4;
        if (intraDelayMs > 0.02) {
          const spinUntil = perfNow() + intraDelayMs;
          while (perfNow() < spinUntil) {
            // stay inside the same vsync window
          }
        }
      }

      const paintTs = perfNow();
      if (roll > 0.995) {
        this._timing.dups += 1;
        this._paintCurrentFrame(true);
      } else {
        this._paintCurrentFrame(false);
      }
      recordPaintedFrame(paintTs);
    };

    const startRafPacing = () => {
      this._vsyncCount = 0;
      this._nextPaintDueMs = null;
      this._lastRafTs = null;
      this._lastPaintAt = Date.now();
      this._drawRafId = this._xrayWin.requestAnimationFrame(onVsync);
    };

    const startTimeoutPacing = () => {
      const targetFps = Math.max(1, Number(this._outFps) || Number(this._cfg.fps) || 30);
      const targetPeriodMs = 1000 / targetFps;
      nextTimeoutDeadline = perfNow() + targetPeriodMs;
      scheduleOneShot(targetPeriodMs, onTimeoutTick);
    };

    const onRafProbe = (rafTs) => {
      this._rafProbeId = null;
      if (this._destroyed || !this._timingActive || !this._xrayWin) return;
      if (this._timing.pacing !== "timeout" || isDocumentHidden() || this._windowBlurred) {
        consecutiveRaf = 0;
        lastProbeTs = null;
        return;
      }
      const nowMs = (typeof rafTs === "number" && Number.isFinite(rafTs)) ? rafTs : perfNow();
      if (lastProbeTs !== null && (nowMs - lastProbeTs) >= 0 && (nowMs - lastProbeTs) < 100) {
        consecutiveRaf += 1;
      } else {
        consecutiveRaf = 1;
      }
      lastProbeTs = nowMs;
      if (consecutiveRaf >= RAF_RECOVER_CONSECUTIVE) {
        rafStalled = false;
        consecutiveRaf = 0;
        lastProbeTs = null;
        switchPacing("raf", "raf_recovered");
        return;
      }
      this._rafProbeId = this._xrayWin.requestAnimationFrame(onRafProbe);
    };

    const startRafProbe = () => {
      if (!hasRaf || this._destroyed || !this._timingActive || !this._xrayWin) return;
      if (this._timing.pacing !== "timeout" || isDocumentHidden() || this._windowBlurred) return;
      if (this._rafProbeId !== null) return;
      this._rafProbeId = this._xrayWin.requestAnimationFrame(onRafProbe);
    };

    this._resetPacingCb = () => {
      if (this._destroyed || !this._timingActive) return;
      this._nextPaintDueMs = null;
      nextTimeoutDeadline = 0;
      this._lastPaintTs = null;
      if (this._timing) {
        this._timing.recentPaintTs = [];
        this._timing.presentedFps = 0;
      }
      if (this._timing && this._timing.pacing === "timeout") {
        cancelScheduledTick();
        startTimeoutPacing();
      }
    };

    const switchPacing = (nextMode, reason = "unknown") => {
      if (this._destroyed || !this._timingActive) return;
      const resolvedMode =
        nextMode === "raf" && hasRaf && !isDocumentHidden() && !this._windowBlurred
          ? "raf"
          : "timeout";
      const changed = this._timing.pacing !== resolvedMode;
      if (!changed && (this._drawRafId !== null || this._drawTimer !== null)) {
        if (resolvedMode === "timeout" && hasRaf && !isDocumentHidden() && !this._windowBlurred) {
          startRafProbe();
        }
        return;
      }
      cancelScheduledTick();
      cancelRafProbe();
      if (changed) {
        this._timing.pacing = resolvedMode;
        this._timing.hiddenSwitches = (this._timing.hiddenSwitches || 0) + 1;
        this._timing.pacingSwitches = (this._timing.pacingSwitches || 0) + 1;
        this._lastPacingSwitch = {
          pacing: resolvedMode,
          reason: String(reason || "unknown"),
          ts_ms: Date.now(),
        };
        this._publishTimingStats();
      }
      if (resolvedMode === "raf") {
        rafStalled = false;
        startRafPacing();
      } else {
        if (reason === "watchdog_stall") {
          const paintTs = perfNow();
          this._paintCurrentFrame(true);
          recordPaintedFrame(paintTs);
        }
        startTimeoutPacing();
        if (hasRaf && !isDocumentHidden() && !this._windowBlurred) {
          startRafProbe();
        }
      }
    };

    const onWatchdogTick = () => {
      if (this._destroyed || !this._timingActive || !this._xrayWin) return;
      const now = Date.now();
      this._lastWatchdogCheckAt = now;
      this._checkMemoryWatchdog(now);
      if (this._timing.pacing === "raf") {
        const stallMs = now - (this._lastPaintAt || 0);
        if (stallMs > PAINT_STALL_MS) {
          rafStalled = true;
          switchPacing("timeout", "watchdog_stall");
        }
      } else if (this._timing.pacing === "timeout" && hasRaf && !isDocumentHidden() && !this._windowBlurred) {
        startRafProbe();
      }
      scheduleWatchdog();
    };

    // 监听 document.hidden / visibilitychange 与 window blur/focus：
    // 不仅依赖 document.hidden，窗口失焦或 rAF 停摆（> PAINT_STALL_MS）均自动切到 33.33ms timeout 节拍，
    // 回到前台且连续 3 次 rAF 正常后平滑恢复 rAF
    try {
      const doc = this._xrayWin.document;
      if (doc && typeof doc.addEventListener === "function") {
        const onVisChange = () => {
          if (this._destroyed || !this._timingActive) return;
          if (doc.hidden) {
            switchPacing("timeout", "hidden");
          } else if (hasRaf && !this._windowBlurred) {
            if (rafStalled) {
              startRafProbe();
            } else {
              switchPacing("raf", "visible");
            }
          }
        };
        this._visChangeHandler = onVisChange;
        doc.addEventListener("visibilitychange", onVisChange);
      }
    } catch {
      // ignore if visibilitychange unavailable
    }

    try {
      if (typeof this._xrayWin.addEventListener === "function") {
        const onBlur = () => {
          if (this._destroyed || !this._timingActive) return;
          this._windowBlurred = true;
          cancelRafProbe();
          switchPacing("timeout", "blur");
        };
        const onFocus = () => {
          if (this._destroyed || !this._timingActive) return;
          this._windowBlurred = false;
          if (this._timing.pacing === "timeout" && hasRaf && !isDocumentHidden()) {
            cancelRafProbe();
            startRafProbe();
          }
        };
        this._blurHandler = onBlur;
        this._focusHandler = onFocus;
        // 4th arg wantsUntrusted=true in Gecko so both real OS blur/focus and page-dispatched tests fire
        this._xrayWin.addEventListener("blur", onBlur, false, true);
        this._xrayWin.addEventListener("focus", onFocus, false, true);
      }
    } catch {
      // ignore if window blur/focus unavailable
    }

    this._publishTimingStats();
    if (initialPacing === "raf") {
      startRafPacing();
    } else {
      startTimeoutPacing();
      if (hasRaf && !isDocumentHidden() && !this._windowBlurred) {
        startRafProbe();
      }
    }
    scheduleWatchdog();
  }

  _publishTimingStats() {
    try {
      const g = (this._timing.gaps || []).slice().sort((a, b) => a - b);
      const q = (p) => (g.length ? Number(g[Math.min(g.length - 1, Math.floor(p * g.length))].toFixed(2)) : null);
      const vsyncMs = Number((this._timing.vsyncMs || (1000 / 60)).toFixed(2));
      const presentedFps = Number((this._timing.presentedFps || 0).toFixed(2));
      this._kernelDiag.timing = {
        p50: q(0.5),
        p95: q(0.95),
        max: g.length ? Number(g[g.length - 1].toFixed(2)) : null,
        drops: this._timing.drops,
        dups: this._timing.dups,
        samples: g.length,
        presentedFps,
        vsyncMs,
        pacing: this._timing.pacing || "raf",
        hiddenSwitches: this._timing.hiddenSwitches || 0,
        pacingSwitches: this._timing.pacingSwitches || 0,
        lastPacingSwitch: this._lastPacingSwitch,
      };
      this._publishKernelDiag();
    } catch {
      // ignore
    }
  }

  _resetDrawPacing() {
    this._nextPaintDueMs = null;
    if (typeof this._resetPacingCb === "function") {
      try {
        this._resetPacingCb();
      } catch {
        // ignore
      }
    }
  }

  _stopDrawLoop() {
    this._timingActive = false;
    this._resetPacingCb = null;
    this._nextPaintDueMs = null;
    this._windowBlurred = false;
    if (this._visChangeHandler) {
      try {
        this._xrayWin?.document?.removeEventListener("visibilitychange", this._visChangeHandler);
      } catch {
        // ignore
      }
      this._visChangeHandler = null;
    }
    if (this._blurHandler) {
      try {
        this._xrayWin?.removeEventListener("blur", this._blurHandler, false);
      } catch {
        // ignore
      }
      this._blurHandler = null;
    }
    if (this._focusHandler) {
      try {
        this._xrayWin?.removeEventListener("focus", this._focusHandler, false);
      } catch {
        // ignore
      }
      this._focusHandler = null;
    }
    if (this._rafProbeId !== null) {
      try {
        this._xrayWin?.cancelAnimationFrame(this._rafProbeId);
      } catch {
        // ignore
      }
      this._rafProbeId = null;
    }
    if (this._watchdogTimer !== null) {
      try {
        if (this._watchdogTimerKind === "nsITimer" && typeof this._watchdogTimer.cancel === "function") {
          this._watchdogTimer.cancel();
        } else {
          this._xrayWin?.clearTimeout(this._watchdogTimer);
        }
      } catch {
        // ignore
      }
      this._watchdogTimer = null;
      this._watchdogTimerKind = null;
    }
    if (this._drawRafId !== null) {
      try {
        this._xrayWin?.cancelAnimationFrame(this._drawRafId);
      } catch {
        // ignore
      }
      this._drawRafId = null;
    }
    if (this._drawTimer !== null) {
      try {
        if (this._drawTimerKind === "nsITimer" && typeof this._drawTimer.cancel === "function") {
          this._drawTimer.cancel();
        } else {
          this._xrayWin?.clearTimeout(this._drawTimer);
        }
      } catch {
        // ignore
      }
      this._drawTimer = null;
      this._drawTimerKind = null;
    }
  }

  _getVideoCapabilityBounds() {
    const cfg = this._cfg || {};
    const minW = 160;
    const minH = 120;
    const maxW = Math.max(cfg.maxWidth || cfg.width || 640, cfg.width || 640);
    const maxH = Math.max(cfg.maxHeight || cfg.height || 480, cfg.height || 480);
    const minFps = 1;
    const maxFps = Math.max(cfg.maxFps || cfg.fps || 30, cfg.fps || 30);
    const minAspect = Number((minW / maxH).toFixed(4));
    const maxAspect = Number((maxW / minH).toFixed(4));
    return { minW, maxW, minH, maxH, minFps, maxFps, minAspect, maxAspect };
  }

  _ensureMediaStreamTrackProtoPatched(pageWin) {
    const mstProto = pageWin && pageWin.MediaStreamTrack && pageWin.MediaStreamTrack.prototype
      ? pageWin.MediaStreamTrack.prototype
      : null;
    if (!mstProto) return null;
    if (patchedTrackProtos.has(mstProto)) return mstProto;

    const origGetSettings = typeof mstProto.getSettings === "function" ? mstProto.getSettings : null;
    const origGetCapabilities = typeof mstProto.getCapabilities === "function" ? mstProto.getCapabilities : null;
    const origGetConstraints = typeof mstProto.getConstraints === "function" ? mstProto.getConstraints : null;
    const origApplyConstraints = typeof mstProto.applyConstraints === "function" ? mstProto.applyConstraints : null;
    const origStop = typeof mstProto.stop === "function" ? mstProto.stop : null;
    let origLabelGet = null;
    try {
      const desc = pageWin.Object.getOwnPropertyDescriptor(mstProto, "label");
      if (desc && typeof desc.get === "function") origLabelGet = desc.get;
    } catch {
      // ignore
    }

    definePageProp(
      pageWin,
      mstProto,
      "getSettings",
      alignExportedFnMeta(
        Cu.exportFunction(
          function () {
            const meta = getWeakMeta(virtualTrackMeta, this);
            if (meta) return meta.getSettings(this, origGetSettings);
            return origGetSettings ? origGetSettings.call(this) : Cu.cloneInto({}, pageWin);
          },
          pageWin,
          { defineAs: "getSettings" }
        ),
        "getSettings",
        0
      )
    );

    definePageProp(
      pageWin,
      mstProto,
      "getCapabilities",
      alignExportedFnMeta(
        Cu.exportFunction(
          function () {
            const meta = getWeakMeta(virtualTrackMeta, this);
            if (meta) return meta.getCapabilities(this, origGetCapabilities);
            return origGetCapabilities ? origGetCapabilities.call(this) : Cu.cloneInto({}, pageWin);
          },
          pageWin,
          { defineAs: "getCapabilities" }
        ),
        "getCapabilities",
        0
      )
    );

    definePageProp(
      pageWin,
      mstProto,
      "getConstraints",
      alignExportedFnMeta(
        Cu.exportFunction(
          function () {
            const meta = getWeakMeta(virtualTrackMeta, this);
            if (meta) return meta.getConstraints();
            return origGetConstraints ? origGetConstraints.call(this) : Cu.cloneInto({}, pageWin);
          },
          pageWin,
          { defineAs: "getConstraints" }
        ),
        "getConstraints",
        0
      )
    );

    definePageProp(
      pageWin,
      mstProto,
      "applyConstraints",
      alignExportedFnMeta(
        Cu.exportFunction(
          function (nextConstraints) {
            const meta = getWeakMeta(virtualTrackMeta, this);
            if (meta) return meta.applyConstraints(nextConstraints);
            return origApplyConstraints
              ? origApplyConstraints.apply(this, arguments)
              : pageWin.Promise.resolve();
          },
          pageWin,
          { defineAs: "applyConstraints" }
        ),
        "applyConstraints",
        0
      )
    );

    definePageProp(
      pageWin,
      mstProto,
      "stop",
      alignExportedFnMeta(
        Cu.exportFunction(
          function () {
            try {
              if (origStop) origStop.call(this);
            } finally {
              const hooks = getWeakMeta(virtualTrackStopHooks, this);
              if (hooks && hooks.size > 0) {
                for (const fn of Array.from(hooks)) {
                  try { fn(); } catch {}
                }
                hooks.clear();
              }
            }
          },
          pageWin,
          { defineAs: "stop" }
        ),
        "stop",
        0
      )
    );

    try {
      const labelDesc = new pageWin.Object();
      labelDesc.get = alignExportedFnMeta(
        Cu.exportFunction(
          function () {
            const meta = getWeakMeta(virtualTrackMeta, this);
            if (meta) return meta.getLabel();
            return origLabelGet ? origLabelGet.call(this) : "";
          },
          pageWin,
          { defineAs: "get label" }
        ),
        "get label",
        0
      );
      labelDesc.configurable = true;
      labelDesc.enumerable = true;
      pageWin.Object.defineProperty(mstProto, "label", labelDesc);
    } catch {
      // ignore if label accessor cannot be redefined
    }

    patchedTrackProtos.add(mstProto);
    return mstProto;
  }

  _patchVideoTrackMetadata(pageStream) {
    const pageWin = this._pageWin;
    if (!pageWin || !pageStream) return;
    try {
      const tracks = pageStream.getVideoTracks ? pageStream.getVideoTracks() : [];
      const track = tracks && tracks[0];
      if (!track) return;

      const cfg = this._cfg;
      const buildSettings = (targetTrack, origFn) => {
        let base = {};
        if (typeof origFn === "function") {
          try {
            const raw = origFn.call(targetTrack);
            if (raw && typeof raw === "object") {
              for (const k of Object.keys(raw)) {
                base[k] = raw[k];
              }
            }
          } catch {
            // ignore
          }
        }
        const curCfg = this._cfg || cfg;
        const actualW = this._outWidth || curCfg.width;
        const actualH = this._outHeight || curCfg.height;
        const actualFps = this._outFps || curCfg.fps;
        const merged = {
          ...base,
          width: actualW,
          height: actualH,
          aspectRatio: actualH > 0 ? Number((actualW / actualH).toFixed(4)) : 1.3333,
          frameRate: actualFps,
          deviceId: curCfg.deviceId,
          groupId: curCfg.groupId || curCfg.deviceId,
          facingMode: base.facingMode || "user",
          resizeMode: base.resizeMode || "none",
        };
        return Cu.cloneInto(merged, pageWin);
      };

      const buildCapabilities = (targetTrack, origFn) => {
        let base = {};
        if (typeof origFn === "function") {
          try {
            const raw = origFn.call(targetTrack);
            if (raw && typeof raw === "object") {
              for (const k of Object.keys(raw)) {
                base[k] = raw[k];
              }
            }
          } catch {
            // ignore
          }
        }
        const curCfg = this._cfg || cfg;
        const capW = curCfg.maxWidth || curCfg.width;
        const capH = curCfg.maxHeight || curCfg.height;
        const capFps = curCfg.maxFps || curCfg.fps;
        const minAspect = Number((160 / Math.max(120, capH)).toFixed(4));
        const maxAspect = Number((Math.max(160, capW) / 120).toFixed(4));
        return Cu.cloneInto(
          {
            ...base,
            width: { min: 160, max: capW },
            height: { min: 120, max: capH },
            frameRate: { min: 1, max: capFps },
            deviceId: curCfg.deviceId,
            groupId: curCfg.groupId || curCfg.deviceId,
            facingMode: ["user"],
            aspectRatio: { min: minAspect, max: maxAspect },
          },
          pageWin
        );
      };

      const meta = {
        getSettings: buildSettings,
        getCapabilities: buildCapabilities,
        getConstraints: () => Cu.cloneInto(this._lastAppliedConstraints || {}, pageWin),
        applyConstraints: (nextConstraints) => this._applyVideoTrackConstraints(nextConstraints),
        getLabel: () => (this._cfg || cfg).label,
      };

      const mstProto = this._ensureMediaStreamTrackProtoPatched(pageWin);
      if (mstProto && mstProto.isPrototypeOf(track)) {
        // Prototype-level WeakMap metadata: ZERO own properties attached to the MediaStreamTrack instance
        setWeakMeta(virtualTrackMeta, track, meta);
        return;
      }

      // Fallback ONLY for minimal test mocks where pageWin.MediaStreamTrack is absent
      const origGetSettings = typeof track.getSettings === "function" ? track.getSettings : null;
      const origGetCapabilities = typeof track.getCapabilities === "function" ? track.getCapabilities : null;
      definePageProp(pageWin, track, "getSettings", Cu.exportFunction(() => buildSettings(track, origGetSettings), pageWin));
      definePageProp(pageWin, track, "getCapabilities", Cu.exportFunction(() => buildCapabilities(track, origGetCapabilities), pageWin));
      definePageProp(pageWin, track, "getConstraints", Cu.exportFunction(() => meta.getConstraints(), pageWin));
      definePageProp(pageWin, track, "applyConstraints", Cu.exportFunction((nextConstraints) => meta.applyConstraints(nextConstraints), pageWin));
      definePageGetter(pageWin, track, "label", () => meta.getLabel());
    } catch {
      // keep raw track if patching throws
    }
  }

  _ensureMediaDeviceInfoProtoPatched(pageWin) {
    const mdiProto = pageWin && pageWin.MediaDeviceInfo && pageWin.MediaDeviceInfo.prototype
      ? pageWin.MediaDeviceInfo.prototype
      : null;
    if (!mdiProto) return null;
    if (patchedDeviceInfoProtos.has(mdiProto)) return mdiProto;

    for (const prop of ["deviceId", "groupId", "kind", "label"]) {
      let origGet = null;
      try {
        const desc = pageWin.Object.getOwnPropertyDescriptor(mdiProto, prop);
        if (desc && typeof desc.get === "function") origGet = desc.get;
      } catch {
        // ignore
      }
      try {
        const nextDesc = new pageWin.Object();
        nextDesc.get = alignExportedFnMeta(
          Cu.exportFunction(
            function () {
              const meta = getWeakMeta(syntheticDeviceInfoMeta, this);
              if (meta) return meta[prop];
              return origGet ? origGet.call(this) : "";
            },
            pageWin,
            { defineAs: `get ${prop}` }
          ),
          `get ${prop}`,
          0
        );
        nextDesc.configurable = true;
        nextDesc.enumerable = true;
        pageWin.Object.defineProperty(mdiProto, prop, nextDesc);
      } catch {
        // ignore if property cannot be redefined
      }
    }

    const origToJSON = typeof mdiProto.toJSON === "function" ? mdiProto.toJSON : null;
    definePageProp(
      pageWin,
      mdiProto,
      "toJSON",
      alignExportedFnMeta(
        Cu.exportFunction(
          function () {
            const meta = getWeakMeta(syntheticDeviceInfoMeta, this);
            if (meta) {
              return Cu.cloneInto(
                {
                  deviceId: meta.deviceId,
                  kind: meta.kind,
                  label: meta.label,
                  groupId: meta.groupId,
                },
                pageWin
              );
            }
            if (origToJSON) return origToJSON.call(this);
            return Cu.cloneInto(
              {
                deviceId: String(this.deviceId || ""),
                kind: String(this.kind || ""),
                label: String(this.label || ""),
                groupId: String(this.groupId || ""),
              },
              pageWin
            );
          },
          pageWin,
          { defineAs: "toJSON" }
        ),
        "toJSON",
        0
      )
    );

    patchedDeviceInfoProtos.add(mdiProto);
    return mdiProto;
  }

  _createMediaDeviceInfo(pageWin, info) {
    const normalized = {
      deviceId: String(info.deviceId || ""),
      groupId: String(info.groupId || ""),
      kind: String(info.kind || ""),
      label: String(info.label || ""),
    };
    const mdiProto = this._ensureMediaDeviceInfoProtoPatched(pageWin);
    if (mdiProto) {
      const inst = pageWin.Object.create(mdiProto);
      setWeakMeta(syntheticDeviceInfoMeta, inst, normalized);
      return inst;
    }
    const fallback = Cu.cloneInto(normalized, pageWin);
    try {
      const desc = new pageWin.Object();
      desc.value = Cu.exportFunction(() => Cu.cloneInto(normalized, pageWin), pageWin, { defineAs: "toJSON" });
      desc.configurable = true;
      desc.writable = true;
      desc.enumerable = false;
      pageWin.Object.defineProperty(fallback, "toJSON", desc);
    } catch {
      // ignore
    }
    return fallback;
  }

  _buildEnumeratedDeviceList(realList, granted, hasVideo) {
    const pageWin = this._pageWin;
    const cfg = this._cfg;
    const hasNativeMdi = typeof pageWin.MediaDeviceInfo === "function";
    const devices = new pageWin.Array();
    let capturedAudio = null;
    if (Array.isArray(realList)) {
      for (const d of realList) {
        try {
          if (!d) continue;
          const kind = String(d.kind || "");
          if (kind === "audioinput") {
            const rawDid = String(d.deviceId || "");
            const rawGid = String(d.groupId || "");
            const rawLbl = String(d.label || "");
            const resolvedDid = granted ? (rawDid || String(cfg.deviceId || "")) : rawDid;
            const resolvedGid = granted ? (rawGid || String(cfg.groupId || cfg.deviceId || "")) : rawGid;
            if (!capturedAudio) {
              capturedAudio = { deviceId: resolvedDid, groupId: resolvedGid, label: rawLbl };
            }
            if (resolvedDid === rawDid && resolvedGid === rawGid && hasNativeMdi && d instanceof pageWin.MediaDeviceInfo) {
              devices.push(d);
            } else {
              devices.push(this._createMediaDeviceInfo(pageWin, {
                deviceId: resolvedDid,
                groupId: resolvedGid,
                kind: "audioinput",
                label: rawLbl,
              }));
            }
          } else if (kind === "audiooutput") {
            if (hasNativeMdi && d instanceof pageWin.MediaDeviceInfo) {
              devices.push(d);
            } else {
              devices.push(this._createMediaDeviceInfo(pageWin, {
                deviceId: String(d.deviceId || ""),
                groupId: String(d.groupId || ""),
                kind: "audiooutput",
                label: String(d.label || ""),
              }));
            }
          }
        } catch {
          // skip unreadable entry
        }
      }
    }
    if (capturedAudio) {
      this._audioDeviceInfo = capturedAudio;
    }
    if (hasVideo) {
      devices.push(this._createMediaDeviceInfo(pageWin, {
        deviceId: granted ? String(cfg.deviceId || "") : "",
        groupId: granted ? String(cfg.groupId || cfg.deviceId || "") : "",
        kind: "videoinput",
        label: granted ? String(cfg.label || "") : "",
      }));
    }
    return devices;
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

    // 必须返回页面 realm 的 Promise，否则站点 enumerateDevices().then()/.catch() 会 Permission denied
    return new pageWin.Promise(Cu.exportFunction((resolve) => {
      let settled = false;
      const finish = (list) => {
        if (settled) return;
        settled = true;
        resolve(this._buildEnumeratedDeviceList(list, granted, hasVideo));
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
          const mstProto = this._ensureMediaStreamTrackProtoPatched(pageWin);
          if (mstProto && mstProto.isPrototypeOf(track)) {
            let hooks = getWeakMeta(virtualTrackStopHooks, track);
            if (!hooks) {
              hooks = new Set();
              setWeakMeta(virtualTrackStopHooks, track, hooks);
            }
            hooks.add(markDone);
          } else {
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
          }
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
        () => {
          const curCfg = this._cfg || cfg;
          const actualW = this._outWidth || curCfg.width;
          const actualH = this._outHeight || curCfg.height;
          const actualFps = this._outFps || curCfg.fps;
          return Cu.cloneInto(
            {
              width: actualW,
              height: actualH,
              aspectRatio: actualH > 0 ? Number((actualW / actualH).toFixed(4)) : 1.3333,
              frameRate: actualFps,
              deviceId: curCfg.deviceId,
              groupId: curCfg.groupId || curCfg.deviceId,
              facingMode: "user",
              resizeMode: "none",
            },
            pageWin
          );
        },
        pageWin
      )
    );
    definePageProp(
      pageWin,
      fakeTrack,
      "getCapabilities",
      Cu.exportFunction(
        () => {
          const curCfg = this._cfg || cfg;
          const capW = curCfg.maxWidth || curCfg.width;
          const capH = curCfg.maxHeight || curCfg.height;
          const capFps = curCfg.maxFps || curCfg.fps;
          const minAspect = Number((160 / Math.max(120, capH)).toFixed(4));
          const maxAspect = Number((Math.max(160, capW) / 120).toFixed(4));
          return Cu.cloneInto(
            {
              width: { min: 160, max: capW },
              height: { min: 120, max: capH },
              frameRate: { min: 1, max: capFps },
              deviceId: curCfg.deviceId,
              groupId: curCfg.groupId || curCfg.deviceId,
              facingMode: ["user"],
              aspectRatio: { min: minAspect, max: maxAspect },
            },
            pageWin
          );
        },
        pageWin
      )
    );
    definePageProp(
      pageWin,
      fakeTrack,
      "getConstraints",
      Cu.exportFunction(() => Cu.cloneInto(this._lastAppliedConstraints || {}, pageWin), pageWin)
    );
    definePageProp(
      pageWin,
      fakeTrack,
      "applyConstraints",
      Cu.exportFunction((nextConstraints) => this._applyVideoTrackConstraints(nextConstraints), pageWin)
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

  _randomHex32() {
    try {
      const bytes = new Uint8Array(16);
      if (this._xrayWin?.crypto?.getRandomValues) {
        this._xrayWin.crypto.getRandomValues(bytes);
      } else if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
        crypto.getRandomValues(bytes);
      } else {
        for (let i = 0; i < 16; i += 1) bytes[i] = Math.floor(Math.random() * 256);
      }
      let out = "";
      for (let i = 0; i < 16; i += 1) out += bytes[i].toString(16).padStart(2, "0");
      return out;
    } catch {
      let out = "";
      for (let i = 0; i < 32; i += 1) out += Math.floor(Math.random() * 16).toString(16);
      return out;
    }
  }

  _getAudioTrackMeta() {
    const cfg = this._cfg || {};
    const info = this._audioDeviceInfo || {};
    const deviceId = String(info.deviceId || cfg.deviceId || "default");
    const groupId = String(info.groupId || cfg.groupId || deviceId);
    const label = typeof info.label === "string" ? info.label : "";
    return { deviceId, groupId, label };
  }

  _makeOverconstrainedError(constraintName, message) {
    const pageWin = this._pageWin;
    const msg = String(message || `Constraint "${constraintName}" cannot be satisfied`);
    try {
      if (pageWin && typeof pageWin.OverconstrainedError === "function") {
        return new pageWin.OverconstrainedError(constraintName || "", msg);
      }
    } catch {
      // fall back to DOMException
    }
    const err = new pageWin.DOMException(msg, "OverconstrainedError");
    definePageProp(pageWin, err, "constraint", String(constraintName || ""));
    return err;
  }

  _serializeConstraintEntry(raw) {
    if (raw === undefined || raw === null) return null;
    if (typeof raw === "number" || typeof raw === "string" || typeof raw === "boolean") {
      return raw;
    }
    if (typeof raw === "object") {
      const out = {};
      for (const k of ["exact", "ideal", "min", "max"]) {
        try {
          if (raw[k] !== undefined && raw[k] !== null) {
            const v = raw[k];
            out[k] = Array.isArray(v) ? Array.from(v) : v;
          }
        } catch {
          // ignore unreadable field
        }
      }
      return Object.keys(out).length > 0 ? out : null;
    }
    return null;
  }

  _serializeRequestedConstraints(videoConstraint) {
    if (!videoConstraint || videoConstraint === true || typeof videoConstraint !== "object") {
      return { width: null, height: null, frameRate: null, aspectRatio: null };
    }
    const readField = (key) => {
      try {
        return this._serializeConstraintEntry(videoConstraint[key]);
      } catch {
        return null;
      }
    };
    return {
      width: readField("width"),
      height: readField("height"),
      frameRate: readField("frameRate"),
      aspectRatio: readField("aspectRatio"),
    };
  }

  _clonePlainConstraints(videoConstraint) {
    if (!videoConstraint || videoConstraint === true || typeof videoConstraint !== "object") {
      return {};
    }
    const out = {};
    for (const k of ["width", "height", "frameRate", "aspectRatio", "facingMode", "deviceId", "groupId", "resizeMode"]) {
      try {
        const v = this._serializeConstraintEntry(videoConstraint[k]);
        if (v !== null) out[k] = v;
      } catch {
        // ignore
      }
    }
    try {
      if (Array.isArray(videoConstraint.advanced) && videoConstraint.advanced.length > 0) {
        const advOut = [];
        for (const item of videoConstraint.advanced) {
          if (item && typeof item === "object") {
            const cleaned = this._clonePlainConstraints(item);
            if (Object.keys(cleaned).length > 0) advOut.push(cleaned);
          }
        }
        if (advOut.length > 0) out.advanced = advOut;
      }
    } catch {
      // ignore
    }
    return out;
  }

  _resolveNumericConstraint(name, raw, minCap, maxCap, fallback, { integer = true } = {}) {
    const normVal = (v) => (integer ? Math.round(v) : Number(v.toFixed(4)));
    const normMin = (v) => (integer ? Math.ceil(v) : v);
    const normMax = (v) => (integer ? Math.floor(v) : v);
    const eps = integer ? 0 : 1e-6;
    const clampCap = (v) => Math.max(minCap, Math.min(maxCap, normVal(v)));

    if (raw === undefined || raw === null) {
      return {
        specified: false,
        hard: false,
        lo: minCap,
        hi: maxCap,
        exact: null,
        ideal: null,
        value: clampCap(fallback),
      };
    }
    if (typeof raw === "number") {
      if (!Number.isFinite(raw) || raw <= 0) {
        return {
          specified: false,
          hard: false,
          lo: minCap,
          hi: maxCap,
          exact: null,
          ideal: null,
          value: clampCap(fallback),
        };
      }
      return {
        specified: true,
        hard: false,
        lo: minCap,
        hi: maxCap,
        exact: null,
        ideal: normVal(raw),
        value: clampCap(raw),
      };
    }
    if (typeof raw === "object") {
      const hasExact = raw.exact !== undefined && raw.exact !== null;
      const hasIdeal = raw.ideal !== undefined && raw.ideal !== null;
      const hasMin = raw.min !== undefined && raw.min !== null;
      const hasMax = raw.max !== undefined && raw.max !== null;

      const minReq = hasMin ? (typeof raw.min === "boolean" ? NaN : safeNum(raw.min)) : null;
      const maxReq = hasMax ? (typeof raw.max === "boolean" ? NaN : safeNum(raw.max)) : null;
      if ((hasMin && (!Number.isFinite(minReq) || minReq < 0)) ||
          (hasMax && (!Number.isFinite(maxReq) || maxReq <= 0))) {
        return { error: { constraint: name, message: `Invalid ${name} range constraint` } };
      }
      if (minReq !== null && maxReq !== null && minReq > maxReq + eps) {
        return { error: { constraint: name, message: `${name} min (${minReq}) > max (${maxReq})` } };
      }
      const lo = Math.max(minCap, minReq !== null ? normMin(minReq) : minCap);
      const hi = Math.min(maxCap, maxReq !== null ? normMax(maxReq) : maxCap);
      if (lo > hi + eps) {
        return {
          error: {
            constraint: name,
            message: `${name} range [${minReq ?? minCap}, ${maxReq ?? maxCap}] outside capability [${minCap}, ${maxCap}]`,
          },
        };
      }

      if (hasExact) {
        const exactVal = typeof raw.exact === "boolean" ? NaN : safeNum(raw.exact);
        if (!Number.isFinite(exactVal) || exactVal <= 0 || exactVal < lo - eps || exactVal > hi + eps) {
          return {
            error: {
              constraint: name,
              message: `${name}.exact=${safeStr(raw.exact) || "[invalid]"} outside supported range [${lo}, ${hi}]`,
            },
          };
        }
        const snapped = Math.max(minCap, Math.min(maxCap, normVal(exactVal)));
        if (integer && (snapped < lo || snapped > hi)) {
          return {
            error: {
              constraint: name,
              message: `${name}.exact=${safeStr(raw.exact) || "[invalid]"} outside integer range [${lo}, ${hi}]`,
            },
          };
        }
        return {
          specified: true,
          hard: true,
          lo: integer ? snapped : exactVal,
          hi: integer ? snapped : exactVal,
          exact: integer ? snapped : exactVal,
          ideal: integer ? snapped : exactVal,
          value: snapped,
        };
      }

      if (hasIdeal) {
        const idealVal = typeof raw.ideal === "boolean" ? NaN : safeNum(raw.ideal);
        if (Number.isFinite(idealVal) && idealVal > 0) {
          const clamped = Math.max(lo, Math.min(hi, idealVal));
          return {
            specified: true,
            hard: Boolean(hasMin || hasMax),
            lo,
            hi,
            exact: null,
            ideal: normVal(idealVal),
            value: normVal(clamped),
          };
        }
      }

      return {
        specified: Boolean(hasMin || hasMax),
        hard: Boolean(hasMin || hasMax),
        lo,
        hi,
        exact: null,
        ideal: null,
        value: normVal(Math.max(lo, Math.min(hi, fallback))),
      };
    }
    return {
      specified: false,
      hard: false,
      lo: minCap,
      hi: maxCap,
      exact: null,
      ideal: null,
      value: clampCap(fallback),
    };
  }

  _solveDimensionsWithAspectRatio(wRes, hRes, arRes, baseW, baseH) {
    const isRatioOk = (w, h) => {
      if (w <= 0 || h <= 0) return false;
      const r = w / h;
      if (arRes.exact !== null) {
        const tol = Math.max(1 / h, 1e-3);
        return Math.abs(r - arRes.exact) <= tol;
      }
      if (arRes.hard) {
        return r >= arRes.lo - 1e-4 && r <= arRes.hi + 1e-4;
      }
      return true;
    };

    const searchFeasibleBox = (prefW, prefH, targetAr, requireHardRatio) => {
      let best = null;
      for (let h = hRes.lo; h <= hRes.hi; h += 1) {
        let wCand = null;
        if (requireHardRatio && arRes.exact !== null) {
          const wExact = Math.round(h * arRes.exact);
          if (wExact >= wRes.lo && wExact <= wRes.hi && isRatioOk(wExact, h)) {
            wCand = wExact;
          }
        } else if (requireHardRatio && arRes.hard) {
          const wMin = Math.max(wRes.lo, Math.ceil(h * (arRes.lo - 1e-4)));
          const wMax = Math.min(wRes.hi, Math.floor(h * (arRes.hi + 1e-4)));
          if (wMin <= wMax) {
            const desiredW = targetAr ? Math.round(h * targetAr) : prefW;
            wCand = Math.max(wMin, Math.min(wMax, desiredW));
            if (!isRatioOk(wCand, h)) {
              const clampedPref = Math.max(wMin, Math.min(wMax, prefW));
              wCand = isRatioOk(clampedPref, h) ? clampedPref : null;
            }
          }
        } else {
          const desiredW = Math.round(h * targetAr);
          if (desiredW >= wRes.lo && desiredW <= wRes.hi) {
            wCand = desiredW;
          }
        }
        if (wCand === null) continue;
        const ratioErr = targetAr ? Math.abs(wCand / h - targetAr) : 0;
        const dist =
          Math.abs(wCand - prefW) / Math.max(1, prefW) +
          Math.abs(h - prefH) / Math.max(1, prefH) +
          ratioErr * 4 +
          ((wCand % 2 === 0 && h % 2 === 0) ? 0 : 0.002);
        if (!best || dist < best.dist) {
          best = { width: wCand, height: h, dist };
        }
      }
      return best;
    };

    if (!arRes.specified) {
      let outW = wRes.value;
      let outH = hRes.value;
      if (wRes.specified && !hRes.specified && baseW > 0 && baseH > 0) {
        const scaledH = Math.round((outW * baseH) / baseW);
        outH = Math.max(hRes.lo, Math.min(hRes.hi, Math.round(scaledH / 2) * 2));
      } else if (!wRes.specified && hRes.specified && baseW > 0 && baseH > 0) {
        const scaledW = Math.round((outH * baseW) / baseH);
        outW = Math.max(wRes.lo, Math.min(wRes.hi, Math.round(scaledW / 2) * 2));
      }
      return { ok: true, width: outW, height: outH };
    }

    const targetAr = arRes.exact !== null ? arRes.exact : arRes.value;
    let outW = wRes.value;
    let outH = hRes.value;

    if (!wRes.specified && !hRes.specified) {
      const prefH = Math.max(hRes.lo, Math.min(hRes.hi, Math.round(baseH)));
      const candW = Math.round(prefH * targetAr);
      if (candW >= wRes.lo && candW <= wRes.hi && isRatioOk(candW, prefH)) {
        outW = candW;
        outH = prefH;
      } else {
        const prefW = Math.max(wRes.lo, Math.min(wRes.hi, Math.round(baseW)));
        const candH = Math.round(prefW / targetAr);
        if (candH >= hRes.lo && candH <= hRes.hi && isRatioOk(prefW, candH)) {
          outW = prefW;
          outH = candH;
        } else {
          const solved = searchFeasibleBox(prefW, prefH, targetAr, arRes.hard);
          if (solved) {
            outW = solved.width;
            outH = solved.height;
          }
        }
      }
    } else if (wRes.specified && !hRes.specified) {
      const candH = Math.round(outW / targetAr);
      if (candH >= hRes.lo && candH <= hRes.hi && isRatioOk(outW, candH)) {
        outH = candH;
      } else if (!wRes.hard) {
        outH = Math.max(hRes.lo, Math.min(hRes.hi, candH));
        outW = Math.max(wRes.lo, Math.min(wRes.hi, Math.round(outH * targetAr)));
      }
    } else if (!wRes.specified && hRes.specified) {
      const candW = Math.round(outH * targetAr);
      if (candW >= wRes.lo && candW <= wRes.hi && isRatioOk(candW, outH)) {
        outW = candW;
      } else if (!hRes.hard) {
        outW = Math.max(wRes.lo, Math.min(wRes.hi, candW));
        outH = Math.max(hRes.lo, Math.min(hRes.hi, Math.round(outW / targetAr)));
      }
    } else if (!arRes.hard) {
      // Both width & height specified, aspectRatio is ideal/soft: respect hard dims first
      if (wRes.hard && !hRes.hard) {
        const candH = Math.round(outW / targetAr);
        if (candH >= hRes.lo && candH <= hRes.hi) outH = candH;
      } else if (!wRes.hard && hRes.hard) {
        const candW = Math.round(outH * targetAr);
        if (candW >= wRes.lo && candW <= wRes.hi) outW = candW;
      }
    }

    if (arRes.hard && !isRatioOk(outW, outH)) {
      const solved = searchFeasibleBox(wRes.value, hRes.value, targetAr, true);
      if (!solved) {
        return {
          ok: false,
          constraint: "aspectRatio",
          message: `aspectRatio (${arRes.exact !== null ? `exact=${arRes.exact}` : `[${arRes.lo}, ${arRes.hi}]`}) cannot be satisfied within width [${wRes.lo}, ${wRes.hi}] and height [${hRes.lo}, ${hRes.hi}]`,
        };
      }
      outW = solved.width;
      outH = solved.height;
    }

    return { ok: true, width: outW, height: outH };
  }

  _checkStringExactConstraints(videoConstraint, cfg) {
    const fmtExact = (v) =>
      Array.isArray(v)
        ? v.map((x) => safeStr(x) || "[invalid]").join(",")
        : safeStr(v) || "[invalid]";

    let fm;
    try {
      fm = videoConstraint.facingMode;
    } catch {
      fm = undefined;
    }
    if (fm && typeof fm === "object") {
      let fmExact;
      try {
        fmExact = fm.exact;
      } catch {
        return { ok: false, constraint: "facingMode", message: "Unreadable exact facingMode constraint" };
      }
      if (fmExact !== undefined) {
        const exactFm = Array.isArray(fmExact) ? fmExact : [fmExact];
        if (!exactFm.includes("user")) {
          return { ok: false, constraint: "facingMode", message: `Unsupported exact facingMode: ${fmtExact(fmExact)}` };
        }
      }
    }

    let did;
    try {
      did = videoConstraint.deviceId;
    } catch {
      did = undefined;
    }
    if (did && typeof did === "object") {
      let didExact;
      try {
        didExact = did.exact;
      } catch {
        return { ok: false, constraint: "deviceId", message: "Unreadable exact deviceId constraint" };
      }
      if (didExact !== undefined) {
        const exactDid = Array.isArray(didExact) ? didExact : [didExact];
        if (!exactDid.includes(cfg.deviceId)) {
          return { ok: false, constraint: "deviceId", message: `Unknown exact deviceId: ${fmtExact(didExact)}` };
        }
      }
    }

    let gid;
    try {
      gid = videoConstraint.groupId;
    } catch {
      gid = undefined;
    }
    if (gid && typeof gid === "object") {
      let gidExact;
      try {
        gidExact = gid.exact;
      } catch {
        return { ok: false, constraint: "groupId", message: "Unreadable exact groupId constraint" };
      }
      if (gidExact !== undefined) {
        const exactGid = Array.isArray(gidExact) ? gidExact : [gidExact];
        if (!exactGid.includes(cfg.groupId)) {
          return { ok: false, constraint: "groupId", message: `Unknown exact groupId: ${fmtExact(gidExact)}` };
        }
      }
    }

    return { ok: true };
  }

  _resolveVideoConstraints(videoConstraint, { baseWidth = null, baseHeight = null, baseFps = null } = {}) {
    const cfg = this._cfg;
    const bounds = this._getVideoCapabilityBounds();
    const { minW, maxW, minH, maxH, minFps, maxFps, minAspect, maxAspect } = bounds;
    const defW = baseWidth || cfg.width;
    const defH = baseHeight || cfg.height;
    const defFps = baseFps || cfg.fps;

    if (!videoConstraint || videoConstraint === true || typeof videoConstraint !== "object") {
      return {
        ok: true,
        width: defW,
        height: defH,
        fps: defFps,
        aspectRatio: defH > 0 ? Number((defW / defH).toFixed(4)) : 1.3333,
      };
    }

    const strCheck = this._checkStringExactConstraints(videoConstraint, cfg);
    if (!strCheck.ok) return strCheck;

    const wRes = this._resolveNumericConstraint("width", videoConstraint.width, minW, maxW, defW, { integer: true });
    if (wRes.error) return { ok: false, ...wRes.error };

    const hRes = this._resolveNumericConstraint("height", videoConstraint.height, minH, maxH, defH, { integer: true });
    if (hRes.error) return { ok: false, ...hRes.error };

    const fpsRes = this._resolveNumericConstraint("frameRate", videoConstraint.frameRate, minFps, maxFps, defFps, { integer: false });
    if (fpsRes.error) return { ok: false, ...fpsRes.error };

    const defAspect = defH > 0 ? defW / defH : 1.3333;
    const arRes = this._resolveNumericConstraint("aspectRatio", videoConstraint.aspectRatio, minAspect, maxAspect, defAspect, { integer: false });
    if (arRes.error) return { ok: false, ...arRes.error };

    const dims = this._solveDimensionsWithAspectRatio(wRes, hRes, arRes, defW, defH);
    if (!dims.ok) return dims;

    let outW = dims.width;
    let outH = dims.height;
    let outFps = fpsRes.value;

    // Optional W3C MediaTrackConstraints.advanced: each entry is applied as exact if satisfiable, else skipped.
    let advList = null;
    try {
      if (Array.isArray(videoConstraint.advanced) && videoConstraint.advanced.length > 0) {
        advList = videoConstraint.advanced;
      }
    } catch {
      advList = null;
    }
    if (advList) {
      let curWLo = wRes.lo, curWHi = wRes.hi;
      let curHLo = hRes.lo, curHHi = hRes.hi;
      let curFpsLo = fpsRes.lo, curFpsHi = fpsRes.hi;
      let curArLo = arRes.lo, curArHi = arRes.hi;
      const toAdvExact = (v) => {
        if (v === undefined || v === null) return undefined;
        if (typeof v === "number" || typeof v === "string" || typeof v === "boolean") return { exact: v };
        if (typeof v === "object") {
          const out = {};
          if (v.exact !== undefined) out.exact = v.exact;
          if (v.min !== undefined) out.min = v.min;
          if (v.max !== undefined) out.max = v.max;
          return Object.keys(out).length > 0 ? out : undefined;
        }
        return undefined;
      };
      for (const adv of advList) {
        if (!adv || typeof adv !== "object") continue;
        try {
          const advStr = this._checkStringExactConstraints(
            {
              facingMode: toAdvExact(adv.facingMode),
              deviceId: toAdvExact(adv.deviceId),
              groupId: toAdvExact(adv.groupId),
            },
            cfg
          );
          if (!advStr.ok) continue;
          const aW = this._resolveNumericConstraint("width", toAdvExact(adv.width), curWLo, curWHi, outW, { integer: true });
          if (aW.error) continue;
          const aH = this._resolveNumericConstraint("height", toAdvExact(adv.height), curHLo, curHHi, outH, { integer: true });
          if (aH.error) continue;
          const aFps = this._resolveNumericConstraint("frameRate", toAdvExact(adv.frameRate), curFpsLo, curFpsHi, outFps, { integer: false });
          if (aFps.error) continue;
          const aAr = this._resolveNumericConstraint("aspectRatio", toAdvExact(adv.aspectRatio), curArLo, curArHi, outW / outH, { integer: false });
          if (aAr.error) continue;
          const aDims = this._solveDimensionsWithAspectRatio(aW, aH, aAr, outW, outH);
          if (!aDims.ok) continue;
          outW = aDims.width;
          outH = aDims.height;
          outFps = aFps.value;
          curWLo = aW.lo; curWHi = aW.hi;
          curHLo = aH.lo; curHHi = aH.hi;
          curFpsLo = aFps.lo; curFpsHi = aFps.hi;
          curArLo = aAr.lo; curArHi = aAr.hi;
        } catch {
          // skip unsatisfiable advanced entry
        }
      }
    }

    return {
      ok: true,
      width: outW,
      height: outH,
      fps: outFps,
      aspectRatio: outH > 0 ? Number((outW / outH).toFixed(4)) : 1.3333,
    };
  }

  _applyVideoTrackConstraints(nextConstraints) {
    const pageWin = this._pageWin;
    if (!pageWin) {
      return Promise.reject(new Error("window unavailable"));
    }
    return new pageWin.Promise(
      Cu.exportFunction((resolve, reject) => {
        try {
          if (this._destroyed) {
            reject(new pageWin.Error("Window destroyed"));
            return;
          }
          const isReset =
            nextConstraints === undefined ||
            nextConstraints === null ||
            (typeof nextConstraints === "object" && Object.keys(nextConstraints).length === 0);
          const requestedSummary = this._serializeRequestedConstraints(isReset ? true : nextConstraints);
          this._kernelDiag.requested = requestedSummary;

          const resolved = isReset
            ? this._resolveVideoConstraints(true)
            : this._resolveVideoConstraints(nextConstraints, {
                baseWidth: this._outWidth || this._cfg.width,
                baseHeight: this._outHeight || this._cfg.height,
                baseFps: this._outFps || this._cfg.fps,
              });

          if (!resolved.ok) {
            const ocErr = this._makeOverconstrainedError(resolved.constraint, resolved.message);
            this._kernelDiag.error = `OverconstrainedError(${resolved.constraint}): ${resolved.message}`;
            this._publishKernelDiag();
            reject(ocErr);
            return;
          }

          const dimsChanged = this._outWidth !== resolved.width || this._outHeight !== resolved.height;
          const fpsChanged = Math.abs((Number(this._outFps) || 0) - resolved.fps) > 1e-4;
          this._outWidth = resolved.width;
          this._outHeight = resolved.height;
          this._outFps = resolved.fps;
          this._constraintsApplied = true;
          this._lastAppliedConstraints = isReset ? {} : this._clonePlainConstraints(nextConstraints);
          this._kernelDiag.applied = {
            width: resolved.width,
            height: resolved.height,
            frameRate: resolved.fps,
            aspectRatio: resolved.aspectRatio,
          };
          if (typeof this._kernelDiag.error === "string" && this._kernelDiag.error.startsWith("OverconstrainedError")) {
            this._kernelDiag.error = null;
          }
          if (dimsChanged) {
            this._fpnCanvas = null;
    this._fpnW = 0;
    this._fpnH = 0;
    this._fpnDeviceId = null;
    this._vignetteCanvas = null;
    this._vignetteW = 0;
    this._vignetteH = 0;
    this._vignetteStats = null;
    this._focusStartedAt = null;
    this._focusLastScale = 1.0;
    this._focusMinScale = Infinity;
    this._focusMaxScale = -Infinity;
    this._focusMaxStep = 0;
            this._tnoiseCanvases = null;
            if (this._canvas) {
              this._resizeCanvasIfNeeded(this._outWidth, this._outHeight, true);
            }
          }
          if (fpsChanged) {
            this._resetDrawPacing();
          }
          this._publishKernelDiag();
          resolve(undefined);
        } catch (e) {
          const msg = e?.message || String(e);
          try {
            reject(new pageWin.Error(msg));
          } catch {
            // ignore
          }
        }
      }, pageWin)
    );
  }

  // Lightweight synthetic audio track (NO AudioContext / webkitAudioContext created,
  // avoiding suspended AudioContext fingerprint contradiction).
  _createSilentAudioTrack(onStopped = null) {
    const pageWin = this._pageWin;
    if (!pageWin) return null;
    const meta = this._getAudioTrackMeta();
    const trackId = this._randomHex32();
    let readyState = "live";
    let enabled = true;
    const muted = false;
    let contentHint = "";
    const listeners = new Map();

    const track = Cu.cloneInto(
      {
        kind: "audio",
        id: trackId,
        label: meta.label,
        enabled: true,
        muted: false,
        readyState: "live",
        contentHint: "",
      },
      pageWin
    );

    definePageGetter(pageWin, track, "readyState", () => readyState);
    definePageGetter(pageWin, track, "muted", () => muted);
    definePageGetter(pageWin, track, "label", () => meta.label);
    try {
      const enabledDesc = new pageWin.Object();
      enabledDesc.get = Cu.exportFunction(() => enabled, pageWin);
      enabledDesc.set = Cu.exportFunction((v) => { enabled = Boolean(v); }, pageWin);
      enabledDesc.configurable = true;
      enabledDesc.enumerable = true;
      pageWin.Object.defineProperty(track, "enabled", enabledDesc);

      const hintDesc = new pageWin.Object();
      hintDesc.get = Cu.exportFunction(() => contentHint, pageWin);
      hintDesc.set = Cu.exportFunction((v) => { contentHint = String(v || ""); }, pageWin);
      hintDesc.configurable = true;
      hintDesc.enumerable = true;
      pageWin.Object.defineProperty(track, "contentHint", hintDesc);
    } catch {
      // keep plain cloned properties if defineProperty fails
    }

    const dispatch = (evt) => {
      try {
        const type = typeof evt === "string" ? evt : String(evt?.type || "");
        const set = listeners.get(type);
        if (set) {
          for (const fn of Array.from(set)) {
            try { fn.call(track, evt); } catch {}
          }
        }
        return true;
      } catch {
        return false;
      }
    };

    definePageProp(
      pageWin,
      track,
      "getSettings",
      Cu.exportFunction(
        () => {
          const cur = this._getAudioTrackMeta();
          return Cu.cloneInto(
            {
              deviceId: cur.deviceId,
              groupId: cur.groupId,
              sampleRate: 48000,
              channelCount: 1,
              echoCancellation: true,
              noiseSuppression: true,
              autoGainControl: true,
            },
            pageWin
          );
        },
        pageWin
      )
    );
    definePageProp(
      pageWin,
      track,
      "getCapabilities",
      Cu.exportFunction(
        () => {
          const cur = this._getAudioTrackMeta();
          return Cu.cloneInto(
            {
              deviceId: cur.deviceId,
              groupId: cur.groupId,
              sampleRate: { min: 8000, max: 48000 },
              channelCount: { min: 1, max: 2 },
              echoCancellation: [true, false],
              noiseSuppression: [true, false],
              autoGainControl: [true, false],
            },
            pageWin
          );
        },
        pageWin
      )
    );
    definePageProp(
      pageWin,
      track,
      "getConstraints",
      Cu.exportFunction(() => Cu.cloneInto({}, pageWin), pageWin)
    );
    definePageProp(
      pageWin,
      track,
      "applyConstraints",
      Cu.exportFunction(() => pageWin.Promise.resolve(), pageWin)
    );
    definePageProp(
      pageWin,
      track,
      "clone",
      Cu.exportFunction(() => this._createSilentAudioTrack(null), pageWin)
    );
    definePageProp(
      pageWin,
      track,
      "stop",
      Cu.exportFunction(() => {
        if (readyState === "ended") return;
        readyState = "ended";
        if (typeof onStopped === "function") {
          try { onStopped(track); } catch {}
        }
        try {
          const evt = typeof pageWin.Event === "function"
            ? new pageWin.Event("ended")
            : Cu.cloneInto({ type: "ended" }, pageWin);
          dispatch(evt);
        } catch {
          // ignore
        }
      }, pageWin)
    );
    definePageProp(
      pageWin,
      track,
      "addEventListener",
      Cu.exportFunction((type, fn) => {
        if (!type || typeof fn !== "function") return;
        const key = String(type);
        let set = listeners.get(key);
        if (!set) {
          set = new Set();
          listeners.set(key, set);
        }
        set.add(fn);
      }, pageWin)
    );
    definePageProp(
      pageWin,
      track,
      "removeEventListener",
      Cu.exportFunction((type, fn) => {
        const set = listeners.get(String(type || ""));
        if (set) set.delete(fn);
      }, pageWin)
    );
    definePageProp(
      pageWin,
      track,
      "dispatchEvent",
      Cu.exportFunction((evt) => dispatch(evt), pageWin)
    );

    return track;
  }

  _attachSyntheticAudioTrack(pageStream) {
    const pageWin = this._pageWin;
    if (!pageWin || !pageStream) return null;
    const synthAudio = [];
    const removeSynth = (tr) => {
      const idx = synthAudio.indexOf(tr);
      if (idx >= 0) synthAudio.splice(idx, 1);
    };
    const audioTrack = this._createSilentAudioTrack(removeSynth);
    if (!audioTrack) return null;
    synthAudio.push(audioTrack);

    const origGetAudio = typeof pageStream.getAudioTracks === "function"
      ? pageStream.getAudioTracks.bind(pageStream)
      : null;
    const origGetTracks = typeof pageStream.getTracks === "function"
      ? pageStream.getTracks.bind(pageStream)
      : null;
    const origGetTrackById = typeof pageStream.getTrackById === "function"
      ? pageStream.getTrackById.bind(pageStream)
      : null;
    const origRemoveTrack = typeof pageStream.removeTrack === "function"
      ? pageStream.removeTrack.bind(pageStream)
      : null;

    definePageProp(
      pageWin,
      pageStream,
      "getAudioTracks",
      Cu.exportFunction(() => {
        const arr = new pageWin.Array();
        if (origGetAudio) {
          try {
            for (const t of origGetAudio()) arr.push(t);
          } catch {}
        }
        for (const t of synthAudio) arr.push(t);
        return arr;
      }, pageWin)
    );
    definePageProp(
      pageWin,
      pageStream,
      "getTracks",
      Cu.exportFunction(() => {
        const arr = new pageWin.Array();
        if (origGetTracks) {
          try {
            for (const t of origGetTracks()) arr.push(t);
          } catch {}
        }
        for (const t of synthAudio) arr.push(t);
        return arr;
      }, pageWin)
    );
    definePageProp(
      pageWin,
      pageStream,
      "getTrackById",
      Cu.exportFunction((id) => {
        for (const t of synthAudio) {
          if (t && t.id === id) return t;
        }
        return origGetTrackById ? origGetTrackById(id) : null;
      }, pageWin)
    );
    definePageProp(
      pageWin,
      pageStream,
      "removeTrack",
      Cu.exportFunction((tr) => {
        if (synthAudio.includes(tr)) {
          removeSynth(tr);
          return;
        }
        if (origRemoveTrack) {
          try { origRemoveTrack(tr); } catch {}
        }
      }, pageWin)
    );
    return audioTrack;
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

            const hasConstraints = Boolean(_constraints && typeof _constraints === "object");
            const wantsVideo = !hasConstraints ? true : Boolean(_constraints.video);
            const wantsAudio = Boolean(hasConstraints && _constraints.audio);
            if (!wantsVideo && !wantsAudio) {
              reject(new pageWin.TypeError("Failed to execute 'getUserMedia': At least one of audio and video must be requested"));
              return;
            }

            if (wantsVideo && Number.isInteger(this._cfg.videoInputCount) && this._cfg.videoInputCount === 0) {
              reject(new pageWin.DOMException("Requested device not found", "NotFoundError"));
              return;
            }

            // Validate & resolve video constraints BEFORE touching canvas or real probe
            let resolvedDims = null;
            const rawVideoConstraint = hasConstraints ? _constraints.video : true;
            if (wantsVideo) {
              this._kernelDiag.requested = this._serializeRequestedConstraints(rawVideoConstraint);
              resolvedDims = this._resolveVideoConstraints(rawVideoConstraint);
              if (!resolvedDims.ok) {
                const ocErr = this._makeOverconstrainedError(resolvedDims.constraint, resolvedDims.message);
                this._kernelDiag.error = `OverconstrainedError(${resolvedDims.constraint}): ${resolvedDims.message}`;
                this._publishKernelDiag();
                reject(ocErr);
                return;
              }
            }

            // Audio-only request: attach lightweight synthetic silent audio track (no AudioContext)
            if (!wantsVideo && wantsAudio) {
              const audioOnlyStream = new pageWin.MediaStream();
              const audioTrack = this._attachSyntheticAudioTrack(audioOnlyStream);
              if (!audioTrack) {
                reject(new pageWin.DOMException("Synthetic audio track unavailable", "NotFoundError"));
                return;
              }
              this._kernelDiag.streamIssued = true;
              this._kernelDiag.error = null;
              this._publishKernelDiag();
              resolve(audioOnlyStream);
              return;
            }

            // Real OS camera probe (once per profile, 15s timeout, shadow stream bound to lifecycle)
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

            // Apply resolved video constraints (resizes canvas & resets noise textures / pacing if changed)
            if (resolvedDims) {
              const dimsChanged =
                this._outWidth !== resolvedDims.width || this._outHeight !== resolvedDims.height;
              const fpsChanged = Math.abs((Number(this._outFps) || 0) - resolvedDims.fps) > 1e-4;
              this._outWidth = resolvedDims.width;
              this._outHeight = resolvedDims.height;
              this._outFps = resolvedDims.fps;
              this._constraintsApplied = true;
              this._lastAppliedConstraints = this._clonePlainConstraints(rawVideoConstraint);
              this._kernelDiag.applied = {
                width: resolvedDims.width,
                height: resolvedDims.height,
                frameRate: resolvedDims.fps,
                aspectRatio: resolvedDims.aspectRatio,
              };
              if (dimsChanged) {
                this._fpnCanvas = null;
    this._fpnW = 0;
    this._fpnH = 0;
    this._fpnDeviceId = null;
    this._vignetteCanvas = null;
    this._vignetteW = 0;
    this._vignetteH = 0;
    this._vignetteStats = null;
    this._focusStartedAt = null;
    this._focusLastScale = 1.0;
    this._focusMinScale = Infinity;
    this._focusMaxScale = -Infinity;
    this._focusMaxStep = 0;
                this._tnoiseCanvases = null;
              }
              if (fpsChanged) {
                this._resetDrawPacing();
              }
            }

            this._ensureCanvasMounted();
            this._setLiveSubscribed(true);
            this._paintCurrentFrame(true);
            this._startDrawLoop();

            const pageCanvas = this._canvas?.wrappedJSObject || this._canvas;
            let pageStream = null;
            // Use captureStream() without a secondary fps cap so our rAF vsync draw loop
            // owns frame pacing directly (avoids Gecko's 33.33ms TimerFrameCaptureListener
            // beat-dropping ~50% of 30fps vsync frames into 67ms gaps).
            if (this._canvas && typeof this._canvas.captureStream === "function") {
              const rawStream = this._canvas.captureStream();
              pageStream = rawStream?.wrappedJSObject || rawStream;
            } else if (pageCanvas && typeof pageCanvas.captureStream === "function") {
              pageStream = pageCanvas.captureStream();
            }

            if (pageStream) {
              this._patchVideoTrackMetadata(pageStream);
              try {
                const vTracks = typeof pageStream.getVideoTracks === "function" ? pageStream.getVideoTracks() : [];
                for (const tr of vTracks) {
                  if (!tr) continue;
                  this._activeVideoTracks.add(tr);
                  if (typeof tr.addEventListener === "function") {
                    tr.addEventListener("ended", Cu.exportFunction(() => {
                      this._activeVideoTracks.delete(tr);
                      if (this._activeVideoTracks.size === 0) {
                        this._setLiveSubscribed(false);
                      }
                    }, pageWin), { once: true });
                  }
                }
              } catch {}
              if (wantsAudio) {
                this._attachSyntheticAudioTrack(pageStream);
              }
              if (probeOutcome && probeOutcome.realStream) {
                this._bindShadowStreamLifecycle(pageStream, probeOutcome.realStream);
              }
              if (this._configuredMode === "live" && this._liveCapture === "browser" && wantsVideo) {
                void this._startBrowserCapture(pageStream, probeOutcome?.realStream || null);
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
              this._kernelDiag.error = this._kernelDiag.framesReady
                ? null
                : (this._kernelDiag.error || "no decoded idle frames available");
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
