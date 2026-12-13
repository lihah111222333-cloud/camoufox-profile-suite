// Kernel-level virtual camera parent actor (Camoufox / Firefox 159)
// Runs in the privileged parent process: reads /tmp/facecam/<profile>/{config.json,idle.json,actions.json,action}
// and pushes frame packs + gesture actions to CamInjChild actors over JSWindowActor IPC.

const DEFAULT_CONFIG = Object.freeze({
  mode: "pack",
  liveCapture: "daemon",
  liveUrl: "http://127.0.0.1:18765/stream.bin",
  swapUrl: "http://127.0.0.1:18765/swap",
  width: 640,
  height: 480,
  fps: 30,
  label: "FaceTime HD Camera",
  deviceId: "default",
  groupId: "",
  maxWidth: 1280,
  maxHeight: 720,
  maxFps: 30,
  videoInputCount: 1,
});

const POLL_INTERVAL_MS = 200;
const LIVE_RECONNECT_MS = 500;
const LIVE_MAX_FRAME_BYTES = 4 * 1024 * 1024;
const ACTION_DEBUG_LOG_PATH = "/tmp/facecam/action-debug.log";

const activeActors = new Set();
const subscribedActors = new Set();
let pollTimer = null;
let initialized = false;
let actionPollCount = 0;
let lastParentRssSampleAt = 0;
let lastParentRssBytes = 0;

function sampleParentRssBytes(now = Date.now()) {
  if (now - lastParentRssSampleAt < 4000) return lastParentRssBytes;
  lastParentRssSampleAt = now;
  try {
    if (typeof Cc !== "undefined" && typeof Ci !== "undefined" && Cc["@mozilla.org/memory-reporter-manager;1"]) {
      const mgr = Cc["@mozilla.org/memory-reporter-manager;1"].getService(Ci.nsIMemoryReporterManager);
      const fast = Number(mgr?.residentFast || mgr?.resident || 0);
      if (Number.isFinite(fast) && fast > 0) {
        lastParentRssBytes = fast;
      }
    }
  } catch {
    // ignore
  }
  return lastParentRssBytes;
}

const liveState = {
  running: false,
  connected: false,
  url: "",
  abortController: null,
  activeTransport: null,
  activeRawIn: null,
  activeOutStream: null,
  reconnectTimer: null,
  healthTimer: null,
  lastHealth: null,
  lastSeq: 0,
  lastFrame: null,
  framesForwarded: 0,
  framesDropped: 0,
  lastError: null,
  gen: 0,
};

const state = {
  dir: null,
  enabled: false,
  config: { ...DEFAULT_CONFIG },
  idle: [],
  actions: {},
  mtimes: {
    config: 0,
    idle: 0,
    actions: 0,
    action: 0,
  },
  sizes: {
    config: -1,
    idle: -1,
    actions: -1,
  },
  lastActionRaw: null,
  lastActionSeq: 0,
  lastActionPayload: null,
  lastActionAck: null,
  pendingPackBroadcast: false,
};

function logInfo(msg) {
  try {
    dump(`[CamInjParent] ${msg}\n`);
  } catch {
    // ignore
  }
}

function makeLocalFile(filePath) {
  if (!filePath || typeof filePath !== "string") return null;
  try {
    const f = Cc["@mozilla.org/file/local;1"].createInstance(Ci.nsIFile);
    f.initWithPath(filePath);
    return f;
  } catch {
    return null;
  }
}

function statFile(filePath) {
  const f = makeLocalFile(filePath);
  if (!f || !f.exists() || f.isDirectory()) return null;
  try {
    return {
      file: f,
      mtime: Number(f.lastModifiedTime) || 0,
      size: Number(f.fileSize) || 0,
    };
  } catch {
    return null;
  }
}

function readTextFileSync(filePath) {
  const f = makeLocalFile(filePath);
  if (!f || !f.exists() || f.isDirectory()) return null;
  let fis = null;
  let cis = null;
  try {
    fis = Cc["@mozilla.org/network/file-input-stream;1"].createInstance(Ci.nsIFileInputStream);
    fis.init(f, 0x01, 0, 0); // PR_RDONLY
    cis = Cc["@mozilla.org/intl/converter-input-stream;1"].createInstance(Ci.nsIConverterInputStream);
    cis.init(fis, "UTF-8", 65536, Ci.nsIConverterInputStream.DEFAULT_REPLACEMENT_CHARACTER);
    let out = "";
    const str = {};
    while (cis.readString(65536, str) !== 0) {
      out += str.value;
    }
    return out;
  } catch (e) {
    logInfo(`readTextFileSync failed (${filePath}): ${e}`);
    return null;
  } finally {
    try { if (cis) cis.close(); } catch {}
    try { if (fis) fis.close(); } catch {}
  }
}

function writeTextFileSync(filePath, text) {
  const f = makeLocalFile(filePath);
  if (!f) return false;
  let fos = null;
  let cos = null;
  try {
    fos = Cc["@mozilla.org/network/file-output-stream;1"].createInstance(Ci.nsIFileOutputStream);
    // PR_WRONLY | PR_CREATE_FILE | PR_TRUNCATE
    fos.init(f, 0x02 | 0x08 | 0x20, 0o644, 0);
    cos = Cc["@mozilla.org/intl/converter-output-stream;1"].createInstance(Ci.nsIConverterOutputStream);
    cos.init(fos, "UTF-8");
    cos.writeString(String(text || ""));
    return true;
  } catch (e) {
    logInfo(`writeTextFileSync failed (${filePath}): ${e}`);
    return false;
  } finally {
    try { if (cos) cos.close(); } catch {}
    try { if (fos) fos.close(); } catch {}
  }
}

function isActionDebugEnabled() {
  return getBoolPrefSafe("camoufox.camera.debugAction", false);
}

function appendTextFileSync(filePath, text) {
  const f = makeLocalFile(filePath);
  if (!f) return false;
  let fos = null;
  let cos = null;
  try {
    fos = Cc["@mozilla.org/network/file-output-stream;1"].createInstance(Ci.nsIFileOutputStream);
    // PR_WRONLY | PR_CREATE_FILE | PR_APPEND
    fos.init(f, 0x02 | 0x08 | 0x10, 0o644, 0);
    cos = Cc["@mozilla.org/intl/converter-output-stream;1"].createInstance(Ci.nsIConverterOutputStream);
    cos.init(fos, "UTF-8");
    cos.writeString(String(text || ""));
    return true;
  } catch (e) {
    logInfo(`appendTextFileSync failed (${filePath}): ${e}`);
    return false;
  } finally {
    try { if (cos) cos.close(); } catch {}
    try { if (fos) fos.close(); } catch {}
  }
}

function describeActor(actor) {
  const out = { bcId: null, innerWindowId: null, isCurrentGlobal: null, uri: "" };
  try { out.bcId = actor?.browsingContext?.id ?? null; } catch {}
  try { out.innerWindowId = actor?.manager?.innerWindowId ?? null; } catch {}
  try { out.isCurrentGlobal = actor?.manager?.isCurrentGlobal ?? null; } catch {}
  try { out.uri = String(actor?.manager?.documentURI?.spec || "").slice(0, 140); } catch {}
  return out;
}

function appendActionDebugLog(entry) {
  if (!isActionDebugEnabled()) return;
  try {
    const line = JSON.stringify({
      at: new Date().toISOString(),
      ts: Date.now(),
      ...entry,
    }) + "\n";
    appendTextFileSync(ACTION_DEBUG_LOG_PATH, line);
  } catch {
    // ignore debug logging errors
  }
}

function joinPath(dir, name) {
  return dir.endsWith("/") ? `${dir}${name}` : `${dir}/${name}`;
}

function getStringPrefSafe(key, fallback = "") {
  try {
    return Services.prefs.getStringPref(key, fallback);
  } catch {
    return fallback;
  }
}

// ---- 稳定的设备标识派生（64 位小写 hex，形态与真机一致）----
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

// 能力上限固定 720p：采集链（CamCapture + daemon）当前就是 1280×720@30。
// 报得更高只会暴露"广告与产出不符"，所以不提供 1080p 开关。
const CAP_MAX_WIDTH = 1280;
const CAP_MAX_HEIGHT = 720;
const CAP_MAX_FPS = 30;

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

function getBoolPrefSafe(key, fallback = false) {
  try {
    return Services.prefs.getBoolPref(key, fallback);
  } catch {
    return fallback;
  }
}

function getEnvSafe(key) {
  try {
    return Services.env.exists(key) ? Services.env.get(key) : "";
  } catch {
    return "";
  }
}

function isCameraDisabledByConfig() {
  const mode = getStringPrefSafe("camoufox.camera.mode", "").trim().toLowerCase();
  if (mode === "off") return true;
  if (getBoolPrefSafe("camoufox.camera.enabled", false)) return false;
  if (getStringPrefSafe("camoufox.camera.dir", "").trim()) return false;
  if (getEnvSafe("CAMOUFOX_FACECAM_DIR").trim()) return false;
  return true;
}

function resolveCandidateDirs() {
  if (isCameraDisabledByConfig()) return [];
  const candidates = [];
  const pushUnique = (p) => {
    const clean = String(p || "").trim().replace(/\/+$/, "");
    if (clean && !candidates.includes(clean)) candidates.push(clean);
  };

  const prefDir = getStringPrefSafe("camoufox.camera.dir", "");
  if (prefDir) pushUnique(prefDir);

  const envDir = getEnvSafe("CAMOUFOX_FACECAM_DIR");
  if (envDir) pushUnique(envDir);

  const prefProfile = getStringPrefSafe("camoufox.camera.profile", "");
  if (prefProfile) pushUnique(`/tmp/facecam/${prefProfile}`);

  const envProfile = getEnvSafe("CAMOUFOX_FACECAM_PROFILE");
  if (envProfile) pushUnique(`/tmp/facecam/${envProfile}`);

  try {
    const profD = Services.dirsvc.get("ProfD", Ci.nsIFile);
    if (profD) {
      const leaf = profD.leafName;
      if (leaf === "browser-data" && profD.parent && profD.parent.leafName) {
        pushUnique(`/tmp/facecam/${profD.parent.leafName}`);
      }
      if (leaf && leaf !== "browser-data") {
        pushUnique(`/tmp/facecam/${leaf}`);
      }
    }
  } catch {
    // ProfD not ready yet
  }

  pushUnique("/tmp/facecam/default");
  return candidates;
}

function resolveActiveFacecamDir() {
  const candidates = resolveCandidateDirs();
  for (const dir of candidates) {
    if (statFile(joinPath(dir, "config.json")) || statFile(joinPath(dir, "idle.json"))) {
      return dir;
    }
  }
  // If an explicit dir was configured via pref/env even before config.json/idle.json lands, keep watching it.
  const explicit = getStringPrefSafe("camoufox.camera.dir", "") || getEnvSafe("CAMOUFOX_FACECAM_DIR");
  return explicit ? explicit.trim().replace(/\/+$/, "") : (candidates[0] || null);
}

function isEffectiveEnabled() {
  if (isCameraDisabledByConfig()) return false;
  if (state.config.mode === "off") return false;
  if (state.config.mode === "live") {
    return true;
  }
  return Boolean(state.enabled && state.idle.length > 0);
}

function syncPrefsFromState() {
  try {
    const enabled = isEffectiveEnabled();
    Services.prefs.setBoolPref("camoufox.camera.enabled", enabled);
    Services.prefs.setStringPref("camoufox.camera.mode", state.config.mode || "pack");
    Services.prefs.setStringPref("camoufox.camera.liveCapture", state.config.liveCapture || "daemon");
    Services.prefs.setStringPref("camoufox.camera.liveUrl", state.config.liveUrl || DEFAULT_CONFIG.liveUrl);
    Services.prefs.setStringPref("camoufox.camera.swapUrl", state.config.swapUrl || DEFAULT_CONFIG.swapUrl);
    Services.prefs.setIntPref("camoufox.camera.width", state.config.width);
    Services.prefs.setIntPref("camoufox.camera.height", state.config.height);
    Services.prefs.setIntPref("camoufox.camera.fps", state.config.fps);
    Services.prefs.setStringPref("camoufox.camera.label", state.config.label);
    Services.prefs.setStringPref("camoufox.camera.deviceModel", state.config.deviceModel || "");
    Services.prefs.setStringPref("camoufox.camera.deviceId", state.config.deviceId);
    Services.prefs.setStringPref("camoufox.camera.groupId", state.config.groupId || state.config.deviceId || "");
    Services.prefs.setIntPref("camoufox.camera.maxWidth", state.config.maxWidth || 1280);
    Services.prefs.setIntPref("camoufox.camera.maxHeight", state.config.maxHeight || 720);
    Services.prefs.setIntPref("camoufox.camera.maxFps", state.config.maxFps || 30);
    Services.prefs.setIntPref("camoufox.camera.videoInputCount", Number.isInteger(state.config.videoInputCount) ? state.config.videoInputCount : 1);
    // Ensure realProbe default pref exists (default true unless explicitly disabled)
    if (Services.prefs.getPrefType("camoufox.camera.realProbe") === Services.prefs.PREF_INVALID) {
      Services.prefs.setBoolPref("camoufox.camera.realProbe", true);
    }
    if (state.dir) {
      Services.prefs.setStringPref("camoufox.kernel.facecamDir", state.dir);
      // Restore per-profile realProbeDone marker if present on disk
      const markerRaw = readTextFileSync(joinPath(state.dir, "real-probe.json"));
      if (markerRaw) {
        try {
          const marker = JSON.parse(markerRaw);
          if (marker && marker.done === true) {
            Services.prefs.setBoolPref("camoufox.camera.realProbeDone", true);
            if (typeof marker.result === "string" && marker.result) {
              Services.prefs.setStringPref("camoufox.camera.realProbeResult", marker.result);
            }
          }
        } catch {
          // ignore malformed marker
        }
      }
    }
    Services.prefs.setStringPref(
      "camoufox.kernel.parentStatus",
      JSON.stringify({
        enabled,
        mode: state.config.mode || "pack",
        liveUrl: state.config.liveUrl || DEFAULT_CONFIG.liveUrl,
        liveConnected: liveState.connected,
        liveSeq: liveState.lastSeq,
        liveForwarded: liveState.framesForwarded,
        liveDropped: liveState.framesDropped,
        liveError: liveState.lastError,
        dir: state.dir,
        w: state.config.width,
        h: state.config.height,
        fps: state.config.fps,
        label: state.config.label,
        maxWidth: state.config.maxWidth,
        maxHeight: state.config.maxHeight,
        maxFps: state.config.maxFps,
        videoInputCount: state.config.videoInputCount,
        idleFrames: state.idle.length,
        actionNames: Object.keys(state.actions),
        actors: activeActors.size,
        subscribedActors: subscribedActors.size,
      })
    );
  } catch (e) {
    logInfo(`syncPrefsFromState failed: ${e}`);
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

function normalizeConfig(rawCfg) {
  const num = (v, fb) => {
    const n = safeNum(v);
    return Number.isFinite(n) && n >= 1 ? Math.round(n) : fb;
  };
  const cfg = rawCfg && typeof rawCfg === "object" ? rawCfg : {};
  const rawMode = safeStr(cfg.mode).trim().toLowerCase();
  const mode = rawMode === "off" ? "off" : (rawMode === "live" ? "live" : "pack");
  const rawCap = safeStr(cfg.liveCapture).trim().toLowerCase();
  const liveCapture = rawCap === "browser" ? "browser" : "daemon";
  const rawLiveUrl = typeof cfg.liveUrl === "string" ? cfg.liveUrl.trim() : "";
  const liveUrl = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//i.test(rawLiveUrl)
    ? rawLiveUrl
    : DEFAULT_CONFIG.liveUrl;
  const rawSwapUrl = typeof cfg.swapUrl === "string" ? cfg.swapUrl.trim() : "";
  const swapUrl = /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//i.test(rawSwapUrl)
    ? rawSwapUrl
    : liveUrl.replace(/\/stream\.bin(?:\?.*)?$/i, "/swap");
  // 机型规格：优先用 desktop 生成的 cameraModel 对象，其次 deviceModel 字符串，最后默认值。
  // 显式的 maxWidth/maxHeight/maxFps 仍然优先于机型表（人工覆盖场景）。
  const cm = cfg.cameraModel && typeof cfg.cameraModel === "object" ? cfg.cameraModel : null;
  const model = cm
    ? {
        key: safeStr(cm.model || cm.id || cm.name || "cameraModel") || "cameraModel",
        label: typeof cm.label === "string" && cm.label.trim() ? cm.label.trim() : DEFAULT_CONFIG.label,
        maxWidth: num(cm.maxWidth, DEFAULT_CONFIG.maxWidth),
        maxHeight: num(cm.maxHeight, DEFAULT_CONFIG.maxHeight),
        maxFps: Math.min(60, num(cm.maxFps, DEFAULT_CONFIG.maxFps)),
      }
    : resolveDeviceModel(safeStr(cfg.deviceModel));
  const modelLabel = model ? model.label : DEFAULT_CONFIG.label;
  // 设备标识：与真机同形态（64 位小写 hex）。显式 hex 直接沿用，否则从 label+profile 稳定派生。
  const labelForId = typeof cfg.label === "string" && cfg.label.trim() ? cfg.label.trim() : modelLabel;
  const profileSeed =
    safeStr((cfg && cfg.profile) || getStringPrefSafe("camoufox.camera.profile", "") || "").trim() || "default";
  const rawDeviceId = typeof cfg.deviceId === "string" ? cfg.deviceId.trim() : "";
  const rawGroupId = typeof cfg.groupId === "string" ? cfg.groupId.trim() : "";
  const deviceId = isHex64(rawDeviceId)
    ? rawDeviceId
    : deriveHex64(`camoufox-dev|${labelForId}|${profileSeed}`);
  let groupId = isHex64(rawGroupId) ? rawGroupId : deriveHex64(`camoufox-grp|${labelForId}|${profileSeed}`);
  if (groupId === deviceId) {
    groupId = deriveHex64(`camoufox-grp2|${labelForId}|${profileSeed}`);
  }
  const rawCount =
    cfg.videoInputCount === undefined ||
    cfg.videoInputCount === null ||
    cfg.videoInputCount === "" ||
    typeof cfg.videoInputCount === "boolean"
      ? NaN
      : safeNum(cfg.videoInputCount);
  const videoInputCount = Number.isInteger(rawCount) && rawCount >= 0 ? rawCount : DEFAULT_CONFIG.videoInputCount;
  return {
    mode,
    liveCapture,
    liveUrl,
    swapUrl,
    width: Math.min(CAP_MAX_WIDTH, num(cfg.width, DEFAULT_CONFIG.width)),
    height: Math.min(CAP_MAX_HEIGHT, num(cfg.height, DEFAULT_CONFIG.height)),
    fps: Math.min(CAP_MAX_FPS, num(cfg.fps, DEFAULT_CONFIG.fps)),
    label: typeof cfg.label === "string" && cfg.label.trim() ? cfg.label.trim() : modelLabel,
    deviceId,
    groupId,
    maxWidth: videoInputCount === 0 ? 0 : CAP_MAX_WIDTH,
    maxHeight: videoInputCount === 0 ? 0 : CAP_MAX_HEIGHT,
    maxFps: videoInputCount === 0 ? 0 : CAP_MAX_FPS,
    deviceModel: model ? model.key : "",
    videoInputCount,
  };
}

function parseActionText(raw) {
  const trimmed = safeStr(raw).trim();
  if (!trimmed) {
    return { action: "", ms: 0, ts: 0 };
  }
  if (trimmed.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmed);
      const msVal = safeNum(obj?.ms);
      const tsVal = safeNum(obj?.ts);
      return {
        action: safeStr(obj?.action).trim(),
        ms: Number.isFinite(msVal) && msVal > 0 ? msVal : 1500,
        ts: Number.isFinite(tsVal) && tsVal > 0 ? tsVal : 0,
      };
    } catch {
      // fall through to plain text
    }
  }
  return { action: trimmed, ms: 1500, ts: 0 };
}

function broadcastTo(actorSet, name, payload) {
  const actorsSnapshot = Array.from(actorSet);
  let sent = 0;
  for (const actor of actorsSnapshot) {
    try {
      actor.sendAsyncMessage(name, payload);
      sent += 1;
    } catch {
      actorSet.delete(actor);
      activeActors.delete(actor);
      subscribedActors.delete(actor);
    }
  }
  return sent;
}

function broadcast(name, payload) {
  const debugAction = name === "CamInj:Action" && isActionDebugEnabled();
  const actorsSnapshot = Array.from(activeActors);
  const targets = debugAction ? [] : null;
  for (const actor of actorsSnapshot) {
    const meta = debugAction ? describeActor(actor) : null;
    try {
      actor.sendAsyncMessage(name, payload);
      if (targets) targets.push({ ...meta, sent: true });
    } catch (e) {
      activeActors.delete(actor);
      subscribedActors.delete(actor);
      if (targets) targets.push({ ...meta, sent: false, error: String(e) });
    }
  }
  if (debugAction) {
    appendActionDebugLog({
      side: "parent",
      event: "broadcast",
      name,
      payload,
      activeActorsSize: actorsSnapshot.length,
      remainingActorsSize: activeActors.size,
      targets,
    });
  }
}

function refreshFromDisk({ broadcastChanges = false } = {}) {
  if (isCameraDisabledByConfig()) {
    state.enabled = false;
    stopLiveStream();
    return;
  }
  const dir = resolveActiveFacecamDir();
  if (!dir) return;
  if (state.dir !== dir) {
    state.dir = dir;
    state.mtimes = { config: 0, idle: 0, actions: 0, action: 0 };
    state.sizes = { config: -1, idle: -1, actions: -1 };
    state.lastActionRaw = null;
  }

  let packChanged = false;

  // 1. config.json
  const cfgPath = joinPath(dir, "config.json");
  const cfgStat = statFile(cfgPath);
  if (cfgStat && (cfgStat.mtime !== state.mtimes.config || cfgStat.size !== state.sizes.config)) {
    const raw = readTextFileSync(cfgPath);
    if (raw) {
      try {
        state.config = normalizeConfig(JSON.parse(raw));
        state.mtimes.config = cfgStat.mtime;
        state.sizes.config = cfgStat.size;
        packChanged = true;
      } catch (e) {
        logInfo(`bad config.json: ${e}`);
      }
    }
  }

  // 2. idle.json
  const idlePath = joinPath(dir, "idle.json");
  const idleStat = statFile(idlePath);
  if (idleStat && (idleStat.mtime !== state.mtimes.idle || idleStat.size !== state.sizes.idle)) {
    const raw = readTextFileSync(idlePath);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          state.idle = parsed.filter((x) => typeof x === "string" && x.length > 0);
          state.enabled = state.idle.length > 0;
          state.mtimes.idle = idleStat.mtime;
          state.sizes.idle = idleStat.size;
          packChanged = true;
        }
      } catch (e) {
        logInfo(`bad idle.json: ${e}`);
      }
    }
  }

  // 3. actions.json
  const actionsPath = joinPath(dir, "actions.json");
  const actionsStat = statFile(actionsPath);
  if (actionsStat && (actionsStat.mtime !== state.mtimes.actions || actionsStat.size !== state.sizes.actions)) {
    const raw = readTextFileSync(actionsPath);
    if (raw) {
      try {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          const clean = {};
          for (const [k, v] of Object.entries(parsed)) {
            if (Array.isArray(v)) {
              const arr = v.filter((x) => typeof x === "string" && x.length > 0);
              if (arr.length > 0) clean[k] = arr;
            }
          }
          state.actions = clean;
          state.mtimes.actions = actionsStat.mtime;
          state.sizes.actions = actionsStat.size;
          packChanged = true;
        }
      } catch (e) {
        logInfo(`bad actions.json: ${e}`);
      }
    }
  }

  if (packChanged) {
    syncPrefsFromState();
    logInfo(
      `loaded pack from ${dir}: ${state.config.width}x${state.config.height}@${state.config.fps} ` +
      `idle=${state.idle.length} actions=[${Object.keys(state.actions).join(",")}]`
    );
    state.pendingPackBroadcast = true;
  }

  if (state.pendingPackBroadcast && broadcastChanges && activeActors.size > 0) {
    state.pendingPackBroadcast = false;
    broadcast("CamInj:PackUpdated", {
      enabled: isEffectiveEnabled(),
      mode: state.config.mode || "pack",
      dir: state.dir,
      config: state.config,
      idle: state.idle,
      actions: state.actions,
      liveConnected: liveState.connected,
    });
  }

  // Start or stop loopback live binary stream based on config.mode
  syncLiveStreamLifecycle();

  // 4. action trigger file (tiny file ~40B; read every poll so rapid clicks within the same 1s mtime window never drop).
  // Only the polling loop (broadcastChanges=true) consumes & broadcasts action changes; non-broadcasting
  // calls (actorCreated / CamInj:GetInit) only seed initial baseline when state.lastActionRaw === null,
  // so they can never silently swallow an action trigger before pollTimer broadcasts it.
  const actionPath = joinPath(dir, "action");
  const actionStat = statFile(actionPath);
  actionPollCount += 1;
  const debugOn = isActionDebugEnabled();
  if (state.lastActionRaw === null) {
    if (actionStat) {
      const raw = readTextFileSync(actionPath);
      if (raw !== null) {
        const prevMtime = state.mtimes.action;
        state.mtimes.action = actionStat.mtime;
        state.lastActionRaw = raw;
        if (debugOn) {
          appendActionDebugLog({
            side: "parent",
            event: "poll_baseline",
            pollCount: actionPollCount,
            broadcastChanges,
            dir,
            mtime: actionStat.mtime,
            prevMtime,
            size: actionStat.size,
            parsed: parseActionText(raw),
            seq: state.lastActionSeq,
            activeActorsSize: activeActors.size,
          });
        }
      }
    } else {
      state.lastActionRaw = "";
      if (debugOn) {
        appendActionDebugLog({
          side: "parent",
          event: "poll_baseline_missing",
          pollCount: actionPollCount,
          broadcastChanges,
          dir,
          actionPath,
          activeActorsSize: activeActors.size,
        });
      }
    }
  } else if (broadcastChanges) {
    if (actionStat) {
      const raw = readTextFileSync(actionPath);
      if (raw !== null) {
        const mtimeChanged = actionStat.mtime !== state.mtimes.action;
        const contentChanged = raw !== state.lastActionRaw;
        if (mtimeChanged || contentChanged) {
          const prevMtime = state.mtimes.action;
          state.mtimes.action = actionStat.mtime;
          state.lastActionRaw = raw;
          const parsed = parseActionText(raw);
          state.lastActionSeq += 1;
          state.lastActionPayload = {
            action: parsed.action,
            ms: parsed.ms,
            seq: state.lastActionSeq,
            ts: parsed.ts || 0,
          };
          logInfo(`action trigger: ${JSON.stringify(state.lastActionPayload)}`);
          let broadcastSent = false;
          if (activeActors.size > 0) {
            broadcast("CamInj:Action", state.lastActionPayload);
            broadcastSent = true;
          }
          if (debugOn) {
            appendActionDebugLog({
              side: "parent",
              event: "poll_change",
              pollCount: actionPollCount,
              broadcastChanges,
              dir,
              mtime: actionStat.mtime,
              prevMtime,
              size: actionStat.size,
              isFirstRead: false,
              mtimeChanged,
              contentChanged,
              parsed,
              seq: state.lastActionSeq,
              activeActorsSize: activeActors.size,
              broadcastSent,
            });
          }
        } else if (debugOn && actionPollCount % 5 === 0) {
          appendActionDebugLog({
            side: "parent",
            event: "poll_heartbeat",
            pollCount: actionPollCount,
            broadcastChanges,
            dir,
            mtime: actionStat.mtime,
            size: actionStat.size,
            contentChanged: false,
            activeActorsSize: activeActors.size,
            lastActionSeq: state.lastActionSeq,
          });
        }
      }
    } else if (debugOn && actionPollCount % 5 === 0) {
      appendActionDebugLog({
        side: "parent",
        event: "poll_missing_file",
        pollCount: actionPollCount,
        broadcastChanges,
        dir,
        actionPath,
        activeActorsSize: activeActors.size,
      });
    }
  }
}

function stopLiveStream() {
  liveState.gen += 1;
  liveState.running = false;
  liveState.connected = false;
  if (liveState.reconnectTimer) {
    try { liveState.reconnectTimer.cancel(); } catch {}
    liveState.reconnectTimer = null;
  }
  if (liveState.healthTimer) {
    try { liveState.healthTimer.cancel(); } catch {}
    liveState.healthTimer = null;
  }
  if (liveState.abortController) {
    try { liveState.abortController.abort(); } catch {}
    liveState.abortController = null;
  }
  if (liveState.activeRawIn) {
    try { liveState.activeRawIn.close(); } catch {}
    liveState.activeRawIn = null;
  }
  if (liveState.activeOutStream) {
    try { liveState.activeOutStream.close(); } catch {}
    liveState.activeOutStream = null;
  }
  if (liveState.activeTransport) {
    try { liveState.activeTransport.close(0x804b0002 /* NS_BINDING_ABORTED */); } catch {}
    liveState.activeTransport = null;
  }
}

async function pollLiveHealthOnce(expectedGen, streamUrl) {
  if (!liveState.running || liveState.gen !== expectedGen || typeof fetch !== "function") return;
  const healthUrl = String(streamUrl || DEFAULT_CONFIG.liveUrl).replace(/\/stream\.bin(?:\?.*)?$/i, "/health");
  try {
    const resp = await fetch(healthUrl, { cache: "no-store" });
    if (!resp.ok) return;
    const h = await resp.json();
    if (!liveState.running || liveState.gen !== expectedGen) return;
    liveState.lastHealth = {
      liveFps: Number(h?.measuredFps ?? 0),
      liveE2eP50Ms: Number(h?.e2eP50Ms ?? 0),
      liveE2eP95Ms: Number(h?.e2eP95Ms ?? 0),
      faceDetectRate: typeof h?.faceDetectRate === "number" ? h.faceDetectRate : (h?.faceDetected ? 1 : 0),
      faceDetectWindow: Number(h?.faceDetectWindow ?? 0),
      seq: Number(h?.seq ?? 0),
      stageMs: h?.stageMs || null,
      bridgeConnected: h?.bridgeConnected ?? null,
      updatedAt: Date.now(),
    };
    if (activeActors.size > 0) {
      broadcast("CamInj:LiveHealth", {
        ...liveState.lastHealth,
        activeActorsSize: activeActors.size,
        subscribedActorsSize: subscribedActors.size,
        parentRssBytes: sampleParentRssBytes(Date.now()),
      });
    }
  } catch {
    // ignore transient health poll errors
  }
}

function ensureLiveHealthPolling(expectedGen, streamUrl) {
  if (liveState.healthTimer) {
    try { liveState.healthTimer.cancel(); } catch {}
    liveState.healthTimer = null;
  }
  void pollLiveHealthOnce(expectedGen, streamUrl);
  try {
    const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    liveState.healthTimer = timer;
    timer.initWithCallback(
      {
        notify() {
          if (!liveState.running || liveState.gen !== expectedGen) {
            try { timer.cancel(); } catch {}
            return;
          }
          void pollLiveHealthOnce(expectedGen, streamUrl);
        },
      },
      1000,
      Ci.nsITimer.TYPE_REPEATING_SLACK
    );
  } catch {
    // ignore
  }
}

function scheduleLiveReconnect(expectedGen, url) {
  if (!liveState.running || liveState.gen !== expectedGen) return;
  if (liveState.reconnectTimer) {
    try { liveState.reconnectTimer.cancel(); } catch {}
    liveState.reconnectTimer = null;
  }
  try {
    const timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    liveState.reconnectTimer = timer;
    timer.initWithCallback(
      {
        notify() {
          if (liveState.reconnectTimer === timer) {
            liveState.reconnectTimer = null;
          }
          if (!liveState.running || liveState.gen !== expectedGen) return;
          runLiveStreamLoop(expectedGen, url);
        },
      },
      LIVE_RECONNECT_MS,
      Ci.nsITimer.TYPE_ONE_SHOT
    );
  } catch (e) {
    logInfo(`scheduleLiveReconnect failed: ${e}`);
  }
}

function parseLoopbackHttpUrl(url) {
  const m = String(url || "").trim().match(/^http:\/\/(127\.0\.0\.1|localhost)(?::(\d+))?(\/.*)?$/i);
  if (!m) return null;
  const host = m[1];
  const port = m[2] ? Number(m[2]) : 80;
  const reqPath = m[3] || "/stream.bin";
  if (!Number.isInteger(port) || port <= 0 || port > 65535) return null;
  return { host, port, reqPath };
}

function findHeaderEnd(buf, len) {
  for (let i = 0; i + 3 < len; i += 1) {
    if (buf[i] === 13 && buf[i + 1] === 10 && buf[i + 2] === 13 && buf[i + 3] === 10) {
      return i + 4;
    }
  }
  return -1;
}

function runLiveStreamSocket(expectedGen, url) {
  const parsed = parseLoopbackHttpUrl(url);
  if (!parsed) return false;
  if (
    typeof Cc === "undefined" ||
    typeof Ci === "undefined" ||
    !Cc["@mozilla.org/network/socket-transport-service;1"] ||
    !Cc["@mozilla.org/binaryinputstream;1"] ||
    !Services?.tm?.currentThread
  ) {
    return false;
  }

  let transport = null;
  let outStream = null;
  let rawIn = null;
  let binIn = null;
  let closed = false;

  const finish = (errMsg = null) => {
    if (closed) return;
    closed = true;
    try { if (binIn) binIn.close(); } catch {}
    try { if (rawIn) rawIn.close(); } catch {}
    try { if (outStream) outStream.close(); } catch {}
    try { if (transport) transport.close(0); } catch {}
    if (liveState.activeTransport === transport) liveState.activeTransport = null;
    if (liveState.activeRawIn === rawIn) liveState.activeRawIn = null;
    if (liveState.activeOutStream === outStream) liveState.activeOutStream = null;
    if (liveState.gen === expectedGen) {
      if (errMsg && liveState.running) {
        liveState.lastError = String(errMsg);
        logInfo(`live stream disconnected (${url}): ${liveState.lastError}`);
      }
      liveState.connected = false;
      syncPrefsFromState();
      if (liveState.running) {
        broadcast("CamInj:LiveStatus", {
          connected: false,
          error: liveState.lastError || "stream_closed",
          url,
          ts: Date.now(),
          activeActorsSize: activeActors.size,
          subscribedActorsSize: subscribedActors.size,
          parentRssBytes: sampleParentRssBytes(Date.now()),
        });
        scheduleLiveReconnect(expectedGen, url);
      }
    }
  };

  try {
    const sts = Cc["@mozilla.org/network/socket-transport-service;1"].getService(Ci.nsISocketTransportService);
    transport = sts.createTransport([], parsed.host, parsed.port, null, null);
    outStream = transport.openOutputStream(0, 0, 0);
    rawIn = transport.openInputStream(0, 0, 0).QueryInterface(Ci.nsIAsyncInputStream);
    binIn = Cc["@mozilla.org/binaryinputstream;1"].createInstance(Ci.nsIBinaryInputStream);
    binIn.setInputStream(rawIn);
    liveState.activeTransport = transport;
    liveState.activeRawIn = rawIn;
    liveState.activeOutStream = outStream;

    // HTTP/1.0 avoids chunked transfer overhead and bypasses nsHttpChannel observers/body tees completely
    const reqStr =
      `GET ${parsed.reqPath} HTTP/1.0\r\n` +
      `Host: ${parsed.host}:${parsed.port}\r\n` +
      `Connection: close\r\n\r\n`;
    outStream.write(reqStr, reqStr.length);
  } catch (e) {
    finish(e?.message || e);
    return true;
  }

  // Reusable accumulator buffer (avoids per-chunk ArrayBuffer churn in shared JSM global)
  let accum = new Uint8Array(256 * 1024);
  let accumLen = 0;
  let headersParsed = false;
  let isChunked = false;
  let chunkedAccum = new Uint8Array(64 * 1024);
  let chunkedLen = 0;
  const readScratch = new ArrayBuffer(256 * 1024);
  const readScratchU8 = new Uint8Array(readScratch);

  const ensureCapacity = (buf, needed) => {
    if (needed <= buf.byteLength) return buf;
    let nextSize = buf.byteLength || 65536;
    while (nextSize < needed) nextSize *= 2;
    const grown = new Uint8Array(nextSize);
    grown.set(buf, 0);
    return grown;
  };

  const appendPayload = (srcU8, srcLen) => {
    if (srcLen <= 0) return;
    if (accumLen + srcLen > LIVE_MAX_FRAME_BYTES * 2 + 65536) {
      throw new Error("live stream accumulator overflow");
    }
    accum = ensureCapacity(accum, accumLen + srcLen);
    accum.set(srcU8.subarray(0, srcLen), accumLen);
    accumLen += srcLen;
  };

  const decodeChunkedIntoPayload = () => {
    let off = 0;
    while (off < chunkedLen) {
      let lineEnd = -1;
      for (let i = off; i + 1 < chunkedLen; i += 1) {
        if (chunkedAccum[i] === 13 && chunkedAccum[i + 1] === 10) {
          lineEnd = i;
          break;
        }
      }
      if (lineEnd === -1) break;
      let sizeHex = "";
      for (let i = off; i < lineEnd; i += 1) {
        const ch = chunkedAccum[i];
        if (ch === 59) break; // ';' chunk extension
        sizeHex += String.fromCharCode(ch);
      }
      const chunkSize = parseInt(sizeHex.trim(), 16);
      if (!Number.isFinite(chunkSize) || chunkSize < 0) {
        throw new Error(`invalid chunk size: ${sizeHex}`);
      }
      const dataStart = lineEnd + 2;
      if (chunkSize === 0) {
        if (chunkedLen - dataStart < 2) break;
        chunkedLen = 0;
        return true; // EOF chunk
      }
      if (chunkedLen - dataStart < chunkSize + 2) break;
      appendPayload(chunkedAccum.subarray(dataStart, dataStart + chunkSize), chunkSize);
      off = dataStart + chunkSize + 2;
    }
    if (off > 0) {
      if (off < chunkedLen) {
        chunkedAccum.copyWithin(0, off, chunkedLen);
      }
      chunkedLen -= off;
    }
    return false;
  };

  const drainParsedFrames = () => {
    let offset = 0;
    let newestSeq = 0;
    let newestStart = -1;
    let newestLen = 0;
    let parsedCount = 0;
    const view = new DataView(accum.buffer, accum.byteOffset, accumLen);
    while (accumLen - offset >= 8) {
      const seq = view.getUint32(offset, true);
      const len = view.getUint32(offset + 4, true);
      if (len === 0 || len > LIVE_MAX_FRAME_BYTES) {
        throw new Error(`invalid live frame length: ${len}`);
      }
      if (accumLen - offset < 8 + len) {
        break;
      }
      newestSeq = seq;
      newestStart = offset + 8;
      newestLen = len;
      parsedCount += 1;
      offset += 8 + len;
    }
    let newestFrame = null;
    if (newestStart >= 0 && newestLen > 0) {
      const bytes = accum.slice(newestStart, newestStart + newestLen);
      newestFrame = { seq: newestSeq, bytes, ts: Date.now() };
    }
    if (offset > 0) {
      if (offset < accumLen) {
        accum.copyWithin(0, offset, accumLen);
      }
      accumLen -= offset;
    }
    if (newestFrame) {
      if (parsedCount > 1) {
        liveState.framesDropped += parsedCount - 1;
      }
      liveState.lastSeq = newestFrame.seq;
      liveState.lastFrame = newestFrame;
      liveState.framesForwarded += 1;
      if (subscribedActors.size > 0) {
        broadcastTo(subscribedActors, "CamInj:LiveFrame", {
          ...newestFrame,
          activeActorsSize: activeActors.size,
          subscribedActorsSize: subscribedActors.size,
        });
      }
    }
  };

  const listener = {
    onInputStreamReady() {
      if (closed || !liveState.running || liveState.gen !== expectedGen) {
        finish(null);
        return;
      }
      try {
        let avail = 0;
        try {
          avail = rawIn.available();
        } catch (eAvail) {
          finish(eAvail?.message || "stream_closed");
          return;
        }
        if (avail === 0) {
          finish("stream_eof");
          return;
        }
        while (avail > 0 && !closed && liveState.running && liveState.gen === expectedGen) {
          const toRead = Math.min(avail, readScratch.byteLength);
          let got = 0;
          if (typeof binIn.readArrayBuffer === "function") {
            got = binIn.readArrayBuffer(toRead, readScratch);
          } else {
            const arr = binIn.readByteArray(toRead);
            got = arr.length;
            readScratchU8.set(arr, 0);
          }
          if (got <= 0) break;
          avail -= got;

          if (!headersParsed) {
            appendPayload(readScratchU8, got);
            const hdrEnd = findHeaderEnd(accum, accumLen);
            if (hdrEnd === -1) {
              if (accumLen > 16384) throw new Error("HTTP header too large");
              continue;
            }
            let hdrText = "";
            for (let i = 0; i < hdrEnd - 4; i += 1) {
              hdrText += String.fromCharCode(accum[i]);
            }
            const statusLine = hdrText.split("\r\n", 1)[0] || "";
            const mStatus = statusLine.match(/^HTTP\/\d\.\d\s+(\d+)/i);
            const statusCode = mStatus ? Number(mStatus[1]) : 0;
            if (statusCode !== 200) {
              throw new Error(`HTTP ${statusCode || "invalid"}`);
            }
            isChunked = /transfer-encoding:\s*chunked/i.test(hdrText);
            headersParsed = true;
            liveState.connected = true;
            liveState.lastError = null;
            syncPrefsFromState();
            broadcast("CamInj:LiveStatus", {
              connected: true,
              error: null,
              url,
              ts: Date.now(),
              activeActorsSize: activeActors.size,
              subscribedActorsSize: subscribedActors.size,
              parentRssBytes: sampleParentRssBytes(Date.now()),
            });
            logInfo(`live stream connected (socket): ${url}`);

            const bodyLen = accumLen - hdrEnd;
            if (isChunked) {
              if (bodyLen > 0) {
                chunkedAccum = ensureCapacity(chunkedAccum, bodyLen);
                chunkedAccum.set(accum.subarray(hdrEnd, accumLen), 0);
                chunkedLen = bodyLen;
              }
              accumLen = 0;
              const eof = decodeChunkedIntoPayload();
              drainParsedFrames();
              if (eof) {
                finish("stream_eof");
                return;
              }
            } else {
              if (bodyLen > 0) {
                accum.copyWithin(0, hdrEnd, accumLen);
              }
              accumLen = bodyLen;
              drainParsedFrames();
            }
          } else if (isChunked) {
            chunkedAccum = ensureCapacity(chunkedAccum, chunkedLen + got);
            chunkedAccum.set(readScratchU8.subarray(0, got), chunkedLen);
            chunkedLen += got;
            const eof = decodeChunkedIntoPayload();
            drainParsedFrames();
            if (eof) {
              finish("stream_eof");
              return;
            }
          } else {
            appendPayload(readScratchU8, got);
            drainParsedFrames();
          }
        }
        if (!closed && liveState.running && liveState.gen === expectedGen) {
          rawIn.asyncWait(listener, 0, 0, Services.tm.currentThread);
        }
      } catch (e) {
        finish(e?.message || e);
      }
    },
  };

  try {
    rawIn.asyncWait(listener, 0, 0, Services.tm.currentThread);
  } catch (e) {
    finish(e?.message || e);
  }
  return true;
}

async function runLiveStreamLoop(expectedGen, url) {
  if (!liveState.running || liveState.gen !== expectedGen) return;
  // Prefer direct nsISocketTransport to bypass nsHttpChannel/StreamListenerTee body retention in parent process
  if (runLiveStreamSocket(expectedGen, url)) {
    return;
  }
  if (typeof fetch !== "function") {
    liveState.lastError = "fetch unavailable in parent module";
    return;
  }
  const ac = typeof AbortController === "function" ? new AbortController() : null;
  liveState.abortController = ac;
  try {
    const resp = await fetch(url, {
      cache: "no-store",
      signal: ac ? ac.signal : undefined,
    });
    if (!resp.ok || !resp.body) {
      throw new Error(`HTTP ${resp.status}`);
    }
    if (!liveState.running || liveState.gen !== expectedGen) {
      try { await resp.body.cancel(); } catch {}
      return;
    }
    liveState.connected = true;
    liveState.lastError = null;
    syncPrefsFromState();
    broadcast("CamInj:LiveStatus", {
      connected: true,
      error: null,
      url,
      ts: Date.now(),
      activeActorsSize: activeActors.size,
      subscribedActorsSize: subscribedActors.size,
      parentRssBytes: sampleParentRssBytes(Date.now()),
    });
    logInfo(`live stream connected: ${url}`);

    const reader = resp.body.getReader();
    let buf = new Uint8Array(0);

    while (liveState.running && liveState.gen === expectedGen) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;

      // Append incoming chunk to accumulator
      const merged = new Uint8Array(buf.byteLength + value.byteLength);
      merged.set(buf, 0);
      merged.set(value, buf.byteLength);
      buf = merged;

      // Parse all complete frames in buffer; drop intermediate ones and forward only newest
      let offset = 0;
      let newestFrame = null;
      let parsedCount = 0;
      while (buf.byteLength - offset >= 8) {
        const view = new DataView(buf.buffer, buf.byteOffset + offset, 8);
        const seq = view.getUint32(0, true);
        const len = view.getUint32(4, true);
        if (len === 0 || len > LIVE_MAX_FRAME_BYTES) {
          throw new Error(`invalid live frame length: ${len}`);
        }
        if (buf.byteLength - offset < 8 + len) {
          break;
        }
        // Copy exact frame slice so underlying buffer can be GC'd cleanly
        const bytes = buf.slice(offset + 8, offset + 8 + len);
        newestFrame = { seq, bytes, ts: Date.now() };
        parsedCount += 1;
        offset += 8 + len;
      }

      if (offset > 0) {
        buf = offset === buf.byteLength ? new Uint8Array(0) : buf.slice(offset);
      }

      if (newestFrame) {
        if (parsedCount > 1) {
          liveState.framesDropped += parsedCount - 1;
        }
        liveState.lastSeq = newestFrame.seq;
        liveState.lastFrame = newestFrame;
        liveState.framesForwarded += 1;
        // Push live frames ONLY to actors that actively requested a camera stream (never broadcast to idle tabs/iframes)
        if (subscribedActors.size > 0) {
          broadcastTo(subscribedActors, "CamInj:LiveFrame", {
            ...newestFrame,
            activeActorsSize: activeActors.size,
            subscribedActorsSize: subscribedActors.size,
          });
        }
      }
    }
  } catch (e) {
    if (liveState.running && liveState.gen === expectedGen) {
      liveState.lastError = String(e?.message || e);
      logInfo(`live stream disconnected (${url}): ${liveState.lastError}`);
    }
  } finally {
    if (liveState.abortController === ac) {
      liveState.abortController = null;
    }
    if (liveState.gen === expectedGen) {
      liveState.connected = false;
      syncPrefsFromState();
      if (liveState.running) {
        broadcast("CamInj:LiveStatus", {
          connected: false,
          error: liveState.lastError || "stream_closed",
          url,
          ts: Date.now(),
          activeActorsSize: activeActors.size,
          subscribedActorsSize: subscribedActors.size,
          parentRssBytes: sampleParentRssBytes(Date.now()),
        });
        scheduleLiveReconnect(expectedGen, url);
      }
    }
  }
}

function syncLiveStreamLifecycle() {
  const wantLive =
    !isCameraDisabledByConfig() &&
    state.config.mode === "live" &&
    state.config.liveCapture !== "browser" &&
    activeActors.size > 0;
  const targetUrl = state.config.liveUrl || DEFAULT_CONFIG.liveUrl;
  if (!wantLive) {
    if (liveState.running) {
      stopLiveStream();
      syncPrefsFromState();
    }
    return;
  }
  if (liveState.running && liveState.url === targetUrl) {
    return;
  }
  stopLiveStream();
  liveState.running = true;
  liveState.url = targetUrl;
  const gen = liveState.gen;
  ensureLiveHealthPolling(gen, targetUrl);
  runLiveStreamLoop(gen, targetUrl);
}

function ensurePolling() {
  if (pollTimer) return;
  try {
    pollTimer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
    pollTimer.initWithCallback(
      {
        notify() {
          try {
            refreshFromDisk({ broadcastChanges: true });
          } catch (e) {
            logInfo(`poll error: ${e}`);
          }
        },
      },
      POLL_INTERVAL_MS,
      Ci.nsITimer.TYPE_REPEATING_SLACK
    );
  } catch (e) {
    logInfo(`ensurePolling failed: ${e}`);
  }
}

export function initFacecamParent() {
  if (isCameraDisabledByConfig()) {
    state.enabled = false;
    stopLiveStream();
    return {
      enabled: false,
      mode: "off",
      dir: null,
      idleCount: 0,
      actionNames: [],
    };
  }
  if (!initialized) {
    initialized = true;
    try {
      Services.obs.addObserver(
        {
          observe() {
            stopLiveStream();
            if (pollTimer) {
              try { pollTimer.cancel(); } catch {}
              pollTimer = null;
            }
          },
        },
        "xpcom-shutdown"
      );
    } catch {
      // ignore
    }
  }
  refreshFromDisk({ broadcastChanges: false });
  ensurePolling();
  syncLiveStreamLifecycle();
  return {
    enabled: isEffectiveEnabled(),
    mode: state.config.mode || "pack",
    dir: state.dir,
    idleCount: state.idle.length,
    actionNames: Object.keys(state.actions),
  };
}

export class CamInjParent extends JSWindowActorParent {
  actorCreated() {
    activeActors.add(this);
    initFacecamParent();
    syncPrefsFromState();
    syncLiveStreamLifecycle();
    if (isActionDebugEnabled()) {
      appendActionDebugLog({
        side: "parent",
        event: "actorCreated",
        actor: describeActor(this),
        activeActorsSize: activeActors.size,
      });
    }
  }

  didDestroy() {
    activeActors.delete(this);
    subscribedActors.delete(this);
    syncLiveStreamLifecycle();
    if (isActionDebugEnabled()) {
      appendActionDebugLog({
        side: "parent",
        event: "didDestroy",
        actor: describeActor(this),
        activeActorsSize: activeActors.size,
      });
    }
  }

  receiveMessage(msg) {
    if (msg.name === "CamInj:ActionApplied") {
      const d = msg.data && typeof msg.data === "object" ? msg.data : {};
      const ok = Boolean(d.ok);
      const seq = Number(d.seq || 0);
      const hasActiveCamera = Boolean(d.hasActiveCamera);
      if (ok && state.dir) {
        const prev = state.lastActionAck;
        const shouldRecord = !prev || seq > prev.seq || (seq === prev.seq && hasActiveCamera && !prev.hasActiveCamera);
        if (shouldRecord) {
          const ack = {
            action: String(d.action || ""),
            seq,
            ts: Number(d.ts || state.lastActionPayload?.ts || 0),
            ok: true,
            currentAction: d.currentAction ?? null,
            actionTriggerCount: Number(d.actionTriggerCount || 0),
            lastActionAt: d.lastActionAt ?? null,
            hasActiveCamera,
            appliedAt: Date.now(),
          };
          state.lastActionAck = ack;
          writeTextFileSync(joinPath(state.dir, "action-ack.json"), JSON.stringify(ack));
        }
      }
      if (isActionDebugEnabled()) {
        appendActionDebugLog({
          side: "parent",
          event: "action_applied_ack",
          actor: describeActor(this),
          ack: d,
        });
      }
      return true;
    }
    if (msg.name === "CamInj:ActionDebug") {
      if (isActionDebugEnabled()) {
        appendActionDebugLog({
          side: "child",
          actor: describeActor(this),
          ...(msg.data && typeof msg.data === "object" ? msg.data : { raw: msg.data }),
        });
      }
      return true;
    }
    if (msg.name === "CamInj:LiveSubscribe") {
      const sub = Boolean(msg.data && msg.data.subscribed);
      if (sub) {
        subscribedActors.add(this);
        syncLiveStreamLifecycle();
        if (state.config.mode === "live" && state.config.liveCapture !== "browser" && liveState.lastFrame) {
          try {
            this.sendAsyncMessage("CamInj:LiveFrame", {
              ...liveState.lastFrame,
              activeActorsSize: activeActors.size,
              subscribedActorsSize: subscribedActors.size,
            });
          } catch {
            subscribedActors.delete(this);
            activeActors.delete(this);
          }
        }
      } else {
        subscribedActors.delete(this);
      }
      return { ok: true, subscribed: sub, subscribedActorsSize: subscribedActors.size, activeActorsSize: activeActors.size };
    }
    if (msg.name === "CamInj:GetInit") {
      refreshFromDisk({ broadcastChanges: false });
      syncLiveStreamLifecycle();
      const resp = {
        enabled: isEffectiveEnabled(),
        mode: state.config.mode || "pack",
        liveCapture: state.config.liveCapture || "daemon",
        dir: state.dir,
        config: state.config,
        idle: state.idle,
        actions: state.actions,
        lastAction: state.lastActionPayload,
        liveConnected: liveState.connected,
        liveError: liveState.lastError,
        liveHealth: liveState.lastHealth,
        activeActorsSize: activeActors.size,
        subscribedActorsSize: subscribedActors.size,
        parentRssBytes: sampleParentRssBytes(Date.now()),
        liveFrame:
          subscribedActors.has(this) && state.config.mode === "live" && state.config.liveCapture !== "browser"
            ? liveState.lastFrame
            : null,
        layer: getStringPrefSafe("camoufox.kernel.layer", "JSWindowActor"),
        realProbe: getBoolPrefSafe("camoufox.camera.realProbe", true),
        realProbeDone: getBoolPrefSafe("camoufox.camera.realProbeDone", false),
        realProbeResult: getStringPrefSafe("camoufox.camera.realProbeResult", ""),
      };
      if (isActionDebugEnabled()) {
        appendActionDebugLog({
          side: "parent",
          event: "GetInit",
          actor: describeActor(this),
          activeActorsSize: activeActors.size,
          actionNames: Object.keys(state.actions),
          lastAction: state.lastActionPayload,
        });
      }
      return resp;
    }
    if (msg.name === "CamInj:RealProbeDone") {
      const result = String(msg.data?.result || "ok");
      try {
        Services.prefs.setBoolPref("camoufox.camera.realProbeDone", true);
        Services.prefs.setStringPref("camoufox.camera.realProbeResult", result);
      } catch {
        // ignore
      }
      if (state.dir) {
        writeTextFileSync(
          joinPath(state.dir, "real-probe.json"),
          JSON.stringify({ done: true, result, at: new Date().toISOString() })
        );
      }
      logInfo(`realProbe recorded: ${result}`);
      return true;
    }
    if (msg.name === "CamInj:SwapFrame") {
      const d = msg.data && typeof msg.data === "object" ? msg.data : {};
      const seq = Number(d.seq || 0);
      const rawBytes = d.bytes;
      const swapUrl =
        typeof d.swapUrl === "string" && /^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?\//i.test(d.swapUrl)
          ? d.swapUrl
          : (state.config.swapUrl || DEFAULT_CONFIG.swapUrl);
      if (!rawBytes || typeof fetch !== "function") {
        return { ok: false, seq, error: "swap_unavailable" };
      }
      return (async () => {
        try {
          const ac = typeof AbortController === "function" ? new AbortController() : null;
          let timer = null;
          if (ac) {
            try {
              timer = Cc["@mozilla.org/timer;1"].createInstance(Ci.nsITimer);
              timer.initWithCallback({ notify() { try { ac.abort(); } catch {} } }, 1500, Ci.nsITimer.TYPE_ONE_SHOT);
            } catch {}
          }
          try {
            const resp = await fetch(swapUrl, {
              method: "POST",
              headers: { "Content-Type": "image/jpeg" },
              body: rawBytes instanceof Uint8Array ? rawBytes : new Uint8Array(rawBytes),
              cache: "no-store",
              signal: ac ? ac.signal : undefined,
            });
            if (!resp.ok) {
              return { ok: false, seq, error: `HTTP ${resp.status}` };
            }
            const ab = await resp.arrayBuffer();
            return {
              ok: true,
              seq,
              bytes: new Uint8Array(ab),
              swapMs: Number(resp.headers.get("X-Swap-Ms") || 0),
              faceDetected: resp.headers.get("X-Face-Detected") === "1",
            };
          } finally {
            if (timer) {
              try { timer.cancel(); } catch {}
            }
          }
        } catch (e) {
          return { ok: false, seq, error: String(e?.message || e) };
        }
      })();
    }
    if (msg.name === "CamInj:Status") {
      const d = msg.data && typeof msg.data === "object" ? msg.data : {};
      try {
        Services.prefs.setStringPref(
          "camoufox.kernel.childStatus",
          JSON.stringify(d)
        );
      } catch {
        // ignore
      }
      if (state.dir && (d.mode || d.configuredMode || d.liveFallbackReason !== undefined)) {
        try {
          writeTextFileSync(
            joinPath(state.dir, "live-runtime.json"),
            JSON.stringify({
              mode: d.mode || state.config.mode || "pack",
              configuredMode: d.configuredMode || state.config.mode || "pack",
              liveCapture: d.liveCapture || state.config.liveCapture || "daemon",
              liveFallbackReason: d.liveFallbackReason ?? null,
              liveLastFrameAgeMs: d.liveLastFrameAgeMs ?? null,
              presentedFps: d.presentedFps ?? null,
              liveBmpCreated: d.liveBmpCreated ?? null,
              liveBmpClosed: d.liveBmpClosed ?? null,
              liveBmpCloseFailed: d.liveBmpCloseFailed ?? null,
              liveBmpInFlight: d.liveBmpInFlight ?? null,
              liveBmpLastCloseError: d.liveBmpLastCloseError ?? null,
              activeActorsSize: activeActors.size,
              subscribedActorsSize: subscribedActors.size,
              watchdog: d.watchdog ?? null,
              updatedAt: new Date().toISOString(),
            })
          );
        } catch {
          // ignore
        }
      }
      logInfo(`child status: ${JSON.stringify(d)}`);
      return true;
    }
    return null;
  }
}
