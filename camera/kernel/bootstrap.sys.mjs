// Kernel-level virtual camera parent actor (Camoufox / Firefox 159)
// Runs in the privileged parent process: reads /tmp/facecam/<profile>/{config.json,idle.json,actions.json,action}
// and pushes frame packs + gesture actions to CamInjChild actors over JSWindowActor IPC.

const DEFAULT_CONFIG = Object.freeze({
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
const ACTION_DEBUG_LOG_PATH = "/tmp/facecam/action-debug.log";

const activeActors = new Set();
let pollTimer = null;
let initialized = false;
let actionPollCount = 0;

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

function resolveCandidateDirs() {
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
    if (statFile(joinPath(dir, "idle.json"))) {
      return dir;
    }
  }
  // If an explicit dir was configured via pref/env even before idle.json lands, keep watching it.
  const explicit = getStringPrefSafe("camoufox.camera.dir", "") || getEnvSafe("CAMOUFOX_FACECAM_DIR");
  return explicit ? explicit.trim().replace(/\/+$/, "") : (candidates[0] || null);
}

function syncPrefsFromState() {
  try {
    const enabled = Boolean(state.enabled && state.idle.length > 0);
    Services.prefs.setBoolPref("camoufox.camera.enabled", enabled);
    Services.prefs.setIntPref("camoufox.camera.width", state.config.width);
    Services.prefs.setIntPref("camoufox.camera.height", state.config.height);
    Services.prefs.setIntPref("camoufox.camera.fps", state.config.fps);
    Services.prefs.setStringPref("camoufox.camera.label", state.config.label);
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
      })
    );
  } catch (e) {
    logInfo(`syncPrefsFromState failed: ${e}`);
  }
}

function normalizeConfig(rawCfg) {
  const num = (v, fb) => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? Math.round(n) : fb;
  };
  const cfg = rawCfg && typeof rawCfg === "object" ? rawCfg : {};
  const deviceId = typeof cfg.deviceId === "string" && cfg.deviceId.trim() ? cfg.deviceId.trim() : DEFAULT_CONFIG.deviceId;
  const groupId = typeof cfg.groupId === "string" && cfg.groupId.trim() ? cfg.groupId.trim() : deviceId;
  const rawCount = Number(cfg.videoInputCount);
  const videoInputCount = Number.isInteger(rawCount) && rawCount >= 0 ? rawCount : DEFAULT_CONFIG.videoInputCount;
  return {
    width: num(cfg.width, DEFAULT_CONFIG.width),
    height: num(cfg.height, DEFAULT_CONFIG.height),
    fps: Math.min(60, num(cfg.fps, DEFAULT_CONFIG.fps)),
    label: typeof cfg.label === "string" ? cfg.label.trim() : DEFAULT_CONFIG.label,
    deviceId,
    groupId,
    maxWidth: videoInputCount === 0 ? 0 : num(cfg.maxWidth, DEFAULT_CONFIG.maxWidth),
    maxHeight: videoInputCount === 0 ? 0 : num(cfg.maxHeight, DEFAULT_CONFIG.maxHeight),
    maxFps: videoInputCount === 0 ? 0 : Math.min(60, num(cfg.maxFps, DEFAULT_CONFIG.maxFps)),
    videoInputCount,
  };
}

function parseActionText(raw) {
  const trimmed = String(raw || "").trim();
  if (!trimmed) {
    return { action: "", ms: 0, ts: 0 };
  }
  if (trimmed.startsWith("{")) {
    try {
      const obj = JSON.parse(trimmed);
      return {
        action: String(obj.action || "").trim(),
        ms: Number(obj.ms) > 0 ? Number(obj.ms) : 1500,
        ts: Number(obj.ts) > 0 ? Number(obj.ts) : 0,
      };
    } catch {
      // fall through to plain text
    }
  }
  return { action: trimmed, ms: 1500, ts: 0 };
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
      enabled: state.enabled,
      dir: state.dir,
      config: state.config,
      idle: state.idle,
      actions: state.actions,
    });
  }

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
  if (!initialized) {
    initialized = true;
    try {
      Services.obs.addObserver(
        {
          observe() {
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
  return {
    enabled: state.enabled,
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
    if (msg.name === "CamInj:GetInit") {
      refreshFromDisk({ broadcastChanges: false });
      const resp = {
        enabled: Boolean(state.enabled && state.idle.length > 0),
        dir: state.dir,
        config: state.config,
        idle: state.idle,
        actions: state.actions,
        lastAction: state.lastActionPayload,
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
    if (msg.name === "CamInj:Status") {
      try {
        Services.prefs.setStringPref(
          "camoufox.kernel.childStatus",
          JSON.stringify(msg.data || {})
        );
      } catch {
        // ignore
      }
      logInfo(`child status: ${JSON.stringify(msg.data || {})}`);
      return true;
    }
    return null;
  }
}
