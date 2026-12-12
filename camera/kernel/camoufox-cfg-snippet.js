
// ---- CAMOUFOX KERNEL CAMERA INJECTION START ----
(function () {
  const probe = {
    boot: "start",
    importStyle: "?",
    layer: "none",
    resourceUri: null,
    parentInit: null,
    error: null,
  };

  let S = null;
  try { if (typeof Services !== "undefined" && Services) { S = Services; probe.importStyle = "global"; } } catch {}
  if (!S) {
    try { S = ChromeUtils.importESModule("resource://gre/modules/Services.sys.mjs").Services; probe.importStyle = "Services.sys.mjs"; } catch {}
  }
  if (!S) {
    try { S = ChromeUtils.import("resource://gre/modules/Services.jsm").Services; probe.importStyle = "Services.jsm"; } catch {}
  }

  const writeProbe = () => {
    try {
      if (S && S.prefs) {
        S.prefs.setStringPref("camoufox.kernel.layer", String(probe.layer || "none"));
        S.prefs.setStringPref("camoufox.kernel.probe", JSON.stringify(probe));
      }
    } catch {}
  };

  if (!S || typeof Components === "undefined") {
    probe.error = "Services or Components unavailable (is general.config.sandbox_enabled=false?)";
    writeProbe();
    return;
  }

  const { classes: Cc, interfaces: Ci } = Components;

  const isCameraDisabledByConfig = () => {
    try {
      const mode = S.prefs.getStringPref("camoufox.camera.mode", "").trim().toLowerCase();
      if (mode === "off") return true;
      const enabledPref = S.prefs.getBoolPref("camoufox.camera.enabled", false);
      if (enabledPref) return false;
      const prefDir = S.prefs.getStringPref("camoufox.camera.dir", "").trim();
      if (prefDir) return false;
      const envDir = S.env && S.env.exists("CAMOUFOX_FACECAM_DIR") ? String(S.env.get("CAMOUFOX_FACECAM_DIR") || "").trim() : "";
      if (envDir) return false;
      return true;
    } catch {
      return true;
    }
  };

  const installActor = () => {
    try {
      if (isCameraDisabledByConfig()) {
        probe.boot = "disabled";
        probe.layer = "disabled";
        writeProbe();
        return;
      }

      // Only relax canvas.capturestream.enabled when virtual camera injection is explicitly active
      try {
        S.prefs.setBoolPref("canvas.capturestream.enabled", true);
      } catch {}

      const greDir = S.dirsvc.get("GreD", Ci.nsIFile);
      const injectDir = greDir.clone();
      injectDir.append("camera-inject");
      if (!injectDir.exists() || !injectDir.isDirectory()) {
        probe.error = "camera-inject dir missing under GreD: " + injectDir.path;
        writeProbe();
        return;
      }

      const dirURI = S.io.newFileURI(injectDir);
      const resProto = S.io.getProtocolHandler("resource").QueryInterface(Ci.nsIResProtocolHandler);
      resProto.setSubstitution("camoufox-camera", dirURI);
      probe.resourceUri = dirURI.spec;

      const actorSpec = {
        parent: {
          esModuleURI: "resource://camoufox-camera/bootstrap.sys.mjs",
        },
        child: {
          esModuleURI: "resource://camoufox-camera/child.sys.mjs",
          observers: ["content-document-global-created"],
          events: {
            DOMWindowCreated: {},
            DOMContentLoaded: {},
          },
        },
        allFrames: true,
        includeChrome: false,
        matches: ["*://*/*"],
        safeForUntrustedWebProcess: true,
      };

      // Layer 1: ChromeUtils.registerWindowActor
      let registered = false;
      try {
        ChromeUtils.registerWindowActor("CamInj", actorSpec);
        probe.layer = "JSWindowActor";
        registered = true;
      } catch (e1) {
        probe.registerErr = String(e1);
        // Layer 2: ActorManagerParent.addJSWindowActors
        try {
          const { ActorManagerParent } = ChromeUtils.importESModule("resource://gre/modules/ActorManagerParent.sys.mjs");
          ActorManagerParent.addJSWindowActors({ CamInj: actorSpec });
          probe.layer = "ActorManagerParent";
          registered = true;
        } catch (e2) {
          probe.actorMgrErr = String(e2);
        }
      }

      if (registered) {
        try {
          const mod = ChromeUtils.importESModule("resource://camoufox-camera/bootstrap.sys.mjs");
          if (mod && typeof mod.initFacecamParent === "function") {
            probe.parentInit = mod.initFacecamParent();
          }
        } catch (e3) {
          probe.parentInitErr = String(e3);
        }
      }

      probe.boot = registered ? "ok" : "failed";
      writeProbe();
    } catch (e) {
      probe.boot = "fatal";
      probe.error = String(e);
      writeProbe();
    }
  };

  try {
    const observer = {
      observe(_subject, topic) {
        if (topic === "profile-after-change") {
          try { S.obs.removeObserver(observer, "profile-after-change"); } catch {}
          installActor();
        }
      },
    };
    S.obs.addObserver(observer, "profile-after-change");
    probe.boot = "observer-armed";
    writeProbe();
  } catch (e) {
    probe.error = "addObserver failed: " + String(e);
    writeProbe();
  }
})();
// ---- CAMOUFOX KERNEL CAMERA INJECTION END ----
