(() => {
  const runtimeApi = typeof browser !== "undefined" ? browser : chrome;
  const btn = document.getElementById("run-btn");
  const statusEl = document.getElementById("status");

  if (!btn || !statusEl) return;

  const API_CALL_TIMEOUT_MS = 15000;
  const CLOUD_CONSOLE_HOST = "console.cloud.google.com";
  const GOOGLE_ACCOUNTS_HOST = "accounts.google.com";
  const CLOUD_SHELL_SETTLE_MS = 2500;
  const VERIFY_WINDOW_SETTLE_MS = 1800;

  // Firefox: Promise-only `browser.*` with strict schema validation (a trailing callback throws
  // "Incorrect argument types"). Chromium: callback-based `chrome.*`. Keep the two paths explicit.
  const promiseStyleApi = typeof browser !== "undefined" && !!browser && !!browser.runtime;

  const callApi = (owner, method, args) => {
    const target = owner ? owner[method] : null;
    if (typeof target !== "function") {
      return Promise.reject(new Error("Extension API " + method + " is unavailable."));
    }
    if (promiseStyleApi) {
      try {
        return Promise.resolve(target.apply(owner, args || []));
      } catch (err) {
        return Promise.reject(err);
      }
    }
    return new Promise((resolve, reject) => {
      let settled = false;
      let timer = null;
      const stopTimer = () => {
        if (timer !== null && typeof clearTimeout === "function") clearTimeout(timer);
        timer = null;
      };
      const done = (value) => {
        if (settled) return;
        settled = true;
        stopTimer();
        resolve(value);
      };
      const fail = (err) => {
        if (settled) return;
        settled = true;
        stopTimer();
        reject(err instanceof Error ? err : new Error(String(err && err.message ? err.message : err)));
      };
      const callback = (value) => {
        const lastError = runtimeApi.runtime ? runtimeApi.runtime.lastError : null;
        if (lastError) fail(new Error(lastError.message || String(lastError)));
        else done(value);
      };
      // Never leave the popup spinning if an API never calls back.
      if (typeof setTimeout === "function") {
        timer = setTimeout(
          () => fail(new Error("Extension API did not answer within " + API_CALL_TIMEOUT_MS / 1000 + "s.")),
          API_CALL_TIMEOUT_MS
        );
      }
      try {
        const result = target.apply(owner, [...(args || []), callback]);
        if (result && typeof result.then === "function") result.then(done, fail);
      } catch (err) {
        fail(err);
      }
    });
  };

  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const hostOf = (url) => {
    try {
      return new URL(url || "").hostname;
    } catch {
      return "";
    }
  };

  const activeTab = async () => {
    const tabs = await callApi(runtimeApi.tabs, "query", [{ active: true, currentWindow: true }]);
    return Array.isArray(tabs) ? tabs[0] : null;
  };

  const injectFile = async (tabId, file) => {
    const result = await callApi(runtimeApi.tabs, "executeScript", [tabId, { file, runAt: "document_idle" }]);
    const value = Array.isArray(result) ? result[0] : result;
    return value && typeof value === "object" ? value : { ok: false, reason: "no_result" };
  };

  const focusVerificationTab = async () => {
    const tabs = await callApi(runtimeApi.tabs, "query", [{}]);
    const googleTabs = (Array.isArray(tabs) ? tabs : []).filter(
      (tab) => tab && tab.id && hostOf(tab.url) === GOOGLE_ACCOUNTS_HOST
    );
    const newest = googleTabs.sort((a, b) => (b.lastAccessed || 0) - (a.lastAccessed || 0))[0];
    if (!newest) return false;
    await callApi(runtimeApi.tabs, "update", [newest.id, { active: true }]);
    return true;
  };

  const describeFailure = (reason) => {
    switch (reason) {
      case "no_cloud_shell_button":
        return "Cloud Shell icon not found. Open the terminal [>_] manually, then retry.";
      case "no_verify_button":
        return "Verify button not visible yet. Wait for the terminal, then retry.";
      case "verify_disabled":
        return "Verify button is disabled until Cloud Shell finishes starting.";
      case "not_cloud_console":
        return "Current tab is not the Cloud console.";
      default:
        return "Cloud Shell helper returned no result. Retry on the console tab.";
    }
  };

  // Cloud Shell entry (upstream v1.1.0 helper), driven on demand from this popup:
  // open the terminal -> click Verify -> jump to the opened accounts.google.com window.
  const runCloudShellEntry = async (tab) => {
    statusEl.textContent = "Opening Cloud Shell...";
    const opened = await injectFile(tab.id, "scripts/cloudshell-open.js");
    if (!opened.ok) return describeFailure(opened.reason);

    statusEl.textContent = "Waiting for the Verify entry...";
    await sleep(CLOUD_SHELL_SETTLE_MS);

    const verified = await injectFile(tab.id, "scripts/cloudshell-verify.js");
    if (!verified.ok) return describeFailure(verified.reason);

    statusEl.textContent = "Verify window opened. Switch to it and check the QR...";
    await sleep(VERIFY_WINDOW_SETTLE_MS);
    const focused = await focusVerificationTab();
    return focused
      ? "QR verification window is ready. Click the button again there to switch to SMS."
      : "QR verification window opened in another window. Click the button there to switch to SMS.";
  };

  btn.addEventListener("click", async () => {
    btn.disabled = true;
    try {
      const tab = await activeTab();
      const host = hostOf(tab && tab.url);

      if (host === GOOGLE_ACCOUNTS_HOST) {
        statusEl.textContent = "Scanning QR challenge...";
        const resp = await callApi(runtimeApi.runtime, "sendMessage", [{ action: "downgradeActiveTab" }]);
        if (resp && resp.ok) {
          statusEl.textContent = "Switched to SMS verification.";
          setTimeout(() => window.close(), 700);
          return;
        }
        statusEl.textContent = (resp && resp.error) || "No Google QR code found on active tab.";
        return;
      }

      if (host === CLOUD_CONSOLE_HOST) {
        statusEl.textContent = await runCloudShellEntry(tab);
        return;
      }

      statusEl.textContent = "Open an accounts.google.com QR challenge tab or the Cloud console first.";
    } catch (err) {
      statusEl.textContent = (err && err.message) || "Extension error";
    } finally {
      btn.disabled = false;
    }
  });
})();
