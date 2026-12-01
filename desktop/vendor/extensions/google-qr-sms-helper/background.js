const runtimeApi = typeof browser !== "undefined" ? browser : chrome;

// Shared predicate module (manifest background.scripts[0] = vendor/qr-ua-rules.js).
// Single source of truth with desktop/server.mjs so both interception layers agree.
const qrRules = (typeof globalThis !== "undefined" && globalThis.CamoufoxQrUaRules) || null;
if (!qrRules) {
  console.error("[qr-helper] vendor/qr-ua-rules.js missing: User-Agent downgrade rules disabled.");
}

const API_CALL_TIMEOUT_MS = 15000;

const IPAD_MINI_UA = qrRules ? qrRules.IPAD_MINI_UA : null;
const IPHONE_UA = qrRules ? qrRules.IPHONE_UA : null;

/**
 * Firefox exposes Promise-only `browser.*` AND validates arguments against its schema, so an extra
 * trailing callback raises "Incorrect argument types" instead of being ignored. Chromium exposes
 * callback-based `chrome.*`. Both styles are therefore explicit: promise callers get no callback,
 * chrome callers always get one.
 */
const promiseStyleApi = typeof browser !== "undefined" && !!browser && !!browser.runtime;

function callApi(owner, method, args) {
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
      const lastError = runtimeApi && runtimeApi.runtime ? runtimeApi.runtime.lastError : null;
      if (lastError) fail(new Error(lastError.message || String(lastError)));
      else done(value);
    };

    // A callback-style API that never calls back would leave the toolbar button spinning forever.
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
}

// Set of tab IDs currently executing the downgraded SMS verification challenge
const downgradedTabIds = new Set();

if (runtimeApi.tabs && runtimeApi.tabs.onRemoved) {
  try {
    runtimeApi.tabs.onRemoved.addListener((tabId) => {
      downgradedTabIds.delete(tabId);
    });
  } catch {}
}

function applyUa(details, targetUa) {
  const headers = details.requestHeaders || [];
  const currentUa = headers.find((h) => (h.name || "").toLowerCase() === "user-agent")?.value;
  const hasClientHints = headers.some((h) => (h.name || "").toLowerCase().startsWith("sec-ch-ua"));
  // Already coherent (typically rewritten by the Camoufox Studio Playwright layer with the
  // exact same shared predicate): leave the request untouched instead of fighting over headers.
  if (currentUa === targetUa && !hasClientHints) return undefined;
  const next = headers.filter((h) => {
    const name = (h.name || "").toLowerCase();
    return name !== "user-agent" && !name.startsWith("sec-ch-ua");
  });
  next.push({ name: "User-Agent", value: targetUa });
  return { requestHeaders: next };
}

// Modify headers via webRequest (blocking), delegating every decision to vendor/qr-ua-rules.js:
// 1. /devicephoneverification/* -> iPhone UA (simulating a phone scanning the QR code)
// 2. QR presentation pages and the sign-in flow -> untouched desktop UA
// 3. Downgraded SMS challenge (/challenge/iap with idv_xdevice=1, /uplevelingstep/*,
//    /idvuplevelingui/*, and the verification batchexecute RPCs) -> iPad Mini UA
if (qrRules && runtimeApi.webRequest && runtimeApi.webRequest.onBeforeSendHeaders) {
  runtimeApi.webRequest.onBeforeSendHeaders.addListener(
    (details) => {
      const url = details.url || "";
      let urlObj;
      try {
        urlObj = new URL(url);
      } catch {
        return;
      }
      if (!urlObj.hostname.includes("accounts.google.com")) return;

      const tabId = details.tabId;
      const hasTab = tabId != null && tabId > 0;

      // Only real page navigations reset the downgrade state; /_/bscframe and /generate_204 are
      // loaded by the QR page itself (and by background keepalives) and must never wipe it.
      if (hasTab && details.type === "main_frame" && qrRules.shouldResetDowngradeState(url)) {
        downgradedTabIds.delete(tabId);
      }

      const reqHeaders = details.requestHeaders || [];
      const reqReferer = reqHeaders.find((h) => (h.name || "").toLowerCase() === "referer")?.value || "";
      const ua = qrRules.computeGoogleVerificationUa(url, {
        referer: reqReferer,
        initiatorUrl: `${details.documentUrl || ""} ${details.originUrl || ""}`,
        isDowngradedTab: hasTab && downgradedTabIds.has(tabId)
      });
      if (!ua) return; // Pass through untouched with the native desktop UA

      if (hasTab && ua === IPAD_MINI_UA) downgradedTabIds.add(tabId);
      return applyUa(details, ua);
    },
    {
      urls: ["*://accounts.google.com/*"]
    },
    ["blocking", "requestHeaders"]
  );
}

function buildRedirectUrl(curHref) {
  if (!qrRules) return curHref;
  return qrRules.buildDowngradeRedirectUrl(curHref);
}

async function runDowngradeOnActiveTab() {
  const tabs = await callApi(runtimeApi.tabs, "query", [{ active: true, currentWindow: true }]);
  const tab = Array.isArray(tabs) ? tabs[0] : null;
  if (!tab || !tab.id || !tab.url || !tab.url.includes("accounts.google.com")) {
    return { ok: false, error: "Open an accounts.google.com QR challenge tab first." };
  }

  const execFile = (file) => callApi(runtimeApi.tabs, "executeScript", [tab.id, { file, runAt: "document_idle" }]);

  await execFile("vendor/jsQR.js");
  const scanRes = await execFile("content.js");
  const qrUrl = Array.isArray(scanRes) ? scanRes[0] : scanRes;
  if (!qrUrl || typeof qrUrl !== "string") {
    return { ok: false, error: "No Google QR code detected on current page." };
  }

  const res = await handleDowngrade(qrUrl);
  downgradedTabIds.add(tab.id);
  const redirectUrl = buildRedirectUrl(tab.url);
  // Mirror the bridge: a tab that already sits on the downgraded challenge URL (idv_xdevice=1)
  // must not be reloaded again — that only re-runs the challenge and can drop the session.
  const navigated = Boolean(redirectUrl) && redirectUrl !== tab.url;
  if (navigated) {
    await callApi(runtimeApi.tabs, "update", [tab.id, { url: redirectUrl }]);
  }
  return { ...res, redirectUrl, navigated };
}

// Handle QR downgrade RPC sequence & tab state messages
runtimeApi.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return;

  // Message payloads are untrusted: only react to the three documented actions.
  const action = typeof msg.action === "string" ? msg.action : "";
  if (!action) return;

  const senderTabId = sender && sender.tab ? sender.tab.id : undefined;

  if (action === "downgradeActiveTab") {
    runDowngradeOnActiveTab()
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }

  if (action === "downgradeQr") {
    if (typeof msg.qrUrl !== "string" || !msg.qrUrl) {
      sendResponse({ ok: false, error: "Missing QR URL." });
      return false;
    }
    handleDowngrade(msg.qrUrl)
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }

  if (action === "markDowngraded") {
    if (senderTabId != null && senderTabId > 0) {
      downgradedTabIds.add(senderTabId);
    }
    sendResponse({ ok: true, downgraded: true });
    return false;
  }

  if (action === "clearDowngraded") {
    if (senderTabId != null && senderTabId > 0) {
      downgradedTabIds.delete(senderTabId);
    }
    sendResponse({ ok: true, downgraded: false });
    return false;
  }

  return false;
});

async function handleDowngrade(qrUrl) {
  let targetUrl = qrUrl;
  if (targetUrl.includes("g.co/verify/")) {
    const shortResp = await fetch(targetUrl, { credentials: "include" });
    if (shortResp.url && shortResp.url.includes("devicephoneverification/begin")) {
      targetUrl = shortResp.url;
    } else {
      const shortHtml = await shortResp.text();
      const m = shortHtml.match(/devicephoneverification\/begin\?[^"'\s<>]+/);
      if (m) {
        targetUrl = "https://accounts.google.com/" + m[0]
          .replace(/\\u003d/g, "=")
          .replace(/\\u0026/g, "&")
          .replace(/&quot;.*$/, "");
      }
    }
  }

  const initResp = await fetch(targetUrl, { credentials: "include" });
  const html = await initResp.text();

  const atMatch = html.match(/["']?SNlM0e["']?\s*[:=,]\s*["']([^"']+)["']/);
  const dshMatch = html.match(/["']?Qzxixc["']?\s*[:=,]\s*["']([^"']+)["']/);
  let tl = "";
  const ds0Match = html.match(/key:\s*['"]ds:0['"][^\}]*data:\["([^"]+)"\]/);
  if (ds0Match) {
    tl = ds0Match[1];
  } else {
    const tlMatch = html.match(/ADG-[A-Za-z0-9_-]+/);
    if (tlMatch) {
      tl = tlMatch[0];
    } else {
      try {
        const u = new URL(targetUrl);
        tl = u.searchParams.get("tl") || u.searchParams.get("TL") || "";
      } catch {}
    }
  }
  if (!atMatch || !dshMatch || !tl) {
    throw new Error("未能从二维码页面提取出 SNlM0e / Qzxixc / TL 参数");
  }
  const at = atMatch[1];
  const dsh = dshMatch[1];

  async function callRpc(rpcid, payload, sourcePath) {
    const url = `https://accounts.google.com/devicephoneverification/_/DevicePhoneVerificationUi/data/batchexecute?rpcids=${rpcid}&source-path=${sourcePath}&hl=en&tl=${encodeURIComponent(tl)}&rt=c`;
    const body = new URLSearchParams({
      "f.req": JSON.stringify([[[rpcid, JSON.stringify(payload), null, "generic"]]]),
      "at": at
    });
    const r = await fetch(url, {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/x-www-form-urlencoded;charset=UTF-8" },
      body: body.toString()
    });
    return await r.text();
  }

  await callRpc("MypxBd", [tl, dsh, false, null, null, false, null, null, "browser"], "%2Fdevicephoneverification%2Finitiate");

  const consentUrl = `https://accounts.google.com/devicephoneverification/consent?flow=browser&plt&dsh=${encodeURIComponent(dsh)}&hl=en&tl=${encodeURIComponent(tl)}`;
  const consentResp = await fetch(consentUrl, { credentials: "include" });
  const consentHtml = await consentResp.text();
  const uuidMatch = consentHtml.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
  if (!uuidMatch) {
    throw new Error("未能从 consent 页面提取到 UUID");
  }
  const rid = uuidMatch[0];

  const ydResp = await callRpc("YDtwf", [null, rid, dsh, 7, null, tl, false], "%2Fdevicephoneverification%2Fmodacintro");
  if (!ydResp || !ydResp.includes("[3,null,4]")) {
    throw new Error("Server did not return [3,null,4] downgrade token");
  }
  return { ok: true, rid, ydResp, tl };
}
