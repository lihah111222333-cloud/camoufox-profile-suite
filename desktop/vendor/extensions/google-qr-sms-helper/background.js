const IPAD_MINI_UA = "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1";
const IPHONE_UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1";

const runtimeApi = typeof browser !== "undefined" ? browser : chrome;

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
  const headers = (details.requestHeaders || []).filter((h) => {
    const name = (h.name || "").toLowerCase();
    return name !== "user-agent" && !name.startsWith("sec-ch-ua");
  });
  headers.push({ name: "User-Agent", value: targetUa });
  return { requestHeaders: headers };
}

// Modify headers via webRequest (blocking):
// 1. /devicephoneverification/* -> iPhone UA (simulating phone scanning the QR code)
// 2. Initial QR presentation page, login homepage, or standard servicelogin page
//    MUST NOT be spoofed if NOT downgraded, so Google renders the QR code!
// 3. Downgraded SMS challenge:
//    - URL with idv_xdevice=1 (including /challenge/iap?idv_xdevice=1)
//    - /uplevelingstep/*, /idvuplevelingui/*
//    - Batchexecute RPCs for challenge submission: B4hajb (phone submit), QDvE4b, w262nb (SMS code submit)
//    - Any request from a tab marked as downgraded
//    -> iPad Mini UA + stripped Sec-CH-UA* headers
if (runtimeApi.webRequest && runtimeApi.webRequest.onBeforeSendHeaders) {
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

      const path = urlObj.pathname.toLowerCase();
      const rawUrlLower = url.toLowerCase();
      const tabId = details.tabId;

      const reqHeaders = details.requestHeaders || [];
      const reqReferer = reqHeaders.find((h) => (h.name || "").toLowerCase() === "referer")?.value || "";
      const referer = `${reqReferer} ${details.documentUrl || ""} ${details.originUrl || ""}`.toLowerCase();

      const hasIdvXdevice =
        urlObj.searchParams.get("idv_xdevice") === "1" ||
        rawUrlLower.includes("idv_xdevice=1") ||
        rawUrlLower.includes("idv_xdevice%3d1");

      const refHasIdvXdevice =
        referer.includes("idv_xdevice=1") ||
        referer.includes("idv_xdevice%3d1");

      // 1. Device phone verification simulation (scanning QR code in background) -> iPhone UA
      if (path.includes("/devicephoneverification/")) {
        return applyUa(details, IPHONE_UA);
      }

      // 2. The Golden Rule of /qrcode:
      // - If path.includes("/qrcode"): ALWAYS a QR code presentation page!
      // - MUST NEVER spoof mobile/iPad UA! MUST pass through untouched with Desktop UA!
      // - MUST NOT add tabId to downgradedTabIds! In fact, if a tab navigates to /qrcode, delete from downgradedTabIds!
      if (path.includes("/qrcode")) {
        if (tabId != null && tabId > 0) {
          downgradedTabIds.delete(tabId);
        }
        return; // Pass through untouched with desktop UA!
      }

      // 3. Clear downgraded state on clean service login, continue, restart, or initial challenge navigation without idv_xdevice
      const refIsCleanSignin =
        referer.includes("/signin/continue") ||
        referer.includes("/v3/signin/continue") ||
        referer.includes("/signin/challenge/continue") ||
        referer.includes("/v3/signin/challenge/continue") ||
        referer.includes("/restart") ||
        referer.includes("/servicelogin");

      const isUnDowngradedNav =
        path.includes("/signin/continue") ||
        path.includes("/v3/signin/continue") ||
        path.includes("/signin/challenge/continue") ||
        path.includes("/v3/signin/challenge/continue") ||
        path.includes("/restart") ||
        path.includes("/v3/signin/restart") ||
        path.includes("/servicelogin") ||
        path.includes("/v3/signin/servicelogin") ||
        path.includes("/signin/v2/identifier") ||
        path.includes("/v3/signin/identifier") ||
        path.includes("/checkcookie") ||
        path.includes("/speedbump") ||
        path.includes("/signin/rejected") ||
        path.includes("/v3/signin/rejected") ||
        path.includes("/_/bscframe") ||
        path === "/generate_204" ||
        refIsCleanSignin ||
        ((path.includes("/challenge/iap") || path.includes("/challenge/selection")) && !hasIdvXdevice && !refHasIdvXdevice);

      if (isUnDowngradedNav) {
        if (tabId != null && tabId > 0) {
          downgradedTabIds.delete(tabId);
        }
        return; // Pass through untouched with desktop UA!
      }

      // 4. Downgraded SMS challenge tracking:
      // ONLY when tabId navigates to /challenge/iap (without /qrcode) WITH idv_xdevice=1,
      // or to /idvuplevelingui/ or /uplevelingstep/ WITH idv_xdevice=1:
      const isDowngradedNav =
        (path.includes("/challenge/iap") && !path.includes("/qrcode") && (hasIdvXdevice || refHasIdvXdevice)) ||
        path.includes("/idvuplevelingui/") ||
        (path.includes("/uplevelingstep/") && (hasIdvXdevice || refHasIdvXdevice));

      if (isDowngradedNav && tabId != null && tabId > 0) {
        downgradedTabIds.add(tabId);
      }

      const isDowngradedTab = (tabId != null && tabId > 0 && downgradedTabIds.has(tabId));

      // 5. If Referer is from /qrcode and this is NOT a downgraded navigation,
      // it is a subresource of the QR code page (scripts, CSS, images, telemetry, status check RPCs).
      // Keep Desktop UA untouched!
      if (referer.includes("/qrcode") && !isDowngradedNav) {
        return; // Pass through untouched with desktop UA!
      }

      // 6. Initial /challenge/iap page before downgrade (without idv_xdevice and not downgraded tab):
      // Must NOT be spoofed so Google renders the desktop challenge / QR presentation!
      if (path.includes("/challenge/iap") && !hasIdvXdevice && !refHasIdvXdevice && !isDowngradedTab) {
        return; // Pass through untouched with desktop UA!
      }

      // 7. SMS verification flow - MUST have iPad Mini UA:
      const isUplevelingDowngraded =
        path.includes("/idvuplevelingui/") ||
        (path.includes("/uplevelingstep/") && (hasIdvXdevice || refHasIdvXdevice || isDowngradedTab));

      const refIsUplevelingDowngraded =
        referer.includes("/idvuplevelingui/") ||
        (referer.includes("/uplevelingstep/") && (hasIdvXdevice || refHasIdvXdevice || isDowngradedTab));

      const rpcids = urlObj.searchParams.get("rpcids") || "";
      const isVerifRpc =
        rpcids.includes("B4hajb") ||
        rpcids.includes("QDvE4b") ||
        rpcids.includes("w262nb") ||
        path.includes("/idvuplevelingui/");

      let sourcePath = "";
      try {
        sourcePath = decodeURIComponent(urlObj.searchParams.get("source-path") || "").toLowerCase();
      } catch {
        sourcePath = String(urlObj.searchParams.get("source-path") || "").toLowerCase();
      }

      const isIapChallenge =
        (path.includes("/challenge/iap") || sourcePath.includes("/challenge/iap")) &&
        !path.includes("/qrcode") &&
        !sourcePath.includes("/qrcode") &&
        (hasIdvXdevice || refHasIdvXdevice || isVerifRpc || isDowngradedTab);

      const isSmsVerifFlow =
        isDowngradedNav ||
        isDowngradedTab ||
        refHasIdvXdevice ||
        isUplevelingDowngraded ||
        refIsUplevelingDowngraded ||
        isVerifRpc ||
        isIapChallenge;

      if (isSmsVerifFlow) {
        if (tabId != null && tabId > 0) {
          downgradedTabIds.add(tabId);
        }
        return applyUa(details, IPAD_MINI_UA);
      }

      return; // Pass through untouched
    },
    {
      urls: ["*://accounts.google.com/*"]
    },
    ["blocking", "requestHeaders"]
  );
}

function buildRedirectUrl(curHref) {
  try {
    const curObj = new URL(curHref);
    let cont = curObj.searchParams.get("continue") || "";
    if (cont && cont.startsWith("https://accounts.google.com/uplevelingstep/")) {
      cont = cont.replace(/&idv_xdevice=[^&]*/g, "");
      cont = cont.replace(/([?&])authuser(&|$)/, "$1authuser=0$2");
      return `${cont}${cont.includes("?") ? "&" : "?"}idv_xdevice=1`;
    }
    curObj.pathname = curObj.pathname.replace(/\/qrcode\/?$/, "").replace("/qrcode", "");
    curObj.searchParams.set("idv_xdevice", "1");
    return curObj.toString();
  } catch {
    const cleaned = curHref.replace("/challenge/iap/qrcode", "/challenge/iap").replace(/&idv_xdevice=[^&]*/g, "");
    return `${cleaned}${cleaned.includes("?") ? "&" : "?"}idv_xdevice=1`;
  }
}

async function runDowngradeOnActiveTab() {
  const tabs = await new Promise((resolve) => {
    runtimeApi.tabs.query({ active: true, currentWindow: true }, (res) => resolve(res || []));
  });
  const tab = tabs[0];
  if (!tab || !tab.id || !tab.url || !tab.url.includes("accounts.google.com")) {
    return { ok: false, error: "Open an accounts.google.com QR challenge tab first." };
  }

  const execFile = (file) =>
    new Promise((resolve, reject) => {
      runtimeApi.tabs.executeScript(tab.id, { file, runAt: "document_idle" }, (res) => {
        const err = runtimeApi.runtime.lastError;
        if (err) reject(new Error(err.message));
        else resolve(res);
      });
    });

  await execFile("vendor/jsQR.js");
  const scanRes = await execFile("content.js");
  const qrUrl = Array.isArray(scanRes) ? scanRes[0] : null;
  if (!qrUrl) {
    return { ok: false, error: "No Google QR code detected on current page." };
  }

  const res = await handleDowngrade(qrUrl);
  downgradedTabIds.add(tab.id);
  const redirectUrl = buildRedirectUrl(tab.url);
  await new Promise((resolve) => {
    runtimeApi.tabs.update(tab.id, { url: redirectUrl }, () => resolve());
  });
  return { ...res, redirectUrl };
}

// Handle QR downgrade RPC sequence & tab state messages
runtimeApi.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  if (!msg) return;
  const senderTabId = sender?.tab?.id;

  if (msg.action === "downgradeActiveTab") {
    runDowngradeOnActiveTab()
      .then((res) => sendResponse(res))
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }

  if (msg.action === "downgradeQr") {
    handleDowngrade(msg.qrUrl)
      .then((res) => {
        sendResponse(res);
      })
      .catch((err) => sendResponse({ ok: false, error: String(err?.message || err) }));
    return true;
  }

  if (msg.action === "markDowngraded") {
    if (senderTabId != null && senderTabId > 0) {
      downgradedTabIds.add(senderTabId);
    }
    sendResponse({ ok: true, downgraded: true });
    return;
  }

  if (msg.action === "clearDowngraded") {
    if (senderTabId != null && senderTabId > 0) {
      downgradedTabIds.delete(senderTabId);
    }
    sendResponse({ ok: true, downgraded: false });
    return;
  }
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
