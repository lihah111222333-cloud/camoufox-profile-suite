(() => {
  // Only spoof navigator on uplevelingstep / IdvUplevelingUi / idv_xdevice SMS verification pages
  // Do NOT spoof on standard signin/continue or general accounts pages, to avoid breaking Google's Closure scripts
  const path = (location.pathname || "").toLowerCase();
  const search = (location.search || "").toLowerCase();
  const searchParams = new URLSearchParams(location.search || "");

  const hasIdvXdevice =
    searchParams.get("idv_xdevice") === "1" ||
    search.includes("idv_xdevice=1") ||
    search.includes("idv_xdevice%3d1");

  let isDowngradedSession = false;
  try {
    isDowngradedSession = sessionStorage.getItem("camoufox_qr_downgraded") === "1";
  } catch {}

  // 严禁在二维码展示页或任何 signin/continue / restart 页面伪装移动/平板 UA！
  const isCleanSigninPage =
    path.includes("/qrcode") ||
    path.includes("/signin/continue") ||
    path.includes("/v3/signin/continue") ||
    path.includes("/restart") ||
    path.includes("/v3/signin/restart") ||
    path.includes("/servicelogin") ||
    path.includes("/v3/signin/servicelogin") ||
    path.includes("/speedbump");

  if (isCleanSigninPage) {
    try { sessionStorage.removeItem("camoufox_qr_downgraded"); } catch {}
    return;
  }

  // 初始页面访问 (未降级) 保持桌面环境；若未带 idv_xdevice=1 且非降级会话，清理残留标记并保持桌面
  const isUplevelingDowngraded =
    path.includes("/idvuplevelingui/") ||
    (path.includes("/uplevelingstep/") && (hasIdvXdevice || isDowngradedSession));

  if (!hasIdvXdevice && !isUplevelingDowngraded) {
    try { sessionStorage.removeItem("camoufox_qr_downgraded"); } catch {}
    return;
  }

  const isSmsVerificationStage =
    hasIdvXdevice ||
    isUplevelingDowngraded ||
    (path.includes("/challenge/iap") && hasIdvXdevice);

  if (!isSmsVerificationStage) {
    return;
  }

  const IPAD_MINI_UA = "Mozilla/5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1";
  const props = {
    userAgent: IPAD_MINI_UA,
    appVersion: "5.0 (iPad; CPU OS 16_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Mobile/15E148 Safari/604.1",
    platform: "iPad",
    vendor: "Apple Computer, Inc.",
    maxTouchPoints: 5,
    userAgentData: undefined
  };

  try {
    const win = window.wrappedJSObject || window;
    if (win && typeof exportFunction === "function" && typeof cloneInto === "function") {
      const navProto = win.Navigator && win.Navigator.prototype;
      for (const [k, v] of Object.entries(props)) {
        const desc = cloneInto({ get: exportFunction(() => v, win), configurable: true }, win, { cloneFunctions: true });
        try { if (navProto) win.Object.defineProperty(navProto, k, desc); } catch {}
        try { win.Object.defineProperty(win.navigator, k, desc); } catch {}
      }
    } else {
      for (const [k, v] of Object.entries(props)) {
        try { Object.defineProperty(Navigator.prototype, k, { get: () => v, configurable: true }); } catch {}
        try { Object.defineProperty(navigator, k, { get: () => v, configurable: true }); } catch {}
      }
    }
  } catch (e) {}
})();
