(() => {
  const isCloudConsole = location.hostname === "console.cloud.google.com";
  const isAccountsGoogle = location.hostname === "accounts.google.com";

  if (!isCloudConsole && !isAccountsGoogle) {
    return;
  }

  const runtimeApi = typeof browser !== "undefined" ? browser : (typeof chrome !== "undefined" ? chrome : null);

  let lastSyncedDowngraded = null;
  function syncDowngraded(isDowngraded) {
    if (lastSyncedDowngraded === isDowngraded) return;
    lastSyncedDowngraded = isDowngraded;
    if (runtimeApi && runtimeApi.runtime && typeof runtimeApi.runtime.sendMessage === "function") {
      try {
        runtimeApi.runtime.sendMessage({ action: isDowngraded ? "markDowngraded" : "clearDowngraded" });
      } catch {}
    }
  }

  function checkIsDowngraded() {
    const currentPath = location.pathname.toLowerCase();
    if (currentPath.includes("/qrcode")) {
      return false;
    }
    const isDowngradeTargetPage =
      currentPath.includes("/challenge/iap") ||
      currentPath.includes("/challenge/ipp") ||
      currentPath.includes("/challenge/dpv") ||
      currentPath.includes("/challenge/selection") ||
      currentPath.includes("/uplevelingstep/") ||
      currentPath.includes("/idvuplevelingui/");
    if (!isDowngradeTargetPage) {
      return false;
    }

    const hasIdvParam =
      location.search.includes("idv_xdevice=1") ||
      location.search.includes("idv_xdevice%3d1");

    if (hasIdvParam || currentPath.includes("/idvuplevelingui/")) {
      return true;
    }

    try {
      if (
        typeof sessionStorage !== "undefined" &&
        sessionStorage.getItem("camoufox_qr_downgraded") === "1"
      ) {
        return true;
      }
    } catch {}

    return false;
  }

  const COUNTRY_PRESETS = {
    JP: { code: "JP", calling: "81", nameZh: "日本", nameEn: "Japan" },
    US: { code: "US", calling: "1", nameZh: "美国", nameEn: "United States" },
    CA: { code: "CA", calling: "1", nameZh: "加拿大", nameEn: "Canada" },
    GB: { code: "GB", calling: "44", nameZh: "英国", nameEn: "United Kingdom" },
    CN: { code: "CN", calling: "86", nameZh: "中国", nameEn: "China" },
    HK: { code: "HK", calling: "852", nameZh: "中国香港", nameEn: "Hong Kong" },
    TW: { code: "TW", calling: "886", nameZh: "中国台湾", nameEn: "Taiwan" },
    KR: { code: "KR", calling: "82", nameZh: "韩国", nameEn: "South Korea" },
    SG: { code: "SG", calling: "65", nameZh: "新加坡", nameEn: "Singapore" },
    DE: { code: "DE", calling: "49", nameZh: "德国", nameEn: "Germany" },
    FR: { code: "FR", calling: "33", nameZh: "法国", nameEn: "France" },
    AU: { code: "AU", calling: "61", nameZh: "澳大利亚", nameEn: "Australia" },
    IN: { code: "IN", calling: "91", nameZh: "印度", nameEn: "India" },
    RU: { code: "RU", calling: "7", nameZh: "俄罗斯", nameEn: "Russia" },
    PH: { code: "PH", calling: "63", nameZh: "菲律宾", nameEn: "Philippines" },
    VN: { code: "VN", calling: "84", nameZh: "越南", nameEn: "Vietnam" },
    TH: { code: "TH", calling: "66", nameZh: "泰国", nameEn: "Thailand" },
    MY: { code: "MY", calling: "60", nameZh: "马来西亚", nameEn: "Malaysia" },
    ID: { code: "ID", calling: "62", nameZh: "印度尼西亚", nameEn: "Indonesia" },
    BR: { code: "BR", calling: "55", nameZh: "巴西", nameEn: "Brazil" },
    MX: { code: "MX", calling: "52", nameZh: "墨西哥", nameEn: "Mexico" },
    NL: { code: "NL", calling: "31", nameZh: "荷兰", nameEn: "Netherlands" }
  };

  function detectSelectedCountry() {
    try {
      if (typeof window !== "undefined" && window.__camoufox_selected_country__) {
        return window.__camoufox_selected_country__;
      }
    } catch {}

    try {
      const selectedOpts = Array.from(
        document.querySelectorAll(
          '[aria-selected="true"][data-value], [aria-selected="true"][data-country-code], #countryList [aria-selected="true"], [role="listbox"] [aria-selected="true"]'
        )
      );
      for (const opt of selectedOpts) {
        const iso = String(
          opt.getAttribute("data-value") ||
          opt.getAttribute("data-country-code") ||
          opt.getAttribute("data-region-code") ||
          ""
        ).trim().toUpperCase();
        if (iso && COUNTRY_PRESETS[iso]) {
          return COUNTRY_PRESETS[iso];
        }
        const optText = (
          (opt.getAttribute("aria-label") || "") +
          " " +
          (opt.innerText || opt.textContent || "")
        ).trim();
        const optCodeMatch = optText.match(/\+\s*(\d{1,4})/);
        if (optCodeMatch) {
          const calling = optCodeMatch[1];
          const match = Object.values(COUNTRY_PRESETS).find((c) => c.calling === calling);
          if (match) return match;
          return { code: iso || "", calling, nameZh: "当前", nameEn: "Selected" };
        }
        for (const preset of Object.values(COUNTRY_PRESETS)) {
          if (
            (preset.nameEn && new RegExp(`\\b${preset.nameEn}\\b`, "i").test(optText)) ||
            (preset.nameZh && optText.includes(preset.nameZh))
          ) {
            return preset;
          }
        }
      }

      const candidates = Array.from(
        document.querySelectorAll(
          '[aria-haspopup="listbox"], [role="combobox"], [data-calling-code], [data-country-code], [data-region-code], button[aria-expanded], div[aria-expanded], [aria-label*="+"]'
        )
      );

      for (const el of candidates) {
        const attrCalling = el.getAttribute("data-calling-code");
        if (attrCalling && /^\d+$/.test(attrCalling)) {
          const match = Object.values(COUNTRY_PRESETS).find((c) => c.calling === attrCalling);
          if (match) return match;
          return { code: "", calling: attrCalling, nameZh: "当前", nameEn: "Selected" };
        }

        const attrIso = String(
          el.getAttribute("data-country-code") ||
          el.getAttribute("data-region-code") ||
          el.getAttribute("data-value") ||
          ""
        ).trim().toUpperCase();
        if (attrIso && COUNTRY_PRESETS[attrIso]) {
          return COUNTRY_PRESETS[attrIso];
        }

        const hasOptionChildren =
          typeof el.querySelectorAll === "function" &&
          el.querySelectorAll('[role="option"], [data-value]').length > 1;

        const label =
          (el.getAttribute("aria-label") || "") +
          " " +
          (hasOptionChildren ? "" : (el.innerText || el.textContent || "")) +
          " " +
          (el.title || "");
        const codeMatch = label.match(/\+\s*(\d{1,4})/);
        if (codeMatch) {
          const calling = codeMatch[1];
          const match = Object.values(COUNTRY_PRESETS).find((c) => c.calling === calling);
          if (match) return match;
          return { code: "", calling, nameZh: "当前", nameEn: "Selected" };
        }

        for (const preset of Object.values(COUNTRY_PRESETS)) {
          if (
            (preset.nameEn && new RegExp(`\\b${preset.nameEn}\\b`, "i").test(label)) ||
            (preset.nameZh && label.includes(preset.nameZh))
          ) {
            return preset;
          }
        }
      }
    } catch {}

    try {
      const proxyCode =
        (typeof window !== "undefined" &&
          (window.__camoufox_proxy_country__ || window.__camoufox_profile_country__)) ||
        "";
      if (proxyCode && COUNTRY_PRESETS[String(proxyCode).toUpperCase()]) {
        return COUNTRY_PRESETS[String(proxyCode).toUpperCase()];
      }
    } catch {}

    return COUNTRY_PRESETS.JP;
  }

  function inferPhoneCountryByPrefix(phoneNumber) {
    const raw = String(phoneNumber || "").trim();
    const digits = raw.replace(/[^\d+]/g, "");
    const cleanDigits = digits.startsWith("+") ? digits.slice(1) : digits;
    if (!cleanDigits || cleanDigits.length < 7) return null;

    // Prioritize unambiguous multi-digit international prefixes first
    const prefixRules = [
      { prefix: "852", code: "HK", minLen: 11, maxLen: 11 },
      { prefix: "886", code: "TW", minLen: 11, maxLen: 12 },
      { prefix: "628", code: "ID", minLen: 11, maxLen: 15 },
      { prefix: "62", code: "ID", minLen: 10, maxLen: 15 },
      { prefix: "861", code: "CN", minLen: 13, maxLen: 13 },
      { prefix: "86", code: "CN", minLen: 13, maxLen: 13 },
      { prefix: "81", code: "JP", minLen: 11, maxLen: 12 },
      { prefix: "82", code: "KR", minLen: 11, maxLen: 12 },
      { prefix: "65", code: "SG", minLen: 10, maxLen: 10 },
      { prefix: "60", code: "MY", minLen: 10, maxLen: 12 },
      { prefix: "63", code: "PH", minLen: 11, maxLen: 12 },
      { prefix: "84", code: "VN", minLen: 10, maxLen: 12 },
      { prefix: "66", code: "TH", minLen: 10, maxLen: 11 },
      { prefix: "44", code: "GB", minLen: 11, maxLen: 12 },
      { prefix: "49", code: "DE", minLen: 11, maxLen: 13 },
      { prefix: "33", code: "FR", minLen: 11, maxLen: 11 },
      { prefix: "61", code: "AU", minLen: 11, maxLen: 11 },
      { prefix: "91", code: "IN", minLen: 12, maxLen: 12 },
      { prefix: "55", code: "BR", minLen: 12, maxLen: 13 },
      { prefix: "52", code: "MX", minLen: 12, maxLen: 13 },
      { prefix: "31", code: "NL", minLen: 11, maxLen: 11 },
      { prefix: "79", code: "RU", minLen: 11, maxLen: 11 }
    ];

    for (const rule of prefixRules) {
      if (
        cleanDigits.startsWith(rule.prefix) &&
        cleanDigits.length >= rule.minLen &&
        cleanDigits.length <= rule.maxLen
      ) {
        return COUNTRY_PRESETS[rule.code] || null;
      }
    }

    if (digits.startsWith("+1") && cleanDigits.length === 11) {
      return COUNTRY_PRESETS.US;
    }
    if (!digits.startsWith("+") && /^1[2-9]\d{9}$/.test(cleanDigits)) {
      return COUNTRY_PRESETS.US;
    }
    return null;
  }

  function checkPhoneCountryMismatch(phoneNumber, countryInfo) {
    if (!phoneNumber || !countryInfo) return { isMismatched: false, message: "" };
    const raw = String(phoneNumber).trim();
    const digits = raw.replace(/[^\d+]/g, "");
    if (!digits || digits.length < 1) {
      return { isMismatched: false, message: "" };
    }

    const calling = String(countryInfo.calling || "81");
    const nameZh = countryInfo.nameZh || "日本";
    const inferredCountry = inferPhoneCountryByPrefix(raw);

    // If user explicitly provided a leading '+' (e.g. +1 8151759397 or +62 83151759397),
    // Google's phone input automatically parses the country code from the '+' prefix regardless of the default flag!
    if (digits.startsWith("+")) {
      const isDoubledPrefix =
        (inferredCountry &&
          inferredCountry.calling.length >= 2 &&
          digits.startsWith("+" + inferredCountry.calling + inferredCountry.calling) &&
          digits.length >= inferredCountry.calling.length * 2 + 8) ||
        (calling.length >= 2 &&
          digits.startsWith("+" + calling + calling) &&
          digits.length >= calling.length * 2 + 8);
      if (!isDoubledPrefix) {
        return {
          isMismatched: false,
          message: "",
          ...(inferredCountry ? { suggestedCountry: inferredCountry } : {})
        };
      }
    }

    let mismatched = false;

    if (inferredCountry && inferredCountry.calling !== calling) {
      mismatched = true;
    } else if (calling === "81") {
      if (digits.startsWith("+")) {
        if (digits.startsWith("+8181") && digits.length >= 13) {
          mismatched = true;
        }
      } else if (digits.startsWith("1")) {
        mismatched = true;
      } else if (digits.startsWith("81") && digits.length >= 3 && !/^[2-9]\d{9}$/.test(digits)) {
        mismatched = true;
      } else if (digits.startsWith("86") && digits.length >= 4 && !/^[2-9]\d{9}$/.test(digits)) {
        mismatched = true;
      } else if (digits.startsWith("44") && digits.length >= 4 && !/^[2-9]\d{9}$/.test(digits)) {
        mismatched = true;
      } else if (digits.startsWith("62") && digits.length >= 4 && !/^[2-9]\d{9}$/.test(digits)) {
        mismatched = true;
      }
    } else {
      if (digits.startsWith("+")) {
        if (
          calling.length >= 2 &&
          digits.startsWith("+" + calling + calling) &&
          digits.length >= calling.length * 2 + 8
        ) {
          mismatched = true;
        }
      } else if (calling.length >= 2 && digits.startsWith(calling) && digits.length >= calling.length + 8) {
        mismatched = true;
      } else if (calling !== "1" && digits.startsWith("1") && digits.length >= 11) {
        mismatched = true;
      }
    }

    if (mismatched) {
      if (inferredCountry && inferredCountry.calling !== calling && !digits.startsWith("+")) {
        const localPart = digits.slice(inferredCountry.calling.length);
        const formatted = `+${inferredCountry.calling} ${localPart}`;
        const msg = `识别到${inferredCountry.nameZh}(+${inferredCountry.calling})号码，当前未加 "+" 号（默认按${nameZh}+${calling}解析会报错），请点击下方按钮一键补齐 "+${inferredCountry.calling}" 或切换国旗！`;
        return {
          isMismatched: true,
          message: msg,
          suggestedCountry: inferredCountry,
          formattedSuggestion: formatted
        };
      }
      const msg = `提示：当前为${nameZh}代理(+${calling})，若使用美国(+1)或其他地区号码，请点击国旗图标切换国家！`;
      return {
        isMismatched: true,
        message: msg,
        suggestedCountry: inferredCountry || null
      };
    }
    return { isMismatched: false, message: "" };
  }

  function detectSomethingWentWrong() {
    try {
      const errorEls = Array.from(
        document.querySelectorAll(
          '[role="dialog"], [role="alert"], [aria-live="assertive"], [aria-modal="true"], .Ekjuhf, .dEOOab, .o6cuMc'
        )
      );

      const errorRegex =
        /Something went wrong|出了点问题|出错了|There was a problem|This phone number cannot be used|此电话号码无法用于|此号码无法用于|Too many attempts|尝试次数过多/i;

      for (const el of errorEls) {
        const text = (el.innerText || el.textContent || "").trim();
        if (text && errorRegex.test(text)) {
          const buttons = Array.from(el.querySelectorAll('button, [role="button"], a')).filter((b) => {
            const bid = b.id || "";
            return !bid.includes("camoufox") && !bid.includes("google-qr-sms");
          });
          const retryBtn = buttons.find((b) =>
            /try again|restart|重试|确定|ok|close|关闭/i.test(b.innerText || b.textContent || "")
          );
          return {
            hasError: true,
            text: text.slice(0, 150),
            dialogEl: el,
            retryBtn: retryBtn || null
          };
        }
      }

      const bodyText = document.body ? (document.body.innerText || document.body.textContent || "") : "";
      if (errorRegex.test(bodyText)) {
        return { hasError: true, text: "Something went wrong", dialogEl: null, retryBtn: null };
      }
    } catch {}

    return { hasError: false };
  }

  function applyCountryPrefixToPhoneInput(phoneInput, callingCode, countryCode) {
    if (!phoneInput) return;
    phoneInput.focus();
    const code = String(callingCode || "").trim();
    try {
      if (typeof window !== "undefined") {
        const iso = String(countryCode || "").trim().toUpperCase();
        const preset =
          (iso && COUNTRY_PRESETS[iso]) ||
          Object.values(COUNTRY_PRESETS).find((c) => c.calling === code) ||
          (code ? { code: iso, calling: code, nameZh: "已选", nameEn: "Selected" } : null);
        if (preset) {
          window.__camoufox_selected_country__ = preset;
        }
      }
    } catch {}
    let current = String(phoneInput.value || "").trim();
    // 移除已有的前缀 '+' 或非法非数字字符
    let cleaned = current.replace(/^\+\s*\d{1,4}\s*/, "").replace(/^[^\d]*/, "");
    const rawDigits = cleaned.replace(/[^\d]/g, "");
    if (code && rawDigits.startsWith(code) && rawDigits.length >= code.length + 7) {
      cleaned = rawDigits.slice(code.length);
    }
    if (!cleaned) {
      phoneInput.value = "+" + code + " ";
    } else {
      phoneInput.value = "+" + code + " " + cleaned;
    }
    phoneInput.dispatchEvent(new Event("input", { bubbles: true }));
    phoneInput.dispatchEvent(new Event("change", { bubbles: true }));
    try {
      phoneInput.dispatchEvent(new KeyboardEvent("keyup", { bubbles: true, key: " " }));
    } catch {}
  }

  function dismissSomethingWentWrongDialog(phoneInput) {
    try {
      const dialogs = document.querySelectorAll('[role="dialog"], [aria-modal="true"], .cdx-overlay');
      dialogs.forEach((d) => d.remove());
      document.querySelectorAll('[aria-hidden="true"]').forEach((el) => {
        if (!el.closest("#google-qr-sms-helper-panel")) {
          el.removeAttribute("aria-hidden");
        }
      });
      if (document.body) {
        document.body.style.overflow = "";
      }
    } catch {}

    if (phoneInput && (phoneInput.isConnected || phoneInput.parentElement)) {
      phoneInput.focus();
      let v = String(phoneInput.value || "").trim();
      const inferred = inferPhoneCountryByPrefix(v);
      if (!v.startsWith("+") && inferred) {
        applyCountryPrefixToPhoneInput(phoneInput, inferred.calling, inferred.code);
      } else if (!v.startsWith("+") && /^[2-9]\d{9}$/.test(v)) {
        applyCountryPrefixToPhoneInput(phoneInput, "1", "US");
      }
    }
  }

  function enhanceSomethingWentWrongDialog(err, phoneInput) {
    if (!err || !err.dialogEl) return;
    let fixBtn = document.getElementById("camoufox-dismiss-and-fix-btn");
    if (!fixBtn) {
      fixBtn = document.createElement("button");
      fixBtn.id = "camoufox-dismiss-and-fix-btn";
      fixBtn.type = "button";
      fixBtn.style.cssText =
        "background:#1a73e8;color:#fff;border:none;border-radius:6px;padding:8px 16px;font-size:13px;font-weight:600;cursor:pointer;margin-right:10px;box-shadow:0 1px 3px rgba(0,0,0,0.3);";
      const currentVal = phoneInput ? String(phoneInput.value || "").trim() : "";
      const inferred = inferPhoneCountryByPrefix(currentVal);
      const hintCode = inferred ? `+${inferred.calling}` : "+区号/+1";
      fixBtn.textContent = `🔄 关闭提示，修改号码 (自动补齐 ${hintCode} 重试)`;
      fixBtn.onclick = (e) => {
        e.preventDefault();
        e.stopPropagation();
        dismissSomethingWentWrongDialog(phoneInput);
      };

      const btnContainer = err.dialogEl.querySelector('.Ekjuhf, .dEOOab, [role="button"]')?.parentElement || err.dialogEl;
      if (err.retryBtn && err.retryBtn.parentElement) {
        err.retryBtn.parentElement.insertBefore(fixBtn, err.retryBtn);
      } else {
        btnContainer.appendChild(fixBtn);
      }
    }
  }

  function renderQuickCountryChips(phoneInput) {
    if (!phoneInput || (!phoneInput.isConnected && !phoneInput.parentElement)) return;
    let chipsBar = document.getElementById("google-qr-sms-country-chips");
    if (!chipsBar) {
      chipsBar = document.createElement("div");
      chipsBar.id = "google-qr-sms-country-chips";
      chipsBar.style.cssText =
        "display:flex;align-items:center;gap:6px;flex-wrap:wrap;margin:6px 0 10px 0;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;";

      const titleSpan = document.createElement("span");
      titleSpan.style.cssText = "font-size:12px;color:#9aa0a6;font-weight:600;margin-right:2px;";
      titleSpan.textContent = "快速切换国家/区号:";
      chipsBar.appendChild(titleSpan);

      const quickCountries = [
        { name: "🇮🇩 印尼 (+62)", calling: "62", code: "ID" },
        { name: "🇺🇸 美国 (+1)", calling: "1", code: "US" },
        { name: "🇨🇳 中国 (+86)", calling: "86", code: "CN" },
        { name: "🇯🇵 日本 (+81)", calling: "81", code: "JP" },
        { name: "🇬🇧 英国 (+44)", calling: "44", code: "GB" },
        { name: "🇭🇰 香港 (+852)", calling: "852", code: "HK" }
      ];

      for (const qc of quickCountries) {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.textContent = qc.name;
        btn.style.cssText =
          "background:rgba(255,255,255,0.08);border:1px solid rgba(255,255,255,0.2);color:#e8eaed;border-radius:14px;padding:3px 10px;font-size:11.5px;cursor:pointer;font-weight:500;transition:all 0.15s ease;";
        btn.onmouseover = () => { btn.style.background = "rgba(138,180,248,0.2)"; btn.style.borderColor = "#8ab4f8"; };
        btn.onmouseout = () => { btn.style.background = "rgba(255,255,255,0.08)"; btn.style.borderColor = "rgba(255,255,255,0.2)"; };
        btn.onclick = (e) => {
          e.preventDefault();
          e.stopPropagation();
          applyCountryPrefixToPhoneInput(phoneInput, qc.calling, qc.code);
        };
        chipsBar.appendChild(btn);
      }
    }

    const formEl = (typeof phoneInput.closest === "function" ? phoneInput.closest("form") : null) || phoneInput.parentElement;
    if (formEl && formEl.parentElement && chipsBar.parentElement !== formEl.parentElement) {
      formEl.parentElement.insertBefore(chipsBar, formEl);
    } else if (formEl && !chipsBar.parentElement) {
      formEl.insertBefore(chipsBar, formEl.firstChild);
    }
  }

  function handleRetryAndKeepDowngrade() {
    try {
      if (typeof sessionStorage !== "undefined") {
        sessionStorage.setItem("camoufox_qr_downgraded", "1");
      }
    } catch {}

    syncDowngraded(true);

    const err = detectSomethingWentWrong();
    if (err && err.retryBtn) {
      try {
        err.retryBtn.click();
      } catch {}
    }

    try {
      const targetObj = new URL(location.href);
      if (targetObj.pathname.includes("/signin/continue")) {
        history.back();
        return;
      }
      targetObj.pathname = targetObj.pathname.replace(/\/qrcode\/?$/, "").replace("/qrcode", "");
      targetObj.searchParams.set("idv_xdevice", "1");
      location.replace(targetObj.toString());
    } catch {
      const cleaned = location.href.replace(/\/qrcode\/?$/, "").replace("/qrcode", "");
      const sep = cleaned.includes("?") ? "&" : "?";
      location.replace(cleaned + sep + "idv_xdevice=1");
    }
  }

  let monitoredPhoneInput = null;

  function renderCountryHint(mismatch, phoneInput) {
    const panel = document.getElementById("google-qr-sms-helper-panel");
    let noticeEl = document.getElementById("google-qr-sms-country-notice");
    if (mismatch && mismatch.isMismatched) {
      if (!noticeEl && panel) {
        noticeEl = document.createElement("div");
        noticeEl.id = "google-qr-sms-country-notice";
        noticeEl.style.cssText =
          "background:#fef7e0;color:#b06000;border:1.5px solid #f9ab00;border-radius:8px;padding:9px 12px;font-size:12px;line-height:1.45;font-weight:600;box-shadow:0 2px 6px rgba(0,0,0,0.12);display:flex;align-items:flex-start;gap:6px;margin-top:4px;";
        const btn = document.getElementById("google-qr-sms-helper-btn");
        if (btn) {
          panel.insertBefore(noticeEl, btn);
        } else {
          panel.appendChild(noticeEl);
        }
      }
      if (noticeEl) {
        noticeEl.style.display = "flex";
        noticeEl.innerHTML = `<span style="font-size:14px;line-height:1.2;">⚠️</span><span>${mismatch.message}</span>`;
      }
    } else {
      if (noticeEl) {
        noticeEl.style.display = "none";
      }
    }

    let formHint = document.getElementById("google-qr-sms-country-form-hint");
    if (mismatch && mismatch.isMismatched && phoneInput && (phoneInput.isConnected || phoneInput.parentElement)) {
      if (!formHint) {
        formHint = document.createElement("div");
        formHint.id = "google-qr-sms-country-form-hint";
        formHint.style.cssText =
          "background:#fef7e0;color:#854900;border:1.5px solid #f9ab00;border-radius:8px;padding:10px 14px;margin:8px 0 12px 0;font-size:13px;line-height:1.4;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;font-weight:600;display:flex;flex-direction:column;gap:6px;box-shadow:0 2px 8px rgba(249,171,0,0.2);";
      }
      const rawVal = String(phoneInput.value || "").trim();
      const suggested = mismatch.suggestedCountry || inferPhoneCountryByPrefix(rawVal);
      const isUsCandidate = !rawVal.startsWith("+") && /^[2-9]\d{9}$/.test(rawVal);
      let autoFixHtml = "";
      let fixCalling = "1";
      let fixCode = "US";
      if (suggested && !rawVal.startsWith("+")) {
        fixCalling = suggested.calling;
        fixCode = suggested.code;
        const cleanDigits = rawVal.replace(/[^\d]/g, "");
        const localPart = cleanDigits.startsWith(fixCalling) ? cleanDigits.slice(fixCalling.length) : cleanDigits;
        autoFixHtml = `<button type="button" id="google-qr-sms-autofix-us-btn" style="background:#1a73e8;color:#fff;border:none;border-radius:6px;padding:6px 12px;font-size:12.5px;font-weight:600;cursor:pointer;align-self:flex-start;margin-top:2px;">✨ 识别为${suggested.nameZh}(+${fixCalling})号码？点击一键修正为: +${fixCalling} ${localPart}</button>`;
      } else if (isUsCandidate) {
        autoFixHtml = `<button type="button" id="google-qr-sms-autofix-us-btn" style="background:#1a73e8;color:#fff;border:none;border-radius:6px;padding:6px 12px;font-size:12.5px;font-weight:600;cursor:pointer;align-self:flex-start;margin-top:2px;">🇺🇸 识别为美国号码？点击一键修正为: +1 ${rawVal}</button>`;
      }
      formHint.innerHTML = `<div style="display:flex;align-items:center;gap:6px;"><span style="font-size:16px;">⚠️</span><span>${mismatch.message}</span></div>${autoFixHtml}`;
      
      const fixBtn = typeof formHint.querySelector === "function" ? formHint.querySelector("#google-qr-sms-autofix-us-btn") : null;
      if (fixBtn) {
        fixBtn.onclick = (e) => {
          e.preventDefault();
          e.stopPropagation();
          applyCountryPrefixToPhoneInput(phoneInput, fixCalling, fixCode);
        };
      }

      const formEl = (typeof phoneInput.closest === "function" ? phoneInput.closest("form") : null) || phoneInput.parentElement;
      if (formEl && formEl.parentElement && formHint.parentElement !== formEl.parentElement) {
        formEl.parentElement.insertBefore(formHint, formEl);
      } else if (formEl && !formHint.parentElement) {
        formEl.insertBefore(formHint, formEl.firstChild);
      }
      formHint.style.display = "flex";
    } else {
      if (formHint) {
        formHint.style.display = "none";
      }
    }
  }

  function setupPhoneInputMonitor() {
    const phoneInput = document.querySelector(
      'input[type="tel"], input#phoneNumberId, input[name="phoneNumber"], input[autocomplete="tel"], input[aria-label*="phone" i], input[aria-label*="电话" i], input[aria-label*="手机" i]'
    );
    if (!phoneInput) {
      renderCountryHint({ isMismatched: false }, null);
      return;
    }

    renderQuickCountryChips(phoneInput);

    function handleInput() {
      const countryInfo = detectSelectedCountry();
      const mismatch = checkPhoneCountryMismatch(phoneInput.value, countryInfo);
      renderCountryHint(mismatch, phoneInput);
    }

    if (monitoredPhoneInput !== phoneInput) {
      monitoredPhoneInput = phoneInput;
      if (typeof phoneInput.addEventListener === "function") {
        phoneInput.addEventListener("input", handleInput);
        phoneInput.addEventListener("change", handleInput);
        phoneInput.addEventListener("paste", () => setTimeout(handleInput, 50));
        phoneInput.addEventListener("keyup", handleInput);
      }
    }
    handleInput();
  }

  function setSafeText(el, text) {
    if (el && el.textContent !== text) {
      el.textContent = text;
    }
  }

  function setSafeHtml(el, html) {
    if (el && el.innerHTML !== html) {
      el.innerHTML = html;
    }
  }

  function setSafeDisplay(el, display) {
    if (el && el.style && el.style.display !== display) {
      el.style.display = display;
    }
  }

  const currentPath = location.pathname.toLowerCase();
  const isQrPage = currentPath.includes("/qrcode");

  if (isQrPage) {
    try {
      if (typeof sessionStorage !== "undefined") {
        sessionStorage.removeItem("camoufox_qr_downgraded");
      }
    } catch {}
    syncDowngraded(false);
  } else if (checkIsDowngraded()) {
    try {
      if (typeof sessionStorage !== "undefined") {
        sessionStorage.setItem("camoufox_qr_downgraded", "1");
      }
    } catch {}
    syncDowngraded(true);
  } else {
    // Top-level /continue or /challenge/iap without idv_xdevice: purge stale state
    try {
      if (typeof sessionStorage !== "undefined") {
        sessionStorage.removeItem("camoufox_qr_downgraded");
      }
    } catch {}
    syncDowngraded(false);
  }

  // When login completes or user navigates to Cloud Console outside challenge
  if (isCloudConsole && !location.pathname.includes("/challenge")) {
    try {
      if (typeof sessionStorage !== "undefined") {
        sessionStorage.removeItem("camoufox_qr_downgraded");
      }
    } catch {}
    syncDowngraded(false);
  }

  function isVerificationStage() {
    if (isCloudConsole) return true;
    const path = location.pathname.toLowerCase();
    if (
      path.includes("/challenge/iap") ||
      path.includes("/challenge/ipp") ||
      path.includes("/challenge/dpv") ||
      path.includes("/challenge/selection") ||
      path.includes("/devicephoneverification") ||
      path.includes("/uplevelingstep")
    ) {
      return true;
    }
    if (document.querySelector('img[src*="devicephoneverification"], img[src*="data:image"], canvas, svg, [aria-label*="QR" i], [aria-label*="二维码" i], [data-qr]')) {
      return true;
    }
    const txt = document.body ? (document.body.innerText || "") : "";
    if (/g\.co\/verify|devicephoneverification|使用手机扫码|使用手机|Scan with your phone|扫码/i.test(txt)) {
      return true;
    }
    return false;
  }

  let isDowngrading = false;

  function updatePanelState() {
    const panel = document.getElementById("google-qr-sms-helper-panel");
    if (!panel) return;
    const statusEl = document.getElementById("google-qr-sms-helper-status");
    const btn = document.getElementById("google-qr-sms-helper-btn");
    if (!statusEl || !btn) return;

    if (isDowngrading) {
      return;
    }

    if (isCloudConsole) {
      setSafeText(statusEl, "第一步：点击右上角终端图标 [>_] 唤出 Verify 弹窗，或点击下方按钮自动唤起");
      setSafeDisplay(btn, "block");
      btn.disabled = false;
      setSafeText(btn, "1. 自动点击 Cloud Shell 终端图标");
      btn.onclick = () => {
        const shellBtn = document.querySelector(
          'button[aria-label*="Cloud Shell" i], button[mattooltip*="Cloud Shell" i], [id*="cloudshell" i], [data-tourid="cloudshell-button"]'
        );
        if (shellBtn) {
          shellBtn.click();
          setSafeText(statusEl, "✅ 已点击终端图标，等待底部弹出 Verify 按钮...");
          let checkCount = 0;
          const verifyTimer = setInterval(() => {
            checkCount++;
            const allBtns = Array.from(document.querySelectorAll("button, a"));
            const verifyBtn = allBtns.find((b) => {
              const t = (b.textContent || "").trim();
              return t === "Verify" || t === "验证" || t === "Verify identity";
            });
            if (verifyBtn) {
              clearInterval(verifyTimer);
              verifyBtn.click();
              setSafeText(statusEl, "✅ 已自动点击 Verify 按钮！");
            } else if (checkCount > 15) {
              clearInterval(verifyTimer);
              setSafeText(statusEl, "⚠️ 未自动弹出 Verify 按钮，请查看右下角终端弹窗并手动点击 Verify");
            }
          }, 800);
        } else {
          setSafeText(statusEl, "⚠️ 未找到终端按钮，请手动点击右上角 [>_] 图标");
        }
      };
      return;
    }

    const isDowngraded = checkIsDowngraded();
    syncDowngraded(isDowngraded);

    if (isDowngraded) {
      setupPhoneInputMonitor();
      const err = detectSomethingWentWrong();
      const countryInfo = detectSelectedCountry();

      if (err.hasError) {
        enhanceSomethingWentWrongDialog(err, monitoredPhoneInput);
        setSafeHtml(
          statusEl,
          `<div style="background:rgba(217,48,37,0.22);border:1px solid #ea4335;border-radius:8px;padding:9px 12px;margin-bottom:6px;color:#fff;">` +
          `<b style="color:#ff8a80;font-size:13px;">❌ 检测到 Google 报错：Something went wrong</b><br/>` +
          `<span style="font-size:11.5px;color:#fce8e6;line-height:1.45;display:block;margin-top:4px;">` +
          `常见原因：手机号国家代码不匹配（如日本+81下输入了+1号码）、或该号码已被风控限制。<br/>` +
          `建议：点击下方【关闭报错并修改号码】，输入带 +1 的完整号码重新提交。` +
          `</span></div>`
        );
        setSafeDisplay(btn, "block");
        btn.disabled = false;
        btn.style.background = "#ea4335";
        btn.style.color = "#fff";
        setSafeText(btn, "🔄 一键重试 / 刷新并保持降级");
        btn.onclick = handleRetryAndKeepDowngrade;
        return;
      }

      setSafeHtml(
        statusEl,
        `✅ <b>已成功切换为短信验证</b><br/>` +
        `当前环境：<span style="color:#8ab4f8;font-weight:600;">${countryInfo.nameZh}代理 (+${countryInfo.calling})</span><br/>` +
        `<span style="font-size:11px;opacity:0.9;">请在页面表单中输入手机号码 / 6位验证码完成验证。若使用其他地区号码，请点击国旗图标切换国家。</span>`
      );

      setSafeDisplay(btn, "block");
      btn.disabled = false;
      btn.style.background = "rgba(255,255,255,0.18)";
      btn.style.color = "#fff";
      setSafeText(btn, "🔄 刷新并保持短信降级");
      btn.onclick = handleRetryAndKeepDowngrade;
      return;
    }

    // QR presentation or pre-downgrade challenge stage
    try {
      if (typeof sessionStorage !== "undefined") {
        sessionStorage.removeItem("camoufox_qr_downgraded");
      }
    } catch {}

    const existingNotice = document.getElementById("google-qr-sms-country-notice");
    if (existingNotice) existingNotice.style.display = "none";
    const existingFormHint = document.getElementById("google-qr-sms-country-form-hint");
    if (existingFormHint) existingFormHint.style.display = "none";

    setSafeText(statusEl, "已就绪：点击下方按钮一键注入 [3,null,4] 降级为短信接收验证码");
    setSafeDisplay(btn, "block");
    btn.disabled = false;
    btn.style.background = "#fff";
    btn.style.color = "#1a73e8";
    setSafeText(btn, "⚡ 一键降级到短信选择框");
    btn.onclick = runDowngrade;
  }

  function createOrGetPanel() {
    let panel = document.getElementById("google-qr-sms-helper-panel");
    if (panel) {
      updatePanelState();
      return panel;
    }

    panel = document.createElement("div");
    panel.id = "google-qr-sms-helper-panel";
    panel.style.cssText =
      "position:fixed;bottom:24px;right:24px;z-index:2147483647;background:#1a73e8;color:#fff;padding:14px 18px;border-radius:12px;box-shadow:0 6px 20px rgba(0,0,0,0.35);font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;font-size:13px;display:flex;flex-direction:column;gap:10px;min-width:260px;max-width:360px;border:1px solid rgba(255,255,255,0.25);";

    const header = document.createElement("div");
    header.style.cssText = "font-weight:700;font-size:14px;display:flex;justify-content:space-between;align-items:center;letter-spacing:0.2px;";
    
    const titleSpan = document.createElement("span");
    titleSpan.innerHTML = "⚡ Google 验证降级助手 <span style='font-size:11px;opacity:0.85;font-weight:400;'>v1.1</span>";
    header.appendChild(titleSpan);

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.textContent = "✕";
    closeBtn.title = "关闭面板";
    closeBtn.style.cssText = "background:none;border:none;color:#fff;font-size:14px;cursor:pointer;opacity:0.8;padding:0 4px;line-height:1;";
    closeBtn.onclick = () => { panel.style.display = "none"; };
    header.appendChild(closeBtn);

    panel.appendChild(header);

    const statusEl = document.createElement("div");
    statusEl.id = "google-qr-sms-helper-status";
    statusEl.style.cssText = "font-size:12px;color:#e8f0fe;word-break:break-word;line-height:1.45;";
    panel.appendChild(statusEl);

    const btn = document.createElement("button");
    btn.type = "button";
    btn.id = "google-qr-sms-helper-btn";
    btn.style.cssText =
      "background:#fff;color:#1a73e8;border:none;padding:9px 14px;border-radius:8px;font-weight:700;cursor:pointer;font-size:13px;box-shadow:0 2px 6px rgba(0,0,0,0.15);transition:all 0.2s;";
    btn.onmouseover = () => { btn.style.opacity = "0.92"; };
    btn.onmouseout = () => { btn.style.opacity = "1"; };
    panel.appendChild(btn);

    (document.body || document.documentElement).appendChild(panel);
    updatePanelState();
    return panel;
  }

  function checkAndMount() {
    const existing = document.getElementById("google-qr-sms-helper-panel");
    if (!existing) {
      if (isVerificationStage()) {
        createOrGetPanel();
      }
    } else {
      updatePanelState();
    }
  }

  // Initial check & continuous monitoring
  checkAndMount();
  if (document.readyState !== "complete") {
    window.addEventListener("load", checkAndMount, { once: true });
  }

  let debounceTimer = null;
  function scheduleCheck() {
    if (debounceTimer) return;
    debounceTimer = setTimeout(() => {
      debounceTimer = null;
      checkAndMount();
    }, 150);
  }

  const observer = new MutationObserver((mutations) => {
    let relevant = false;
    for (const m of mutations) {
      const target = m.target;
      if (!target) continue;
      if (target.id === "google-qr-sms-helper-panel" || (target.closest && target.closest("#google-qr-sms-helper-panel"))) {
        continue;
      }
      relevant = true;
      break;
    }
    if (relevant) {
      scheduleCheck();
    }
  });

  try {
    observer.observe(document.documentElement, { childList: true, subtree: true });
  } catch {}

  const pollTimer = setInterval(() => {
    scheduleCheck();
  }, 1000);

  window.addEventListener("unload", () => {
    clearInterval(pollTimer);
    if (debounceTimer) clearTimeout(debounceTimer);
    try { observer.disconnect(); } catch {}
  }, { once: true });

  function tryFindQrUrlNow() {
    // 1. Try BarcodeDetector if natively supported
    if ("BarcodeDetector" in window) {
      try {
        const detector = new BarcodeDetector({ formats: ["qr_code"] });
        const mediaEls = Array.from(document.querySelectorAll("img, canvas"));
        for (const el of mediaEls) {
          if (el.clientWidth > 40 && el.clientHeight > 40) {
            const c = document.createElement("canvas");
            c.width = el.naturalWidth || el.clientWidth || 300;
            c.height = el.naturalHeight || el.clientHeight || 300;
            const ctx = c.getContext("2d");
            ctx.fillStyle = "#fff";
            ctx.fillRect(0, 0, c.width, c.height);
            ctx.drawImage(el, 0, 0, c.width, c.height);
            const codes = detector.detect(c);
            if (codes && codes.length > 0 && codes[0].rawValue) {
              return codes[0].rawValue;
            }
          }
        }
      } catch (e) {}
    }

    // 2. Try jsQR pure JS QR decoder
    const jsqrFn = window.jsQR || (typeof jsQR === "function" ? jsQR : null);
    if (typeof jsqrFn === "function") {
      const mediaEls = Array.from(document.querySelectorAll("img, canvas"));
      for (const el of mediaEls) {
        try {
          if (el.clientWidth > 40 && el.clientHeight > 40) {
            let imgData = null;
            if (el.tagName.toLowerCase() === "canvas") {
              const ctx = el.getContext("2d");
              if (ctx) {
                try { imgData = ctx.getImageData(0, 0, el.width, el.height); } catch {}
              }
            }
            if (!imgData) {
              const c = document.createElement("canvas");
              c.width = el.naturalWidth || el.clientWidth || 300;
              c.height = el.naturalHeight || el.clientHeight || 300;
              const ctx = c.getContext("2d");
              ctx.fillStyle = "#fff";
              ctx.fillRect(0, 0, c.width, c.height);
              ctx.drawImage(el, 0, 0, c.width, c.height);
              imgData = ctx.getImageData(0, 0, c.width, c.height);
            }
            if (imgData) {
              const code = jsqrFn(imgData.data, imgData.width, imgData.height, {
                inversionAttempts: "dontInvert"
              });
              if (code && code.data) {
                return code.data;
              }
            }
          }
        } catch (e) {}
      }
    }

    // 3. Attribute fallback (src, href, data-url)
    const attrEl = document.querySelector('[src*="devicephoneverification" i], [href*="devicephoneverification" i], [data-url*="devicephoneverification" i]');
    if (attrEl) {
      const val = attrEl.getAttribute("src") || attrEl.getAttribute("href") || attrEl.getAttribute("data-url");
      if (val && val.includes("devicephoneverification/begin")) {
        return val.startsWith("http") ? val : ("https://accounts.google.com" + (val.startsWith("/") ? "" : "/") + val);
      }
    }

    // 4. Raw text and DOM HTML fallback (fast path even before canvas paints)
    const bodyText = document.body ? (document.body.innerText || "") : "";
    const shortTextMatch = bodyText.match(/g\.co\/verify\/[A-Za-z0-9_-]+/);
    if (shortTextMatch) {
      return "https://" + shortTextMatch[0];
    }

    const rawHtml = document.documentElement ? document.documentElement.innerHTML : "";
    const cleanHtml = rawHtml.replace(/\\u002f/gi, "/").replace(/\\\//g, "/");

    const m = cleanHtml.match(/https:\/\/accounts\.google\.com\/devicephoneverification\/begin\?[^"'\s<>]+/);
    if (m) {
      return m[0].replace(/\\u003d/g, "=").replace(/\\u0026/g, "&");
    }

    const shortHtmlMatch = cleanHtml.match(/https:\/\/g\.co\/verify\/[A-Za-z0-9_-]+/);
    if (shortHtmlMatch) {
      return shortHtmlMatch[0];
    }

    return null;
  }

  async function extractQrUrlFromPage(maxWaitMs = 8000) {
    const directUrl = tryFindQrUrlNow();
    if (directUrl) return directUrl;

    const statusEl = document.getElementById("google-qr-sms-helper-status");
    if (statusEl) {
      setSafeText(statusEl, "⏳ 正在等待 Google 二维码生成并自动降级...");
    }

    const start = Date.now();
    while (Date.now() - start < maxWaitMs) {
      await new Promise((r) => setTimeout(r, 300));
      const url = tryFindQrUrlNow();
      if (url) return url;
    }

    throw new Error("未能在当前页面识别到二维码，请确认页面是否已完全加载二维码图案后再点击");
  }

  // In-page fallback implementation of downgrade RPCs if extension is absent or unresponsive
  async function performInPageDowngrade(qrUrl) {
    let targetUrl = qrUrl;

    if (targetUrl.includes("g.co/verify/")) {
      if (typeof window.__camoufox_resolve_qr_target__ === "function") {
        try {
          targetUrl = await window.__camoufox_resolve_qr_target__(qrUrl);
        } catch {}
      }
      if (targetUrl.includes("g.co/verify/")) {
        const shortResp = await fetch(targetUrl, { credentials: "include" });
        if (shortResp.url && shortResp.url.includes("devicephoneverification/begin")) {
          targetUrl = shortResp.url;
        } else {
          const shortHtml = await shortResp.text();
          const sm = shortHtml.match(/devicephoneverification\/begin\?[^"'\s<>]+/);
          if (sm) {
            targetUrl = "https://accounts.google.com/" + sm[0]
              .replace(/\\u003d/g, "=")
              .replace(/\\u0026/g, "&")
              .replace(/&quot;.*$/, "");
          }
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
    return { ok: true, rid, ydResp, tl };
  }

  async function runDowngrade() {
    isDowngrading = true;
    const statusEl = document.getElementById("google-qr-sms-helper-status");
    const btn = document.getElementById("google-qr-sms-helper-btn");
    try {
      if (btn) {
        btn.disabled = true;
        setSafeText(btn, "正在识别二维码...");
      }
      const qrUrl = await extractQrUrlFromPage();
      setSafeText(statusEl, "已提取二维码，正在后台注入 [3,null,4]...");

      let res = null;
      if (runtimeApi && runtimeApi.runtime && typeof runtimeApi.runtime.sendMessage === "function") {
        try {
          res = await new Promise((resolve) => {
            runtimeApi.runtime.sendMessage({ action: "downgradeQr", qrUrl }, (reply) => {
              if (runtimeApi.runtime && runtimeApi.runtime.lastError) {
                resolve(null);
              } else {
                resolve(reply);
              }
            });
          });
        } catch {
          res = null;
        }
      }

      // If extension background didn't succeed, execute in-page fallback!
      if (!res || !res.ok) {
        res = await performInPageDowngrade(qrUrl);
      }

      if (!res || !res.ok) {
        throw new Error(res ? res.error : "降级请求失败");
      }
      if (!res.ydResp || !res.ydResp.includes("[3,null,4]")) {
        isDowngrading = false;
        setSafeText(statusEl, "⚠️ 服务端响应未包含 [3,null,4]: " + String(res.ydResp || "").slice(0, 80));
        if (btn) {
          btn.disabled = false;
          setSafeText(btn, "重试一键降级");
        }
        return;
      }

      setSafeText(statusEl, "✅ [3,null,4] 注入成功！正在跳转短信验证页...");

      try {
        sessionStorage.setItem("camoufox_qr_downgraded", "1");
      } catch {}

      syncDowngraded(true);

      const params = new URLSearchParams(location.search);
      let cont = params.get("continue") || "";
      let targetUrl = "";
      const activeTL = params.get("TL") || params.get("tl") || res.tl || "";
      const currentPathLower = location.pathname.toLowerCase();
      const isAlreadyChallengeIap = currentPathLower.includes("/challenge/iap");

      if (!isAlreadyChallengeIap && cont && cont.includes("/uplevelingstep/")) {
        try {
          const contObj = new URL(cont, location.origin);
          contObj.pathname = contObj.pathname.replace(/\/qrcode\/?$/, "").replace("/qrcode", "");
          if (activeTL) {
            contObj.searchParams.delete("tl");
            contObj.searchParams.set("TL", activeTL);
          }
          if (params.get("cid")) contObj.searchParams.set("cid", params.get("cid"));
          if (params.get("flowName")) contObj.searchParams.set("flowName", params.get("flowName"));
          if (params.get("sarp")) contObj.searchParams.set("sarp", params.get("sarp"));
          if (params.get("scc")) contObj.searchParams.set("scc", params.get("scc"));
          contObj.searchParams.set("authuser", "0");
          contObj.searchParams.set("idv_xdevice", "1");
          targetUrl = contObj.toString();
        } catch {
          let cleanedCont = cont.replace(/\/qrcode\/?$/, "").replace("/qrcode", "");
          const sep = cleanedCont.includes("?") ? "&" : "?";
          targetUrl = cleanedCont + sep + "idv_xdevice=1";
        }
      } else {
        try {
          const targetObj = new URL(location.href);
          targetObj.pathname = targetObj.pathname.replace(/\/qrcode\/?$/, "").replace("/qrcode", "");
          if (activeTL) {
            targetObj.searchParams.delete("tl");
            targetObj.searchParams.set("TL", activeTL);
          }
          if (!targetObj.searchParams.has("cid")) targetObj.searchParams.set("cid", "1");
          if (!targetObj.searchParams.has("flowName") && params.get("flowName")) {
            targetObj.searchParams.set("flowName", params.get("flowName"));
          }
          if (!targetObj.searchParams.has("sarp") && params.get("sarp")) {
            targetObj.searchParams.set("sarp", params.get("sarp"));
          }
          if (!targetObj.searchParams.has("scc") && params.get("scc")) {
            targetObj.searchParams.set("scc", params.get("scc"));
          }
          targetObj.searchParams.set("idv_xdevice", "1");
          targetUrl = targetObj.toString();
        } catch {
          let cleanedHref = location.href.replace(/\/qrcode\/?$/, "").replace("/qrcode", "");
          const sep = cleanedHref.includes("?") ? "&" : "?";
          targetUrl = cleanedHref + sep + "idv_xdevice=1";
        }
      }
      location.replace(targetUrl);
    } catch (e) {
      isDowngrading = false;
      setSafeText(statusEl, "❌ " + (e?.message || e));
      if (btn) {
        btn.disabled = false;
        setSafeText(btn, "重试一键降级");
      }
    }
  }

  if (typeof window !== "undefined") {
    window.__googleQrSmsHelper = {
      detectSelectedCountry,
      inferPhoneCountryByPrefix,
      checkPhoneCountryMismatch,
      detectSomethingWentWrong,
      dismissSomethingWentWrongDialog,
      applyCountryPrefixToPhoneInput,
      renderQuickCountryChips,
      handleRetryAndKeepDowngrade,
      updatePanelState,
      renderCountryHint,
      setupPhoneInputMonitor
    };
  }
})();
