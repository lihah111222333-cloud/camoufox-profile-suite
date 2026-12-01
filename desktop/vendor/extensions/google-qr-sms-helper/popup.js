(() => {
  const runtimeApi = typeof browser !== "undefined" ? browser : chrome;
  const btn = document.getElementById("run-btn");
  const statusEl = document.getElementById("status");

  if (!btn || !statusEl) return;

  btn.addEventListener("click", () => {
    btn.disabled = true;
    statusEl.textContent = "Scanning QR challenge...";
    runtimeApi.runtime.sendMessage({ action: "downgradeActiveTab" }, (resp) => {
      const err = runtimeApi.runtime.lastError;
      btn.disabled = false;
      if (err) {
        statusEl.textContent = err.message || "Extension error";
        return;
      }
      if (resp && resp.ok) {
        statusEl.textContent = "Switched to SMS verification.";
        setTimeout(() => window.close(), 700);
      } else {
        statusEl.textContent = (resp && resp.error) || "No Google QR code found on active tab.";
      }
    });
  });
})();
