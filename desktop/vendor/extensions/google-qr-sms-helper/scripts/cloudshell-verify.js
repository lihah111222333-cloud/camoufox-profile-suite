// On-demand companion for scripts/cloudshell-open.js: clicks the "Verify" entry that the Cloud
// Shell terminal reveals, which opens Google's cross-device QR verification window.
// Still no automatic content_script and no DOM mutation beyond a single .click().
(() => {
  if (location.hostname !== "console.cloud.google.com") {
    return { ok: false, reason: "not_cloud_console" };
  }
  const candidates = Array.from(document.querySelectorAll('button, a, [role="button"]'));
  const isVerify = (el) => {
    const text = (el.textContent || "").trim();
    if (/^verify$/i.test(text)) return true;
    const label = (el.getAttribute("aria-label") || "").trim();
    return /^verify$/i.test(label);
  };
  const target = candidates.find(isVerify);
  if (!target) return { ok: false, reason: "no_verify_button" };
  if (target.disabled) return { ok: false, reason: "verify_disabled" };
  target.click();
  return { ok: true, clicked: "verify" };
})();
