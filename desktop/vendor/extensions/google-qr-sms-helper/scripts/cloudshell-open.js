// On-demand Cloud Shell entry helper (upstream v1.1.0 "Cloud Shell Helper").
// Injected exclusively from the toolbar popup through tabs.executeScript on a user gesture:
// there is NO automatic content_script, so console.cloud.google.com stays untouched until asked.
// Read-only apart from the single .click() that opens the Cloud Shell terminal, which is what
// makes Google render the "Verify" entry that starts the uplevelingstep verification flow.
(() => {
  if (location.hostname !== "console.cloud.google.com") {
    return { ok: false, reason: "not_cloud_console" };
  }
  const selectors = [
    'button[aria-label*="Cloud Shell"]',
    'button[mattooltip*="Cloud Shell"]',
    '[id*="cloudshell"] button',
    '[id*="cloudshell"]'
  ];
  let target = null;
  for (const selector of selectors) {
    try {
      const el = document.querySelector(selector);
      if (el) {
        target = el;
        break;
      }
    } catch {}
  }
  if (!target) return { ok: false, reason: "no_cloud_shell_button" };
  const clickable = (target.closest && target.closest('button, a, [role="button"]')) || target;
  if (typeof clickable.click !== "function") return { ok: false, reason: "no_cloud_shell_button" };
  clickable.click();
  return { ok: true, clicked: "cloud-shell" };
})();
