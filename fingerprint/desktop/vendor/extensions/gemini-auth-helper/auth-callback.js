// Reads only this Google hand-off document's URL, never forms or credentials.
(() => {
  if (window.top !== window) return;
  const ext = globalThis.browser || globalThis.chrome;
  try {
    const p = ext.runtime.sendMessage({ type: 'GEMINI_GOOGLE_HANDOFF', url: location.href });
    if (p?.catch) p.catch(() => {});
  } catch {}
})();
