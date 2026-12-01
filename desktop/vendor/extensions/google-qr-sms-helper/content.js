(() => {
  // Read-only on-demand QR extractor invoked exclusively via tabs.executeScript from toolbar popup.
  // Zero page DOM writes, zero global variables, zero prototype or web storage touches.
  const qrRe = /https:\/\/(?:accounts\.google\.com\/devicephoneverification|g\.co\/verify)\/[^\s"'<>]+/i;

  for (const a of document.querySelectorAll("a[href]")) {
    const href = a.href || a.getAttribute("href") || "";
    const m = href.match(qrRe);
    if (m) return m[0];
  }

  const decodeFn = typeof jsQR === "function" ? jsQR : null;
  if (!decodeFn) return null;

  const tryDecodePixels = (ctx, w, h) => {
    try {
      const imgData = ctx.getImageData(0, 0, w, h);
      const hit = decodeFn(imgData.data, w, h, { inversionAttempts: "attemptBoth" });
      if (hit && hit.data && qrRe.test(hit.data)) {
        return hit.data;
      }
    } catch {}
    return null;
  };

  for (const img of document.querySelectorAll("img")) {
    const w = img.naturalWidth || img.clientWidth || 0;
    const h = img.naturalHeight || img.clientHeight || 0;
    if (w < 64 || h < 64 || w > 2048 || h > 2048) continue;
    for (const pad of [0, 24]) {
      const cw = w + pad * 2;
      const ch = h + pad * 2;
      const canvas = document.createElement("canvas");
      canvas.width = cw;
      canvas.height = ch;
      const ctx = canvas.getContext("2d");
      if (!ctx) continue;
      ctx.fillStyle = "#ffffff";
      ctx.fillRect(0, 0, cw, ch);
      try {
        ctx.drawImage(img, pad, pad, w, h);
      } catch {
        continue;
      }
      const decoded = tryDecodePixels(ctx, cw, ch);
      if (decoded) return decoded;
    }
  }

  for (const c of document.querySelectorAll("canvas")) {
    const w = c.width || 0;
    const h = c.height || 0;
    if (w < 64 || h < 64 || w > 2048 || h > 2048) continue;
    const copy = document.createElement("canvas");
    copy.width = w + 48;
    copy.height = h + 48;
    const ctx = copy.getContext("2d");
    if (!ctx) continue;
    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, copy.width, copy.height);
    try {
      ctx.drawImage(c, 24, 24, w, h);
    } catch {
      continue;
    }
    const decoded = tryDecodePixels(ctx, copy.width, copy.height);
    if (decoded) return decoded;
  }

  return null;
})();
