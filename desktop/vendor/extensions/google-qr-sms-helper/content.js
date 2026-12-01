(() => {
  // Read-only on-demand QR extractor invoked exclusively via tabs.executeScript from toolbar popup.
  // Zero page DOM writes, zero global variables, zero prototype or web storage touches.
  const qrRe = /https:\/\/(?:accounts\.google\.com\/devicephoneverification|g\.co\/verify)\/[^\s"'<>]+/i;
  const XLINK_NS = "http://www.w3.org/1999/xlink";

  const absolutize = (value) => {
    const raw = String(value || "").trim();
    if (!raw) return "";
    if (/^https?:\/\//i.test(raw)) return raw;
    if (raw.startsWith("//")) return `https:${raw}`;
    return `https://accounts.google.com${raw.startsWith("/") ? "" : "/"}${raw}`;
  };

  const matchUrl = (value) => {
    const abs = absolutize(value);
    const m = abs.match(qrRe);
    return m ? m[0] : null;
  };

  // 1. Explicit links rendered anywhere in the page (including <svg><a> link nodes).
  for (const a of document.querySelectorAll("a[href]")) {
    const hit = matchUrl(a.href || a.getAttribute("href") || "");
    if (hit) return hit;
  }

  // 2. SVG fallback: QR widgets are frequently <svg><image href|xlink:href="..."> or <use> nodes.
  //    The verification payload URL is frequently carried in the reference itself.
  const svgRefSelectors = ["svg image", "svg use", "svg a", "svg [href]", "svg [xlink\\:href]"];
  for (const sel of svgRefSelectors) {
    let nodes = [];
    try {
      nodes = document.querySelectorAll(sel);
    } catch {
      continue;
    }
    for (const node of nodes) {
      const raw =
        node.getAttribute?.("href") ||
        node.getAttributeNS?.(XLINK_NS, "href") ||
        node.getAttribute?.("xlink:href") ||
        node.getAttribute?.("data-url") ||
        "";
      const hit = matchUrl(raw);
      if (hit) return hit;
    }
  }

  const decodeFn = typeof jsQR === "function" ? jsQR : null;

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

  // 3. Raster fallback for <img> bitmaps.
  if (decodeFn) {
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

    // 4. Raster fallback for <canvas> bitmaps.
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
  }

  // 5. Text fallback: the "can't scan the code?" link (and Google's inline scripts) carry the
  //    verification URL as plain text when no raster or SVG reference is present.
  const textSources = [];
  try {
    if (document.body && typeof document.body.innerText === "string") textSources.push(document.body.innerText);
  } catch {}
  try {
    if (document.documentElement && typeof document.documentElement.innerHTML === "string") {
      textSources.push(document.documentElement.innerHTML);
    }
  } catch {}

  for (const text of textSources) {
    const cleaned = String(text)
      .replace(/\\u002f/gi, "/")
      .replace(/\\u003d/gi, "=")
      .replace(/\\u0026/gi, "&")
      .replace(/\\\//g, "/");
    const direct = cleaned.match(qrRe);
    if (direct) return direct[0];
    const shortLink = cleaned.match(/g\.co\/verify\/[A-Za-z0-9_-]+/);
    if (shortLink) return `https://${shortLink[0]}`;
  }

  return null;
})();
