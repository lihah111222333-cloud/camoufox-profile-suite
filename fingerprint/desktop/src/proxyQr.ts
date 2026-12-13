// SPDX-License-Identifier: AGPL-3.0-or-later
// Mobile QR code URI builders for SOCKS5 (and HTTP/HTTPS) proxies.

export type ProxyQrFormat = "shadowrocket" | "standard";

export interface ProxyQrInput {
  kind: string;
  host: string;
  port: number;
  username?: string | null;
  password?: string | null;
  name?: string | null;
}

/** Normalized proxy protocol family for QR sharing. WireGuard uses full .conf files, not URI QR links. */
export function normalizeQrProxyKind(kind: string | null | undefined): "socks5" | "http" | "https" | null {
  const k = String(kind ?? "").trim().toLowerCase();
  if (k === "socks5" || k === "socks5h" || k === "socks") return "socks5";
  if (k === "http") return "http";
  if (k === "https") return "https";
  return null;
}

export function isQrSupportedProxyKind(kind: string | null | undefined): boolean {
  return normalizeQrProxyKind(kind) !== null;
}

function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

function formatHostPort(host: string, port: number): string | null {
  const trimmedHost = String(host ?? "").trim();
  const numericPort = Number(port);
  if (!trimmedHost || !Number.isInteger(numericPort) || numericPort < 1 || numericPort > 65535) {
    return null;
  }
  const formattedHost =
    trimmedHost.includes(":") && !trimmedHost.startsWith("[")
      ? `[${trimmedHost}]`
      : trimmedHost;
  return `${formattedHost}:${numericPort}`;
}

/**
 * Build a scannable mobile proxy URI:
 * - "shadowrocket": `socks://BASE64(user:pass@host:port)#remark` (Shadowrocket / v2rayNG / Potatso / Karing)
 * - "standard": `socks5://user:pass@host:port#remark` (NekoBox / SagerNet / Hiddify / Sing-box / generic clients)
 */
export function buildProxyShareUri(
  proxy: ProxyQrInput,
  format: ProxyQrFormat = "shadowrocket",
  remarkOverride?: string | null,
): string | null {
  const kind = normalizeQrProxyKind(proxy.kind);
  if (!kind) return null;
  const hostPort = formatHostPort(proxy.host, proxy.port);
  if (!hostPort) return null;

  const user = proxy.username ?? "";
  const pass = proxy.password ?? "";
  const hasAuth = user.length > 0 || pass.length > 0;
  const remark = String(remarkOverride ?? proxy.name ?? "").trim();
  const fragment = remark ? `#${encodeURIComponent(remark)}` : "";

  if (format === "shadowrocket") {
    const scheme = kind === "socks5" ? "socks" : kind;
    const raw = hasAuth ? `${user}:${pass}@${hostPort}` : hostPort;
    return `${scheme}://${encodeUtf8Base64(raw)}${fragment}`;
  }

  const auth = hasAuth ? `${encodeURIComponent(user)}:${encodeURIComponent(pass)}@` : "";
  return `${kind}://${auth}${hostPort}${fragment}`;
}

/** Build `host:port:user:pass` (or `host:port` when unauthenticated) for one-click copy. */
export function buildProxyPlainLine(proxy: ProxyQrInput): string | null {
  const hostPort = formatHostPort(proxy.host, proxy.port);
  if (!hostPort) return null;
  const user = proxy.username ?? "";
  const pass = proxy.password ?? "";
  if (user.length > 0 || pass.length > 0) {
    return `${hostPort}:${user}:${pass}`;
  }
  return hostPort;
}
