// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useEffect, useMemo, useRef, useState } from "react";
import { api, type LocalProxy, type Origin, type ProxySummary } from "../api";
import { flag } from "../flag";
import { useI18n } from "../i18n";
import {
  buildProxyPlainLine,
  buildProxyShareUri,
  normalizeQrProxyKind,
  type ProxyQrFormat,
} from "../proxyQr";
import { encodeQrMatrix, qrMatrixToSvgPath } from "../qrCode";

const QUIET_ZONE = 4;

export function ProxyQrModal({
  proxy: initialProxy = null,
  proxySummary = null,
  origin,
  profileName = null,
  onClose,
}: {
  proxy?: LocalProxy | null;
  proxySummary?: ProxySummary | null;
  origin?: Origin;
  profileName?: string | null;
  onClose: () => void;
}) {
  const { t, say, resolved } = useI18n();
  const isZh = resolved === "zh";

  const targetId = initialProxy?.id ?? proxySummary?.id ?? null;
  const [loadedProxy, setLoadedProxy] = useState<LocalProxy | null>(initialProxy);
  const [loading, setLoading] = useState<boolean>(!initialProxy && Boolean(targetId));
  const [loadError, setLoadError] = useState<string | null>(null);
  const [format, setFormat] = useState<ProxyQrFormat>("shadowrocket");
  const [showPassword, setShowPassword] = useState(false);
  const [copiedKey, setCopiedKey] = useState<"uri" | "plain" | null>(null);
  const sayRef = useRef(say);
  sayRef.current = say;
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCloseRef.current();
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (initialProxy && (!targetId || initialProxy.id === targetId)) {
      setLoadedProxy(initialProxy);
      setLoading(false);
      setLoadError(null);
      return;
    }
    if (!targetId) {
      setLoadedProxy(null);
      setLoading(false);
      setLoadError(isZh ? "未找到代理信息" : "Proxy details not found.");
      return;
    }

    let cancelled = false;
    setLoading(true);
    setLoadError(null);
    api
      .proxies(origin)
      .then((list) => {
        if (cancelled) return;
        const found = list.find((item) => item.id === targetId) ?? null;
        if (!found) {
          setLoadedProxy(null);
          setLoadError(isZh ? "未在代理池中找到该代理，可能已被删除。" : "Proxy not found in the proxy list.");
        } else {
          setLoadedProxy(found);
        }
        setLoading(false);
      })
      .catch((err) => {
        if (cancelled) return;
        setLoadError(sayRef.current(err));
        setLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [initialProxy, targetId, origin, isZh]);

  const titleName =
    loadedProxy?.name ||
    proxySummary?.name ||
    proxySummary?.display ||
    profileName ||
    "SOCKS5";

  const remark = loadedProxy?.name || proxySummary?.name || profileName || "";
  const proxyKind = loadedProxy?.kind ?? "";
  const proxyHost = loadedProxy?.host ?? "";
  const proxyPort = loadedProxy?.port ?? 0;
  const proxyUsername = loadedProxy?.username ?? null;
  const proxyPassword = loadedProxy?.password ?? null;
  const proxyName = loadedProxy?.name ?? null;
  const normalizedKind = normalizeQrProxyKind(proxyKind || proxySummary?.kind);
  const isSealed = Boolean(loadedProxy?.sealed);
  const hasLoadedProxy = loadedProxy !== null;

  const shareUri = useMemo(() => {
    if (!hasLoadedProxy || isSealed) return null;
    return buildProxyShareUri(
      {
        kind: proxyKind,
        host: proxyHost,
        port: proxyPort,
        username: proxyUsername,
        password: proxyPassword,
        name: proxyName,
      },
      format,
      remark,
    );
  }, [hasLoadedProxy, isSealed, proxyKind, proxyHost, proxyPort, proxyUsername, proxyPassword, proxyName, format, remark]);

  const plainLine = useMemo(() => {
    if (!hasLoadedProxy || isSealed) return null;
    return buildProxyPlainLine({
      kind: proxyKind,
      host: proxyHost,
      port: proxyPort,
      username: proxyUsername,
      password: proxyPassword,
      name: proxyName,
    });
  }, [hasLoadedProxy, isSealed, proxyKind, proxyHost, proxyPort, proxyUsername, proxyPassword, proxyName]);

  const qrData = useMemo(() => {
    if (!shareUri) return null;
    try {
      const matrix = encodeQrMatrix(shareUri, "M");
      return {
        viewSize: matrix.size + QUIET_ZONE * 2,
        path: qrMatrixToSvgPath(matrix, QUIET_ZONE),
        error: null as string | null,
      };
    } catch (err) {
      return {
        viewSize: 0,
        path: "",
        error: err instanceof Error ? err.message : String(err),
      };
    }
  }, [shareUri]);

  const copyText = (key: "uri" | "plain", value: string | null) => {
    if (!value) return;
    const markCopied = () => {
      setCopiedKey(key);
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => {
        copyTimerRef.current = null;
        setCopiedKey((cur) => (cur === key ? null : cur));
      }, 1500);
    };
    const fallbackCopy = () => {
      try {
        const ta = document.createElement("textarea");
        ta.value = value;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.appendChild(ta);
        ta.select();
        const ok = document.execCommand("copy");
        document.body.removeChild(ta);
        if (ok) markCopied();
      } catch {
        // Clipboard unavailable; URI box remains user-selectable.
      }
    };
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(value).then(markCopied, fallbackCopy);
    } else {
      fallbackCopy();
    }
  };

  const switchFormat = (next: ProxyQrFormat) => {
    setFormat(next);
    setCopiedKey(null);
  };

  const exitCountry = proxySummary?.country ?? loadedProxy?.last_country ?? null;
  const exitIp = proxySummary?.last_ip ?? loadedProxy?.last_ip ?? null;
  const hasPassword = Boolean(loadedProxy?.password);

  return (
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal qrModal" role="dialog" aria-modal="true" aria-label={isZh ? "手机扫码连接代理" : "Scan proxy QR code"}>
        <div className="modalHead">
          <h2>
            {isZh ? "手机扫码连接代理" : "Scan to Connect Proxy"}
            {titleName ? <span className="qrModalSub"> · {titleName}</span> : null}
          </h2>
        </div>

        <div className="form qrModalBody">
          {loading ? (
            <p className="hint">{isZh ? "正在读取代理连接信息…" : "Loading proxy credentials…"}</p>
          ) : loadError ? (
            <p className="error">{loadError}</p>
          ) : !loadedProxy ? (
            <p className="error">{isZh ? "无法获取代理配置。" : "Unable to load proxy configuration."}</p>
          ) : isSealed ? (
            <p className="error">
              {isZh
                ? "该团队代理的账号密码由服务端加密托管（sealed），当前客户端无法导出含鉴权的扫码连接。"
                : "This team proxy's credentials are sealed on the server and cannot be exported into a QR code."}
            </p>
          ) : !normalizedKind || !shareUri ? (
            <p className="error">
              {isZh
                ? `当前代理类型（${loadedProxy.kind || "未知"}）或地址不完整，暂不支持生成扫码链接。`
                : `Proxy kind (${loadedProxy.kind || "unknown"}) or host/port is not supported for QR sharing.`}
            </p>
          ) : (
            <>
              <div className="qrFormatTabs" role="tablist" aria-label={isZh ? "扫码格式" : "QR format"}>
                <button
                  type="button"
                  role="tab"
                  aria-selected={format === "shadowrocket"}
                  className={format === "shadowrocket" ? "qrFormatTab active" : "qrFormatTab"}
                  onClick={() => switchFormat("shadowrocket")}
                >
                  {isZh ? "小火箭 / v2rayNG" : "Shadowrocket / v2rayNG"}
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={format === "standard"}
                  className={format === "standard" ? "qrFormatTab active" : "qrFormatTab"}
                  onClick={() => switchFormat("standard")}
                >
                  {isZh ? "通用 SOCKS5 / NekoBox" : "Standard / NekoBox"}
                </button>
              </div>

              <div className="qrStage">
                {qrData?.error ? (
                  <p className="error">{qrData.error}</p>
                ) : qrData ? (
                  <div className="qrCard">
                    <svg
                      className="qrSvg"
                      viewBox={`0 0 ${qrData.viewSize} ${qrData.viewSize}`}
                      shapeRendering="crispEdges"
                      role="img"
                      aria-label={isZh ? `${titleName} 代理二维码` : `QR code for ${titleName}`}
                    >
                      <rect width={qrData.viewSize} height={qrData.viewSize} fill="#ffffff" />
                      <path d={qrData.path} fill="#000000" />
                    </svg>
                  </div>
                ) : null}
                <p className="hint qrTip">
                  {format === "shadowrocket"
                    ? isZh
                      ? "打开手机 Shadowrocket（小火箭）/ v2rayNG / Potatso / Karing 扫一扫即可直接添加并连接。"
                      : "Scan with Shadowrocket, v2rayNG, Potatso, or Karing to import and connect."
                    : isZh
                      ? "标准 URI 格式，适用于 NekoBox / SagerNet / Hiddify / Sing-box 等客户端。"
                      : "Standard URI format for NekoBox, SagerNet, Hiddify, and Sing-box clients."}
                </p>
              </div>

              <dl className="kv qrMeta">
                <dt>{isZh ? "协议" : "Protocol"}</dt>
                <dd className="mono">{normalizedKind.toUpperCase()}</dd>

                <dt>{isZh ? "服务器" : "Server"}</dt>
                <dd className="mono">
                  {loadedProxy.host}:{loadedProxy.port}
                </dd>

                {(exitCountry || exitIp) && (
                  <>
                    <dt>{isZh ? "出口信息" : "Exit"}</dt>
                    <dd className="small">
                      {exitCountry && (
                        <>
                          <span className="flag">{flag(exitCountry)}</span> {exitCountry}
                        </>
                      )}
                      {exitCountry && exitIp && " · "}
                      {exitIp && <span className="mono">{exitIp}</span>}
                    </dd>
                  </>
                )}

                {loadedProxy.username && (
                  <>
                    <dt>{isZh ? "用户名" : "Username"}</dt>
                    <dd className="mono qrBreak">{loadedProxy.username}</dd>
                  </>
                )}

                {hasPassword && (
                  <>
                    <dt>{isZh ? "密码" : "Password"}</dt>
                    <dd className="mono qrPassRow">
                      <span className="qrBreak">
                        {showPassword ? loadedProxy.password : "••••••••••••"}
                      </span>
                      <button
                        type="button"
                        className="qrInlineToggle"
                        onClick={() => setShowPassword((v) => !v)}
                      >
                        {showPassword ? (isZh ? "隐藏" : "Hide") : isZh ? "显示" : "Show"}
                      </button>
                    </dd>
                  </>
                )}
              </dl>

              <div className="qrUriBox" title={shareUri}>
                <code className="mono">{shareUri}</code>
              </div>
            </>
          )}
        </div>

        <div className="modalFoot">
          {shareUri && (
            <button
              type="button"
              className="ghost"
              onClick={() => copyText("uri", shareUri)}
            >
              {copiedKey === "uri"
                ? isZh
                  ? "✓ 已复制扫码链接"
                  : "✓ URI Copied"
                : isZh
                  ? "复制扫码链接"
                  : "Copy URI"}
            </button>
          )}
          {plainLine && (
            <button
              type="button"
              className="ghost"
              onClick={() => copyText("plain", plainLine)}
            >
              {copiedKey === "plain"
                ? isZh
                  ? "✓ 已复制 SK5 串"
                  : "✓ Copied"
                : isZh
                  ? "复制 host:port:user:pass"
                  : "Copy host:port:user:pass"}
            </button>
          )}
          <div className="spacer" />
          <button type="button" onClick={onClose}>
            {t("ui.close")}
          </button>
        </div>
      </div>
    </div>
  );
}
