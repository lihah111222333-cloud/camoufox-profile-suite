// SPDX-License-Identifier: AGPL-3.0-or-later
// Built-in Scheme B Cloud Console tab: 5-second cryptographic UDP knocking,
// TLS-pinned local proxy bridge (/cloud-proxy/), and embedded zero-local-data
// multi-user cloud browser console inside Camoufox Studio Desktop.

import { useCallback, useEffect, useRef, useState } from "react";
import { api, type CloudGatewayConfig, type CloudProbeResult } from "../../api";

export function CloudConsoleView({ isZh, fullScreen = false }: { isZh: boolean; fullScreen?: boolean }) {
  const [cfg, setCfg] = useState<CloudGatewayConfig | null>(null);
  const [serverUrl, setServerUrl] = useState("https://156.240.236.16:8443");
  const [knockToken, setKnockToken] = useState("");
  const [tlsPin, setTlsPin] = useState("");
  const [probe, setProbe] = useState<CloudProbeResult | null>(null);
  const [busy, setBusy] = useState<"idle" | "probing" | "knocking" | "saving">("idle");
  const [message, setMessage] = useState<{ kind: "ok" | "err" | "info"; text: string } | null>(null);
  const [showConfig, setShowConfig] = useState(false);
  const [frameKey, setFrameKey] = useState(1);
  const iframeRef = useRef<HTMLIFrameElement | null>(null);

  const loadConfigAndProbe = useCallback(async () => {
    try {
      const loaded = await api.cloudGetConfig();
      setCfg(loaded);
      setServerUrl(loaded.serverUrl || "https://156.240.236.16:8443");
      setKnockToken(loaded.knockToken || "");
      setTlsPin(loaded.tlsFingerprintSha256 || "");
      setBusy("probing");
      const pr = await api.cloudProbe({
        serverUrl: loaded.serverUrl,
        tlsFingerprintSha256: loaded.tlsFingerprintSha256,
      });
      if (!pr.ok && loaded.tokenValid) {
        // Automatically perform the 5-second knock on open when a valid token is pre-configured!
        setBusy("knocking");
        setMessage({
          kind: "info",
          text: isZh ? "检测到服务器处于敲门隐身状态，正在自动执行 5 秒敲门放行…" : "Auto-knocking cloud gateway…",
        });
        const kr = await api.cloudKnock({
          serverUrl: loaded.serverUrl,
          knockToken: loaded.knockToken,
          tlsFingerprintSha256: loaded.tlsFingerprintSha256,
        });
        setProbe(kr.probe);
        if (kr.ok) {
          setMessage({
            kind: "ok",
            text: isZh
              ? `已自动敲门放行（${kr.elapsedMs}ms），请直接登录账号。`
              : `Auto-knock succeeded (${kr.elapsedMs}ms).`,
          });
          setShowConfig(false);
          setFrameKey((k) => k + 1);
        } else {
          setMessage({
            kind: "err",
            text: kr.probe.error || (isZh ? "自动敲门后仍无法连接，请检查网络或配置。" : "Gateway unreachable after knock."),
          });
          setShowConfig(true);
        }
        return;
      }
      setProbe(pr);
      if (!pr.ok) {
        setShowConfig(true);
      }
    } catch (e) {
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
    } finally {
      setBusy("idle");
    }
  }, []);

  useEffect(() => {
    void loadConfigAndProbe();
  }, [loadConfigAndProbe]);

  const handleSave = async () => {
    setBusy("saving");
    setMessage(null);
    try {
      const saved = await api.cloudSaveConfig({
        serverUrl: serverUrl.trim(),
        knockToken: knockToken.trim(),
        tlsFingerprintSha256: tlsPin.trim(),
      });
      setCfg(saved);
      setServerUrl(saved.serverUrl);
      setKnockToken(saved.knockToken);
      setTlsPin(saved.tlsFingerprintSha256);
      setMessage({
        kind: "ok",
        text: isZh
          ? saved.tokenValid
            ? `配置已保存（识别敲门目标 ${saved.knockHost} · 端口 ${saved.knockPorts?.join(" → ")}）`
            : "服务器地址已保存（尚未填写有效敲门 Token）"
          : "Cloud server settings saved.",
      });
      const pr = await api.cloudProbe({
        serverUrl: saved.serverUrl,
        tlsFingerprintSha256: saved.tlsFingerprintSha256,
      });
      setProbe(pr);
      if (pr.ok) setFrameKey((k) => k + 1);
    } catch (e) {
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
    } finally {
      setBusy("idle");
    }
  };

  const handleKnockAndConnect = async () => {
    setBusy("knocking");
    setMessage({
      kind: "info",
      text: isZh ? "正在发送 3 端口有序加密敲门包（5 秒窗口）…" : "Sending 3-port HMAC knock sequence...",
    });
    try {
      const res = await api.cloudKnock({
        serverUrl: serverUrl.trim(),
        knockToken: knockToken.trim(),
        tlsFingerprintSha256: tlsPin.trim(),
      });
      const refreshed = await api.cloudGetConfig();
      setCfg(refreshed);
      setProbe(res.probe);
      if (res.ok) {
        setMessage({
          kind: "ok",
          text: isZh
            ? `敲门放行成功（耗时 ${res.elapsedMs}ms，延迟 ${res.probe.latencyMs}ms），已连接云端控制台（版本 ${res.probe.health?.version || "cloud"}）。`
            : `Knock succeeded (${res.elapsedMs}ms). Connected to Cloud Console.`,
        });
        setShowConfig(false);
        setFrameKey((k) => k + 1);
      } else {
        setMessage({
          kind: "err",
          text: isZh
            ? `已发送敲门包（${res.elapsedMs}ms），但网关暂未响应：${res.probe.error || "请核对敲门 Token 或网络"}`
            : `Knock sent (${res.elapsedMs}ms), but gateway probe failed: ${res.probe.error || "unreachable"}`,
        });
        setShowConfig(true);
      }
    } catch (e) {
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
      setShowConfig(true);
    } finally {
      setBusy("idle");
    }
  };

  const handleProbeOnly = async () => {
    setBusy("probing");
    setMessage(null);
    try {
      const pr = await api.cloudProbe({
        serverUrl: serverUrl.trim(),
        tlsFingerprintSha256: tlsPin.trim(),
      });
      setProbe(pr);
      if (pr.ok) {
        setFrameKey((k) => k + 1);
      }
    } catch (e) {
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
    } finally {
      setBusy("idle");
    }
  };

  const proxyUrl = `${window.location.origin}/cloud-proxy/`;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12, height: fullScreen ? "100vh" : "calc(100vh - 96px)", minHeight: 560, padding: fullScreen ? 14 : 0, boxSizing: "border-box" }}>
      {/* Top Status & Knock Bar */}
      <div
        className="card"
        style={{
          padding: "12px 16px",
          display: "flex",
          flexDirection: "column",
          gap: 10,
          margin: 0,
        }}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", flexWrap: "wrap", gap: 10 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: 6,
                padding: "3px 10px",
                borderRadius: 999,
                fontSize: 12,
                fontWeight: 600,
                background: probe?.ok ? "rgba(34,197,94,0.14)" : "rgba(245,158,11,0.14)",
                color: probe?.ok ? "#22c55e" : "#f59e0b",
                border: `1px solid ${probe?.ok ? "rgba(34,197,94,0.35)" : "rgba(245,158,11,0.35)"}`,
              }}
            >
              <span
                style={{
                  width: 7,
                  height: 7,
                  borderRadius: "50%",
                  background: probe?.ok ? "#22c55e" : "#f59e0b",
                }}
              />
              {probe?.ok
                ? (isZh ? `云端已放行 · v${probe.health?.version || "1.1.1"} (${probe.latencyMs}ms)` : `Connected · v${probe.health?.version || "1.1.1"}`)
                : (isZh ? "未放行 / 敲门隐身锁定" : "Locked / Knock Required")}
            </span>
            <span className="muted" style={{ fontSize: 12, fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace" }}>
              {serverUrl}
            </span>
            {probe?.health?.directEgressDisabled && (
              <span
                style={{
                  fontSize: 11,
                  padding: "2px 8px",
                  borderRadius: 999,
                  background: "rgba(59,130,246,0.12)",
                  color: "#60a5fa",
                  border: "1px solid rgba(59,130,246,0.3)",
                }}
              >
                {isZh ? "方案 B · 零本地数据 · 禁直连出口" : "Scheme B · Zero Local Data · Proxy Only"}
              </span>
            )}
            {cfg?.lastKnockedAt && (
              <span className="muted" style={{ fontSize: 11 }}>
                {isZh ? "上次敲门：" : "Last knock: "}
                {new Date(cfg.lastKnockedAt).toLocaleTimeString()}
              </span>
            )}
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
            <button
              type="button"
              className="primary"
              disabled={busy !== "idle"}
              onClick={() => void handleKnockAndConnect()}
            >
              {busy === "knocking"
                ? (isZh ? "敲门放行中…" : "Knocking…")
                : (isZh ? "🔔 5 秒敲门并连接" : "🔔 5s Knock & Connect")}
            </button>
            <button type="button" disabled={busy !== "idle"} onClick={() => void handleProbeOnly()}>
              {busy === "probing" ? (isZh ? "检测中…" : "Checking…") : (isZh ? "刷新状态" : "Refresh")}
            </button>
            {probe?.ok && (
              <button
                type="button"
                onClick={() => window.open(proxyUrl, "_blank", "noopener")}
              >
                {isZh ? "新窗口打开" : "Open Window"}
              </button>
            )}
            <button type="button" onClick={() => setShowConfig((v) => !v)}>
              {showConfig ? (isZh ? "收起配置" : "Hide Config") : (isZh ? "敲门与服务器配置" : "Server & Knock Config")}
            </button>
          </div>
        </div>

        {message && (
          <div
            style={{
              padding: "8px 10px",
              borderRadius: 8,
              fontSize: 12,
              background:
                message.kind === "ok"
                  ? "rgba(34,197,94,0.12)"
                  : message.kind === "err"
                    ? "rgba(239,68,68,0.12)"
                    : "rgba(59,130,246,0.12)",
              color:
                message.kind === "ok"
                  ? "#4ade80"
                  : message.kind === "err"
                    ? "#f87171"
                    : "#93c5fd",
              border: `1px solid ${
                message.kind === "ok"
                  ? "rgba(34,197,94,0.3)"
                  : message.kind === "err"
                    ? "rgba(239,68,68,0.3)"
                    : "rgba(59,130,246,0.3)"
              }`,
            }}
          >
            {message.text}
          </div>
        )}

        {showConfig && (
          <div
            style={{
              display: "grid",
              gridTemplateColumns: "1fr 1fr",
              gap: 10,
              paddingTop: 8,
              borderTop: "1px solid var(--border)",
            }}
          >
            <div style={{ gridColumn: "1 / -1" }}>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }} className="muted">
                {isZh
                  ? "一键敲门 Token（粘贴管理员发放的 Knock Token，将自动解析服务器 IP、3 个敲门端口与密钥）"
                  : "One-line Knock Token"}
              </label>
              <input
                type="password"
                value={knockToken}
                onChange={(e) => setKnockToken(e.target.value)}
                placeholder="eyJob3N0Ijoi..."
                spellCheck={false}
                style={{ width: "100%", fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 12 }}
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }} className="muted">
                {isZh ? "云端网关地址" : "Cloud Gateway URL"}
              </label>
              <input
                type="text"
                value={serverUrl}
                onChange={(e) => setServerUrl(e.target.value)}
                placeholder="https://156.240.236.16:8443"
                spellCheck={false}
                style={{ width: "100%", fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 12 }}
              />
            </div>
            <div>
              <label style={{ display: "block", fontSize: 12, marginBottom: 4 }} className="muted">
                {isZh ? "TLS 证书 SHA-256 指纹锁（防中间人攻击）" : "TLS Cert SHA-256 Pin"}
              </label>
              <input
                type="text"
                value={tlsPin}
                onChange={(e) => setTlsPin(e.target.value)}
                placeholder="F9:52:BB:..."
                spellCheck={false}
                style={{ width: "100%", fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 12 }}
              />
            </div>
            <div style={{ gridColumn: "1 / -1", display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
              <span className="muted" style={{ fontSize: 11 }}>
                {cfg?.tokenValid
                  ? (isZh
                    ? `当前已保存敲门参数：${cfg.knockHost}（端口 ${cfg.knockPorts?.join(" → ")}，5 秒窗口放行 1 小时）`
                    : `Saved knock target: ${cfg.knockHost} (${cfg.knockPorts?.join(" -> ")})`)
                  : (isZh ? "提示：首次使用请先粘贴敲门 Token 并点击「保存配置」或直接点「5 秒敲门并连接」。" : "Paste your Knock Token to enable one-click knocking.")}
              </span>
              <button type="button" disabled={busy !== "idle"} onClick={() => void handleSave()}>
                {busy === "saving" ? (isZh ? "保存中…" : "Saving…") : (isZh ? "保存配置" : "Save Config")}
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Embedded Cloud Console (via TLS-pinned local loopback /cloud-proxy/) */}
      <div
        className="card"
        style={{
          flex: 1,
          minHeight: 420,
          padding: 0,
          margin: 0,
          overflow: "hidden",
          display: "flex",
          flexDirection: "column",
        }}
      >
        {probe?.ok ? (
          <iframe
            key={frameKey}
            ref={iframeRef}
            src={proxyUrl}
            title="Camoufox Cloud Console"
            style={{ width: "100%", height: "100%", border: "none", background: "#0b0e14" }}
            allow="clipboard-read; clipboard-write"
          />
        ) : (
          <div
            style={{
              flex: 1,
              display: "flex",
              flexDirection: "column",
              alignItems: "center",
              justifyContent: "center",
              gap: 12,
              padding: 32,
              textAlign: "center",
            }}
          >
            <div style={{ fontSize: 18, fontWeight: 600 }}>
              {isZh ? "云端控制台处于 5 秒敲门隐身保护状态" : "Cloud Console is Protected by 5s Stealth Knock"}
            </div>
            <div className="muted" style={{ maxWidth: 480, fontSize: 13 }}>
              {probe?.error ||
                (isZh
                  ? "未敲门前服务器 8443 端口对公网完全隐身。粘贴管理员发放的敲门 Token 后，点击下方按钮一键敲门并进入登录界面。"
                  : "Port 8443 is hidden until a valid 5-second knock succeeds. Paste your Knock Token and click below.")}
            </div>
            <button
              type="button"
              className="primary"
              disabled={busy !== "idle"}
              onClick={() => void handleKnockAndConnect()}
            >
              {busy === "knocking"
                ? (isZh ? "正在敲门…" : "Knocking…")
                : (isZh ? "🔔 立即 5 秒敲门并打开登录界面" : "🔔 Knock & Open Cloud Login")}
            </button>
          </div>
        )}
      </div>
    </div>
  );
}
