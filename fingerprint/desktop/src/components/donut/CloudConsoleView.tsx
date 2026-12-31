// SPDX-License-Identifier: AGPL-3.0-or-later
// Built-in Scheme B Cloud Console tab: 5-second cryptographic UDP knocking,
// TLS-pinned local proxy bridge (/cloud-proxy/), and embedded zero-local-data
// multi-user cloud browser console inside Camoufox Studio Desktop.

import { useCallback, useEffect, useRef, useState } from "react";
import { api, type CloudGatewayConfig, type CloudLocalStatus, type CloudProbeResult, type UpdateProgress } from "../../api";
import { CloudSyncModal } from "./CloudSyncModal";
import { LocalBrowsing } from "../LocalBrowsing";

const OFFICIAL_GATEWAY_PINS: Record<string, string> = {
  "https://156.240.236.16:8443":
    "F9:52:BB:91:08:EC:B8:B4:09:AF:7E:F6:11:F7:47:8B:7A:E7:BE:AD:98:7B:3E:9A:DC:B4:DB:81:AC:88:8E:57",
};

function normalizeHexFp(fp: string): string {
  return String(fp || "").replace(/[^0-9a-fA-F]/g, "").toUpperCase();
}

function tryExtractUrlFromKnockToken(rawToken: string): string {
  const trimmed = rawToken.trim();
  if (!trimmed) return "";
  try {
    const b64 = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const pad = b64.length % 4 === 0 ? "" : "=".repeat(4 - (b64.length % 4));
    const parsed = JSON.parse(atob(b64 + pad)) as { host?: string; url?: string; ports?: unknown[]; secret?: string };
    if (!parsed || typeof parsed !== "object" || !parsed.host || !parsed.secret || !Array.isArray(parsed.ports) || parsed.ports.length !== 3) {
      return "";
    }
    return String(parsed.url || `https://${parsed.host}:8443`).trim().replace(/\/+$/, "");
  } catch {
    return "";
  }
}

function autoResolvePinForUrlChange(nextUrl: string, currentPin: string): string {
  const cleanKey = nextUrl.trim().replace(/\/+$/, "").toLowerCase();
  const known = OFFICIAL_GATEWAY_PINS[cleanKey] || "";
  const curNorm = normalizeHexFp(currentPin);
  const isAnyOfficialPin = Object.values(OFFICIAL_GATEWAY_PINS).some((p) => normalizeHexFp(p) === curNorm);
  if (known && (!curNorm || isAnyOfficialPin)) {
    return known;
  }
  if (!known && isAnyOfficialPin) {
    return "";
  }
  return currentPin;
}

export function CloudConsoleView({
  isZh,
  fullScreen = false,
  version,
  workspaceMode,
  studioUsername,
  localBrowsing,
  onSwitchWorkspaceMode,
}: {
  isZh: boolean;
  fullScreen?: boolean;
  version?: string;
  workspaceMode?: "admin" | "user";
  studioUsername?: string;
  localBrowsing?: { labels: boolean; menu: boolean; workspaces: boolean };
  onSwitchWorkspaceMode?: (mode: "admin" | "user") => void;
}) {
  const shortVersion = version ? `v${version.split(" ")[0].replace(/^v/i, "")}` : "";
  const [cfg, setCfg] = useState<CloudGatewayConfig | null>(null);
  const [serverUrl, setServerUrl] = useState("");
  const [knockToken, setKnockToken] = useState("");
  const [tlsPin, setTlsPin] = useState("");
  const [probe, setProbe] = useState<CloudProbeResult | null>(null);
  const [busy, setBusy] = useState<"idle" | "probing" | "knocking" | "saving">("idle");
  const [message, setMessage] = useState<{ kind: "ok" | "err" | "info"; text: string } | null>(null);
  const [showConfig, setShowConfig] = useState(false);
  const [showSyncModal, setShowSyncModal] = useState(false);
  const [frameKey, setFrameKey] = useState(1);
  const [consoleUser, setConsoleUser] = useState<{ frame: number; username: string } | null>(null);
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const [appUpdate, setAppUpdate] = useState<Awaited<ReturnType<typeof api.checkUpdate>> | null>(null);
  const [checkingUpdate, setCheckingUpdate] = useState(false);
  const [installingUpdate, setInstallingUpdate] = useState<UpdateProgress | null>(null);
  const [updAuthOpen, setUpdAuthOpen] = useState(false);
  const [updAuthUser, setUpdAuthUser] = useState("");
  const [updAuthPass, setUpdAuthPass] = useState("");
  const [updAuthBusy, setUpdAuthBusy] = useState(false);
  const [updAuthErr, setUpdAuthErr] = useState<string | null>(null);
  const [localStatus, setLocalStatus] = useState<CloudLocalStatus | null>(null);
  const [syncingPending, setSyncingPending] = useState(false);
  const updatePollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const isActiveUpdateStage = (stage?: string | null) =>
    stage === "checking" || stage === "stopping" || stage === "downloading" || stage === "installing" || stage === "restarting";

  const stopUpdatePolling = useCallback(() => {
    if (updatePollRef.current) {
      clearInterval(updatePollRef.current);
      updatePollRef.current = null;
    }
  }, []);

  const startUpdatePolling = useCallback(() => {
    if (updatePollRef.current) return;
    updatePollRef.current = setInterval(() => {
      api.updateProgress().then((p) => {
        if (!p) return;
        if (isActiveUpdateStage(p.stage)) {
          setInstallingUpdate(p);
        } else if (p.stage === "failed") {
          stopUpdatePolling();
          setInstallingUpdate(null);
          if (p.error || p.message) {
            setMessage({ kind: "err", text: String(p.error || p.message) });
          }
        } else {
          stopUpdatePolling();
          setInstallingUpdate(null);
        }
      }).catch(() => {});
    }, 300);
  }, [stopUpdatePolling]);

  const syncUpdateProgress = useCallback(() => {
    void api.updateProgress().then((p) => {
      if (p && isActiveUpdateStage(p.stage)) {
        setInstallingUpdate(p);
        startUpdatePolling();
      }
    }).catch(() => {});
  }, [startUpdatePolling]);

  useEffect(() => {
    syncUpdateProgress();
    return () => stopUpdatePolling();
  }, [syncUpdateProgress, stopUpdatePolling]);

  useEffect(() => {
    if (appUpdate?.status === "available") {
      syncUpdateProgress();
    }
  }, [appUpdate?.status, appUpdate?.latest, syncUpdateProgress]);

  const runUpdateCheck = useCallback(async (silent = true) => {
    setCheckingUpdate(true);
    try {
      const res = await api.checkUpdate({ allowAutoKnock: false });
      setAppUpdate(res);
      if (!silent) {
        if (res.status === "available") {
          setMessage({
            kind: "info",
            text: isZh
              ? `发现客户端新版本 v${res.latest}（当前 v${res.current}），点击上方「立即在线更新」即可免敲门升级。`
              : `New desktop version v${res.latest} available (current v${res.current}).`,
          });
        } else if (res.status === "current") {
          setMessage({
            kind: "ok",
            text: res.message || (isZh ? `当前已是最新版本 (v${res.current})` : `Up to date (v${res.current})`),
          });
        } else if (res.status === "unauthenticated") {
          setUpdAuthErr(null);
          setUpdAuthOpen(true);
        } else {
          setMessage({
            kind: "err",
            text: res.message || (isZh ? "暂时无法连接免敲门更新服务。" : "Unable to check for updates."),
          });
        }
      }
    } catch (e) {
      if (!silent) {
        setMessage({ kind: "err", text: String((e as Error)?.message || e) });
      }
    } finally {
      setCheckingUpdate(false);
    }
  }, [isZh]);

  const handleInstallAppUpdate = async () => {
    if (installingUpdate && isActiveUpdateStage(installingUpdate.stage)) {
      startUpdatePolling();
      return;
    }
    setInstallingUpdate({ stage: "checking", received: 0, total: null, error: null, message: isZh ? "正在准备在线更新…" : "Preparing update…" });
    startUpdatePolling();
    try {
      const res = await api.installUpdate({ allowAutoKnock: false }) as unknown as { ok?: boolean; restarting?: boolean; message?: string; version?: string } | undefined;
      if (res && res.restarting) {
        setMessage({
          kind: "ok",
          text: isZh
            ? `已下载并校验 v${res.version || appUpdate?.latest || ""}，正在替换应用并自动重启…`
            : `Verified v${res.version || appUpdate?.latest || ""}, restarting…`,
        });
      } else {
        stopUpdatePolling();
        setInstallingUpdate(null);
        setMessage({
          kind: "ok",
          text: res?.message || (isZh ? "更新包已安装完成，请重启应用生效。" : "Update installed. Please restart the app."),
        });
        void runUpdateCheck(true);
      }
    } catch (e) {
      const code = (e as { code?: string })?.code ?? null;
      if (code === "update_in_progress") {
        startUpdatePolling();
        syncUpdateProgress();
        return;
      }
      stopUpdatePolling();
      setInstallingUpdate(null);
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
    }
  };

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
          text: isZh ? "检测到服务器处于敲门隐身状态，正在自动执行 30 秒敲门放行…" : "Auto-knocking cloud gateway…",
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
          void runUpdateCheck(true);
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
      if (pr.ok) {
        void runUpdateCheck(true);
      } else {
        setShowConfig(true);
      }
    } catch (e) {
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
    } finally {
      setBusy("idle");
    }
  }, []);

  const refreshLocalStatus = useCallback(async () => {
    try {
      const st = await api.cloudLocalStatus();
      setLocalStatus(st);
    } catch {
      // ignore if backend does not support cloud_local_status
    }
  }, []);

  useEffect(() => {
    const onMessage = (ev: MessageEvent) => {
      if (ev.origin !== window.location.origin || !iframeRef.current || ev.source !== iframeRef.current.contentWindow) return;
      const data = ev.data as { type?: string; username?: string } | null;
      if (data?.type === "camoufox:cloud-auth-ready") {
        setConsoleUser(typeof data.username === "string" ? { frame: frameKey, username: data.username } : null);
        void runUpdateCheck(true);
      } else if (data?.type === "camoufox:cloud-auth-logout") {
        setConsoleUser(null);
        setAppUpdate(null);
      }
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, [runUpdateCheck, frameKey]);

  useEffect(() => {
    void refreshLocalStatus();
    const timer = setInterval(() => {
      void refreshLocalStatus();
    }, 3500);
    return () => clearInterval(timer);
  }, [refreshLocalStatus]);

  const handleSyncPendingNow = async () => {
    if (syncingPending) return;
    setSyncingPending(true);
    try {
      const res = await api.cloudLocalSyncNow() as {
        ok?: boolean;
        results?: { ok?: boolean; skipped?: boolean; error?: string }[];
        remaining?: number;
      };
      await refreshLocalStatus();
      const results = Array.isArray(res?.results) ? res.results : [];
      const okCount = results.filter((x) => x?.ok).length;
      const failCount = results.filter((x) => !x?.ok && !x?.skipped).length;
      const skippedCount = results.filter((x) => x?.skipped).length;
      const remaining = typeof res?.remaining === "number" ? res.remaining : failCount;
      if (failCount > 0 || remaining > 0) {
        const firstErr = results.find((x) => x?.error)?.error || "";
        setMessage({
          kind: "err",
          text: isZh
            ? `待同步队列处理结束：成功 ${okCount} 个，失败 ${failCount} 个${skippedCount > 0 ? `，跳过 ${skippedCount} 个` : ""}，剩余 ${remaining} 个${firstErr ? `（${firstErr}）` : ""}。`
            : `Pending sync finished: ${okCount} ok, ${failCount} failed, ${remaining} remaining.`,
        });
      } else {
        setMessage({
          kind: "ok",
          text: isZh
            ? `已完成待同步环境的 Zstd 压缩上传（成功 ${okCount} 个）。`
            : `Compressed cloud sync completed (${okCount} synced).`,
        });
      }
    } catch (e) {
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
    } finally {
      setSyncingPending(false);
    }
  };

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
      const errCode = (e as { code?: string })?.code ?? null;
      if (errCode === "admin_gate_locked") {
        if (knockToken.trim()) {
          await handleKnockAndConnect();
          return;
        }
        setMessage({
          kind: "err",
          text: isZh
            ? "未解锁管理端时，请粘贴敲门 Token 后点击「30 秒敲门并连接」（会自动保存网关地址与 TLS 证书指纹）。"
            : "While Admin Gate is locked, paste a Knock Token and click '30s Knock & Connect' to save and connect.",
        });
        return;
      }
      setMessage({ kind: "err", text: String((e as Error)?.message || e) });
    } finally {
      setBusy("idle");
    }
  };

  const handleKnockAndConnect = async () => {
    setBusy("knocking");
    setMessage({
      kind: "info",
      text: isZh ? "正在发送 3 端口有序加密敲门包（30 秒窗口）…" : "Sending 3-port HMAC knock sequence (30s window)...",
    });
    try {
      const res = await api.cloudKnock({
        serverUrl: serverUrl.trim(),
        knockToken: knockToken.trim(),
        tlsFingerprintSha256: tlsPin.trim(),
      });
      const refreshed = await api.cloudGetConfig();
      setCfg(refreshed);
      setServerUrl(refreshed.serverUrl || serverUrl.trim());
      setKnockToken(refreshed.knockToken || knockToken.trim());
      setTlsPin(refreshed.tlsFingerprintSha256 || "");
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
        void runUpdateCheck(true);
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
  const cloudUsername = probe?.ok && consoleUser?.frame === frameKey ? consoleUser.username : "";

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
            {shortVersion && (
              <span
                className="mono"
                title={version}
                style={{
                  fontSize: 11,
                  fontWeight: 600,
                  padding: "3px 8px",
                  borderRadius: 999,
                  background: "var(--raised)",
                  border: "1px solid var(--line-strong)",
                  color: "var(--text-dim)",
                }}
              >
                Studio {shortVersion}
              </span>
            )}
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
            {localStatus?.localRunnerReady && (
              <span
                style={{
                  fontSize: 11,
                  padding: "2px 8px",
                  borderRadius: 999,
                  background: (localStatus.pendingQueue?.length || 0) > 0
                    ? "rgba(239,68,68,0.14)"
                    : (localStatus.inFlight?.length || 0) > 0
                      ? "rgba(245,158,11,0.14)"
                      : "rgba(16,185,129,0.14)",
                  color: (localStatus.pendingQueue?.length || 0) > 0
                    ? "#f87171"
                    : (localStatus.inFlight?.length || 0) > 0
                      ? "#fbbf24"
                      : "#34d399",
                  border: `1px solid ${
                    (localStatus.pendingQueue?.length || 0) > 0
                      ? "rgba(239,68,68,0.35)"
                      : (localStatus.inFlight?.length || 0) > 0
                        ? "rgba(245,158,11,0.35)"
                        : "rgba(16,185,129,0.35)"
                  }`,
                }}
              >
                {(localStatus.inFlight?.length || 0) > 0
                  ? (localStatus.inFlight[0].phase === "pulling"
                    ? (isZh ? "⬇ 正在压缩拉取环境…" : "⬇ Pulling profile…")
                    : (isZh ? "⬆ 正在 Zstd 压缩同步云端…" : "⬆ Syncing to cloud…"))
                  : (localStatus.pendingQueue?.length || 0) > 0
                    ? (isZh ? `⚠ ${localStatus.pendingQueue.length} 个待同步云端` : `⚠ ${localStatus.pendingQueue.length} pending sync`)
                    : (localStatus.activeSessions?.length || 0) > 0
                      ? (isZh ? `⚡ 本地运行 ${localStatus.activeSessions.length} 个 · 关闭自动压缩同步` : `⚡ ${localStatus.activeSessions.length} local · auto-sync`)
                      : (isZh ? "⚡ 本地内核就绪 · 用完自动压缩同步" : "⚡ Local Engine Ready · Auto-Sync")}
              </span>
            )}
            {localStatus?.localRunnerReady && (localStatus.pendingQueue?.length || 0) > 0 && (
              <button
                type="button"
                disabled={syncingPending}
                onClick={() => void handleSyncPendingNow()}
                style={{
                  fontSize: 11,
                  padding: "2px 8px",
                  background: "rgba(245,158,11,0.16)",
                  border: "1px solid rgba(245,158,11,0.45)",
                  color: "#fcd34d",
                }}
              >
                {syncingPending ? (isZh ? "同步中…" : "Syncing…") : (isZh ? "⬆ 立即重试同步" : "⬆ Retry Sync")}
              </button>
            )}
            {probe?.health?.directEgressDisabled && !localStatus?.localRunnerReady && (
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
                : (isZh ? "🔔 30 秒敲门并连接" : "🔔 30s Knock & Connect")}
            </button>
            {fullScreen && localBrowsing && <LocalBrowsing isZh={isZh} {...localBrowsing} />}
            {!fullScreen && (
              <button
                type="button"
                disabled={busy !== "idle"}
                onClick={() => setShowSyncModal(true)}
                style={{
                  background: "rgba(59,130,246,0.16)",
                  border: "1px solid rgba(59,130,246,0.45)",
                  color: "#93c5fd",
                  fontWeight: 600,
                }}
                title={
                  isZh
                    ? "仅管理员：在本地与云端之间双向同步浏览器环境（含 Cookie、指纹与代理）"
                    : "Admin only: bidirectional Local ⇄ Cloud profile sync"
                }
              >
                {isZh ? "⇄ 本地/云端环境同步" : "⇄ Local/Cloud Sync"}
              </button>
            )}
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
            <button
              type="button"
              disabled={busy !== "idle" || checkingUpdate || Boolean(installingUpdate)}
              onClick={() => void runUpdateCheck(false)}
            >
              {checkingUpdate ? (isZh ? "检查更新中…" : "Checking…") : (isZh ? "检查更新" : "Check Update")}
            </button>
            <button type="button" onClick={() => setShowConfig((v) => !v)}>
              {showConfig ? (isZh ? "收起配置" : "Hide Config") : (isZh ? "敲门与服务器配置" : "Server & Knock Config")}
            </button>
            {onSwitchWorkspaceMode && (
              <div
                role="group"
                aria-label={isZh ? "切换管理端与用户端" : "Switch Admin / User Mode"}
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  padding: 2,
                  borderRadius: 8,
                  background: "rgba(255,255,255,0.06)",
                  border: "1px solid var(--line)",
                  gap: 2,
                }}
              >
                <button
                  type="button"
                  onClick={() => onSwitchWorkspaceMode("user")}
                  style={{
                    fontSize: 12,
                    padding: "4px 10px",
                    borderRadius: 6,
                    border: "none",
                    background: (workspaceMode ?? "user") === "user" ? "rgba(59,130,246,0.28)" : "transparent",
                    color: (workspaceMode ?? "user") === "user" ? "#93c5fd" : "var(--muted)",
                    fontWeight: (workspaceMode ?? "user") === "user" ? 600 : 400,
                  }}
                >
                  {isZh ? "👤 用户端" : "User"}
                </button>
                <button
                  type="button"
                  onClick={() => onSwitchWorkspaceMode("admin")}
                  style={{
                    fontSize: 12,
                    padding: "4px 10px",
                    borderRadius: 6,
                    border: "none",
                    background: workspaceMode === "admin" ? "rgba(59,130,246,0.28)" : "transparent",
                    color: workspaceMode === "admin" ? "#93c5fd" : "var(--muted)",
                    fontWeight: workspaceMode === "admin" ? 600 : 400,
                  }}
                >
                  {isZh ? "🛠 管理端" : "Admin"}
                </button>
              </div>
            )}
          </div>
        </div>

        {appUpdate && appUpdate.status === "available" && (
          <div
            style={{
              padding: "8px 12px",
              borderRadius: 8,
              fontSize: 12,
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              flexWrap: "wrap",
              background: "rgba(34,197,94,0.12)",
              border: "1px solid rgba(34,197,94,0.35)",
              color: "#bbf7d0",
            }}
          >
            <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
              <strong>
                {isZh
                  ? `发现新版本 v${appUpdate.latest}（当前 v${appUpdate.current}）`
                  : `New version v${appUpdate.latest} available (current v${appUpdate.current})`}
              </strong>
              <span style={{ opacity: 0.9 }}>
                {installingUpdate
                  ? installingUpdate.stage === "downloading" && installingUpdate.message && installingUpdate.message.includes("断点续传")
                    ? installingUpdate.message
                    : installingUpdate.stage === "downloading" && installingUpdate.total
                      ? (isZh
                        ? `正在下载更新包：${Math.min(100, Math.round((installingUpdate.received / installingUpdate.total) * 100))}%（${(installingUpdate.received / 1048576).toFixed(1)} / ${(installingUpdate.total / 1048576).toFixed(1)} MB）`
                        : `Downloading: ${Math.min(100, Math.round((installingUpdate.received / installingUpdate.total) * 100))}%`)
                      : (installingUpdate.message || (isZh ? `正在处理 (${installingUpdate.stage})…` : `Updating (${installingUpdate.stage})…`))
                  : (appUpdate.notes || (isZh ? "支持在线下载、SHA-256 校验与一键自动替换重启。" : "Supports online download, SHA-256 verify, and auto-restart."))}
              </span>
            </div>
            <button
              type="button"
              className="primary"
              disabled={Boolean(installingUpdate)}
              onClick={() => void handleInstallAppUpdate()}
            >
              {installingUpdate
                ? (isZh ? "在线更新中…" : "Updating…")
                : (isZh ? "⬆ 立即在线更新" : "⬆ Install Update")}
            </button>
          </div>
        )}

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
                onChange={(e) => {
                  const val = e.target.value;
                  setKnockToken(val);
                  const extractedUrl = tryExtractUrlFromKnockToken(val);
                  if (extractedUrl) {
                    setServerUrl(extractedUrl);
                    setTlsPin((prevPin) => autoResolvePinForUrlChange(extractedUrl, prevPin));
                  }
                }}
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
                onChange={(e) => {
                  const val = e.target.value;
                  setServerUrl(val);
                  setTlsPin((prevPin) => autoResolvePinForUrlChange(val, prevPin));
                }}
                placeholder="https://host:port"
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
                    ? `当前已保存敲门参数：${cfg.knockHost}（端口 ${cfg.knockPorts?.join(" → ")}，30 秒窗口放行 1 小时）`
                    : `Saved knock target: ${cfg.knockHost} (${cfg.knockPorts?.join(" -> ")})`)
                  : (isZh ? "提示：首次使用请先粘贴敲门 Token 并点击「保存配置」或直接点「30 秒敲门并连接」。" : "Paste your Knock Token to enable one-click knocking.")}
              </span>
              <button type="button" disabled={busy !== "idle"} onClick={() => void handleSave()}>
                {busy === "saving" ? (isZh ? "保存中…" : "Saving…") : (isZh ? "保存配置" : "Save Config")}
              </button>
            </div>
          </div>
        )}
      </div>

      {studioUsername && cloudUsername && studioUsername !== cloudUsername && (
        <div className="notice warnBar" role="status">
          {isZh
            ? `Studio 使用 ${studioUsername}，云端控制台使用 ${cloudUsername}。已分配账号仅按云端用户显示。切换时请在控制台左下角退出并重新登录。`
            : `Studio is signed in as ${studioUsername}. Assignments use the console account ${cloudUsername}. To switch, sign out at the bottom left of the console and sign in again.`}
        </div>
      )}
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
              {isZh ? "云端控制台处于 30 秒敲门隐身保护状态" : "Cloud Console is Protected by 30s Stealth Knock"}
            </div>
            <div className="muted" style={{ maxWidth: 480, fontSize: 13 }}>
              {probe?.error ||
                (isZh
                  ? "未敲门前服务器 8443 端口对公网完全隐身。粘贴管理员发放的敲门 Token 后，点击下方按钮一键敲门并进入登录界面。"
                  : "Port 8443 is hidden until a valid 30-second knock succeeds. Paste your Knock Token and click below.")}
            </div>
            <button
              type="button"
              className="primary"
              disabled={busy !== "idle"}
              onClick={() => void handleKnockAndConnect()}
            >
              {busy === "knocking"
                ? (isZh ? "正在敲门…" : "Knocking…")
                : (isZh ? "🔔 立即 30 秒敲门并打开登录界面" : "🔔 Knock & Open Cloud Login")}
            </button>
          </div>
        )}
      </div>

      {!fullScreen && showSyncModal && (
        <CloudSyncModal
          isZh={isZh}
          onClose={() => setShowSyncModal(false)}
          onSynced={() => setFrameKey((k) => k + 1)}
        />
      )}

      {updAuthOpen && (
        <div
          role="dialog"
          aria-modal="true"
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.62)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            zIndex: 9999,
            padding: 20,
          }}
          onClick={() => { if (!updAuthBusy) setUpdAuthOpen(false); }}
        >
          <div
            className="card"
            style={{ width: "100%", maxWidth: 400, padding: 22 }}
            onClick={(ev) => ev.stopPropagation()}
          >
            <div style={{ fontSize: 16, fontWeight: 700, marginBottom: 4 }}>
              {isZh ? "免敲门在线更新" : "Knock-Free Update"}
            </div>
            <div className="muted small" style={{ marginBottom: 14 }}>
              {isZh ? "仅校验云端账号密码即可检测并下载更新，无需敲门。" : "Verify your cloud username and password to check and install updates without port knocking."}
            </div>
            <form
              onSubmit={async (ev) => {
                ev.preventDefault();
                if (!updAuthUser.trim() || !updAuthPass) {
                  setUpdAuthErr(isZh ? "请输入账号和密码。" : "Enter username and password.");
                  return;
                }
                setUpdAuthBusy(true);
                setUpdAuthErr(null);
                try {
                  const targetSrv = (serverUrl || "https://156.240.236.16:8443").includes("156.238.245.223")
                    ? "https://156.240.236.16:8443"
                    : (serverUrl || "https://156.240.236.16:8443");
                  const res = await api.checkUpdate({
                    serverUrl: targetSrv,
                    username: updAuthUser.trim(),
                    password: updAuthPass,
                    allowAutoKnock: false,
                  });
                  if (res.status === "unauthenticated") {
                    setUpdAuthErr(res.message || (isZh ? "账号或密码错误。" : "Invalid username or password."));
                    return;
                  }
                  if (res.status === "unreachable") {
                    setUpdAuthErr(res.message || (isZh ? "无法连接免敲门更新服务。" : "Update server unreachable."));
                    return;
                  }
                  setAppUpdate(res);
                  setUpdAuthOpen(false);
                  setUpdAuthPass("");
                  if (res.status === "available") {
                    setMessage({
                      kind: "info",
                      text: isZh
                        ? `发现客户端新版本 v${res.latest}（当前 v${res.current}），点击上方「立即在线更新」即可免敲门升级。`
                        : `New desktop version v${res.latest} available.`,
                    });
                  } else if (res.status === "current") {
                    setMessage({
                      kind: "ok",
                      text: isZh ? `当前已是最新版本 (v${res.current})` : `Up to date (v${res.current})`,
                    });
                  }
                } catch (err: unknown) {
                  setUpdAuthErr(String((err as { message?: string } | null)?.message || err));
                } finally {
                  setUpdAuthBusy(false);
                }
              }}
            >
              <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                {isZh ? "账号" : "Username"}
              </label>
              <input
                value={updAuthUser}
                onChange={(ev) => setUpdAuthUser(ev.target.value)}
                autoFocus
                style={{ width: "100%", marginBottom: 10 }}
              />
              <label className="small muted" style={{ display: "block", marginBottom: 4 }}>
                {isZh ? "密码" : "Password"}
              </label>
              <input
                type="password"
                value={updAuthPass}
                onChange={(ev) => setUpdAuthPass(ev.target.value)}
                style={{ width: "100%", marginBottom: 12 }}
              />
              {updAuthErr && (
                <div style={{ color: "#f87171", fontSize: 12.5, marginBottom: 10 }}>
                  {updAuthErr}
                </div>
              )}
              <div style={{ display: "flex", justifyContent: "flex-end", gap: 8 }}>
                <button type="button" className="ghost" disabled={updAuthBusy} onClick={() => setUpdAuthOpen(false)}>
                  {isZh ? "取消" : "Cancel"}
                </button>
                <button type="submit" className="primary" disabled={updAuthBusy}>
                  {updAuthBusy ? (isZh ? "检测中…" : "Checking…") : (isZh ? "免敲门检测更新" : "Check Update")}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
