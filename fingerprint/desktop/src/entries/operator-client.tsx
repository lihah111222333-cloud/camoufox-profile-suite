// SPDX-License-Identifier: AGPL-3.0-or-later
// Restricted operator desktop frontend entry for Camoufox Operator.
// Imports strictly neutral core + operator i18n packs with zero administrator or automation modules.

import { StrictMode, useCallback, useEffect, useMemo, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  coreMessages,
  createPackTranslator,
  detectBrowserLocale,
} from "../i18n/core";
import type { PackLocale } from "../i18n/core";
import { operatorMessages } from "../i18n/operator";

interface BridgeShellState {
  readonly edition?: string;
  readonly version?: string;
  readonly server_url?: string | null;
  readonly local_runner_ready?: boolean;
}

interface LocalSyncStatus {
  readonly pendingCount: number;
  readonly activeCount: number;
  readonly connected: boolean;
  readonly serverUrl: string;
}

const PRODUCT_ID =
  typeof __CAMOUFOX_PRODUCT__ !== "undefined" ? __CAMOUFOX_PRODUCT__ : "operator-client";
const DISPLAY_NAME =
  typeof __CAMOUFOX_DISPLAY_NAME__ !== "undefined"
    ? __CAMOUFOX_DISPLAY_NAME__
    : "Camoufox Operator";
const PRODUCT_VERSION =
  typeof __CAMOUFOX_VERSION__ !== "undefined" ? __CAMOUFOX_VERSION__ : "1.0.0";
const CORE_VERSION =
  typeof __CAMOUFOX_CORE_VERSION__ !== "undefined" ? __CAMOUFOX_CORE_VERSION__ : "1.0.0";
const EXECUTION_POLICY =
  typeof __CAMOUFOX_EXECUTION_POLICY__ !== "undefined"
    ? __CAMOUFOX_EXECUTION_POLICY__
    : "local_sync";
const LOCAL_PROFILES_ENABLED =
  typeof __FEAT_LOCAL_PROFILES__ !== "undefined" ? __FEAT_LOCAL_PROFILES__ : true;
const CLOUD_SYNC_ENABLED =
  typeof __FEAT_CLOUD_SYNC_PROFILES__ !== "undefined" ? __FEAT_CLOUD_SYNC_PROFILES__ : true;
const CLOUD_VIEWER_ENABLED =
  typeof __FEAT_CLOUD_STREAM_VIEWER__ !== "undefined" ? __FEAT_CLOUD_STREAM_VIEWER__ : true;

async function callOperatorRpc<T>(method: string, params: Record<string, unknown> = {}): Promise<T> {
  const res = await fetch("/rpc", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method, params }),
  });
  const body = (await res.json()) as { ok?: boolean; result?: T; message?: string };
  if (!res.ok || body.ok === false) {
    throw new Error(body.message || `RPC ${method} failed (${res.status})`);
  }
  return body.result as T;
}

function OperatorClientApp() {
  const [locale, setLocale] = useState<PackLocale>(() => detectBrowserLocale());
  const [workspaceTab, setWorkspaceTab] = useState<"cloud" | "local">("cloud");
  const [shell, setShell] = useState<BridgeShellState | null>(null);
  const [syncStatus, setSyncStatus] = useState<LocalSyncStatus>({
    pendingCount: 0,
    activeCount: 0,
    connected: false,
    serverUrl: "",
  });
  const [statusMessage, setStatusMessage] = useState("");
  const [busy, setBusy] = useState(false);

  const t = useMemo(
    () => createPackTranslator([coreMessages, operatorMessages], locale),
    [locale],
  );

  const refreshBridgeStatus = useCallback(async () => {
    try {
      const shellState = await callOperatorRpc<BridgeShellState>("shell_state");
      setShell(shellState);
      const localStat = await callOperatorRpc<Record<string, unknown>>("cloud_local_status").catch(
        () => null,
      );
      const pending = Array.isArray(localStat?.pending)
        ? localStat.pending.length
        : Number(localStat?.pendingCount ?? 0);
      const active = Array.isArray(localStat?.activeProfiles)
        ? localStat.activeProfiles.length
        : Number(localStat?.activeCount ?? 0);
      setSyncStatus({
        pendingCount: Number.isFinite(pending) ? pending : 0,
        activeCount: Number.isFinite(active) ? active : 0,
        connected: Boolean(shellState?.local_runner_ready),
        serverUrl: String(shellState?.server_url || ""),
      });
    } catch {
      setSyncStatus((prev) => ({ ...prev, connected: false }));
    }
  }, []);

  useEffect(() => {
    document.title = DISPLAY_NAME;
    void refreshBridgeStatus();
  }, [refreshBridgeStatus]);

  const handleFlushSync = async () => {
    setBusy(true);
    setStatusMessage("");
    try {
      await callOperatorRpc("cloud_local_retry_pending");
      await refreshBridgeStatus();
      setStatusMessage(locale === "zh" ? "同步队列已刷新" : "Sync queue refreshed");
    } catch (err) {
      setStatusMessage(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "linear-gradient(160deg, #0d1117 0%, #111827 60%, #0f172a 100%)",
        color: "#e2e8f0",
        fontFamily:
          '-apple-system, BlinkMacSystemFont, "SF Pro Text", "Segoe UI", system-ui, sans-serif',
        display: "flex",
        flexDirection: "column",
      }}
    >
      <header
        style={{
          display: "flex",
          flexWrap: "wrap",
          alignItems: "center",
          justifyContent: "space-between",
          gap: "12px",
          padding: "14px 22px",
          borderBottom: "1px solid rgba(148, 163, 184, 0.16)",
          background: "rgba(15, 23, 42, 0.86)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <strong style={{ fontSize: "16px", color: "#f8fafc" }}>{DISPLAY_NAME}</strong>
          <span
            style={{
              fontSize: "12px",
              padding: "3px 10px",
              borderRadius: "999px",
              background: "rgba(56, 189, 248, 0.15)",
              border: "1px solid rgba(56, 189, 248, 0.36)",
              color: "#7dd3fc",
              fontWeight: 600,
            }}
          >
            {t("operator.title")}
          </span>
          <span
            style={{
              fontSize: "12px",
              padding: "3px 9px",
              borderRadius: "999px",
              background: "rgba(16, 185, 129, 0.15)",
              border: "1px solid rgba(52, 211, 153, 0.35)",
              color: "#6ee7b7",
            }}
          >
            {locale === "zh" ? "受限客户端 · 仅已授权环境" : "Restricted Client · Assigned Only"}
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "12px" }}>
          <span style={{ color: "#94a3b8" }}>
            {t("core.versionLabel")} v{PRODUCT_VERSION} · {t("core.coreVersionLabel")} {CORE_VERSION}
          </span>
          <button
            type="button"
            onClick={() => setLocale((cur) => (cur === "zh" ? "en" : "zh"))}
            style={{
              padding: "5px 10px",
              borderRadius: "8px",
              border: "1px solid rgba(148, 163, 184, 0.28)",
              background: "rgba(30, 41, 59, 0.78)",
              color: "#e2e8f0",
              cursor: "pointer",
              fontSize: "12px",
            }}
          >
            {t("core.langSwitch")}
          </button>
        </div>
      </header>

      <main
        style={{
          flex: 1,
          width: "100%",
          maxWidth: "920px",
          margin: "0 auto",
          padding: "28px 20px 44px",
          display: "grid",
          gap: "18px",
          alignContent: "start",
        }}
      >
        <section
          style={{
            padding: "22px 24px",
            borderRadius: "16px",
            background: "rgba(15, 23, 42, 0.78)",
            border: "1px solid rgba(148, 163, 184, 0.18)",
          }}
        >
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "12px",
              marginBottom: "14px",
            }}
          >
            <h1 style={{ margin: 0, fontSize: "20px", color: "#f8fafc" }}>
              {t("operator.assignedProfiles")}
            </h1>
            <div style={{ display: "flex", gap: "8px" }}>
              {CLOUD_VIEWER_ENABLED && (
                <button
                  type="button"
                  onClick={() => setWorkspaceTab("cloud")}
                  style={{
                    padding: "7px 14px",
                    borderRadius: "9px",
                    border: "1px solid rgba(56, 189, 248, 0.4)",
                    background:
                      workspaceTab === "cloud" ? "rgba(14, 165, 233, 0.22)" : "rgba(30, 41, 59, 0.7)",
                    color: "#f8fafc",
                    fontSize: "13px",
                    fontWeight: 600,
                    cursor: "pointer",
                  }}
                >
                  {t("operator.launchCloud")}
                </button>
              )}
              {LOCAL_PROFILES_ENABLED && (
                <button
                  type="button"
                  onClick={() => setWorkspaceTab("local")}
                  style={{
                    padding: "7px 14px",
                    borderRadius: "9px",
                    border: "1px solid rgba(52, 211, 153, 0.4)",
                    background:
                      workspaceTab === "local" ? "rgba(16, 185, 129, 0.22)" : "rgba(30, 41, 59, 0.7)",
                    color: "#f8fafc",
                    fontSize: "13px",
                    fontWeight: 600,
                    cursor: "pointer",
                  }}
                >
                  {t("operator.launchLocal")}
                </button>
              )}
            </div>
          </div>

          <p style={{ margin: "0 0 16px", fontSize: "14px", lineHeight: 1.6, color: "#94a3b8" }}>
            {workspaceTab === "cloud"
              ? locale === "zh"
                ? "当前处于云端授权工作台模式：仅可启动管理员已分配给当前账号的隔离浏览器会话。"
                : "Cloud workspace mode: launch only isolated browser sessions assigned to your account."
              : locale === "zh"
                ? "当前处于低延迟本地同步模式：启动前自动校验租约，退出时自动回传状态并释放占用。"
                : "Low-latency local sync mode: leases are acquired before launch and synced back cleanly on stop."}
          </p>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(200px, 1fr))",
              gap: "12px",
              marginBottom: "16px",
            }}
          >
            <div
              style={{
                padding: "12px 14px",
                borderRadius: "10px",
                background: "rgba(2, 6, 23, 0.55)",
                border: "1px solid rgba(148, 163, 184, 0.14)",
              }}
            >
              <div style={{ fontSize: "12px", color: "#94a3b8" }}>{t("core.statusLabel")}</div>
              <div
                style={{
                  marginTop: "4px",
                  fontSize: "14px",
                  fontWeight: 600,
                  color: syncStatus.connected ? "#34d399" : "#fbbf24",
                }}
              >
                {syncStatus.connected
                  ? locale === "zh"
                    ? "本地执行桥在线"
                    : "Local Runner Ready"
                  : locale === "zh"
                    ? "等待连接本地桥"
                    : "Bridge Standby"}
              </div>
            </div>

            <div
              style={{
                padding: "12px 14px",
                borderRadius: "10px",
                background: "rgba(2, 6, 23, 0.55)",
                border: "1px solid rgba(148, 163, 184, 0.14)",
              }}
            >
              <div style={{ fontSize: "12px", color: "#94a3b8" }}>{t("operator.syncPending")}</div>
              <div style={{ marginTop: "4px", fontSize: "14px", fontWeight: 600, color: "#f8fafc" }}>
                {syncStatus.pendingCount}
              </div>
            </div>

            <div
              style={{
                padding: "12px 14px",
                borderRadius: "10px",
                background: "rgba(2, 6, 23, 0.55)",
                border: "1px solid rgba(148, 163, 184, 0.14)",
              }}
            >
              <div style={{ fontSize: "12px", color: "#94a3b8" }}>
                {locale === "zh" ? "活跃本地会话" : "Active Local Sessions"}
              </div>
              <div style={{ marginTop: "4px", fontSize: "14px", fontWeight: 600, color: "#f8fafc" }}>
                {syncStatus.activeCount}
              </div>
            </div>
          </div>

          <div style={{ display: "flex", flexWrap: "wrap", gap: "10px", alignItems: "center" }}>
            {CLOUD_SYNC_ENABLED && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleFlushSync()}
                style={{
                  padding: "9px 16px",
                  borderRadius: "9px",
                  border: "none",
                  background: "linear-gradient(135deg, #0ea5e9 0%, #10b981 100%)",
                  color: "#020617",
                  fontWeight: 700,
                  fontSize: "13px",
                  cursor: busy ? "not-allowed" : "pointer",
                  opacity: busy ? 0.6 : 1,
                }}
              >
                {t("operator.releaseLease")} / {t("operator.syncPending")}
              </button>
            )}
            <button
              type="button"
              onClick={() => void refreshBridgeStatus()}
              style={{
                padding: "9px 14px",
                borderRadius: "9px",
                border: "1px solid rgba(148, 163, 184, 0.28)",
                background: "rgba(30, 41, 59, 0.8)",
                color: "#e2e8f0",
                fontWeight: 600,
                fontSize: "13px",
                cursor: "pointer",
              }}
            >
              {locale === "zh" ? "刷新状态" : "Refresh"}
            </button>
            {statusMessage && (
              <span style={{ fontSize: "13px", color: "#7dd3fc" }}>{statusMessage}</span>
            )}
          </div>

          <div style={{ marginTop: "14px", fontSize: "12px", color: "#64748b" }}>
            {t("core.productLabel")}: {PRODUCT_ID} · {t("core.runtimeLabel")}:{" "}
            {shell?.edition || "client"} / {EXECUTION_POLICY}
            {syncStatus.serverUrl ? ` · ${syncStatus.serverUrl}` : ""}
          </div>
        </section>
      </main>
    </div>
  );
}

const rootElement = document.getElementById("root");
if (rootElement) {
  createRoot(rootElement).render(
    <StrictMode>
      <OperatorClientApp />
    </StrictMode>,
  );
}
