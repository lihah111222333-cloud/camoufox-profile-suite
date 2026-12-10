// SPDX-License-Identifier: AGPL-3.0-or-later
// Full-screen Admin Edition startup gate: verifies Cloud Gateway admin/owner credentials
// before unlocking local Studio UI and RPCs.

import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import { useI18n } from "../i18n";

export function AdminGateLogin({
  version,
  serverUrl,
  lastUsername,
  onUnlocked,
}: {
  version?: string;
  serverUrl?: string | null;
  lastUsername?: string | null;
  onUnlocked: () => void | Promise<void>;
}) {
  const { resolved } = useI18n();
  const isZh = resolved === "zh";
  const [username, setUsername] = useState(lastUsername ?? "");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [knockBusy, setKnockBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const u = username.trim();
    if (!u || !password) {
      setError(isZh ? "请输入管理员账号和密码。" : "Please enter admin username and password.");
      return;
    }
    setBusy(true);
    setError(null);
    setStatusNote(isZh ? "正在验证云端管理员身份…" : "Verifying cloud admin credentials…");
    try {
      await api.adminGateLogin(u, password);
      setPassword("");
      setStatusNote(null);
      await onUnlocked();
    } catch (err: unknown) {
      setStatusNote(null);
      if (err instanceof ApiError) {
        if (err.code === "admin_role_required") {
          setError(
            err.message ||
              (isZh
                ? "该账号不是管理员，仅管理员账号可打开管理端。"
                : "This account is not an administrator. Admin/Owner role is required.")
          );
        } else if (err.code === "admin_gate_rate_limited") {
          setError(err.message);
        } else if (err.status === 401) {
          setError(isZh ? "管理员账号或密码错误。" : "Invalid admin username or password.");
        } else {
          setError(err.message || (isZh ? "管理员认证失败，请重试。" : "Admin login failed."));
        }
      } else {
        setError(String((err as { message?: string } | null)?.message || err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleManualKnock = async () => {
    setKnockBusy(true);
    setError(null);
    setStatusNote(isZh ? "正在发送隐身敲门包…" : "Sending knock sequence…");
    try {
      const res = await api.cloudKnock();
      setStatusNote(
        res.ok
          ? isZh
            ? `敲门成功（${res.elapsedMs ?? 0}ms），云端网关已连通，请输入管理员账号登录。`
            : `Knock succeeded (${res.elapsedMs ?? 0}ms). Gateway reachable.`
          : isZh
            ? "已发送敲门包，但网关探活未通过，请检查网络后重试。"
            : "Knock sent, but gateway health check did not pass."
      );
    } catch (err: unknown) {
      setStatusNote(null);
      setError(String((err as { message?: string } | null)?.message || err));
    } finally {
      setKnockBusy(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "flex",
        alignItems: "center",
        justifyContent: "center",
        background: "var(--bg)",
        color: "var(--text)",
        padding: "24px",
      }}
    >
      <div
        style={{
          width: "100%",
          maxWidth: "420px",
          background: "var(--surface)",
          border: "1px solid var(--border)",
          borderRadius: "14px",
          padding: "28px 26px 24px",
          boxShadow: "0 18px 48px rgba(0, 0, 0, 0.28)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "12px", marginBottom: "18px" }}>
          <div
            style={{
              width: "40px",
              height: "40px",
              borderRadius: "10px",
              background: "var(--accent-soft, rgba(59, 130, 246, 0.14))",
              color: "var(--accent, #3b82f6)",
              display: "flex",
              alignItems: "center",
              justifyContent: "center",
              flexShrink: 0,
            }}
            aria-hidden="true"
          >
            <svg
              width="20"
              height="20"
              viewBox="0 0 24 24"
              fill="none"
              stroke="currentColor"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            >
              <rect x="4" y="11" width="16" height="10" rx="2" />
              <path d="M8 11V7a4 4 0 0 1 8 0v4" />
            </svg>
          </div>
          <div style={{ minWidth: 0 }}>
            <div style={{ fontSize: "17px", fontWeight: 700, letterSpacing: "-0.01em" }}>
              {isZh ? "Camoufox 管理端验证" : "Camoufox Admin Lock"}
            </div>
            <div className="muted small" style={{ marginTop: "2px" }}>
              {isZh
                ? "仅限云端管理员账号（admin / owner）解锁使用"
                : "Cloud administrator account (admin / owner) required"}
            </div>
          </div>
        </div>

        {serverUrl && (
          <div
            style={{
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "8px",
              padding: "8px 10px",
              marginBottom: "16px",
              borderRadius: "8px",
              border: "1px solid var(--border)",
              background: "var(--bg)",
              fontSize: "12px",
            }}
          >
            <div className="muted ellipsis mono" title={serverUrl}>
              {isZh ? "认证节点：" : "Auth Server: "}
              {serverUrl}
            </div>
            <button
              type="button"
              className="ghost"
              disabled={busy || knockBusy}
              onClick={() => void handleManualKnock()}
              style={{ padding: "3px 8px", fontSize: "12px", flexShrink: 0 }}
            >
              {knockBusy ? (isZh ? "敲门中…" : "Knocking…") : isZh ? "重新敲门" : "Knock"}
            </button>
          </div>
        )}

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: "grid", gap: "14px" }}>
          <label style={{ display: "grid", gap: "6px" }}>
            <span className="small" style={{ fontWeight: 600 }}>
              {isZh ? "管理员账号" : "Admin Username"}
            </span>
            <input
              type="text"
              autoComplete="username"
              autoFocus={!username}
              disabled={busy}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={isZh ? "请输入云端管理员用户名" : "Enter admin username"}
            />
          </label>

          <label style={{ display: "grid", gap: "6px" }}>
            <span className="small" style={{ fontWeight: 600 }}>
              {isZh ? "密码" : "Password"}
            </span>
            <div style={{ display: "flex", gap: "6px" }}>
              <input
                type={showPassword ? "text" : "password"}
                autoComplete="current-password"
                autoFocus={Boolean(username)}
                disabled={busy}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={isZh ? "请输入管理员密码" : "Enter admin password"}
                style={{ flex: 1 }}
              />
              <button
                type="button"
                className="ghost"
                disabled={busy}
                onClick={() => setShowPassword((v) => !v)}
                style={{ padding: "0 10px", fontSize: "12px", flexShrink: 0 }}
              >
                {showPassword ? (isZh ? "隐藏" : "Hide") : isZh ? "显示" : "Show"}
              </button>
            </div>
          </label>

          {error && (
            <div
              className="error"
              role="alert"
              style={{
                padding: "9px 11px",
                borderRadius: "8px",
                background: "rgba(239, 68, 68, 0.1)",
                border: "1px solid rgba(239, 68, 68, 0.35)",
                fontSize: "13px",
                lineHeight: 1.45,
              }}
            >
              {error}
            </div>
          )}

          {statusNote && !error && (
            <div className="muted small" style={{ fontSize: "12px", lineHeight: 1.45 }}>
              {statusNote}
            </div>
          )}

          <button
            type="submit"
            className="primary"
            disabled={busy || !username.trim() || !password}
            style={{ width: "100%", padding: "10px 14px", fontWeight: 600 }}
          >
            {busy ? (isZh ? "验证中…" : "Verifying…") : isZh ? "验证并打开管理端" : "Unlock Admin Studio"}
          </button>
        </form>

        <div
          className="muted small"
          style={{
            marginTop: "16px",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            fontSize: "11.5px",
          }}
        >
          <span>{isZh ? "登录态记住 24 小时，支持随时锁定" : "Session stays unlocked for 24h"}</span>
          {version && <span className="mono">{version.split(" ")[0]}</span>}
        </div>
      </div>
    </div>
  );
}
