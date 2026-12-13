// SPDX-License-Identifier: AGPL-3.0-or-later
// Full-screen unified startup login gate: supports both Cloud Admin (unlocks Admin Studio)
// and standard Cloud User accounts (enters User Cloud Console while keeping Admin Studio locked).
// Server address is hidden by default until entered by the user, then remembered persistently.

import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import { useI18n } from "../i18n";

const SAVED_SERVER_KEY = "camoufox.login.serverUrl";

function loadSavedServerUrl(fromShell?: string | null): string {
  const backendVal = String(fromShell || "").trim();
  if (backendVal) return backendVal;
  try {
    return (localStorage.getItem(SAVED_SERVER_KEY) || "").trim();
  } catch {
    return "";
  }
}

function persistSavedServerUrl(val: string) {
  try {
    const trimmed = val.trim();
    if (trimmed) {
      localStorage.setItem(SAVED_SERVER_KEY, trimmed);
    } else {
      localStorage.removeItem(SAVED_SERVER_KEY);
    }
  } catch {
    // ignore storage failures
  }
}

export function AdminGateLogin({
  version,
  serverUrl,
  lastUsername,
  onUnlocked,
  onEnterUserMode,
}: {
  version?: string;
  serverUrl?: string | null;
  lastUsername?: string | null;
  onUnlocked: (res: { unlocked: boolean; workspaceMode: "admin" | "user"; username?: string; role?: string }) => void | Promise<void>;
  onEnterUserMode?: () => void;
}) {
  const { resolved } = useI18n();
  const isZh = resolved === "zh";
  const [loginTarget, setLoginTarget] = useState<"auto" | "user">("auto");
  const [serverInput, setServerInput] = useState(() => loadSavedServerUrl(serverUrl));
  const [knockTokenInput, setKnockTokenInput] = useState("");
  const [showKnockField, setShowKnockField] = useState(false);
  const [username, setUsername] = useState(lastUsername ?? "");
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  const [knockBusy, setKnockBusy] = useState(false);
  const [updateChecking, setUpdateChecking] = useState(false);
  const [updateMsg, setUpdateMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  const shortVersion = version ? `v${version.split(" ")[0].replace(/^v/i, "")}` : "";

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    const s = serverInput.trim();
    const kt = knockTokenInput.trim();
    const u = username.trim();
    if (!s && !kt) {
      setError(isZh ? "请先填写服务器地址（或粘贴敲门 Token）。" : "Please enter the server address (or paste a Knock Token).");
      return;
    }
    if (!u || !password) {
      setError(isZh ? "请输入账号和密码。" : "Please enter username and password.");
      return;
    }
    setBusy(true);
    setError(null);
    setStatusNote(
      loginTarget === "user"
        ? (isZh ? "正在登录云端用户账号…" : "Signing in to User Cloud Console…")
        : (isZh ? "正在验证云端账号与角色权限…" : "Verifying cloud account & role…")
    );
    try {
      const res = await api.adminGateLogin(u, password, {
        allowUserMode: true,
        serverUrl: s || undefined,
        knockToken: kt || undefined,
      });
      if (res.serverUrl) {
        setServerInput(res.serverUrl);
        persistSavedServerUrl(res.serverUrl);
      } else if (s) {
        persistSavedServerUrl(s);
      }
      setPassword("");
      setStatusNote(null);
      const targetMode: "admin" | "user" =
        loginTarget === "user"
          ? "user"
          : (res.unlocked ? "admin" : "user");
      await onUnlocked({
        unlocked: Boolean(res.unlocked),
        workspaceMode: targetMode,
        username: res.username,
        role: res.role,
      });
    } catch (err: unknown) {
      if (s && !(err instanceof ApiError && err.code === "invalid_server_url")) {
        persistSavedServerUrl(s);
      }
      setStatusNote(null);
      if (err instanceof ApiError) {
        if (err.code === "admin_gate_rate_limited" || err.code === "invalid_server_url" || err.code === "invalid_knock_token") {
          setError(err.message);
        } else if (err.status === 401) {
          setError(isZh ? "账号或密码错误，请核对服务器地址与凭据后重试。" : "Invalid username or password for this server.");
        } else {
          setError(err.message || (isZh ? "登录验证失败，请重试。" : "Login failed."));
        }
      } else {
        setError(String((err as { message?: string } | null)?.message || err));
      }
    } finally {
      setBusy(false);
    }
  };

  const handleManualKnock = async () => {
    const s = serverInput.trim();
    const kt = knockTokenInput.trim();
    if (!s && !kt) {
      setError(isZh ? "请先填写服务器地址或粘贴敲门 Token。" : "Enter server address or paste a Knock Token first.");
      return;
    }
    setKnockBusy(true);
    setError(null);
    setStatusNote(isZh ? "正在发送隐身敲门包…" : "Sending knock sequence…");
    try {
      const res = await api.cloudKnock({
        serverUrl: s || undefined,
        knockToken: kt || undefined,
      });
      if (res.serverUrl) {
        setServerInput(res.serverUrl);
        persistSavedServerUrl(res.serverUrl);
      } else if (s) {
        persistSavedServerUrl(s);
      }
      setStatusNote(
        res.ok
          ? isZh
            ? `敲门成功（${res.elapsedMs ?? 0}ms），节点已连通，请输入账号登录。`
            : `Knock succeeded (${res.elapsedMs ?? 0}ms). Gateway reachable.`
          : isZh
            ? "已发送敲门包，但网关探活未通过，请核对地址或敲门 Token 后重试。"
            : "Knock sent, but gateway health check did not pass."
      );
    } catch (err: unknown) {
      setStatusNote(null);
      setError(String((err as { message?: string } | null)?.message || err));
    } finally {
      setKnockBusy(false);
    }
  };

  const handleCheckUpdate = async () => {
    setUpdateChecking(true);
    setUpdateMsg(null);
    try {
      const res = await api.checkUpdate();
      if (res.status === "available" && res.latest) {
        setUpdateMsg(
          isZh
            ? `发现新版本 v${res.latest.replace(/^v/i, "")}（当前 v${res.current}），登录后可一键更新`
            : `Update v${res.latest.replace(/^v/i, "")} available (current v${res.current})`
        );
      } else if (res.status === "current") {
        setUpdateMsg(
          isZh
            ? `已是最新版本 v${res.current}`
            : `Up to date (v${res.current})`
        );
      } else if (res.status === "unauthenticated") {
        setUpdateMsg(
          res.message ||
            (isZh
              ? "安全策略已启用：未登录认证账号不允许检测与下载更新，请先登录。"
              : "Authentication required: please sign in first before checking or downloading updates.")
        );
      } else {
        setUpdateMsg(res.message || (isZh ? "暂时无法检测更新，请先敲门放行。" : "Unable to check updates."));
      }
    } catch (err: unknown) {
      setUpdateMsg(String((err as { message?: string } | null)?.message || err));
    } finally {
      setUpdateChecking(false);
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
          maxWidth: "450px",
          background: "var(--surface)",
          border: "1px solid var(--line)",
          borderRadius: "14px",
          padding: "26px 26px 22px",
          boxShadow: "0 18px 48px rgba(0, 0, 0, 0.28)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "12px", marginBottom: "16px" }}>
          <div style={{ display: "flex", alignItems: "center", gap: "12px", minWidth: 0 }}>
            <div
              style={{
                width: "40px",
                height: "40px",
                borderRadius: "10px",
                background: "rgba(224, 85, 47, 0.14)",
                color: "var(--accent, #ef6640)",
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
                {isZh ? "Camoufox Studio 登录" : "Camoufox Studio Sign In"}
              </div>
              <div className="muted small" style={{ marginTop: "2px" }}>
                {isZh
                  ? "支持管理员账号与普通用户账号登录，按角色自动分流"
                  : "Supports both Admin and User accounts with role-based routing"}
              </div>
            </div>
          </div>
          {shortVersion && (
            <span
              className="mono"
              title={version}
              style={{
                fontSize: "11px",
                fontWeight: 600,
                padding: "3px 8px",
                borderRadius: "999px",
                background: "var(--raised)",
                border: "1px solid var(--line-strong)",
                color: "var(--text-dim)",
                flexShrink: 0,
              }}
            >
              {shortVersion}
            </span>
          )}
        </div>

        <div
          role="tablist"
          aria-label={isZh ? "登录入口切换" : "Login entry mode"}
          style={{
            display: "grid",
            gridTemplateColumns: "1fr 1fr",
            gap: "4px",
            padding: "3px",
            borderRadius: "9px",
            background: "var(--bg)",
            border: "1px solid var(--line)",
            marginBottom: "14px",
          }}
        >
          <button
            type="button"
            role="tab"
            aria-selected={loginTarget === "auto"}
            onClick={() => {
              setLoginTarget("auto");
              setError(null);
            }}
            style={{
              padding: "7px 10px",
              borderRadius: "7px",
              border: "none",
              fontSize: "12.5px",
              fontWeight: loginTarget === "auto" ? 600 : 450,
              background: loginTarget === "auto" ? "rgba(59, 130, 246, 0.22)" : "transparent",
              color: loginTarget === "auto" ? "#93c5fd" : "var(--text-dim)",
            }}
          >
            {isZh ? "🛠 管理端 / 自动识别" : "🛠 Admin / Auto"}
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={loginTarget === "user"}
            onClick={() => {
              setLoginTarget("user");
              setError(null);
            }}
            style={{
              padding: "7px 10px",
              borderRadius: "7px",
              border: "none",
              fontSize: "12.5px",
              fontWeight: loginTarget === "user" ? 600 : 450,
              background: loginTarget === "user" ? "rgba(16, 185, 129, 0.2)" : "transparent",
              color: loginTarget === "user" ? "#6ee7b7" : "var(--text-dim)",
            }}
          >
            {isZh ? "👤 用户端登录" : "👤 User Console"}
          </button>
        </div>

        <form onSubmit={(e) => void handleSubmit(e)} style={{ display: "grid", gap: "13px" }}>
          <div style={{ display: "grid", gap: "6px" }}>
            <div style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: "8px" }}>
              <label htmlFor="studio-login-server" className="small" style={{ fontWeight: 600 }}>
                {isZh ? "服务器地址" : "Server Address"}
              </label>
              <button
                type="button"
                className="linky"
                onClick={() => setShowKnockField((v) => !v)}
                style={{ fontSize: "11.5px" }}
              >
                {showKnockField
                  ? (isZh ? "收起敲门 Token" : "Hide Knock Token")
                  : (isZh ? "+ 敲门 Token（可选）" : "+ Knock Token (optional)")}
              </button>
            </div>
            <div style={{ display: "flex", gap: "6px" }}>
              <input
                id="studio-login-server"
                type="text"
                autoComplete="url"
                spellCheck={false}
                autoFocus={!serverInput}
                disabled={busy}
                value={serverInput}
                onChange={(e) => setServerInput(e.target.value)}
                placeholder={isZh ? "请输入 https://host:port 或粘贴敲门 Token" : "Enter https://host:port or Knock Token"}
                className="mono"
                style={{ flex: 1, fontSize: "12.5px" }}
              />
              <button
                type="button"
                className="ghost"
                disabled={busy || knockBusy || (!serverInput.trim() && !knockTokenInput.trim())}
                onClick={() => void handleManualKnock()}
                style={{ padding: "0 10px", fontSize: "12px", flexShrink: 0 }}
                title={isZh ? "向目标节点发送 5 秒隐身敲门包" : "Send 5s UDP knock sequence"}
              >
                {knockBusy ? (isZh ? "敲门中…" : "Knocking…") : isZh ? "敲门" : "Knock"}
              </button>
            </div>
            {showKnockField && (
              <input
                type="password"
                spellCheck={false}
                disabled={busy}
                value={knockTokenInput}
                onChange={(e) => setKnockTokenInput(e.target.value)}
                placeholder={isZh ? "粘贴一键敲门 Token（可选，填写后自动记住）" : "Paste Knock Token (optional, remembered)"}
                className="mono"
                style={{ fontSize: "12px" }}
              />
            )}
          </div>

          <label style={{ display: "grid", gap: "6px" }}>
            <span className="small" style={{ fontWeight: 600 }}>
              {isZh ? "账号（管理员 / 普通用户）" : "Username (Admin or User)"}
            </span>
            <input
              type="text"
              autoComplete="username"
              autoFocus={Boolean(serverInput) && !username}
              disabled={busy}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder={isZh ? "输入云端管理员或子账号用户名" : "Enter admin or user username"}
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
                autoFocus={Boolean(serverInput) && Boolean(username)}
                disabled={busy}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder={isZh ? "请输入账号密码" : "Enter password"}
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
            disabled={busy || (!serverInput.trim() && !knockTokenInput.trim()) || !username.trim() || !password}
            style={{ width: "100%", padding: "10px 14px", fontWeight: 600 }}
          >
            {busy
              ? (isZh ? "验证中…" : "Signing in…")
              : loginTarget === "user"
                ? (isZh ? "登录并进入用户端" : "Sign in to User Console")
                : (isZh ? "验证并登录" : "Sign In")}
          </button>
        </form>

        {onEnterUserMode && (
          <div style={{ marginTop: "10px", textAlign: "center" }}>
            <button
              type="button"
              className="ghost"
              disabled={busy}
              onClick={onEnterUserMode}
              style={{ width: "100%", padding: "8px 12px", fontSize: "12.5px" }}
            >
              {isZh ? "直接打开用户端（云端登录页 / 敲门配置）→" : "Open User Cloud Console directly →"}
            </button>
          </div>
        )}

        {updateMsg && (
          <div
            className="muted small"
            style={{
              marginTop: "12px",
              padding: "7px 10px",
              borderRadius: "8px",
              background: "var(--bg)",
              border: "1px solid var(--line)",
              fontSize: "12px",
            }}
          >
            {updateMsg}
          </div>
        )}

        <div
          className="muted small"
          style={{
            marginTop: "14px",
            paddingTop: "12px",
            borderTop: "1px solid var(--line)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: "8px",
            fontSize: "11.5px",
          }}
        >
          <span>
            {isZh
              ? "填写后自动记住节点；管理员进管理端，普通用户进用户端"
              : "Server address is remembered once entered"}
          </span>
          <button
            type="button"
            className="ghost"
            disabled={updateChecking}
            onClick={() => void handleCheckUpdate()}
            style={{ padding: "3px 8px", fontSize: "11.5px", flexShrink: 0 }}
          >
            {updateChecking ? (isZh ? "检测中…" : "Checking…") : (isZh ? "检测更新" : "Check Update")}
          </button>
        </div>
      </div>
    </div>
  );
}
