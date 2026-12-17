// SPDX-License-Identifier: AGPL-3.0-or-later
// Full-screen unified startup login gate: supports both Cloud Admin (unlocks Admin Studio)
// and standard Cloud User accounts (enters User Cloud Console while keeping Admin Studio locked).
// Server address is hidden by default until entered by the user, then remembered persistently.

import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError, type UpdateProgress } from "../api";
import { useI18n } from "../i18n";

const SAVED_SERVER_KEY = "camoufox.login.serverUrl";
const DEFAULT_TP5_SERVER_URL = "https://156.240.236.16:8443";

function loadSavedServerUrl(fromShell?: string | null): string {
  const backendVal = String(fromShell || "").trim();
  if (backendVal && !backendVal.includes("156.238.245.223")) return backendVal;
  try {
    const saved = (localStorage.getItem(SAVED_SERVER_KEY) || "").trim();
    if (saved) {
      if (saved.includes("156.238.245.223")) {
        localStorage.setItem(SAVED_SERVER_KEY, DEFAULT_TP5_SERVER_URL);
        return DEFAULT_TP5_SERVER_URL;
      }
      return saved;
    }
  } catch {
    // ignore storage read error
  }
  return DEFAULT_TP5_SERVER_URL;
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
  const [availableUpdate, setAvailableUpdate] = useState<{
    latest: string;
    current: string;
    notes: string | null;
  } | null>(null);
  const [installingUpdate, setInstallingUpdate] = useState<UpdateProgress | null>(null);
  const updatePollRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);

  useEffect(() => {
    return () => {
      if (updatePollRef.current) {
        clearInterval(updatePollRef.current);
        updatePollRef.current = null;
      }
    };
  }, []);

  const stopUpdatePoll = () => {
    if (updatePollRef.current) {
      clearInterval(updatePollRef.current);
      updatePollRef.current = null;
    }
  };

  const startUpdatePoll = () => {
    stopUpdatePoll();
    updatePollRef.current = setInterval(async () => {
      try {
        const prog = await api.updateProgress();
        if (
          prog.stage === "checking" ||
          prog.stage === "downloading" ||
          prog.stage === "stopping" ||
          prog.stage === "installing" ||
          prog.stage === "restarting"
        ) {
          setInstallingUpdate(prog);
        } else if (prog.stage === "failed") {
          stopUpdatePoll();
          setInstallingUpdate(null);
          setUpdateMsg(prog.error || prog.message || (isZh ? "更新失败，请重试。" : "Update failed."));
        } else if (prog.stage === "idle") {
          stopUpdatePoll();
          setInstallingUpdate(null);
        }
      } catch {
        // backend may be restarting after applying hot-patch
      }
    }, 500);
  };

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
    const s = serverInput.trim();
    const u = username.trim();
    setUpdateChecking(true);
    setUpdateMsg(null);
    setAvailableUpdate(null);
    try {
      const res = await api.checkUpdate({
        serverUrl: s || undefined,
        username: u || undefined,
        password: password || undefined,
        allowAutoKnock: false,
      });
      if (s) {
        persistSavedServerUrl(s);
      }
      if (res.status === "available" && res.latest) {
        const cleanLatest = res.latest.replace(/^v/i, "");
        setAvailableUpdate({
          latest: cleanLatest,
          current: res.current,
          notes: res.notes,
        });
        setUpdateMsg(
          isZh
            ? `发现新版本 v${cleanLatest}（当前 v${res.current}），可直接免敲门在线更新`
            : `Update v${cleanLatest} available (current v${res.current})`
        );
      } else if (res.status === "current") {
        setUpdateMsg(
          isZh
            ? `已是最新版本 v${res.current}`
            : `Up to date (v${res.current})`
        );
      } else if (res.status === "unauthenticated") {
        setUpdateMsg(
          (!u || !password)
            ? (isZh
              ? "请输入正确的账号和密码后再点击「检测更新」（验证通过即可免敲门直接更新）。"
              : "Enter valid username and password to check and install updates without port knocking.")
            : (res.message ||
              (isZh
                ? "账号或密码错误，无法检测与下载更新。"
                : "Invalid username or password."))
        );
      } else {
        setUpdateMsg(res.message || (isZh ? "暂时无法连接更新服务，请检查服务器地址或网络。" : "Unable to check updates."));
      }
    } catch (err: unknown) {
      setUpdateMsg(String((err as { message?: string } | null)?.message || err));
    } finally {
      setUpdateChecking(false);
    }
  };

  const handleInstallUpdate = async () => {
    if (installingUpdate) return;
    const s = serverInput.trim();
    const u = username.trim();
    setInstallingUpdate({
      stage: "checking",
      received: 0,
      total: null,
      error: null,
      message: isZh ? "正在验证账号并准备下载更新…" : "Verifying credentials and preparing update…",
    });
    startUpdatePoll();
    try {
      const res = await api.installUpdate({
        serverUrl: s || undefined,
        username: u || undefined,
        password: password || undefined,
      });
      if (res && typeof res === "object" && res.restarting) {
        setInstallingUpdate({
          stage: "restarting",
          received: 1,
          total: 1,
          error: null,
          message: isZh
            ? `已校验并安装 v${res.version || availableUpdate?.latest || ""}，正在自动重启…`
            : "Update installed, restarting…",
        });
      } else {
        stopUpdatePoll();
        setInstallingUpdate(null);
        setAvailableUpdate(null);
        setUpdateMsg(
          (res && typeof res === "object" && res.message) ||
            (isZh ? "更新已完成，请重启应用生效。" : "Update installed. Please restart the app.")
        );
      }
    } catch (err: unknown) {
      stopUpdatePoll();
      setInstallingUpdate(null);
      setUpdateMsg(String((err as { message?: string } | null)?.message || err));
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
                title={isZh ? "向目标节点发送 30 秒隐身敲门包" : "Send 30s knock sequence"}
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

        {(updateMsg || availableUpdate || installingUpdate) && (
          <div
            className="small"
            style={{
              marginTop: "12px",
              padding: "9px 11px",
              borderRadius: "8px",
              background: availableUpdate ? "rgba(34, 197, 94, 0.1)" : "var(--bg)",
              border: availableUpdate ? "1px solid rgba(34, 197, 94, 0.35)" : "1px solid var(--line)",
              color: availableUpdate ? "#bbf7d0" : "var(--text-dim)",
              fontSize: "12px",
              display: "grid",
              gap: "8px",
            }}
          >
            <div>
              {installingUpdate
                ? installingUpdate.stage === "downloading" && installingUpdate.total
                  ? isZh
                    ? `正在下载更新包：${Math.min(100, Math.round((installingUpdate.received / installingUpdate.total) * 100))}%（${(installingUpdate.received / 1048576).toFixed(1)} / ${(installingUpdate.total / 1048576).toFixed(1)} MB）`
                    : `Downloading update: ${Math.min(100, Math.round((installingUpdate.received / installingUpdate.total) * 100))}%`
                  : installingUpdate.message || (isZh ? `正在处理 (${installingUpdate.stage})…` : `Updating (${installingUpdate.stage})…`)
                : updateMsg}
            </div>
            {availableUpdate && (
              <button
                type="button"
                className="primary"
                disabled={Boolean(installingUpdate)}
                onClick={() => void handleInstallUpdate()}
                style={{ width: "100%", padding: "7px 12px", fontSize: "12px", fontWeight: 600 }}
              >
                {installingUpdate
                  ? (isZh ? "正在在线更新…" : "Updating…")
                  : (isZh ? `⬆ 立即在线更新至 v${availableUpdate.latest}（免敲门）` : `⬆ Update to v${availableUpdate.latest} Now`)}
              </button>
            )}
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
              ? "输入正确账号密码即可免敲门检测并更新；登录控制台需敲门"
              : "Valid credentials can check & install updates without port knocking"}
          </span>
          <button
            type="button"
            className="ghost"
            disabled={updateChecking || Boolean(installingUpdate)}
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
