// SPDX-License-Identifier: AGPL-3.0-or-later
// Admin-Only Bidirectional Local ⇄ Cloud Profile Sync Modal for Camoufox Studio.

import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import {
  api,
  type CloudSyncItemResult,
  type CloudSyncMode,
  type CloudSyncProfile,
  type CloudSyncStatus,
  type Profile,
  type Project,
} from "../../api";
import { sortProfilesBySerial, type SortDirection } from "../../profileList";

export interface CloudSyncModalProps {
  isZh: boolean;
  onClose: () => void;
  onSynced?: () => void;
}

type SyncTab = "push" | "pull";

type RowSyncState =
  | { state: "pending" }
  | { state: "running" }
  | { state: "done"; result: CloudSyncItemResult };

function formatArchiveSize(bytes: number | undefined, isZh: boolean): string {
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) {
    return isZh ? "仅配置 (0 B)" : "Config only (0 B)";
  }
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function formatCodecBadge(codec: string | undefined): string {
  if (!codec) return "";
  const norm = codec.toLowerCase();
  if (norm === "tar.zst-16m" || norm === "zstd-16m") return "Zstd-16M";
  if (norm === "tar.zst" || norm === "zstd") return "Zstd-LDM";
  if (norm === "tar.gz" || norm === "gzip") return "Gzip";
  return "";
}

function formatSyncTransferBadge(item: CloudSyncItemResult, isZh: boolean): string {
  const bytes =
    typeof item.wireBytes === "number" && item.wireBytes > 0
      ? item.wireBytes
      : typeof item.compressedBytes === "number" && item.compressedBytes > 0
        ? item.compressedBytes
        : item.dataBytes;
  if (typeof bytes !== "number" || !Number.isFinite(bytes) || bytes <= 0) {
    return isZh ? "仅配置 (0 B)" : "Config only (0 B)";
  }
  const codecTag = formatCodecBadge(item.codec);
  const sizeStr = formatArchiveSize(bytes, isZh);
  const savedPct =
    typeof item.savedPct === "number" &&
    Number.isFinite(item.savedPct) &&
    item.savedPct > 0 &&
    typeof item.rawBytes === "number" &&
    item.rawBytes > 0
      ? Math.round(item.savedPct)
      : 0;
  const prefix = codecTag ? `${codecTag} ` : "";
  if (savedPct > 0) {
    return isZh ? `${prefix}${sizeStr} (省 ${savedPct}%)` : `${prefix}${sizeStr} (-${savedPct}%)`;
  }
  return `${prefix}${sizeStr}`;
}

function formatActionLabel(action: string | undefined, isZh: boolean): string {
  switch (action) {
    case "created":
      return isZh ? "已新建" : "Created";
    case "updated":
      return isZh ? "已覆盖更新" : "Updated";
    case "cloned":
      return isZh ? "已复制为新环境" : "Cloned";
    default:
      return action || (isZh ? "已同步" : "Synced");
  }
}

function shortId(id: string): string {
  return id.length > 14 ? `${id.slice(0, 14)}…` : id;
}

export function CloudSyncModal({ isZh, onClose, onSynced }: CloudSyncModalProps) {
  const [status, setStatus] = useState<CloudSyncStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [loadingLists, setLoadingLists] = useState(false);
  const [listError, setListError] = useState<string | null>(null);

  // Admin login form state
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [loggingIn, setLoggingIn] = useState(false);
  const [loginError, setLoginError] = useState<string | null>(null);

  // Local & Cloud data
  const [localProfiles, setLocalProfiles] = useState<Profile[]>([]);
  const [localProjects, setLocalProjects] = useState<Project[]>([]);
  const [cloudProfiles, setCloudProfiles] = useState<CloudSyncProfile[]>([]);
  const [cloudProjects, setCloudProjects] = useState<{ id: string; name: string }[]>([]);

  // Active tab & filters
  const [tab, setTab] = useState<SyncTab>("push");
  const [searchPush, setSearchPush] = useState("");
  const [searchPull, setSearchPull] = useState("");
  const [serialSortDir, setSerialSortDir] = useState<SortDirection>("desc");
  const [modePush, setModePush] = useState<CloudSyncMode>("upsert");
  const [modePull, setModePull] = useState<CloudSyncMode>("upsert");
  const [targetCloudProjectId, setTargetCloudProjectId] = useState<string>("");
  const [targetLocalProjectId, setTargetLocalProjectId] = useState<string>("");

  // Selection sets
  const [selectedLocalIds, setSelectedLocalIds] = useState<Set<string>>(() => new Set());
  const [selectedCloudIds, setSelectedCloudIds] = useState<Set<string>>(() => new Set());

  // Sync progress & results
  const [syncing, setSyncing] = useState(false);
  const [syncDirection, setSyncDirection] = useState<SyncTab | null>(null);
  const [progress, setProgress] = useState<{
    done: number;
    total: number;
    currentName: string;
  } | null>(null);
  const [rowStatesPush, setRowStatesPush] = useState<Record<string, RowSyncState>>({});
  const [rowStatesPull, setRowStatesPull] = useState<Record<string, RowSyncState>>({});
  const [lastBatchSummary, setLastBatchSummary] = useState<{
    direction: SyncTab;
    results: CloudSyncItemResult[];
  } | null>(null);

  const loadLocalLists = useCallback(async () => {
    const [profilesRes, projectsRes] = await Promise.allSettled([
      api.profiles(),
      api.projects(),
    ]);
    if (profilesRes.status === "fulfilled") {
      setLocalProfiles(profilesRes.value.filter((p) => p.origin === "local" || !p.origin));
    }
    if (projectsRes.status === "fulfilled") {
      setLocalProjects(projectsRes.value.filter((p) => p.origin === "local" || !p.origin));
    }
  }, []);

  const loadCloudLists = useCallback(async () => {
    setLoadingLists(true);
    setListError(null);
    try {
      const res = await api.cloudSyncListCloud();
      setCloudProfiles(Array.isArray(res.profiles) ? res.profiles : []);
      setCloudProjects(Array.isArray(res.projects) ? res.projects : []);
    } catch (e) {
      setListError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoadingLists(false);
    }
  }, []);

  const refreshAll = useCallback(async () => {
    setLoadingStatus(true);
    setLoginError(null);
    setListError(null);
    try {
      const [statusRes] = await Promise.allSettled([
        api.cloudSyncStatus(),
        loadLocalLists(),
      ]);
      if (statusRes.status === "fulfilled") {
        const st = statusRes.value;
        setStatus(st);
        if (st.username && !username) {
          setUsername(st.username);
        }
        if (st.isAdmin) {
          await loadCloudLists();
        }
      } else {
        setStatus({
          connected: false,
          loggedIn: false,
          isAdmin: false,
          username: null,
          role: null,
          serverUrl: "",
          error:
            statusRes.reason instanceof Error
              ? statusRes.reason.message
              : String(statusRes.reason),
        });
      }
    } finally {
      setLoadingStatus(false);
    }
  }, [loadLocalLists, loadCloudLists, username]);

  useEffect(() => {
    void refreshAll();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !syncing) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [syncing, onClose]);

  const handleAdminLogin = async (e: FormEvent) => {
    e.preventDefault();
    const user = username.trim();
    if (!user || !password) {
      setLoginError(isZh ? "请输入管理员用户名和密码。" : "Please enter admin username and password.");
      return;
    }
    setLoggingIn(true);
    setLoginError(null);
    try {
      const res = await api.cloudSyncLogin(user, password);
      if (!res.isAdmin) {
        setLoginError(
          isZh
            ? `账号 ${res.username}（角色：${res.role || "member"}）不是管理员，仅管理员账号可执行本地与云端双向同步。`
            : `Account ${res.username} (role: ${res.role || "member"}) is not an administrator.`,
        );
        return;
      }
      setPassword("");
      setStatus((prev) => ({
        connected: true,
        loggedIn: true,
        isAdmin: true,
        username: res.username,
        role: res.role,
        serverUrl: prev?.serverUrl || "",
        error: null,
      }));
      await Promise.all([loadLocalLists(), loadCloudLists()]);
    } catch (err) {
      setLoginError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoggingIn(false);
    }
  };

  const localIdSet = useMemo(() => new Set(localProfiles.map((p) => p.id)), [localProfiles]);
  const cloudIdSet = useMemo(() => new Set(cloudProfiles.map((p) => p.id)), [cloudProfiles]);

  const filteredLocal = useMemo(() => {
    const q = searchPush.trim().toLowerCase();
    const matched = !q
      ? localProfiles
      : localProfiles.filter((p) => {
          const hay = [
            p.serial_number != null ? `#${p.serial_number}` : "",
            p.name,
            p.id,
            p.account_email,
            p.project_name,
            p.proxy?.name,
            p.proxy?.display,
            p.notes,
            ...(p.tags || []),
          ]
            .filter(Boolean)
            .join(" ")
            .toLowerCase();
          return hay.includes(q);
        });
    return sortProfilesBySerial(matched, serialSortDir);
  }, [localProfiles, searchPush, serialSortDir]);

  const filteredCloud = useMemo(() => {
    const q = searchPull.trim().toLowerCase();
    const matched = !q
      ? cloudProfiles
      : cloudProfiles.filter((p) => {
          const hay = [
            p.serial_number != null ? `#${p.serial_number}` : "",
            p.name,
            p.id,
            p.account_email,
            p.project_name,
            p.proxy_label,
            p.notes,
            ...(p.tags || []),
          ]
            .filter(Boolean)
            .join(" ")
            .toLowerCase();
          return hay.includes(q);
        });
    return sortProfilesBySerial(matched, serialSortDir);
  }, [cloudProfiles, searchPull, serialSortDir]);

  const toggleLocalId = (id: string) => {
    if (syncing) return;
    setSelectedLocalIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleCloudId = (id: string) => {
    if (syncing) return;
    setSelectedCloudIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const selectAllFilteredLocal = () => {
    if (syncing) return;
    setSelectedLocalIds((prev) => {
      const next = new Set(prev);
      for (const p of filteredLocal) next.add(p.id);
      return next;
    });
  };

  const deselectAllLocal = () => {
    if (syncing) return;
    setSelectedLocalIds(new Set());
  };

  const selectAllFilteredCloud = () => {
    if (syncing) return;
    setSelectedCloudIds((prev) => {
      const next = new Set(prev);
      for (const p of filteredCloud) next.add(p.id);
      return next;
    });
  };

  const deselectAllCloud = () => {
    if (syncing) return;
    setSelectedCloudIds(new Set());
  };

  const runSync = async (direction: SyncTab) => {
    if (syncing) return;
    const ids =
      direction === "push"
        ? localProfiles.filter((p) => selectedLocalIds.has(p.id)).map((p) => p.id)
        : cloudProfiles.filter((p) => selectedCloudIds.has(p.id)).map((p) => p.id);
    if (ids.length === 0) return;

    const nameMap = new Map<string, string>();
    if (direction === "push") {
      for (const p of localProfiles) nameMap.set(p.id, p.name);
    } else {
      for (const p of cloudProfiles) nameMap.set(p.id, p.name);
    }

    const mode = direction === "push" ? modePush : modePull;
    const targetProjectId =
      direction === "push"
        ? targetCloudProjectId || null
        : targetLocalProjectId || null;

    setSyncing(true);
    setSyncDirection(direction);
    setLastBatchSummary(null);

    const initialRowStates: Record<string, RowSyncState> = {};
    for (const id of ids) initialRowStates[id] = { state: "pending" };
    if (direction === "push") setRowStatesPush(initialRowStates);
    else setRowStatesPull(initialRowStates);

    const collected: CloudSyncItemResult[] = [];
    const succeededIds = new Set<string>();

    for (let i = 0; i < ids.length; i += 1) {
      const id = ids[i];
      const profileName = nameMap.get(id) || id;
      setProgress({ done: i, total: ids.length, currentName: profileName });

      const setRow = (next: RowSyncState) => {
        if (direction === "push") {
          setRowStatesPush((prev) => ({ ...prev, [id]: next }));
        } else {
          setRowStatesPull((prev) => ({ ...prev, [id]: next }));
        }
      };

      setRow({ state: "running" });

      try {
        const res =
          direction === "push"
            ? await api.cloudSyncPush([id], mode, targetProjectId)
            : await api.cloudSyncPull([id], mode, targetProjectId);
        const item: CloudSyncItemResult = res.results?.[0]
          ? {
              ...res.results[0],
              profileId: res.results[0].profileId || id,
              profileName: res.results[0].profileName || profileName,
            }
          : {
              profileId: id,
              profileName,
              ok: Boolean(res.ok),
              error: res.ok
                ? undefined
                : isZh
                  ? "同步未返回结果"
                  : "Sync returned empty result",
            };
        collected.push(item);
        if (item.ok) succeededIds.add(id);
        setRow({ state: "done", result: item });
      } catch (err) {
        const item: CloudSyncItemResult = {
          profileId: id,
          profileName,
          ok: false,
          error: err instanceof Error ? err.message : String(err),
        };
        collected.push(item);
        setRow({ state: "done", result: item });
      }
    }

    setProgress({ done: ids.length, total: ids.length, currentName: "" });
    setLastBatchSummary({ direction, results: collected });

    // Deselect succeeded rows while keeping failed ones checked for easy retry
    if (succeededIds.size > 0) {
      if (direction === "push") {
        setSelectedLocalIds((prev) => {
          const next = new Set(prev);
          for (const sid of succeededIds) next.delete(sid);
          return next;
        });
      } else {
        setSelectedCloudIds((prev) => {
          const next = new Set(prev);
          for (const sid of succeededIds) next.delete(sid);
          return next;
        });
      }
    }

    // Refresh both local and cloud lists after sync finishes
    await Promise.allSettled([loadLocalLists(), loadCloudLists()]);

    setSyncing(false);
    setSyncDirection(null);

    if (succeededIds.size > 0) {
      onSynced?.();
    }
  };

  const renderRowResult = (rowState: RowSyncState | undefined) => {
    if (!rowState) return <span className="muted small">—</span>;
    if (rowState.state === "pending") {
      return (
        <span className="muted small">
          {isZh ? "等待中…" : "Queued…"}
        </span>
      );
    }
    if (rowState.state === "running") {
      return (
        <span style={{ color: "#60a5fa", fontSize: 12, fontWeight: 500 }}>
          {isZh ? "传输中…" : "Syncing…"}
        </span>
      );
    }
    const r = rowState.result;
    if (r.ok) {
      return (
        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
          <span style={{ color: "#4ade80", fontSize: 12, fontWeight: 600 }}>
            ✓ {formatActionLabel(r.action, isZh)}
          </span>
          <span className="muted" style={{ fontSize: 11 }}>
            {formatSyncTransferBadge(r, isZh)}
          </span>
        </div>
      );
    }
    return (
      <span
        style={{
          color: "#f87171",
          fontSize: 11.5,
          lineHeight: 1.35,
          display: "inline-block",
          maxWidth: 220,
          wordBreak: "break-word",
        }}
        title={r.error}
      >
        ✕ {r.error || (isZh ? "同步失败" : "Failed")}
      </span>
    );
  };

  const activeSelectedCount =
    tab === "push" ? selectedLocalIds.size : selectedCloudIds.size;

  const allFilteredLocalSelected =
    filteredLocal.length > 0 && filteredLocal.every((p) => selectedLocalIds.has(p.id));
  const allFilteredCloudSelected =
    filteredCloud.length > 0 && filteredCloud.every((p) => selectedCloudIds.has(p.id));

  const summaryStats = useMemo(() => {
    if (!lastBatchSummary) return null;
    const okCount = lastBatchSummary.results.filter((r) => r.ok).length;
    const failCount = lastBatchSummary.results.length - okCount;
    const totalBytes = lastBatchSummary.results.reduce(
      (sum, r) =>
        sum +
        (r.ok
          ? typeof r.wireBytes === "number" && r.wireBytes > 0
            ? r.wireBytes
            : typeof r.dataBytes === "number"
              ? r.dataBytes
              : 0
          : 0),
      0,
    );
    const totalRawBytes = lastBatchSummary.results.reduce(
      (sum, r) => sum + (r.ok && typeof r.rawBytes === "number" && r.rawBytes > 0 ? r.rawBytes : 0),
      0,
    );
    const savedPct =
      totalRawBytes > 0 && totalBytes > 0 && totalRawBytes > totalBytes
        ? Math.min(99, Math.round((1 - totalBytes / totalRawBytes) * 100))
        : 0;
    return { okCount, failCount, totalBytes, totalRawBytes, savedPct };
  }, [lastBatchSummary]);

  return (
    <div
      className="scrim"
      style={{ zIndex: 40 }}
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !syncing) onClose();
      }}
    >
      <div
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-label={isZh ? "本地与云端双向环境同步" : "Bidirectional Local and Cloud Profile Sync"}
        style={{ width: "min(980px, 95vw)", height: "min(760px, 92vh)" }}
      >
        {/* Header */}
        <div
          className="modalHead"
          style={{
            justifyContent: "space-between",
            paddingBottom: 12,
            borderBottom: status?.isAdmin ? "none" : "1px solid var(--line)",
          }}
        >
          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <h2>{isZh ? "⇄ 本地 / 云端环境双向同步" : "⇄ Local ⇄ Cloud Profile Sync"}</h2>
            {status?.isAdmin && (
              <span
                style={{
                  display: "inline-flex",
                  alignItems: "center",
                  gap: 6,
                  padding: "2px 9px",
                  borderRadius: 999,
                  fontSize: 11.5,
                  fontWeight: 600,
                  background: "rgba(34,197,94,0.14)",
                  color: "#4ade80",
                  border: "1px solid rgba(34,197,94,0.32)",
                }}
              >
                <span
                  style={{
                    width: 6,
                    height: 6,
                    borderRadius: "50%",
                    background: "#22c55e",
                  }}
                />
                {isZh
                  ? `管理员 · ${status.username || "admin"}`
                  : `Admin · ${status.username || "admin"}`}
              </span>
            )}
            {status?.serverUrl && (
              <span className="muted mono" style={{ fontSize: 11 }}>
                {status.serverUrl}
              </span>
            )}
          </div>
          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            {status?.isAdmin && (
              <button
                type="button"
                disabled={loadingLists || syncing}
                onClick={() => void Promise.all([loadLocalLists(), loadCloudLists()])}
              >
                {loadingLists
                  ? isZh
                    ? "刷新中…"
                    : "Refreshing…"
                  : isZh
                    ? "刷新列表"
                    : "Refresh"}
              </button>
            )}
            <button
              type="button"
              className="ghost"
              disabled={syncing}
              onClick={onClose}
              aria-label={isZh ? "关闭" : "Close"}
              style={{ padding: "4px 10px", fontSize: 15 }}
            >
              ✕
            </button>
          </div>
        </div>

        {/* Tabs (only when admin authenticated) */}
        {status?.isAdmin && (
          <div className="tabs" role="tablist">
            <button
              type="button"
              role="tab"
              className="tab"
              aria-selected={tab === "push"}
              disabled={syncing}
              onClick={() => setTab("push")}
              style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 600 }}
            >
              <span>
                {isZh
                  ? "本地 → 云端（上传本地环境到云端）"
                  : "Local → Cloud (Push to Cloud)"}
              </span>
              <span
                style={{
                  fontSize: 11,
                  padding: "1px 7px",
                  borderRadius: 999,
                  background: "var(--raised)",
                  border: "1px solid var(--line)",
                  color: "var(--text-dim)",
                }}
              >
                {localProfiles.length}
              </span>
            </button>
            <button
              type="button"
              role="tab"
              className="tab"
              aria-selected={tab === "pull"}
              disabled={syncing}
              onClick={() => setTab("pull")}
              style={{ display: "inline-flex", alignItems: "center", gap: 8, fontWeight: 600 }}
            >
              <span>
                {isZh
                  ? "云端 → 本地（拉取云端环境到本地）"
                  : "Cloud → Local (Pull to Local)"}
              </span>
              <span
                style={{
                  fontSize: 11,
                  padding: "1px 7px",
                  borderRadius: 999,
                  background: "var(--raised)",
                  border: "1px solid var(--line)",
                  color: "var(--text-dim)",
                }}
              >
                {cloudProfiles.length}
              </span>
            </button>
          </div>
        )}

        {/* Body */}
        <div
          className="modalBody"
          style={{
            display: "flex",
            flexDirection: "column",
            gap: 12,
            padding: "14px 20px",
            overflowY: "auto",
          }}
        >
          {loadingStatus ? (
            <div
              style={{
                flex: 1,
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                gap: 8,
                padding: 40,
              }}
            >
              <div style={{ fontSize: 14, fontWeight: 500 }}>
                {isZh ? "正在检测云端管理员会话与本地环境…" : "Checking cloud admin session & local profiles…"}
              </div>
              <div className="muted small">
                {isZh ? "请稍候" : "Please wait"}
              </div>
            </div>
          ) : !status?.isAdmin ? (
            /* Admin Login Gate */
            <div
              className="card"
              style={{
                maxWidth: 520,
                width: "100%",
                margin: "20px auto",
                padding: "20px 22px",
                display: "flex",
                flexDirection: "column",
                gap: 14,
              }}
            >
              <div>
                <div style={{ fontSize: 15, fontWeight: 600, marginBottom: 6 }}>
                  {isZh ? "需要云端管理员身份验证" : "Cloud Administrator Login Required"}
                </div>
                <p
                  className="muted"
                  style={{ margin: 0, fontSize: 12.5, lineHeight: 1.55 }}
                >
                  {isZh
                    ? "仅管理员账号可执行本地与云端双向环境同步；如果您已在下方云端控制台登录管理员账号，点击「重新检测登录状态」即可自动复用会话。"
                    : "Only administrator accounts can perform bidirectional Local ⇄ Cloud profile sync. If you already signed in as an admin in the Cloud Console below, click \"Re-check Login Status\" to reuse the session automatically."}
                </p>
              </div>

              {!status?.connected && (
                <div
                  style={{
                    padding: "9px 12px",
                    borderRadius: 8,
                    fontSize: 12,
                    background: "rgba(245,158,11,0.12)",
                    border: "1px solid rgba(245,158,11,0.35)",
                    color: "#fbbf24",
                  }}
                >
                  {status?.error
                    ? status.error
                    : isZh
                      ? "当前未连接到云端网关，请先关闭弹窗并点击「30 秒敲门并连接」放行。"
                      : "Cloud gateway is not reachable. Please run 30s Knock & Connect first."}
                </div>
              )}

              {status?.connected && status.loggedIn && !status.isAdmin && (
                <div
                  style={{
                    padding: "9px 12px",
                    borderRadius: 8,
                    fontSize: 12,
                    background: "rgba(239,68,68,0.12)",
                    border: "1px solid rgba(239,68,68,0.32)",
                    color: "#f87171",
                  }}
                >
                  {isZh
                    ? `当前云端会话账号「${status.username || "unknown"}」角色为 ${status.role || "member"}，无管理员同步权限。请在下方切换登录管理员账号。`
                    : `Current cloud session "${status.username || "unknown"}" has role "${status.role || "member"}" and cannot run admin sync. Sign in with an admin account below.`}
                </div>
              )}

              <form
                onSubmit={(e) => void handleAdminLogin(e)}
                style={{ display: "flex", flexDirection: "column", gap: 12 }}
              >
                <div>
                  <label
                    className="muted"
                    style={{ display: "block", fontSize: 12, marginBottom: 4 }}
                  >
                    {isZh ? "管理员用户名" : "Admin Username"}
                  </label>
                  <input
                    type="text"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    placeholder="admin"
                    autoComplete="username"
                    disabled={loggingIn}
                    style={{ width: "100%" }}
                  />
                </div>
                <div>
                  <label
                    className="muted"
                    style={{ display: "block", fontSize: 12, marginBottom: 4 }}
                  >
                    {isZh ? "管理员密码" : "Admin Password"}
                  </label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    autoComplete="current-password"
                    disabled={loggingIn}
                    style={{ width: "100%" }}
                  />
                </div>

                {loginError && (
                  <div
                    style={{
                      padding: "8px 10px",
                      borderRadius: 8,
                      fontSize: 12,
                      background: "rgba(239,68,68,0.12)",
                      border: "1px solid rgba(239,68,68,0.32)",
                      color: "#f87171",
                    }}
                  >
                    {loginError}
                  </div>
                )}

                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                    marginTop: 2,
                  }}
                >
                  <button
                    type="button"
                    disabled={loggingIn || loadingStatus}
                    onClick={() => void refreshAll()}
                  >
                    {isZh ? "重新检测登录状态" : "Re-check Login Status"}
                  </button>
                  <button
                    type="submit"
                    className="primary"
                    disabled={loggingIn || !username.trim() || !password}
                  >
                    {loggingIn
                      ? isZh
                        ? "登录验证中…"
                        : "Signing in…"
                      : isZh
                        ? "登录管理员账号"
                        : "Sign In as Admin"}
                  </button>
                </div>
              </form>
            </div>
          ) : (
            /* Authenticated Admin Sync Workspace */
            <>
              {listError && (
                <div
                  style={{
                    padding: "8px 12px",
                    borderRadius: 8,
                    fontSize: 12,
                    background: "rgba(239,68,68,0.12)",
                    border: "1px solid rgba(239,68,68,0.32)",
                    color: "#f87171",
                  }}
                >
                  {isZh ? `加载云端环境列表失败：${listError}` : `Failed to load cloud profiles: ${listError}`}
                </div>
              )}

              {/* Controls Bar */}
              <div
                style={{
                  display: "flex",
                  flexWrap: "wrap",
                  alignItems: "center",
                  justifyContent: "space-between",
                  gap: 10,
                  padding: "10px 12px",
                  borderRadius: 8,
                  background: "var(--bg)",
                  border: "1px solid var(--line)",
                }}
              >
                <div style={{ display: "flex", alignItems: "center", gap: 8, flex: "1 1 260px" }}>
                  <input
                    type="text"
                    value={tab === "push" ? searchPush : searchPull}
                    onChange={(e) =>
                      tab === "push"
                        ? setSearchPush(e.target.value)
                        : setSearchPull(e.target.value)
                    }
                    placeholder={
                      isZh
                        ? "搜索环境名称、ID、账号邮箱、项目或代理…"
                        : "Filter by name, ID, email, project, or proxy…"
                    }
                    style={{ flex: 1, minWidth: 180 }}
                  />
                  <button
                    type="button"
                    disabled={syncing}
                    title={
                      isZh
                        ? "切换编号排序方向（默认从大到小）"
                        : "Toggle serial number sort order (default: high to low)"
                    }
                    onClick={() => setSerialSortDir((d) => (d === "desc" ? "asc" : "desc"))}
                  >
                    {serialSortDir === "desc"
                      ? (isZh ? "编号：从大到小 ▼" : "# High → Low ▼")
                      : (isZh ? "编号：从小到大 ▲" : "# Low → High ▲")}
                  </button>
                  <button
                    type="button"
                    disabled={syncing}
                    onClick={tab === "push" ? selectAllFilteredLocal : selectAllFilteredCloud}
                  >
                    {isZh ? "全选" : "Select All"}
                  </button>
                  <button
                    type="button"
                    disabled={syncing || activeSelectedCount === 0}
                    onClick={tab === "push" ? deselectAllLocal : deselectAllCloud}
                  >
                    {isZh ? "清空选择" : "Deselect"}
                  </button>
                </div>

                <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
                  <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12 }}>
                    <span className="muted">{isZh ? "冲突策略：" : "Conflict:"}</span>
                    <select
                      value={tab === "push" ? modePush : modePull}
                      disabled={syncing}
                      onChange={(e) => {
                        const val = e.target.value as CloudSyncMode;
                        if (tab === "push") setModePush(val);
                        else setModePull(val);
                      }}
                      style={{ fontSize: 12, padding: "4px 8px" }}
                    >
                      <option value="upsert">
                        {isZh ? "覆盖同 ID 环境 (upsert)" : "Overwrite matching ID (upsert)"}
                      </option>
                      <option value="clone">
                        {isZh ? "复制为新环境 (clone)" : "Clone as new profile (clone)"}
                      </option>
                    </select>
                  </label>

                  <label style={{ display: "inline-flex", alignItems: "center", gap: 6, fontSize: 12 }}>
                    <span className="muted">
                      {tab === "push"
                        ? isZh
                          ? "目标云端项目："
                          : "Cloud Project:"
                        : isZh
                          ? "目标本地项目："
                          : "Local Project:"}
                    </span>
                    <select
                      value={tab === "push" ? targetCloudProjectId : targetLocalProjectId}
                      disabled={syncing}
                      onChange={(e) =>
                        tab === "push"
                          ? setTargetCloudProjectId(e.target.value)
                          : setTargetLocalProjectId(e.target.value)
                      }
                      style={{ fontSize: 12, padding: "4px 8px", maxWidth: 180 }}
                    >
                      <option value="">
                        {isZh ? "保持原项目分组" : "Keep source project"}
                      </option>
                      {(tab === "push" ? cloudProjects : localProjects).map((proj) => (
                        <option key={proj.id} value={proj.id}>
                          {proj.name}
                        </option>
                      ))}
                    </select>
                  </label>
                </div>
              </div>

              {/* Live Progress Banner */}
              {syncing && progress && (
                <div
                  style={{
                    padding: "10px 12px",
                    borderRadius: 8,
                    background: "rgba(59,130,246,0.12)",
                    border: "1px solid rgba(59,130,246,0.35)",
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      fontSize: 12,
                      color: "#93c5fd",
                      fontWeight: 600,
                    }}
                  >
                    <span>
                      {syncDirection === "push"
                        ? isZh
                          ? `正在上传到云端 (${progress.done + 1} / ${progress.total})：${progress.currentName}`
                          : `Pushing to Cloud (${progress.done + 1} / ${progress.total}): ${progress.currentName}`
                        : isZh
                          ? `正在拉取到本地 (${progress.done + 1} / ${progress.total})：${progress.currentName}`
                          : `Pulling to Local (${progress.done + 1} / ${progress.total}): ${progress.currentName}`}
                    </span>
                    <span>
                      {Math.round(((progress.done) / Math.max(1, progress.total)) * 100)}%
                    </span>
                  </div>
                  <div
                    style={{
                      height: 6,
                      borderRadius: 999,
                      background: "rgba(255,255,255,0.08)",
                      overflow: "hidden",
                    }}
                  >
                    <div
                      style={{
                        height: "100%",
                        width: `${Math.min(100, Math.round(((progress.done + 0.35) / Math.max(1, progress.total)) * 100))}%`,
                        background: "#3b82f6",
                        transition: "width 0.2s ease",
                      }}
                    />
                  </div>
                </div>
              )}

              {/* Completed Batch Summary Banner */}
              {!syncing && lastBatchSummary && summaryStats && (
                <div
                  style={{
                    padding: "10px 12px",
                    borderRadius: 8,
                    fontSize: 12,
                    background:
                      summaryStats.failCount === 0
                        ? "rgba(34,197,94,0.11)"
                        : summaryStats.okCount === 0
                          ? "rgba(239,68,68,0.12)"
                          : "rgba(245,158,11,0.12)",
                    border: `1px solid ${
                      summaryStats.failCount === 0
                        ? "rgba(34,197,94,0.32)"
                        : summaryStats.okCount === 0
                          ? "rgba(239,68,68,0.32)"
                          : "rgba(245,158,11,0.35)"
                    }`,
                    display: "flex",
                    flexDirection: "column",
                    gap: 6,
                  }}
                >
                  <div
                    style={{
                      display: "flex",
                      alignItems: "center",
                      justifyContent: "space-between",
                      gap: 10,
                    }}
                  >
                    <strong
                      style={{
                        color:
                          summaryStats.failCount === 0
                            ? "#4ade80"
                            : summaryStats.okCount === 0
                              ? "#f87171"
                              : "#fbbf24",
                      }}
                    >
                      {lastBatchSummary.direction === "push"
                        ? isZh
                          ? `上传完成：成功 ${summaryStats.okCount} 个${summaryStats.failCount > 0 ? `，失败 ${summaryStats.failCount} 个` : ""} · 共传输 ${formatArchiveSize(summaryStats.totalBytes, isZh)}${summaryStats.savedPct > 0 ? ` (Zstd 省 ${summaryStats.savedPct}%)` : ""}`
                          : `Push complete: ${summaryStats.okCount} succeeded${summaryStats.failCount > 0 ? `, ${summaryStats.failCount} failed` : ""} · ${formatArchiveSize(summaryStats.totalBytes, isZh)}${summaryStats.savedPct > 0 ? ` (Zstd -${summaryStats.savedPct}%)` : ""}`
                        : isZh
                          ? `拉取完成：成功 ${summaryStats.okCount} 个${summaryStats.failCount > 0 ? `，失败 ${summaryStats.failCount} 个` : ""} · 共传输 ${formatArchiveSize(summaryStats.totalBytes, isZh)}${summaryStats.savedPct > 0 ? ` (Zstd 省 ${summaryStats.savedPct}%)` : ""}`
                          : `Pull complete: ${summaryStats.okCount} succeeded${summaryStats.failCount > 0 ? `, ${summaryStats.failCount} failed` : ""} · ${formatArchiveSize(summaryStats.totalBytes, isZh)}${summaryStats.savedPct > 0 ? ` (Zstd -${summaryStats.savedPct}%)` : ""}`}
                    </strong>
                    <button
                      type="button"
                      className="ghost"
                      style={{ fontSize: 11, padding: "2px 8px" }}
                      onClick={() => setLastBatchSummary(null)}
                    >
                      {isZh ? "收起" : "Dismiss"}
                    </button>
                  </div>
                  <div
                    style={{
                      display: "flex",
                      flexDirection: "column",
                      gap: 3,
                      maxHeight: 110,
                      overflowY: "auto",
                    }}
                  >
                    {lastBatchSummary.results.map((item) => (
                      <div
                        key={`${item.profileId}-${item.action || "err"}`}
                        style={{
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                          fontSize: 11.5,
                        }}
                      >
                        <span style={{ color: "var(--text)" }}>
                          {item.ok ? "✓" : "✕"}{" "}
                          <strong>{item.profileName || item.profileId}</strong>{" "}
                          <span className="muted mono">({shortId(item.profileId)})</span>
                        </span>
                        {item.ok ? (
                          <span style={{ color: "#4ade80", whiteSpace: "nowrap" }}>
                            {formatActionLabel(item.action, isZh)} ·{" "}
                            {formatSyncTransferBadge(item, isZh)}
                          </span>
                        ) : (
                          <span style={{ color: "#f87171", textAlign: "right" }}>
                            {item.error || (isZh ? "同步失败" : "Failed")}
                          </span>
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              {/* Profile List Table */}
              <div
                style={{
                  flex: 1,
                  minHeight: 240,
                  overflowY: "auto",
                  border: "1px solid var(--line)",
                  borderRadius: 8,
                  background: "var(--bg)",
                }}
              >
                {tab === "push" ? (
                  filteredLocal.length === 0 ? (
                    <div className="muted" style={{ padding: 32, textAlign: "center", fontSize: 13 }}>
                      {localProfiles.length === 0
                        ? isZh
                          ? "本地暂无可上传的浏览器环境。"
                          : "No local profiles available to push."
                        : isZh
                          ? "没有匹配当前筛选条件的本地环境。"
                          : "No local profiles match the search filter."}
                    </div>
                  ) : (
                    <table className="grid" style={{ fontSize: 12, width: "100%" }}>
                      <thead>
                        <tr>
                          <th style={{ width: 36, textAlign: "center" }}>
                            <input
                              type="checkbox"
                              checked={allFilteredLocalSelected}
                              disabled={syncing}
                              onChange={(e) =>
                                e.target.checked
                                  ? selectAllFilteredLocal()
                                  : deselectAllLocal()
                              }
                              style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                            />
                          </th>
                          <th>{isZh ? "本地环境" : "Local Profile"}</th>
                          <th style={{ width: 140 }}>{isZh ? "云端状态" : "Cloud Status"}</th>
                          <th style={{ width: 210 }}>{isZh ? "项目 / 代理" : "Project / Proxy"}</th>
                          <th style={{ width: 190 }}>{isZh ? "同步结果" : "Sync Result"}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {filteredLocal.map((p) => {
                          const existsOnCloud = cloudIdSet.has(p.id);
                          const checked = selectedLocalIds.has(p.id);
                          const proxyText = p.proxy
                            ? p.proxy.name || p.proxy.display
                            : isZh
                              ? "直连 / 无代理"
                              : "No proxy";
                          return (
                            <tr
                              key={p.id}
                              onClick={() => toggleLocalId(p.id)}
                              style={{
                                cursor: syncing ? "default" : "pointer",
                                background: checked ? "rgba(224,85,47,0.08)" : undefined,
                              }}
                            >
                              <td style={{ textAlign: "center" }} onClick={(e) => e.stopPropagation()}>
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  disabled={syncing}
                                  onChange={() => toggleLocalId(p.id)}
                                  style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                                />
                              </td>
                              <td>
                                <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                  {typeof p.serial_number === "number" && (
                                    <span className="muted mono" style={{ fontSize: 11 }}>
                                      #{p.serial_number}
                                    </span>
                                  )}
                                  <strong style={{ color: "var(--text)" }}>{p.name}</strong>
                                  {p.running && (
                                    <span
                                      style={{
                                        fontSize: 10.5,
                                        padding: "1px 6px",
                                        borderRadius: 999,
                                        background: "rgba(239,68,68,0.15)",
                                        color: "#f87171",
                                        border: "1px solid rgba(239,68,68,0.35)",
                                      }}
                                    >
                                      {isZh ? "运行中" : "Running"}
                                    </span>
                                  )}
                                </div>
                                <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>
                                  <span className="mono">{shortId(p.id)}</span>
                                  {p.account_email ? ` · ${p.account_email}` : ""}
                                </div>
                              </td>
                              <td>
                                {existsOnCloud ? (
                                  <span
                                    style={{
                                      display: "inline-block",
                                      fontSize: 11,
                                      fontWeight: 600,
                                      padding: "2px 8px",
                                      borderRadius: 999,
                                      background: "rgba(245,158,11,0.14)",
                                      color: "#fbbf24",
                                      border: "1px solid rgba(245,158,11,0.35)",
                                    }}
                                  >
                                    {isZh ? "云端已存在" : "On Cloud"}
                                  </span>
                                ) : (
                                  <span
                                    style={{
                                      display: "inline-block",
                                      fontSize: 11,
                                      fontWeight: 600,
                                      padding: "2px 8px",
                                      borderRadius: 999,
                                      background: "rgba(34,197,94,0.12)",
                                      color: "#4ade80",
                                      border: "1px solid rgba(34,197,94,0.3)",
                                    }}
                                  >
                                    {isZh ? "仅本地" : "Local Only"}
                                  </span>
                                )}
                              </td>
                              <td>
                                <div style={{ color: "var(--text-dim)", fontSize: 11.5 }}>
                                  {p.project_name || (isZh ? "未分组" : "Unassigned")}
                                </div>
                                <div
                                  className="muted mono"
                                  style={{
                                    fontSize: 11,
                                    overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap",
                                    maxWidth: 200,
                                  }}
                                  title={proxyText}
                                >
                                  {proxyText}
                                </div>
                              </td>
                              <td>{renderRowResult(rowStatesPush[p.id])}</td>
                            </tr>
                          );
                        })}
                      </tbody>
                    </table>
                  )
                ) : loadingLists && cloudProfiles.length === 0 ? (
                  <div className="muted" style={{ padding: 32, textAlign: "center", fontSize: 13 }}>
                    {isZh ? "正在加载云端环境列表…" : "Loading cloud profiles…"}
                  </div>
                ) : filteredCloud.length === 0 ? (
                  <div className="muted" style={{ padding: 32, textAlign: "center", fontSize: 13 }}>
                    {cloudProfiles.length === 0
                      ? isZh
                        ? "云端暂无可拉取的浏览器环境。"
                        : "No cloud profiles available to pull."
                      : isZh
                        ? "没有匹配当前筛选条件的云端环境。"
                        : "No cloud profiles match the search filter."}
                  </div>
                ) : (
                  <table className="grid" style={{ fontSize: 12, width: "100%" }}>
                    <thead>
                      <tr>
                        <th style={{ width: 36, textAlign: "center" }}>
                          <input
                            type="checkbox"
                            checked={allFilteredCloudSelected}
                            disabled={syncing}
                            onChange={(e) =>
                              e.target.checked
                                ? selectAllFilteredCloud()
                                : deselectAllCloud()
                            }
                            style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                          />
                        </th>
                        <th>{isZh ? "云端环境" : "Cloud Profile"}</th>
                        <th style={{ width: 140 }}>{isZh ? "本地状态" : "Local Status"}</th>
                        <th style={{ width: 210 }}>{isZh ? "项目 / 代理" : "Project / Proxy"}</th>
                        <th style={{ width: 190 }}>{isZh ? "同步结果" : "Sync Result"}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {filteredCloud.map((p) => {
                        const existsLocally = localIdSet.has(p.id);
                        const checked = selectedCloudIds.has(p.id);
                        const proxyText =
                          p.proxy_label || (isZh ? "直连 / 无代理" : "No proxy");
                        return (
                          <tr
                            key={p.id}
                            onClick={() => toggleCloudId(p.id)}
                            style={{
                              cursor: syncing ? "default" : "pointer",
                              background: checked ? "rgba(224,85,47,0.08)" : undefined,
                            }}
                          >
                            <td style={{ textAlign: "center" }} onClick={(e) => e.stopPropagation()}>
                              <input
                                type="checkbox"
                                checked={checked}
                                disabled={syncing}
                                onChange={() => toggleCloudId(p.id)}
                                style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                              />
                            </td>
                            <td>
                              <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                                <strong style={{ color: "var(--text)" }}>{p.name}</strong>
                                {p.running && (
                                  <span
                                    style={{
                                      fontSize: 10.5,
                                      padding: "1px 6px",
                                      borderRadius: 999,
                                      background: "rgba(239,68,68,0.15)",
                                      color: "#f87171",
                                      border: "1px solid rgba(239,68,68,0.35)",
                                    }}
                                  >
                                    {isZh ? "云端运行中" : "Running"}
                                  </span>
                                )}
                                {p.status && (
                                  <span
                                    className="muted"
                                    style={{
                                      fontSize: 10.5,
                                      padding: "1px 6px",
                                      borderRadius: 999,
                                      background: "var(--raised)",
                                      border: "1px solid var(--line)",
                                    }}
                                  >
                                    {p.status}
                                  </span>
                                )}
                              </div>
                              <div className="muted" style={{ fontSize: 11, marginTop: 2 }}>
                                <span className="mono">{shortId(p.id)}</span>
                                {p.account_email ? ` · ${p.account_email}` : ""}
                              </div>
                            </td>
                            <td>
                              {existsLocally ? (
                                <span
                                  style={{
                                    display: "inline-block",
                                    fontSize: 11,
                                    fontWeight: 600,
                                    padding: "2px 8px",
                                    borderRadius: 999,
                                    background: "rgba(245,158,11,0.14)",
                                    color: "#fbbf24",
                                    border: "1px solid rgba(245,158,11,0.35)",
                                  }}
                                >
                                  {isZh ? "本地已存在" : "Exists Locally"}
                                </span>
                              ) : (
                                <span
                                  style={{
                                    display: "inline-block",
                                    fontSize: 11,
                                    fontWeight: 600,
                                    padding: "2px 8px",
                                    borderRadius: 999,
                                    background: "rgba(59,130,246,0.14)",
                                    color: "#60a5fa",
                                    border: "1px solid rgba(59,130,246,0.32)",
                                  }}
                                >
                                  {isZh ? "仅云端" : "Cloud Only"}
                                </span>
                              )}
                            </td>
                            <td>
                              <div style={{ color: "var(--text-dim)", fontSize: 11.5 }}>
                                {p.project_name || (isZh ? "未分组" : "Unassigned")}
                              </div>
                              <div
                                className="muted mono"
                                style={{
                                  fontSize: 11,
                                  overflow: "hidden",
                                  textOverflow: "ellipsis",
                                  whiteSpace: "nowrap",
                                  maxWidth: 200,
                                }}
                                title={proxyText}
                              >
                                {proxyText}
                              </div>
                            </td>
                            <td>{renderRowResult(rowStatesPull[p.id])}</td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                )}
              </div>
            </>
          )}
        </div>

        {/* Footer */}
        <div
          className="modalFoot"
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            padding: "12px 20px",
            borderTop: "1px solid var(--line)",
            gap: 12,
          }}
        >
          <span className="muted small">
            {status?.isAdmin
              ? isZh
                ? `已选择 ${activeSelectedCount} 个环境 · 启用 16M 字典 + Zstd-LDM 长距离流压缩，零整包缓冲，自动排除缓存（运行中的环境请先关闭）`
                : `${activeSelectedCount} selected · 16M Dict + Zstd-LDM streaming compression, zero whole-archive buffering (close running browsers first)`
              : isZh
                ? "仅管理员版 Studio 支持本地与云端双向环境同步"
                : "Admin Studio only · Bidirectional Local ⇄ Cloud profile sync"}
          </span>

          <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
            <button
              type="button"
              className="ghost"
              disabled={syncing}
              onClick={onClose}
            >
              {isZh ? "关闭" : "Close"}
            </button>
            {status?.isAdmin && (
              <button
                type="button"
                className="primary"
                disabled={syncing || activeSelectedCount === 0}
                onClick={() => void runSync(tab)}
              >
                {syncing
                  ? isZh
                    ? "正在同步…"
                    : "Syncing…"
                  : tab === "push"
                    ? isZh
                      ? `上传选中环境到云端${activeSelectedCount > 0 ? ` (${activeSelectedCount})` : ""}`
                      : `Push Selected to Cloud${activeSelectedCount > 0 ? ` (${activeSelectedCount})` : ""}`
                    : isZh
                      ? `拉取选中环境到本地${activeSelectedCount > 0 ? ` (${activeSelectedCount})` : ""}`
                      : `Pull Selected to Local${activeSelectedCount > 0 ? ` (${activeSelectedCount})` : ""}`}
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
