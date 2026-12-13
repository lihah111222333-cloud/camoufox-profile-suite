// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Studio Admin Edition — Account Manager View (Phase 1 + Phase 2)
//
// Displays Google accounts merged read-only from farm/state and local profiles/,
// provides masked on-demand secret reveal (password / 2FA code & seed / RT),
// and controlled open_browser launch/stop via account-ops-runner.

import { useCallback, useEffect, useMemo, useState } from "react";
import {
  api,
  type AccountActionJob,
  type AccountManagerItem,
  type AccountManagerListResult,
} from "../api";
import { MaskedSecretCell } from "./MaskedSecretCell";

type FilterKey =
  | "all"
  | "running"
  | "good_login"
  | "has_2fa"
  | "has_rt"
  | "has_device"
  | "risk"
  | "tunnel_lost";

function formatTime(iso: string | null): string {
  if (!iso) return "—";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  try {
    return new Date(ts).toLocaleString("zh-CN", {
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
      hour12: false,
    });
  } catch {
    return iso;
  }
}

function formatDurationMs(ms: number): string {
  if (!Number.isFinite(ms) || ms <= 0) return "已结束";
  const totalMin = Math.ceil(ms / 60_000);
  if (totalMin < 60) return `${totalMin} 分钟`;
  const h = Math.floor(totalMin / 60);
  const m = totalMin % 60;
  return m > 0 ? `${h} 小时 ${m} 分钟` : `${h} 小时`;
}

function leaseLabel(
  status: AccountManagerItem["device"]["leaseStatus"],
  pid: number | null,
  isPreRestartExternal = false,
): {
  text: string;
  color: string;
} {
  switch (status) {
    case "active":
      if (isPreRestartExternal) {
        return {
          text: pid ? `运行中（本次 App 启动前打开 · PID ${pid}）` : "运行中（本次 App 启动前打开）",
          color: "var(--ok)",
        };
      }
      return { text: pid ? `运行中 (PID ${pid})` : "运行中", color: "var(--ok)" };
    case "stale":
      return { text: "死租约残留", color: "var(--warn)" };
    case "unconfirmed":
      return { text: "上次异常退出", color: "var(--warn)" };
    default:
      return { text: "空闲", color: "var(--text-faint)" };
  }
}

function eligibilityBadge(item: AccountManagerItem): { text: string; color: string } | null {
  if (item.eligibility === "ready") return { text: "ready", color: "var(--ok)" };
  if (item.eligibility === "verification" || item.validationRequired) {
    return { text: item.eligibility || "verification", color: "var(--warn)" };
  }
  if (item.eligibility) return { text: item.eligibility, color: "var(--text-dim)" };
  return null;
}

export function AccountsView({ isZh = true }: { isZh?: boolean }) {
  const [data, setData] = useState<AccountManagerListResult | null>(null);
  const [jobs, setJobs] = useState<AccountActionJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterKey>("all");
  const [busyEmails, setBusyEmails] = useState<Set<string>>(new Set());

  const [farmPathDraft, setFarmPathDraft] = useState("");
  const [showPathConfig, setShowPathConfig] = useState(false);
  const [savingPath, setSavingPath] = useState(false);

  const [confirmItem, setConfirmItem] = useState<AccountManagerItem | null>(null);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);

  const fetchAll = useCallback(async (forceRefresh = false) => {
    setError(null);
    try {
      const [listRes, jobRes] = await Promise.all([
        api.accountsList({ forceRefresh }),
        api.accountsActionStatus().catch(() => ({ jobs: [] })),
      ]);
      setData(listRes);
      setJobs(jobRes.jobs || []);
      if (listRes.farmRoot && !farmPathDraft) {
        setFarmPathDraft(listRes.farmRoot);
      }
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setLoading(false);
      setRefreshing(false);
    }
  }, [farmPathDraft]);

  useEffect(() => {
    void fetchAll(false);
  }, []);

  const hasRunningJobs = useMemo(
    () => jobs.some((j) => j.status === "running"),
    [jobs],
  );

  useEffect(() => {
    if (!hasRunningJobs) return;
    const timer = window.setInterval(async () => {
      try {
        const res = await api.accountsActionStatus();
        const nextJobs = res.jobs || [];
        const stillRunning = nextJobs.some((j) => j.status === "running");
        setJobs(nextJobs);
        if (!stillRunning) {
          void fetchAll(true);
        }
      } catch {
        // ignore transient poll failures
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [hasRunningJobs, fetchAll]);

  const jobsByEmail = useMemo(() => {
    const map = new Map<string, AccountActionJob>();
    for (const job of jobs) {
      const prev = map.get(job.email);
      if (!prev || job.status === "running") {
        map.set(job.email, job);
      }
    }
    return map;
  }, [jobs]);

  const filteredItems = useMemo(() => {
    if (!data?.items) return [];
    const q = query.trim().toLowerCase();
    return data.items.filter((item) => {
      if (filter === "running" && item.device.leaseStatus !== "active" && !item.device.activeJobId) {
        return false;
      }
      if (filter === "good_login" && !item.device.hasGoodState && item.device.loginCookieCount < 6) {
        return false;
      }
      if (filter === "has_2fa" && !item.has2fa) return false;
      if (filter === "has_rt" && !item.hasRt) return false;
      if (filter === "has_device" && !item.device.primaryNativeProfileId) return false;
      if (filter === "risk" && !item.risk && !item.inCooldown) return false;
      if (filter === "tunnel_lost" && !item.exit.tunnelLost) return false;
      if (!q) return true;
      return (
        item.email.includes(q) ||
        item.acctId.includes(q) ||
        String(item.device.primaryNativeProfileId || "").toLowerCase().includes(q) ||
        String(item.exit.sn || "").toLowerCase().includes(q) ||
        String(item.exit.ip || "").toLowerCase().includes(q) ||
        String(item.exit.org || "").toLowerCase().includes(q) ||
        String(item.exit.city || "").toLowerCase().includes(q) ||
        String(item.recoveryPhone || "").toLowerCase().includes(q) ||
        String(item.stage || "").toLowerCase().includes(q)
      );
    });
  }, [data, query, filter]);

  const handleRefresh = async () => {
    setRefreshing(true);
    setNotice(null);
    try {
      await api.accountsRefresh();
      await fetchAll(true);
      setNotice(isZh ? "已重新扫描账本与本地设备租约" : "Accounts & leases refreshed");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
      setRefreshing(false);
    }
  };

  const handleSaveFarmPath = async () => {
    const trimmed = farmPathDraft.trim();
    setSavingPath(true);
    setError(null);
    try {
      await api.setUiPrefs({ farmRootPath: trimmed || null });
      await fetchAll(true);
      setShowPathConfig(false);
      setNotice(trimmed ? `已保存 farm 路径：${trimmed}` : "已清除自定义 farm 路径");
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingPath(false);
    }
  };

  const setEmailBusy = (email: string, busy: boolean) => {
    setBusyEmails((prev) => {
      const next = new Set(prev);
      if (busy) next.add(email);
      else next.delete(email);
      return next;
    });
  };

  const executeLaunch = async (item: AccountManagerItem) => {
    setEmailBusy(item.email, true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.accountsActionRun({
        email: item.email,
        action: "open_browser",
        nativeProfileId: item.device.primaryNativeProfileId || null,
      });
      setSelectedJobId(res.jobId);
      setNotice(`已启动 ${item.email}（设备 ${res.nativeProfileId}，PID ${res.pid ?? "—"}）`);
      await fetchAll(true);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setEmailBusy(item.email, false);
    }
  };

  const handleLaunchClick = (item: AccountManagerItem) => {
    if (!item.canLaunch) return;
    if (item.requiresLaunchConfirm) {
      setConfirmItem(item);
      return;
    }
    void executeLaunch(item);
  };

  const handleStop = async (item: AccountManagerItem, jobId: string | null) => {
    setEmailBusy(item.email, true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.accountsActionStop({
        jobId: jobId || null,
        email: item.email,
        nativeProfileId: item.device.primaryNativeProfileId || null,
      });
      setNotice(
        `已停止 ${item.email}（方式：${res.method === "hold_quit_file" ? "优雅退出文件" : res.method}）`,
      );
      await fetchAll(true);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setEmailBusy(item.email, false);
    }
  };

  const selectedJob = useMemo(
    () => (selectedJobId ? jobs.find((j) => j.jobId === selectedJobId) || null : null),
    [jobs, selectedJobId],
  );

  const summary = data?.summary;

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12, height: "100%", minHeight: 0 }}>
      {/* Top toolbar */}
      <div
        style={{
          display: "flex",
          alignItems: "center",
          justifyContent: "space-between",
          gap: 10,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索邮箱 / 设备 ID / 隧道 SN / IP / 运营商 / 城市 / 手机号…"
            style={{
              width: 340,
              maxWidth: "100%",
              padding: "6px 10px",
              borderRadius: "var(--r-sm)",
              border: "1px solid var(--line-strong)",
              background: "var(--surface)",
            }}
          />
          <button
            type="button"
            className="ghost"
            disabled={refreshing || loading}
            onClick={() => void handleRefresh()}
          >
            {refreshing ? "刷新中…" : "刷新状态"}
          </button>
          <button
            type="button"
            className="ghost"
            onClick={() => setShowPathConfig((v) => !v)}
          >
            {showPathConfig ? "收起路径配置" : "数据路径"}
          </button>
        </div>

        <div style={{ fontSize: 12, color: "var(--text-faint)" }}>
          {data?.generatedAt ? `更新时间：${formatTime(data.generatedAt)}` : ""}
        </div>
      </div>

      {/* Notices & errors */}
      {error && (
        <div
          style={{
            padding: "8px 12px",
            borderRadius: "var(--r-sm)",
            border: "1px solid var(--accent)",
            background: "var(--accent-dim)",
            color: "var(--text)",
            fontSize: 12,
          }}
        >
          {error}
        </div>
      )}
      {notice && (
        <div
          style={{
            padding: "8px 12px",
            borderRadius: "var(--r-sm)",
            border: "1px solid var(--line-strong)",
            background: "var(--raised)",
            color: "var(--ok)",
            fontSize: 12,
          }}
        >
          {notice}
        </div>
      )}

      {/* Unconfigured or editable farmRootPath panel */}
      {(!loading && data && !data.configured) || showPathConfig ? (
        <div
          style={{
            padding: 14,
            borderRadius: "var(--r)",
            border: "1px solid var(--line-strong)",
            background: "var(--surface)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div style={{ fontWeight: 600 }}>
            {data && !data.configured ? "尚未配置 farm 数据目录" : "账号数据目录配置（只读）"}
          </div>
          <div style={{ fontSize: 12, color: "var(--text-dim)" }}>
            {data?.guide ||
              "解析优先级：环境变量 CAMOUFOX_FARM_STATE_DIR → CAMOUFOX_FARM_ROOT/state → uiPrefs.farmRootPath → 开发目录回退。不会把任何密码或令牌写入 App 状态文件。"}
          </div>
          {data?.farmStateDir && (
            <div style={{ fontSize: 12, color: "var(--text-faint)", fontFamily: "var(--mono)" }}>
              当前 state 目录：{data.farmStateDir}
            </div>
          )}
          <div style={{ display: "flex", gap: 8, alignItems: "center", flexWrap: "wrap" }}>
            <input
              type="text"
              value={farmPathDraft}
              onChange={(e) => setFarmPathDraft(e.target.value)}
              placeholder="/path/to/camoufox-profile-suite/farm"
              style={{
                flex: 1,
                minWidth: 280,
                padding: "6px 10px",
                borderRadius: "var(--r-sm)",
                border: "1px solid var(--line-strong)",
                background: "var(--bg)",
                fontFamily: "var(--mono)",
                fontSize: 12,
              }}
            />
            <button
              type="button"
              className="primary"
              disabled={savingPath}
              onClick={() => void handleSaveFarmPath()}
            >
              {savingPath ? "保存中…" : "保存路径并加载"}
            </button>
          </div>
        </div>
      ) : null}

      {/* Summary KPI bar */}
      {summary && data?.configured && (
        <div
          style={{
            display: "grid",
            gridTemplateColumns: "repeat(auto-fit, minmax(110px, 1fr))",
            gap: 8,
          }}
        >
          {[
            { label: "账号总数", value: summary.total, tone: "var(--text)" },
            { label: "有密码", value: summary.withPassword, tone: "var(--text)" },
            { label: "有 2FA", value: summary.with2fa, tone: "var(--ok)" },
            { label: "有 RT", value: summary.withRt, tone: "var(--ok)" },
            { label: "已关联设备", value: summary.withDevice, tone: "var(--text)" },
            { label: "活跃租约", value: summary.activeLeases, tone: summary.activeLeases > 0 ? "var(--ok)" : "var(--text-dim)" },
            { label: "风控/冷却", value: summary.withRisk, tone: summary.withRisk > 0 ? "var(--warn)" : "var(--text-dim)" },
            { label: "失联隧道", value: summary.tunnelLost, tone: summary.tunnelLost > 0 ? "var(--accent)" : "var(--text-dim)" },
          ].map((kpi) => (
            <div
              key={kpi.label}
              style={{
                padding: "8px 10px",
                borderRadius: "var(--r-sm)",
                border: "1px solid var(--line)",
                background: "var(--surface)",
              }}
            >
              <div style={{ fontSize: 11, color: "var(--text-faint)" }}>{kpi.label}</div>
              <div
                style={{
                  fontSize: 18,
                  fontWeight: 650,
                  color: kpi.tone,
                  fontVariantNumeric: "tabular-nums",
                }}
              >
                {kpi.value}
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Filter pills */}
      {data?.configured && (
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          {(
            [
              ["all", `全部 (${summary?.total ?? 0})`],
              ["running", `运行中 (${summary?.activeLeases ?? 0})`],
              ["good_login", "有登录态"],
              ["has_2fa", `有 2FA (${summary?.with2fa ?? 0})`],
              ["has_rt", `有 RT (${summary?.withRt ?? 0})`],
              ["has_device", `有设备 (${summary?.withDevice ?? 0})`],
              ["risk", `风控/冷却 (${summary?.withRisk ?? 0})`],
              ["tunnel_lost", `失联隧道 (${summary?.tunnelLost ?? 0})`],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={filter === key ? "primary" : "ghost"}
              style={{ padding: "4px 10px", fontSize: 12 }}
              onClick={() => setFilter(key)}
            >
              {label}
            </button>
          ))}
          <span style={{ marginLeft: "auto", fontSize: 12, color: "var(--text-faint)" }}>
            当前显示 {filteredItems.length} / {data.items.length}
          </span>
        </div>
      )}

      {/* Main table */}
      {loading ? (
        <div style={{ padding: 24, color: "var(--text-dim)" }}>正在只读加载账号与设备状态…</div>
      ) : data?.configured ? (
        <div
          className="tableWrap"
          style={{
            flex: 1,
            minHeight: 0,
            overflow: "auto",
            border: "1px solid var(--line)",
            borderRadius: "var(--r)",
            background: "var(--surface)",
          }}
        >
          <table style={{ width: "100%", borderCollapse: "collapse", fontSize: 12 }}>
            <thead>
              <tr
                style={{
                  position: "sticky",
                  top: 0,
                  background: "var(--raised)",
                  borderBottom: "1px solid var(--line-strong)",
                  textAlign: "left",
                  zIndex: 1,
                }}
              >
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>邮箱 / 阶段</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>凭据（密码 / 2FA）</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>RT 与资格</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>恢复手机</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>对应设备与登录态</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>出口隧道</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>风控 / 冷却</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>租约与检查</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>操作</th>
              </tr>
            </thead>
            <tbody>
              {filteredItems.map((item) => {
                const job = jobsByEmail.get(item.email) || null;
                const activeJobId = item.device.activeJobId || (job?.status === "running" && !job.adoptedExternal ? job.jobId : null);
                const isActiveExternal = item.device.leaseStatus === "active" && !activeJobId;
                const lease = leaseLabel(item.device.leaseStatus, item.device.leasePid, isActiveExternal);
                const elig = eligibilityBadge(item);
                const isBusy = busyEmails.has(item.email);
                const isRunningAny = Boolean(activeJobId) || isActiveExternal;
                const logJobId = job?.jobId || (isActiveExternal && item.device.primaryNativeProfileId ? `external:${item.device.primaryNativeProfileId}` : null);

                return (
                  <tr
                    key={item.email}
                    style={{
                      borderBottom: "1px solid var(--line)",
                      verticalAlign: "top",
                    }}
                  >
                    {/* Email & stage */}
                    <td style={{ padding: "8px 10px", minWidth: 200 }}>
                      <div style={{ fontWeight: 600, fontFamily: "var(--mono)", fontSize: 12 }}>
                        {item.email}
                      </div>
                      <div
                        style={{
                          display: "flex",
                          gap: 6,
                          alignItems: "center",
                          flexWrap: "wrap",
                          marginTop: 4,
                        }}
                      >
                        <span
                          style={{
                            fontSize: 11,
                            color: "var(--text-faint)",
                            fontFamily: "var(--mono)",
                          }}
                        >
                          {item.acctId}
                        </span>
                        {item.stage && (
                          <span
                            className="badge"
                            style={{
                              fontSize: 11,
                              padding: "1px 6px",
                              borderRadius: 4,
                              background: "var(--raised)",
                              border: "1px solid var(--line)",
                            }}
                          >
                            {item.stage}
                          </span>
                        )}
                        {item.gmailOk === true && (
                          <span style={{ fontSize: 11, color: "var(--ok)", fontWeight: 600 }}>
                            Gmail 可用
                          </span>
                        )}
                        {item.gmailOk === false && (
                          <span style={{ fontSize: 11, color: "var(--warn)" }}>Gmail 未就绪</span>
                        )}
                      </div>
                    </td>

                    {/* Password & 2FA masked controls */}
                    <td style={{ padding: "8px 10px", minWidth: 185 }}>
                      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span style={{ fontSize: 11, color: "var(--text-faint)", minWidth: 28 }}>
                            密码
                          </span>
                          <MaskedSecretCell
                            email={item.email}
                            field="password"
                            available={item.hasPassword}
                            buttonLabel="查看密码"
                            emptyLabel="无密码"
                            compact
                          />
                        </div>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span style={{ fontSize: 11, color: "var(--text-faint)", minWidth: 28 }}>
                            2FA
                          </span>
                          {item.has2fa ? (
                            <>
                              <MaskedSecretCell
                                email={item.email}
                                field="totp_code"
                                available={item.has2fa}
                                buttonLabel="动态码"
                                compact
                              />
                              <MaskedSecretCell
                                email={item.email}
                                field="totp_secret"
                                available={item.has2fa}
                                buttonLabel="种子"
                                compact
                              />
                            </>
                          ) : (
                            <span style={{ fontSize: 11, color: "var(--text-faint)" }}>未绑定</span>
                          )}
                        </div>
                      </div>
                    </td>

                    {/* RT & eligibility */}
                    <td style={{ padding: "8px 10px", minWidth: 140 }}>
                      <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          {item.hasRt ? (
                            <>
                              <span style={{ color: "var(--ok)", fontWeight: 600, fontSize: 11 }}>有 RT</span>
                              <MaskedSecretCell
                                email={item.email}
                                field="refresh_token"
                                available={item.hasRt}
                                buttonLabel="复制 RT"
                                copyDirect
                                compact
                              />
                              <MaskedSecretCell
                                email={item.email}
                                field="refresh_token"
                                available={item.hasRt}
                                buttonLabel="查看"
                                compact
                              />
                            </>
                          ) : (
                            <span style={{ color: "var(--text-faint)", fontSize: 11 }}>无 RT</span>
                          )}
                        </div>
                        {elig && (
                          <div style={{ fontSize: 11, color: elig.color }}>
                            资格：{elig.text}
                            {typeof item.modelsCount === "number" ? ` · ${item.modelsCount} 模型` : ""}
                          </div>
                        )}
                        {item.projectId && (
                          <div
                            style={{
                              fontSize: 11,
                              color: "var(--text-faint)",
                              fontFamily: "var(--mono)",
                            }}
                          >
                            {item.projectId}
                          </div>
                        )}
                      </div>
                    </td>

                    {/* Recovery phone */}
                    <td style={{ padding: "8px 10px", whiteSpace: "nowrap", fontFamily: "var(--mono)" }}>
                      {item.recoveryPhone || <span style={{ color: "var(--text-faint)" }}>—</span>}
                    </td>

                    {/* Device & login cookies */}
                    <td style={{ padding: "8px 10px", minWidth: 185 }}>
                      {item.device.primaryNativeProfileId ? (
                        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                          <div
                            style={{ fontFamily: "var(--mono)", fontSize: 11 }}
                            title={item.device.primaryNativeProfileId}
                          >
                            {item.device.primaryNativeProfileId}
                          </div>
                          <div style={{ display: "flex", gap: 6, flexWrap: "wrap", fontSize: 11 }}>
                            <span
                              style={{
                                color:
                                  item.device.loginCookieCount >= 6
                                    ? "var(--ok)"
                                    : item.device.goodCookieCount >= 6
                                      ? "var(--warn)"
                                      : "var(--text-faint)",
                              }}
                            >
                              SID {item.device.loginCookieCount}
                              {item.device.hasGoodState ? ` / good ${item.device.goodCookieCount}` : ""}
                            </span>
                            {!item.device.hasProfileJson && (
                              <span style={{ color: "var(--warn)" }}>缺 profile.json</span>
                            )}
                            {item.device.matchedCount > 1 && (
                              <span style={{ color: "var(--text-faint)" }}>
                                共 {item.device.matchedCount} 目录
                              </span>
                            )}
                          </div>
                        </div>
                      ) : (
                        <span style={{ color: "var(--text-faint)" }}>无本地设备</span>
                      )}
                    </td>

                    {/* Exit tunnel */}
                    <td style={{ padding: "8px 10px", minWidth: 170 }}>
                      {item.exit.sn || item.exit.ip ? (
                        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6 }}>
                            <span style={{ fontFamily: "var(--mono)", fontWeight: 500 }}>
                              {item.exit.sn || "—"}
                            </span>
                            {item.exit.tunnelLost && (
                              <span style={{ fontSize: 11, color: "var(--accent)", fontWeight: 600 }}>
                                失联
                              </span>
                            )}
                          </div>
                          {item.exit.ip && (
                            <div style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--text-dim)" }}>
                              {item.exit.ip}
                            </div>
                          )}
                          {(item.exit.org || item.exit.city) && (
                            <div style={{ fontSize: 11, color: "var(--text-faint)" }}>
                              {[item.exit.org, item.exit.city].filter(Boolean).join(" · ")}
                            </div>
                          )}
                        </div>
                      ) : (
                        <span style={{ color: "var(--text-faint)" }}>未绑定出口</span>
                      )}
                    </td>

                    {/* Risk & cooldown */}
                    <td style={{ padding: "8px 10px", minWidth: 140 }}>
                      {item.risk || item.inCooldown ? (
                        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                          {item.risk && (
                            <span style={{ color: "var(--accent)", fontWeight: 600, fontSize: 11 }}>
                              风控：{item.risk}
                            </span>
                          )}
                          {item.inCooldown && (
                            <span style={{ color: "var(--warn)", fontSize: 11 }}>
                              冷却中（剩 {formatDurationMs(item.cooldownRemainingMs)}）
                            </span>
                          )}
                        </div>
                      ) : (
                        <span style={{ color: "var(--text-faint)" }}>正常</span>
                      )}
                    </td>

                    {/* Lease & last checked */}
                    <td style={{ padding: "8px 10px", minWidth: 120 }}>
                      <div style={{ color: lease.color, fontWeight: item.device.leaseStatus === "active" ? 600 : 400 }}>
                        {lease.text}
                      </div>
                      <div style={{ fontSize: 11, color: "var(--text-faint)", marginTop: 2 }}>
                        {formatTime(item.lastCheckedAt)}
                      </div>
                    </td>

                    {/* Row actions */}
                    <td style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>
                      <div style={{ display: "flex", gap: 6, alignItems: "center", flexWrap: "wrap" }}>
                        {isRunningAny ? (
                          <button
                            type="button"
                            className="danger"
                            disabled={isBusy}
                            style={{ padding: "4px 10px", fontSize: 12 }}
                            onClick={() => void handleStop(item, activeJobId)}
                            title={
                              isActiveExternal
                                ? "本次 App 启动前打开的浏览器：先写退出文件等待至少 15 秒保存登录态，再 SIGTERM，绝不 SIGKILL"
                                : "先写退出文件等待至少 15 秒保存登录态，再 SIGTERM，绝不 SIGKILL"
                            }
                          >
                            {isBusy ? "停止中…" : "停止"}
                          </button>
                        ) : (
                          <button
                            type="button"
                            className={item.canLaunch ? "primary" : "ghost"}
                            disabled={isBusy || !item.canLaunch}
                            style={{ padding: "4px 10px", fontSize: 12 }}
                            onClick={() => handleLaunchClick(item)}
                            title={
                              item.launchDisabledReason ||
                              (item.requiresLaunchConfirm
                                ? "该账号处于冷却期或存在风控标记，点击后需二次确认"
                                : "通过 open-account.mjs 出口护栏与保留登录态配置启动浏览器")
                            }
                          >
                            {isBusy ? "启动中…" : "启动浏览器"}
                          </button>
                        )}
                        <button
                          type="button"
                          className="ghost"
                          style={{ padding: "4px 8px", fontSize: 11 }}
                          disabled={refreshing}
                          onClick={() => void handleRefresh()}
                          title="刷新账号与租约状态"
                        >
                          刷新
                        </button>
                        {logJobId && (
                          <button
                            type="button"
                            className="ghost"
                            style={{ padding: "4px 8px", fontSize: 11 }}
                            onClick={() => {
                              if (selectedJobId === logJobId) {
                                setSelectedJobId(null);
                              } else {
                                setSelectedJobId(logJobId);
                                void api.accountsActionStatus({ email: item.email }).then((res) => {
                                  if (res.jobs?.length) {
                                    setJobs((prev) => {
                                      const map = new Map(prev.map((j) => [j.jobId, j]));
                                      for (const j of res.jobs) map.set(j.jobId, j);
                                      return Array.from(map.values());
                                    });
                                  }
                                }).catch(() => {});
                              }
                            }}
                          >
                            日志
                          </button>
                        )}
                      </div>
                      {!item.canLaunch && item.launchDisabledReason && (
                        <div
                          style={{
                            fontSize: 11,
                            color: "var(--text-faint)",
                            marginTop: 3,
                            maxWidth: 170,
                            whiteSpace: "normal",
                          }}
                        >
                          {item.launchDisabledReason}
                        </div>
                      )}
                    </td>
                  </tr>
                );
              })}
              {filteredItems.length === 0 && (
                <tr>
                  <td colSpan={9} style={{ padding: 24, textAlign: "center", color: "var(--text-faint)" }}>
                    没有匹配的账号记录
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      ) : null}

      {/* Job log drawer */}
      {selectedJob && (
        <div
          style={{
            border: "1px solid var(--line-strong)",
            borderRadius: "var(--r)",
            background: "var(--surface)",
            padding: 10,
            maxHeight: 210,
            display: "flex",
            flexDirection: "column",
            gap: 6,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", fontSize: 12 }}>
            <div>
              <strong>任务日志（已脱敏）</strong> ·{" "}
              <span style={{ fontFamily: "var(--mono)" }}>{selectedJob.email}</span> · 状态：
              {selectedJob.statusLabel || selectedJob.status}
              {selectedJob.pid ? ` · PID ${selectedJob.pid}` : ""}
              {selectedJob.exitCode !== null ? ` · exit=${selectedJob.exitCode}` : ""}
            </div>
            <button
              type="button"
              className="ghost"
              style={{ padding: "2px 8px", fontSize: 11 }}
              onClick={() => setSelectedJobId(null)}
            >
              关闭
            </button>
          </div>
          <pre
            style={{
              margin: 0,
              padding: 8,
              borderRadius: "var(--r-sm)",
              background: "var(--bg)",
              fontFamily: "var(--mono)",
              fontSize: 11,
              overflow: "auto",
              flex: 1,
              whiteSpace: "pre-wrap",
            }}
          >
            {selectedJob.logTail.length > 0
              ? selectedJob.logTail.join("\n")
              : "等待子进程输出…"}
          </pre>
        </div>
      )}

      {/* Secondary confirmation modal for cooldown / risk accounts */}
      {confirmItem && (
        <div className="scrim" onClick={() => setConfirmItem(null)}>
          <div
            className="modal"
            style={{ maxWidth: 460 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modalHead">
              <h2>风险 / 冷却期二次确认</h2>
            </div>
            <div className="modalBody" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div>
                即将启动账号{" "}
                <strong style={{ fontFamily: "var(--mono)" }}>{confirmItem.email}</strong>
                {confirmItem.device.primaryNativeProfileId
                  ? `（设备 ${confirmItem.device.primaryNativeProfileId}）`
                  : ""}
                ：
              </div>
              {confirmItem.inCooldown && (
                <div
                  style={{
                    padding: "8px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--warn)",
                    background: "var(--raised)",
                    fontSize: 12,
                  }}
                >
                  <div>
                    <strong>处于冷却期</strong>：剩余{" "}
                    {formatDurationMs(confirmItem.cooldownRemainingMs)}
                  </div>
                  <div style={{ color: "var(--text-faint)", marginTop: 2 }}>
                    冷却截止：{formatTime(confirmItem.cooldownUntil)}
                  </div>
                </div>
              )}
              {confirmItem.risk && (
                <div
                  style={{
                    padding: "8px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--accent)",
                    background: "var(--accent-dim)",
                    fontSize: 12,
                  }}
                >
                  <strong>风控标记原因</strong>：{confirmItem.risk}
                </div>
              )}
              <div style={{ fontSize: 12, color: "var(--text-dim)" }}>
                请确认当前操作不会触碰冷却期敏感页面或加重风控。启动将严格走出口护栏（不注入 V_ALLOW_IP_CHANGE）。
              </div>
            </div>
            <div className="modalFoot">
              <button type="button" className="ghost" onClick={() => setConfirmItem(null)}>
                取消
              </button>
              <button
                type="button"
                className="danger"
                onClick={() => {
                  const target = confirmItem;
                  setConfirmItem(null);
                  void executeLaunch(target);
                }}
              >
                确认继续启动
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
