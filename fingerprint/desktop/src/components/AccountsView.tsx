// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Studio Admin Edition — Account Manager View (Phase 1 + Phase 2)
//
// Displays Google accounts merged read-only from farm/state and local profiles/,
// provides masked on-demand secret reveal (password / 2FA code & seed / RT),
// and controlled open_browser launch/stop via account-ops-runner.

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  ApiError,
  type AccountActionJob,
  type AccountGrantItem,
  type AccountManagerItem,
  type AccountManagerListResult,
  type AccountProfileProxyInfo,
  type AccountRemoteLeaseInfo,
  type AccountSetProxyResult,
  type AccountSyncFlushResult,
  type AccountVaultConfigStatus,
  type CloudMemberSummary,
  type LocalProxy,
} from "../api";
import {
  AccountProxyModal,
  cleanAccountExitField,
  resolveAccountExitKind,
  type AccountProxySavedMeta,
} from "./AccountProxyModal";
import { MaskedSecretCell } from "./MaskedSecretCell";
import { ProxyQrModal } from "./ProxyQrModal";

type FilterKey =
  | "all"
  | "running"
  | "good_login"
  | "has_2fa"
  | "has_rt"
  | "has_device"
  | "risk"
  | "tunnel_lost";

type UsedFilter = "all" | "unused" | "used";
type ImportFilter = "all" | "external" | "non_external";

const KNOWN_SOURCE_PRODUCTS = ["platform-studio", "promo-cloud", "cloud-baas"] as const;

function sourceProductLabel(productId: string): string {
  switch (productId) {
    case "all":
      return "全部来源";
    case "platform-studio":
      return "内部自建";
    case "promo-cloud":
      return "地推渠道";
    case "cloud-baas":
      return "号池云端";
    default:
      return productId;
  }
}

function getSourcePayloadString(item: AccountManagerItem, key: string): string {
  const val = item.sourcePayload?.[key];
  return typeof val === "string" ? val.trim() : "";
}

function buildSourceTooltip(item: AccountManagerItem): string {
  const productId = item.productId || "platform-studio";
  const tenantId = item.tenantId || "default";
  const operator = item.sourceOperator || getSourcePayloadString(item, "operatorId");
  const envSubjectId = getSourcePayloadString(item, "environmentSubjectId");
  const note = getSourcePayloadString(item, "note");
  const parts = [`来源：${productId}`, `租户：${tenantId}`];
  if (operator) parts.push(`操作人：${operator}`);
  if (envSubjectId) parts.push(`来源环境：${envSubjectId}`);
  if (note) parts.push(`备注：${note}`);
  return parts.join(" · ");
}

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

function formatHourMinute(iso: string | null | undefined): string {
  if (!iso) return "未知时间";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  try {
    return new Date(ts).toLocaleTimeString("zh-CN", {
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

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const ts = Date.parse(iso);
  if (!Number.isFinite(ts)) return iso;
  try {
    return new Date(ts).toLocaleString("zh-CN", {
      year: "numeric",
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

const CREDENTIAL_EXPORT_DELIMITER = "----";

function canExportFullCredentials(item: AccountManagerItem): boolean {
  return Boolean(item.hasPassword && item.hasRt && (item.has2fa || item.recoveryEmail));
}

function credentialExportLine(item: AccountManagerItem, password: string, twoFaSecret: string, refreshToken: string): string {
  return [item.email, password, twoFaSecret, refreshToken].join(CREDENTIAL_EXPORT_DELIMITER);
}

export function AccountsView({ isZh = true }: { isZh?: boolean }) {
  const [data, setData] = useState<AccountManagerListResult | null>(null);
  const [jobs, setJobs] = useState<AccountActionJob[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [qrProxy, setQrProxy] = useState<LocalProxy | null>(null);
  const [editingProxyItem, setEditingProxyItem] = useState<AccountManagerItem | null>(null);

  const openExitQr = useCallback(async (item: AccountManagerItem) => {
    const sn = cleanAccountExitField(item.exit?.sn);
    try {
      let px: AccountProfileProxyInfo | null = null;
      try {
        const pr = await api.accountsProfileProxy(item.email);
        if (pr && pr.ok && pr.proxy && pr.proxy.host) px = pr.proxy;
      } catch { /* fall back to edge when sn exists */ }
      if (!px && sn && resolveAccountExitKind(item.exit) === "phone_tunnel") {
        const res = await Promise.race([
          api.edgeTunnelEgress(2000),
          new Promise<never>((_, rej) => setTimeout(() => rej(new Error("phone-edge 无响应")), 8000)),
        ]);
        const hit = (res.egress || []).find((e) => e && e.sn === sn);
        if (hit && hit.host) {
          px = {
            kind: hit.kind || "socks5",
            host: hit.host,
            port: Number(hit.port || 0),
            username: hit.username,
            password: hit.password,
            region: hit.region,
          };
        }
      }
      if (!px || !px.host) {
        setNotice(
          sn
            ? `未找到出口 ${sn} 的代理信息（本地档案没有 proxy，phone-edge 也未连接）`
            : "该账号尚未配置出口代理，无法生成二维码",
        );
        return;
      }
      const qrName = px.label || sn || cleanAccountExitField(item.exit?.ip) || `${px.host}:${px.port}`;
      setQrProxy({
        id: `acct-proxy-${item.acctId || item.email}`,
        name: qrName,
        kind: px.kind || "socks5",
        host: px.host,
        port: Number(px.port || 0),
        username: px.username || null,
        password: px.password || null,
        last_country: cleanAccountExitField(item.exit?.country) || px.region || null,
        last_ip: cleanAccountExitField(item.exit?.ip) || null,
        rotate_url: px.rotateUrl || px.rotate_url || null,
        checker_url: px.checkerUrl || px.checker_url || null,
      });
    } catch (e) {
      setNotice("获取出口代理失败：" + String((e as { message?: string })?.message || e).slice(0, 160));
    }
  }, []);

  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterKey>("all");
  const [sourceProductFilter, setSourceProductFilter] = useState<string>("all");
  const [usedFilter, setUsedFilter] = useState<UsedFilter>("all");
  const [importFilter, setImportFilter] = useState<ImportFilter>("all");
  const [busyEmails, setBusyEmails] = useState<Set<string>>(new Set());
  const [selectedEmails, setSelectedEmails] = useState<Set<string>>(new Set());
  const [exportingEmails, setExportingEmails] = useState<Set<string>>(new Set());
  const [batchExporting, setBatchExporting] = useState(false);
  const [markingEmails, setMarkingEmails] = useState<Set<string>>(new Set());
  const selectAllRef = useRef<HTMLInputElement | null>(null);

  const [farmPathDraft, setFarmPathDraft] = useState("");
  const [showPathConfig, setShowPathConfig] = useState(false);
  const [savingPath, setSavingPath] = useState(false);

  const [confirmItem, setConfirmItem] = useState<AccountManagerItem | null>(null);
  const [selectedJobId, setSelectedJobId] = useState<string | null>(null);

  const [vaultConfig, setVaultConfig] = useState<AccountVaultConfigStatus | null>(null);
  const [showVaultConfig, setShowVaultConfig] = useState(false);
  const [vaultModeDraft, setVaultModeDraft] = useState<"local" | "server">("local");
  const [vaultServerUrlDraft, setVaultServerUrlDraft] = useState("");
  const [vaultMachineTokenDraft, setVaultMachineTokenDraft] = useState("");
  const [vaultKnockTokenDraft, setVaultKnockTokenDraft] = useState("");
  const [vaultTlsPinDraft, setVaultTlsPinDraft] = useState("");
  const [vaultInsecureDraft, setVaultInsecureDraft] = useState(false);
  const [savingVault, setSavingVault] = useState(false);
  const [syncingFlush, setSyncingFlush] = useState(false);
  const [flushResult, setFlushResult] = useState<AccountSyncFlushResult | null>(null);

  const [forceReleaseTarget, setForceReleaseTarget] = useState<AccountManagerItem | null>(null);
  const [forceReleaseReason, setForceReleaseReason] = useState("");
  const [forceReleasing, setForceReleasing] = useState(false);

  const [emergencyLaunchItem, setEmergencyLaunchItem] = useState<AccountManagerItem | null>(null);
  const [emergencyConfirmedRisk, setEmergencyConfirmedRisk] = useState(false);

  const [leaseConflictAlert, setLeaseConflictAlert] = useState<{
    item: AccountManagerItem;
    message: string;
    holder: AccountRemoteLeaseInfo | null;
  } | null>(null);

  const [dirtyResolveTarget, setDirtyResolveTarget] = useState<AccountManagerItem | null>(null);
  const [resolvingDirty, setResolvingDirty] = useState(false);

  // Subaccount Vault Workspace Grants modal state (Admin + server vault mode)
  const [showGrantModal, setShowGrantModal] = useState(false);
  const [grantMembers, setGrantMembers] = useState<CloudMemberSummary[]>([]);
  const [grantSelectedUserId, setGrantSelectedUserId] = useState("");
  const [grantSelectedAccountIds, setGrantSelectedAccountIds] = useState<string[]>([]);
  const [grantActiveGrants, setGrantActiveGrants] = useState<AccountGrantItem[]>([]);
  const [grantLoadingMembers, setGrantLoadingMembers] = useState(false);
  const [grantLoadingList, setGrantLoadingList] = useState(false);
  const [grantSubmitting, setGrantSubmitting] = useState(false);
  const [grantRevokingId, setGrantRevokingId] = useState<string | null>(null);
  const [grantClearingProxyId, setGrantClearingProxyId] = useState<string | null>(null);
  const [grantRotatingProxyId, setGrantRotatingProxyId] = useState<string | null>(null);
  const [grantError, setGrantError] = useState<string | null>(null);
  const [grantNeedsAdminLogin, setGrantNeedsAdminLogin] = useState(false);
  const [grantSuccess, setGrantSuccess] = useState<string | null>(null);
  const [grantWarning, setGrantWarning] = useState<string | null>(null);
  const [grantMaxSessionMinutes, setGrantMaxSessionMinutes] = useState("240");
  const [grantExpiresPreset, setGrantExpiresPreset] = useState<"never" | "24h" | "7d" | "30d" | "custom">("never");
  const [grantExpiresCustom, setGrantExpiresCustom] = useState("");
  const [grantAllowProxyGeoMismatch, setGrantAllowProxyGeoMismatch] = useState(false);
  const [grantNote, setGrantNote] = useState("");
  const [grantPickerQuery, setGrantPickerQuery] = useState("");
  const grantLoadSeqRef = useRef(0);

  const fetchVaultConfig = useCallback(async (probe = false) => {
    try {
      const cfg = await api.accountsVaultConfig(probe ? { probe: true } : {});
      setVaultConfig(cfg);
      setVaultModeDraft(cfg.mode);
      if (cfg.serverUrl) setVaultServerUrlDraft(cfg.serverUrl);
      if (cfg.tlsFingerprintSha256) setVaultTlsPinDraft(cfg.tlsFingerprintSha256);
      setVaultInsecureDraft(Boolean(cfg.allowInsecureTls));
    } catch {
      // ignore initial vault config probe errors
    }
  }, []);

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

  const handleProxySaved = useCallback(
    async (res: AccountSetProxyResult, meta?: AccountProxySavedMeta) => {
      setEditingProxyItem(null);
      setError(null);
      const nextSn = cleanAccountExitField(res.exit?.sn) || null;
      const nextIp = cleanAccountExitField(res.exit?.ip) || null;
      const nextOrg = cleanAccountExitField(res.exit?.org) || null;
      const nextCity = cleanAccountExitField(res.exit?.city) || null;
      const nextCountry = cleanAccountExitField(res.exit?.country) || null;
      const nextKind =
        res.exit?.kind ?? (res.proxy.manual === false ? "phone_tunnel" : "custom_proxy");
      setData((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.map((entry) =>
                entry.email === res.email
                  ? {
                      ...entry,
                      exit: {
                        sn: nextSn,
                        ip: nextIp,
                        org: nextOrg,
                        city: nextCity,
                        country: nextCountry,
                        tunnelLost: false,
                        kind: nextKind,
                        isPhoneTunnel: nextKind === "phone_tunnel",
                        isCustomProxy: nextKind === "custom_proxy",
                      },
                    }
                  : entry,
              ),
            }
          : prev,
      );
      const endpointDesc = `${res.proxy.kind}://${res.proxy.host}:${res.proxy.port}`;
      const geoBits = [nextIp, nextCountry, nextCity].filter(Boolean).join(" · ");
      const libraryTail = meta?.libraryError
        ? `（注意：同步写入本地代理库失败：${meta.libraryError}）`
        : meta?.savedToLibrary
          ? "（已同步加入本地「代理」库）"
          : "";
      if (res.proxy.manual === false) {
        setNotice(
          `已将 ${res.email} 的出口切换为手机隧道 ${nextSn || endpointDesc}${geoBits ? `（${geoBits}）` : ""}`,
        );
      } else {
        setNotice(
          `已更新 ${res.email} 的出口代理为 ${res.proxy.label ? `${res.proxy.label} (${endpointDesc})` : endpointDesc}${geoBits ? ` · ${geoBits}` : ""}，后续启动不再使用旧手机隧道${libraryTail}`,
        );
      }
      await fetchAll(true);
    },
    [fetchAll],
  );

  useEffect(() => {
    void fetchAll(false);
    void fetchVaultConfig(false);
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

  const sourceProductOptions = useMemo(() => {
    const counts = new Map<string, number>();
    for (const item of data?.items ?? []) {
      const pid = item.productId || "platform-studio";
      counts.set(pid, (counts.get(pid) ?? 0) + 1);
    }
    const extraProducts = [...counts.keys()]
      .filter((pid) => !(KNOWN_SOURCE_PRODUCTS as readonly string[]).includes(pid))
      .sort();
    return [
      { id: "all", label: sourceProductLabel("all"), count: data?.items?.length ?? 0 },
      ...KNOWN_SOURCE_PRODUCTS.map((pid) => ({
        id: pid,
        label: sourceProductLabel(pid),
        count: counts.get(pid) ?? 0,
      })),
      ...extraProducts.map((pid) => ({
        id: pid,
        label: sourceProductLabel(pid),
        count: counts.get(pid) ?? 0,
      })),
    ];
  }, [data]);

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
      if (filter === "has_rt" && !(item.hasRt && item.eligibility === "ready" && !item.validationRequired)) return false;
      const itemProductId = item.productId || "platform-studio";
      if (sourceProductFilter !== "all" && itemProductId !== sourceProductFilter) return false;
      if (usedFilter === "unused" && item.used) return false;
      if (usedFilter === "used" && !item.used) return false;
      if (importFilter === "external" && !item.externalImported) return false;
      if (importFilter === "non_external" && item.externalImported) return false;
      if (filter === "has_device" && !item.device.primaryNativeProfileId) return false;
      if (filter === "risk" && !item.risk && !item.inCooldown) return false;
      if (filter === "tunnel_lost" && !item.exit.tunnelLost) return false;
      if (!q) return true;
      const sourceNote = getSourcePayloadString(item, "note").toLowerCase();
      const exitSn = cleanAccountExitField(item.exit.sn).toLowerCase();
      const exitIp = cleanAccountExitField(item.exit.ip).toLowerCase();
      const exitOrg = cleanAccountExitField(item.exit.org).toLowerCase();
      const exitCity = cleanAccountExitField(item.exit.city).toLowerCase();
      const exitCountry = cleanAccountExitField(item.exit.country).toLowerCase();
      const exitKind = resolveAccountExitKind(item.exit);
      const exitKindSearchTokens =
        exitKind === "phone_tunnel"
          ? "手机代理 手机隧道 phone_tunnel"
          : exitKind === "custom_proxy"
            ? "自定义代理 手动代理 custom_proxy"
            : "未绑定出口 unbound";
      return (
        item.email.includes(q) ||
        item.acctId.includes(q) ||
        itemProductId.toLowerCase().includes(q) ||
        String(item.tenantId || "").toLowerCase().includes(q) ||
        String(item.sourceOperator || "").toLowerCase().includes(q) ||
        String(item.platformType || "").toLowerCase().includes(q) ||
        sourceNote.includes(q) ||
        String(item.device.primaryNativeProfileId || "").toLowerCase().includes(q) ||
        exitSn.includes(q) ||
        exitIp.includes(q) ||
        exitOrg.includes(q) ||
        exitCity.includes(q) ||
        exitCountry.includes(q) ||
        exitKindSearchTokens.includes(q) ||
        String(item.recoveryPhone || "").toLowerCase().includes(q) ||
        String(item.stage || "").toLowerCase().includes(q)
      );
    });
  }, [data, query, filter, usedFilter, importFilter, sourceProductFilter]);

  const validRtCount = useMemo(
    () => (data?.items ?? []).filter((item) => item.hasRt && item.eligibility === "ready" && !item.validationRequired).length,
    [data],
  );

  const selectedItems = useMemo(
    () => filteredItems.filter((item) => selectedEmails.has(item.email)),
    [filteredItems, selectedEmails],
  );
  const allVisibleSelected = filteredItems.length > 0 && selectedItems.length === filteredItems.length;
  const someVisibleSelected = selectedItems.length > 0 && !allVisibleSelected;

  useEffect(() => {
    if (selectAllRef.current) selectAllRef.current.indeterminate = someVisibleSelected;
  }, [someVisibleSelected]);

  // 搜索/筛选变化时清空跨筛选选择，避免不可见账号被一起导出。
  useEffect(() => {
    setSelectedEmails(new Set());
  }, [query, filter, usedFilter, importFilter, sourceProductFilter]);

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

  const toggleEmailSelection = (email: string) => {
    setSelectedEmails((prev) => {
      const next = new Set(prev);
      if (next.has(email)) next.delete(email);
      else next.add(email);
      return next;
    });
  };

  const toggleSelectAllVisible = () => {
    setSelectedEmails((prev) => {
      const next = new Set(prev);
      for (const item of filteredItems) {
        if (allVisibleSelected) next.delete(item.email);
        else next.add(item.email);
      }
      return next;
    });
  };

  const fetchFullCredentialLine = async (item: AccountManagerItem): Promise<string> => {
    const [password, refreshToken] = await Promise.all([
      api.accountsSecretReveal(item.email, "password", true),
      api.accountsSecretReveal(item.email, "refresh_token", true),
    ]);
    // 外部导入账号没有 TOTP 种子，用恢复邮箱占第二列（导出格式：账号----密码----恢复邮箱----RT）
    const second = item.has2fa
      ? await api.accountsSecretReveal(item.email, "totp_secret", true)
      : { value: item.recoveryEmail || "" };
    if (!password.value || !second.value || !refreshToken.value) {
      throw new Error("缺少完整的密码 / 2FA种子（或恢复邮箱） / RT");
    }
    return credentialExportLine(item, password.value, second.value, refreshToken.value);
  };

  const collectCredentialLines = async (items: AccountManagerItem[]) => {
    const lines: string[] = [];
    const skipped: string[] = [];
    const failed: string[] = [];
    for (const item of items) {
      if (!canExportFullCredentials(item)) {
        skipped.push(item.email);
        continue;
      }
      try {
        lines.push(await fetchFullCredentialLine(item));
      } catch {
        failed.push(item.email);
      }
    }
    return { lines, skipped, failed };
  };

  const handleCopyFullCredentials = async (item: AccountManagerItem) => {
    if (!canExportFullCredentials(item) || exportingEmails.has(item.email) || batchExporting) return;
    setExportingEmails((prev) => new Set(prev).add(item.email));
    setError(null);
    setNotice(null);
    try {
      const line = await fetchFullCredentialLine(item);
      await navigator.clipboard.writeText(line);
      setNotice(`已复制 ${item.email} 的账号----密码----2FA种子----RT`);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setExportingEmails((prev) => {
        const next = new Set(prev);
        next.delete(item.email);
        return next;
      });
    }
  };

  const handleCopySelected = async () => {
    if (!selectedItems.length || batchExporting) return;
    setBatchExporting(true);
    setError(null);
    setNotice(null);
    try {
      const { lines, skipped, failed } = await collectCredentialLines(selectedItems);
      if (!lines.length) throw new Error("所选账号缺少完整的密码 / 2FA种子（或恢复邮箱） / RT，未生成导出内容");
      await navigator.clipboard.writeText(lines.join("\n"));
      const extras = [
        skipped.length ? `跳过 ${skipped.length} 个缺少完整凭据` : "",
        failed.length ? `失败 ${failed.length} 个` : "",
      ].filter(Boolean).join("，");
      setNotice(`已复制 ${lines.length} 个账号的账密 + 2FA种子 + RT${extras ? `（${extras}）` : ""}`);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBatchExporting(false);
    }
  };

  const handleExportSelected = async () => {
    if (!selectedItems.length || batchExporting) return;
    setBatchExporting(true);
    setError(null);
    setNotice(null);
    try {
      const { lines, skipped, failed } = await collectCredentialLines(selectedItems);
      if (!lines.length) throw new Error("所选账号缺少完整的密码 / 2FA种子（或恢复邮箱） / RT，未生成导出内容");
      const blob = new Blob([lines.join("\n") + "\n"], { type: "text/plain;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      const stamp = new Date().toISOString().replace(/[-:T]/g, "").slice(0, 14);
      anchor.href = url;
      anchor.download = `gmail-accounts-${stamp}.txt`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
      const extras = [
        skipped.length ? `跳过 ${skipped.length} 个缺少完整凭据` : "",
        failed.length ? `失败 ${failed.length} 个` : "",
      ].filter(Boolean).join("，");
      setNotice(`已导出 ${lines.length} 个账号到 TXT${extras ? `（${extras}）` : ""}`);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBatchExporting(false);
    }
  };

  const handleToggleUsed = async (item: AccountManagerItem) => {
    if (markingEmails.has(item.email)) return;
    setMarkingEmails((prev) => new Set(prev).add(item.email));
    setError(null);
    setNotice(null);
    try {
      const res = await api.accountsSetUsed(item.email, !item.used);
      setData((prev) => prev ? {
        ...prev,
        items: prev.items.map((entry) => entry.email === item.email
          ? { ...entry, used: res.used, usedAt: res.usedAt }
          : entry),
      } : prev);
      setNotice(res.used ? `已标记 ${item.email} 为已使用` : `已取消 ${item.email} 的已使用标记`);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setMarkingEmails((prev) => {
        const next = new Set(prev);
        next.delete(item.email);
        return next;
      });
    }
  };

  const dirtyItems = useMemo(
    () => (data?.items || []).filter((x) => Boolean(x.dirtyOffline)),
    [data],
  );

  const conflictUploads = useMemo(
    () => (data?.pendingUploads || []).filter((u) => u.conflict),
    [data],
  );

  const effectiveMode = data?.mode || vaultConfig?.mode || "local";

  const handleSaveVaultConfig = async () => {
    setSavingVault(true);
    setError(null);
    setNotice(null);
    try {
      const saved = await api.accountsVaultConfig({
        save: true,
        probe: vaultModeDraft === "server",
        mode: vaultModeDraft,
        serverUrl: vaultServerUrlDraft.trim(),
        tlsFingerprintSha256: vaultTlsPinDraft.trim(),
        allowInsecureTls: vaultInsecureDraft,
        ...(vaultMachineTokenDraft.trim() ? { machineToken: vaultMachineTokenDraft.trim() } : {}),
        ...(vaultKnockTokenDraft.trim() ? { knockToken: vaultKnockTokenDraft.trim() } : {}),
      });
      setVaultConfig(saved);
      setVaultMachineTokenDraft("");
      setVaultKnockTokenDraft("");
      if (saved.mode === "server" && saved.connected === false) {
        setError(`Vault 配置已保存，但连通测试失败：${saved.probeError || "请检查地址与令牌"}`);
      } else {
        setNotice(
          saved.mode === "server"
            ? `已切换至服务端 Vault 模式（${saved.actor ? `已认证：${saved.actor}` : saved.serverUrl}）`
            : "已切换至本地模式",
        );
        setShowVaultConfig(false);
      }
      await fetchAll(true);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSavingVault(false);
    }
  };

  const handleSyncFlush = async () => {
    setSyncingFlush(true);
    setError(null);
    setNotice(null);
    try {
      const res = await api.accountsSyncFlush();
      setFlushResult(res);
      setNotice(`同步队列刷新完成：成功回传 ${res.flushed} 条，剩余 ${res.remaining} 条`);
      await fetchAll(true);
      await fetchVaultConfig(false);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setSyncingFlush(false);
    }
  };

  const handleForceReleaseSubmit = async () => {
    if (!forceReleaseTarget) return;
    const reason = forceReleaseReason.trim();
    if (!reason) {
      setError("请填写强制释放租约的原因");
      return;
    }
    setForceReleasing(true);
    setError(null);
    setNotice(null);
    try {
      await api.accountsLeaseForceRelease({
        accountId: forceReleaseTarget.id || forceReleaseTarget.email,
        email: forceReleaseTarget.email,
        reason,
      });
      setNotice(`已强制释放 ${forceReleaseTarget.email} 的远端租约（fencing token 已递增，旧机器将被拒绝回传）`);
      setForceReleaseTarget(null);
      setForceReleaseReason("");
      setLeaseConflictAlert(null);
      await fetchAll(true);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setForceReleasing(false);
    }
  };

  const handleResolveDirty = async (decision: "discard" | "overwrite_server") => {
    if (!dirtyResolveTarget?.device?.primaryNativeProfileId) return;
    setResolvingDirty(true);
    setError(null);
    setNotice(null);
    try {
      await api.accountsSyncFlush({
        resolveDirty: {
          deviceId: dirtyResolveTarget.device.primaryNativeProfileId,
          decision,
          accountIdOrEmail: dirtyResolveTarget.id || dirtyResolveTarget.email,
        },
      });
      setNotice(
        decision === "overwrite_server"
          ? `已使用本机离线应急状态强制覆盖服务端：${dirtyResolveTarget.email}`
          : `已放弃本地离线应急改动并重新拉取服务端快照：${dirtyResolveTarget.email}`,
      );
      setDirtyResolveTarget(null);
      await fetchAll(true);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setResolvingDirty(false);
    }
  };

  const executeLaunch = async (item: AccountManagerItem, offlineEmergencyConfirm = false) => {
    setEmailBusy(item.email, true);
    setError(null);
    setNotice(null);
    setLeaseConflictAlert(null);
    try {
      const res = await api.accountsActionRun({
        email: item.email,
        accountId: item.id || null,
        action: "open_browser",
        nativeProfileId: item.device.primaryNativeProfileId || null,
        offlineEmergencyConfirm,
      });
      setSelectedJobId(res.jobId);
      const extraWarn = res.uncleanExitWarning ? ` · 注意：${res.uncleanExitWarning}` : "";
      const emgTag = res.offlineEmergency ? " [离线应急单机启动]" : "";
      setNotice(`已启动 ${item.email}（设备 ${res.nativeProfileId}，PID ${res.pid ?? "—"}${emgTag}${extraWarn}）`);
      await fetchAll(true);
    } catch (e: unknown) {
      if (e instanceof ApiError) {
        const body = e.body && typeof e.body === "object" ? (e.body as Record<string, unknown>) : null;
        if (e.code === "vault_offline_blocked" || body?.requiresEmergencyConfirm === true) {
          setEmergencyLaunchItem(item);
          setEmergencyConfirmedRisk(false);
          return;
        }
        if (e.code === "vault_lease_conflict") {
          const holder = (body?.holder as AccountRemoteLeaseInfo | null) || item.remoteLease || null;
          setLeaseConflictAlert({
            item,
            message: e.message || "该账号当前正由其他机器持有活跃租约",
            holder,
          });
          await fetchAll(true);
          return;
        }
      }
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

  const accountKeyForGrant = (item: AccountManagerItem): string => item.id || item.email;

  const accountLookupByGrantKey = useMemo(() => {
    const map = new Map<string, AccountManagerItem>();
    for (const item of data?.items || []) {
      if (item.id) map.set(item.id, item);
      map.set(item.email, item);
    }
    return map;
  }, [data?.items]);

  const grantPickerItems = useMemo(() => {
    const items = data?.items || [];
    const q = grantPickerQuery.trim().toLowerCase();
    if (!q) return items;
    return items.filter((item) => {
      const hay = [
        item.email,
        item.id || "",
        item.acctId || "",
        item.productId || "",
        item.tenantId || "",
        item.sourceOperator || "",
        item.device.primaryNativeProfileId || "",
        item.stage || "",
        cleanAccountExitField(item.exit.country),
        cleanAccountExitField(item.exit.city),
        cleanAccountExitField(item.exit.sn),
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });
  }, [data?.items, grantPickerQuery]);

  const loadMemberGrants = useCallback(async (userId: string) => {
    const seq = ++grantLoadSeqRef.current;
    if (!userId) {
      setGrantActiveGrants([]);
      setGrantLoadingList(false);
      return;
    }
    setGrantLoadingList(true);
    try {
      const res = await api.accountGrantsList({ userId });
      if (grantLoadSeqRef.current !== seq) return;
      setGrantActiveGrants(Array.isArray(res.grants) ? res.grants : []);
      setGrantNeedsAdminLogin(false);
    } catch (e: unknown) {
      if (grantLoadSeqRef.current !== seq) return;
      const isAuthErr =
        e instanceof ApiError &&
        (e.code === "admin_session_required" || e.status === 401 || e.status === 403);
      if (isAuthErr) setGrantNeedsAdminLogin(true);
      setGrantError(e instanceof Error ? e.message : String(e));
      setGrantActiveGrants([]);
    } finally {
      if (grantLoadSeqRef.current === seq) {
        setGrantLoadingList(false);
      }
    }
  }, []);

  const loadGrantMembersAndActive = useCallback(
    async (preferredUserId: string) => {
      setGrantError(null);
      setGrantNeedsAdminLogin(false);
      setGrantLoadingMembers(true);
      try {
        const res = await api.accountGrantsMembers();
        const nonOwnerMembers = (Array.isArray(res.users) ? res.users : [])
          .filter((u) => u && u.role !== "owner")
          .sort((a, b) => {
            const aIsMember = a.role === "member" ? 0 : 1;
            const bIsMember = b.role === "member" ? 0 : 1;
            if (aIsMember !== bIsMember) return aIsMember - bIsMember;
            return String(a.username || "").localeCompare(String(b.username || ""));
          });
        setGrantMembers(nonOwnerMembers);
        const preferred =
          nonOwnerMembers.find((u) => u.id === preferredUserId) ||
          nonOwnerMembers.find((u) => u.role === "member" && !u.disabled && !u.banned) ||
          nonOwnerMembers[0] ||
          null;
        const nextUserId = preferred ? preferred.id : "";
        setGrantSelectedUserId(nextUserId);
        if (nextUserId) {
          await loadMemberGrants(nextUserId);
        } else {
          setGrantActiveGrants([]);
        }
      } catch (e: unknown) {
        setGrantMembers([]);
        setGrantActiveGrants([]);
        const isAuthErr =
          e instanceof ApiError &&
          (e.code === "admin_session_required" || e.status === 401 || e.status === 403);
        setGrantNeedsAdminLogin(isAuthErr);
        setGrantError(e instanceof Error ? e.message : String(e));
      } finally {
        setGrantLoadingMembers(false);
      }
    },
    [loadMemberGrants],
  );

  const openGrantModal = useCallback(
    async (initialItems?: AccountManagerItem[]) => {
      const sourceItems = initialItems ?? selectedItems;
      const initialIds = Array.from(new Set(sourceItems.map((it) => accountKeyForGrant(it)).filter(Boolean)));
      setGrantSelectedAccountIds(initialIds);
      setGrantError(null);
      setGrantNeedsAdminLogin(false);
      setGrantSuccess(null);
      setGrantWarning(null);
      setGrantPickerQuery("");
      setGrantAllowProxyGeoMismatch(false);
      setShowGrantModal(true);
      await loadGrantMembersAndActive(grantSelectedUserId);
    },
    [selectedItems, grantSelectedUserId, loadGrantMembersAndActive],
  );

  const handleGrantUserChange = (nextUserId: string) => {
    setGrantSelectedUserId(nextUserId);
    setGrantError(null);
    setGrantSuccess(null);
    setGrantWarning(null);
    void loadMemberGrants(nextUserId);
  };

  const toggleGrantAccountId = (accountKey: string) => {
    setGrantSelectedAccountIds((prev) =>
      prev.includes(accountKey) ? prev.filter((id) => id !== accountKey) : [...prev, accountKey],
    );
  };

  const handleGrantSubmit = async () => {
    setGrantError(null);
    setGrantSuccess(null);
    setGrantWarning(null);
    if (!grantSelectedUserId) {
      setGrantError("请先选择目标成员子账户");
      return;
    }
    if (!grantSelectedAccountIds.length) {
      setGrantError("请至少选择 1 个要分配的 Vault 账号");
      return;
    }
    const maxMin = Number(grantMaxSessionMinutes);
    if (!Number.isFinite(maxMin) || maxMin < 5 || maxMin > 1440) {
      setGrantError("单次会话时长上限必须在 5 到 1440 分钟之间");
      return;
    }
    let expiresAt: string | null = null;
    if (grantExpiresPreset === "24h") {
      expiresAt = new Date(Date.now() + 24 * 3600 * 1000).toISOString();
    } else if (grantExpiresPreset === "7d") {
      expiresAt = new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString();
    } else if (grantExpiresPreset === "30d") {
      expiresAt = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
    } else if (grantExpiresPreset === "custom") {
      if (!grantExpiresCustom.trim()) {
        setGrantError("请选择自定义到期时间");
        return;
      }
      const parsed = new Date(grantExpiresCustom);
      if (Number.isNaN(parsed.getTime())) {
        setGrantError("自定义到期时间格式无效");
        return;
      }
      if (parsed.getTime() <= Date.now()) {
        setGrantError("自定义到期时间必须晚于当前时间");
        return;
      }
      expiresAt = parsed.toISOString();
    }

    setGrantSubmitting(true);
    try {
      const res = await api.accountGrantsAssign({
        userId: grantSelectedUserId,
        accountIds: grantSelectedAccountIds,
        perms: ["view", "launch_cloud", "reveal_credentials"],
        maxSessionMinutes: Math.round(maxMin),
        allowProxyGeoMismatch: grantAllowProxyGeoMismatch,
        expiresAt,
        note: grantNote.trim() || undefined,
      });
      const memberName =
        grantMembers.find((m) => m.id === grantSelectedUserId)?.username || grantSelectedUserId;
      const grantedCount = Array.isArray(res.grants) ? res.grants.length : grantSelectedAccountIds.length;
      const msg = `已为成员 ${memberName} 分配 ${grantedCount} 个 Vault 账号`;
      setGrantSuccess(msg);
      setNotice(msg);
      await loadMemberGrants(grantSelectedUserId);
    } catch (e: unknown) {
      setGrantError(e instanceof Error ? e.message : String(e));
    } finally {
      setGrantSubmitting(false);
    }
  };

  const handleGrantRevoke = async (grantId: string) => {
    if (!grantId || grantRevokingId || grantRotatingProxyId) return;
    setGrantRevokingId(grantId);
    setGrantError(null);
    setGrantSuccess(null);
    setGrantWarning(null);
    try {
      await api.accountGrantsRevoke(grantId);
      setGrantSuccess("已回收该账号授权（如成员正在运行云端会话将自动切断并保存登录态）");
      if (grantSelectedUserId) {
        await loadMemberGrants(grantSelectedUserId);
      }
    } catch (e: unknown) {
      setGrantError(e instanceof Error ? e.message : String(e));
    } finally {
      setGrantRevokingId(null);
    }
  };

  const handleGrantClearProxy = async (grantId: string) => {
    if (!grantId || grantClearingProxyId || grantRotatingProxyId) return;
    setGrantClearingProxyId(grantId);
    setGrantError(null);
    setGrantSuccess(null);
    setGrantWarning(null);
    try {
      await api.accountGrantsClearProxy(grantId);
      setGrantSuccess("已清空该账号授权的自定义代理覆盖（下次启动将恢复默认出口）");
      if (grantSelectedUserId) {
        await loadMemberGrants(grantSelectedUserId);
      }
    } catch (e: unknown) {
      if (e instanceof ApiError && (e.code === "vault_session_running" || e.status === 409)) {
        setGrantError(e.message || "该账号云端会话运行中，无法清空代理覆盖，请先停止会话后再操作");
      } else {
        setGrantError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setGrantClearingProxyId(null);
    }
  };

  const handleGrantRotateProxy = async (grantId: string) => {
    if (!grantId || grantRotatingProxyId || grantClearingProxyId || grantRevokingId) return;
    setGrantRotatingProxyId(grantId);
    setGrantError(null);
    setGrantSuccess(null);
    setGrantWarning(null);
    try {
      const res = await api.accountGrantsRotateProxy(grantId);
      const prevIp = res.previousIp || "-";
      const probe = res.probe || res.proxyOverride?.lastProbe || null;
      const newIp = probe?.ip || "-";
      const geo = [probe?.country, probe?.city].filter(Boolean).join(" / ");
      const lat =
        probe?.latencyMs !== null &&
        probe?.latencyMs !== undefined &&
        Number.isFinite(Number(probe.latencyMs))
          ? `${Math.round(Number(probe.latencyMs))}ms`
          : "";
      const summaryBits = [
        `${prevIp} → ${newIp}`,
        geo,
        probe?.timezone || "",
        lat,
      ].filter(Boolean);
      const summary = `已轮换 IP（${summaryBits.join(" · ")}），将在下次启动云端浏览器时生效`;
      if (res.geoCompatible === false) {
        const exp = res.expectedCountry || "未知";
        const act = res.actualCountry || probe?.country || "未知";
        const warnTail = res.allowProxyGeoMismatch
          ? `出口国家（${act}）与账号要求（${exp}）不一致（当前授权允许跨国家，ProfileSpecV2 指纹仍锁定）`
          : `轮换后出口国家与账号指纹不一致（要求 ${exp}，实际 ${act}），下次启动将被拦截`;
        setGrantWarning(`${summary}；⚠ ${warnTail}`);
      } else if (probe && probe.ok === false) {
        setGrantWarning(`${summary}；⚠ 轮换后重测失败：${probe.error || "出口不可达"}`);
      } else {
        setGrantSuccess(summary);
      }
      if (grantSelectedUserId) {
        await loadMemberGrants(grantSelectedUserId);
      }
    } catch (e: unknown) {
      if (e instanceof ApiError) {
        if (e.code === "vault_session_running" || e.status === 409) {
          setGrantError(e.message || "该账号云端会话运行中，无法轮换 IP，请先停止云端会话；轮换后下次启动生效");
        } else if (e.code === "vault_no_rotate_url" || e.status === 400) {
          setGrantError(e.message || "该代理覆盖未配置 IP 轮换 URL");
        } else if (e.code === "vault_ssrf_blocked" || e.status === 403) {
          setGrantError(e.message || "IP 轮换 URL 触发安全拦截（禁止内网地址或重定向）");
        } else if (e.code === "vault_proxy_rotate_failed" || e.status === 502) {
          setGrantError(e.message || "IP 轮换请求失败，请检查代理商轮换链接或稍后重试");
        } else {
          setGrantError(e.message || "轮换 IP 失败");
        }
      } else {
        setGrantError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      setGrantRotatingProxyId(null);
    }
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
            placeholder="搜索邮箱 / 来源 / 设备 ID / 手机代理 / 自定义代理 / SN / IP / 手机号…"
            style={{
              width: 360,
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
            onClick={() => {
              const next = !showVaultConfig;
              setShowVaultConfig(next);
              if (next) void fetchVaultConfig(false);
            }}
          >
            {showVaultConfig ? "收起 Vault 配置" : "Vault 配置"}
          </button>
          <span
            className="badge"
            style={{
              padding: "3px 8px",
              borderRadius: 999,
              fontSize: 11,
              fontWeight: 600,
              border: "1px solid var(--line-strong)",
              background: effectiveMode === "server" ? "var(--raised)" : "var(--surface)",
              color: data?.offline
                ? "var(--warn)"
                : effectiveMode === "server"
                  ? "var(--ok)"
                  : "var(--text-dim)",
            }}
          >
            {effectiveMode === "server"
              ? data?.offline
                ? "服务端 Vault · 离线只读"
                : "服务端 Vault · 在线"
              : "本地文件模式"}
          </span>
          {effectiveMode === "server" && ((data?.pendingUploadsCount ?? 0) > 0 || dirtyItems.length > 0) && (
            <button
              type="button"
              className="ghost"
              disabled={syncingFlush || Boolean(data?.offline)}
              onClick={() => void handleSyncFlush()}
              title="补推本地离线/失败待回传快照队列"
            >
              {syncingFlush
                ? "同步中…"
                : `待同步 (${(data?.pendingUploadsCount ?? 0) + dirtyItems.length})`}
            </button>
          )}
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

      {/* Offline read-only banner */}
      {data?.offline && (
        <div
          style={{
            padding: "9px 12px",
            borderRadius: "var(--r-sm)",
            border: "1px solid var(--warn)",
            background: "var(--raised)",
            color: "var(--warn)",
            fontSize: 12,
            fontWeight: 600,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 10,
            flexWrap: "wrap",
          }}
        >
          <span>
            离线模式：数据截至 {formatHourMinute(data.cachedAt)}，仅供查看，操作已锁定（密文禁止离线读取；启动浏览器默认禁用以防双机并发）
          </span>
          {data.offlineError && (
            <span style={{ fontWeight: 400, color: "var(--text-dim)", fontSize: 11 }}>
              {data.offlineError}
            </span>
          )}
        </div>
      )}

      {/* Lease conflict alert */}
      {leaseConflictAlert && (
        <div
          style={{
            padding: "10px 12px",
            borderRadius: "var(--r-sm)",
            border: "1px solid var(--accent)",
            background: "var(--accent-dim)",
            color: "var(--text)",
            fontSize: 12,
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          <div>
            <strong>跨机租约冲突</strong>（<span style={{ fontFamily: "var(--mono)" }}>{leaseConflictAlert.item.email}</span>）：
            {leaseConflictAlert.message}
            {leaseConflictAlert.holder && (
              <div style={{ marginTop: 4, fontSize: 11, color: "var(--text-dim)" }}>
                当前持锁方：
                {leaseConflictAlert.holder.holderHostname ||
                  leaseConflictAlert.holder.hostname ||
                  leaseConflictAlert.holder.holderMachineId ||
                  leaseConflictAlert.holder.machineId ||
                  "未知主机"}{" "}
                · 操作人 {leaseConflictAlert.holder.holderActor || leaseConflictAlert.holder.actor || "—"} · PID{" "}
                {leaseConflictAlert.holder.holderPid ?? leaseConflictAlert.holder.pid ?? "—"} · 租约到期{" "}
                {formatTime(leaseConflictAlert.holder.expiresAt)}
              </div>
            )}
          </div>
          <div style={{ display: "flex", gap: 6 }}>
            <button
              type="button"
              className="danger"
              style={{ padding: "4px 10px", fontSize: 11 }}
              onClick={() => {
                setForceReleaseTarget(leaseConflictAlert.item);
                setForceReleaseReason("");
              }}
            >
              管理员强制释放
            </button>
            <button
              type="button"
              className="ghost"
              style={{ padding: "4px 8px", fontSize: 11 }}
              onClick={() => setLeaseConflictAlert(null)}
            >
              关闭
            </button>
          </div>
        </div>
      )}

      {/* Sync / offline-dirty conflict alert */}
      {(conflictUploads.length > 0 || (flushResult?.conflicts?.length ?? 0) > 0 || dirtyItems.length > 0) && (
        <div
          style={{
            padding: "9px 12px",
            borderRadius: "var(--r-sm)",
            border: "1px solid var(--warn)",
            background: "var(--raised)",
            fontSize: 12,
            display: "flex",
            flexDirection: "column",
            gap: 4,
          }}
        >
          <div style={{ fontWeight: 600, color: "var(--warn)" }}>
            存在待人工裁决的离线改动或版本冲突（禁止自动覆盖服务端）
          </div>
          {dirtyItems.map((dItem) => (
            <div key={dItem.email} style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
              <span style={{ fontFamily: "var(--mono)" }}>{dItem.email}</span>
              <span style={{ color: "var(--text-dim)", fontSize: 11 }}>
                离线应急启动时间 {formatTime(dItem.dirtyOffline?.markedAt || null)} · 本地 SID {dItem.dirtyOffline?.localLoginCookieCount ?? "?"} / 服务端 SID {dItem.device.loginCookieCount}
              </span>
              <button
                type="button"
                className="ghost"
                style={{ padding: "2px 8px", fontSize: 11 }}
                disabled={Boolean(data?.offline)}
                onClick={() => setDirtyResolveTarget(dItem)}
              >
                对比与裁决
              </button>
            </div>
          ))}
          {conflictUploads.map((cu) => (
            <div key={cu.deviceId} style={{ fontSize: 11, color: "var(--text-dim)" }}>
              设备 <span style={{ fontFamily: "var(--mono)" }}>{cu.deviceId}</span> 回传冲突：{cu.lastError || cu.lastErrorCode}
            </div>
          ))}
        </div>
      )}

      {/* Vault configuration drawer */}
      {showVaultConfig && (
        <div
          style={{
            padding: 14,
            borderRadius: "var(--r)",
            border: "1px solid var(--line-strong)",
            background: "var(--surface)",
            display: "flex",
            flexDirection: "column",
            gap: 10,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", gap: 8 }}>
            <strong>Account Vault 服务端存储配置</strong>
            {vaultConfig?.machineId && (
              <span style={{ fontSize: 11, color: "var(--text-faint)", fontFamily: "var(--mono)" }}>
                本机 ID：{vaultConfig.machineId}
              </span>
            )}
          </div>
          <div style={{ display: "flex", gap: 12, alignItems: "center", flexWrap: "wrap", fontSize: 12 }}>
            <label style={{ display: "flex", alignItems: "center", gap: 5, cursor: "pointer" }}>
              <input
                type="radio"
                name="vaultMode"
                style={{ width: 14, height: 14, padding: 0, margin: 0, flex: "0 0 auto" }}
                checked={vaultModeDraft === "local"}
                onChange={() => setVaultModeDraft("local")}
              />
              本地模式（local）
            </label>
            <label style={{ display: "flex", alignItems: "center", gap: 5, cursor: "pointer" }}>
              <input
                type="radio"
                name="vaultMode"
                style={{ width: 14, height: 14, padding: 0, margin: 0, flex: "0 0 auto" }}
                checked={vaultModeDraft === "server"}
                onChange={() => setVaultModeDraft("server")}
              />
              服务端统一账号池（server）
            </label>
          </div>
          {vaultModeDraft === "server" && (
            <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(240px, 1fr))", gap: 8 }}>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span style={{ color: "var(--text-dim)" }}>服务端地址（serverUrl）</span>
                <input
                  type="text"
                  value={vaultServerUrlDraft}
                  onChange={(e) => setVaultServerUrlDraft(e.target.value)}
                  placeholder="https://156.240.236.16:8443"
                  style={{
                    padding: "6px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--line-strong)",
                    background: "var(--bg)",
                    fontFamily: "var(--mono)",
                    fontSize: 12,
                  }}
                />
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span style={{ color: "var(--text-dim)" }}>
                  机器令牌 {vaultConfig?.hasMachineToken ? `（已保存：${vaultConfig.tokenPrefix}…，留空保持不变）` : "（cfx_m_...）"}
                </span>
                <input
                  type="password"
                  value={vaultMachineTokenDraft}
                  onChange={(e) => setVaultMachineTokenDraft(e.target.value)}
                  placeholder={vaultConfig?.hasMachineToken ? "已保存，输入新令牌可覆盖" : "粘贴 cfx_m_... 机器令牌"}
                  style={{
                    padding: "6px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--line-strong)",
                    background: "var(--bg)",
                    fontFamily: "var(--mono)",
                    fontSize: 12,
                  }}
                />
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span style={{ color: "var(--text-dim)" }}>
                  敲门令牌 {vaultConfig?.hasKnockToken ? "（已保存，留空保持不变）" : "（可选，Knock Token）"}
                </span>
                <input
                  type="password"
                  value={vaultKnockTokenDraft}
                  onChange={(e) => setVaultKnockTokenDraft(e.target.value)}
                  placeholder={vaultConfig?.hasKnockToken ? "已保存，输入可更新" : "可选敲门 Token"}
                  style={{
                    padding: "6px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--line-strong)",
                    background: "var(--bg)",
                    fontFamily: "var(--mono)",
                    fontSize: 12,
                  }}
                />
              </label>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span style={{ color: "var(--text-dim)" }}>TLS SHA-256 指纹 Pin（可选）</span>
                <input
                  type="text"
                  value={vaultTlsPinDraft}
                  onChange={(e) => setVaultTlsPinDraft(e.target.value)}
                  placeholder="AA:BB:CC:..."
                  style={{
                    padding: "6px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--line-strong)",
                    background: "var(--bg)",
                    fontFamily: "var(--mono)",
                    fontSize: 12,
                  }}
                />
              </label>
            </div>
          )}
          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", flexWrap: "wrap", gap: 8 }}>
            {vaultModeDraft === "server" ? (
              <label style={{ display: "flex", alignItems: "center", gap: 6, fontSize: 12, color: "var(--text-dim)" }}>
                <input
                  type="checkbox"
                  checked={vaultInsecureDraft}
                  onChange={(e) => setVaultInsecureDraft(e.target.checked)}
                />
                允许自签名测试证书（未配置 TLS Pin 时）
              </label>
            ) : <span />}
            <div style={{ display: "flex", gap: 8 }}>
              <button
                type="button"
                className="ghost"
                onClick={() => setShowVaultConfig(false)}
              >
                取消
              </button>
              <button
                type="button"
                className="primary"
                disabled={savingVault}
                onClick={() => void handleSaveVaultConfig()}
              >
                {savingVault ? "保存并测试…" : vaultModeDraft === "server" ? "保存并验证连接" : "保存并切回本地"}
              </button>
            </div>
          </div>
        </div>
      )}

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

      {/* Unconfigured or editable farmRootPath panel (local mode, or explicit toggle) */}
      {(!loading && data && !data.configured && data.mode !== "server") || showPathConfig ? (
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

      {/* Server mode unconfigured or offline-without-cache prompt */}
      {!loading && data && !data.configured && data.mode === "server" && !showVaultConfig ? (
        <div
          style={{
            padding: 16,
            borderRadius: "var(--r)",
            border: "1px solid var(--line-strong)",
            background: "var(--surface)",
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 12,
            flexWrap: "wrap",
          }}
        >
          <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
            <strong>{data.offline ? "服务端暂不可达且尚无本地离线缓存" : "尚未完成 Account Vault 服务端配置"}</strong>
            <span style={{ fontSize: 12, color: "var(--text-dim)" }}>
              {data.guide || "请点击右侧按钮填写服务端地址（serverUrl）与机器令牌（cfx_m_...）。"}
            </span>
          </div>
          <button type="button" className="primary" onClick={() => setShowVaultConfig(true)}>
            配置 Account Vault
          </button>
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
            { label: "有效 RT", value: validRtCount, tone: "var(--ok)" },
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
              ["has_rt", `有验证 RT (${validRtCount})`],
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

      {/* Source project filter: distinguishes internal Studio vs promo-cloud vs cloud-baas */}
      {data?.configured && (
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <span style={{ fontSize: 12, color: "var(--text-faint)" }}>来源项目</span>
          {sourceProductOptions.map((opt) => (
            <button
              key={opt.id}
              type="button"
              className={sourceProductFilter === opt.id ? "primary" : "ghost"}
              style={{ padding: "4px 10px", fontSize: 12 }}
              onClick={() => setSourceProductFilter(opt.id)}
            >
              {opt.label} ({opt.count})
            </button>
          ))}
        </div>
      )}

      {/* Independent external-import filter: combines with the pills above */}
      {data?.configured && (
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <span style={{ fontSize: 12, color: "var(--text-faint)" }}>是否外部导入</span>
          {(
            [
              ["all", "全部", data.items.length],
              ["external", "是", data.items.filter((item) => item.externalImported).length],
              ["non_external", "否", data.items.filter((item) => !item.externalImported).length],
            ] as const
          ).map(([key, label, count]) => (
            <button
              key={key}
              type="button"
              className={importFilter === key ? "primary" : "ghost"}
              style={{ padding: "4px 10px", fontSize: 12 }}
              onClick={() => setImportFilter(key)}
            >
              {label} ({count})
            </button>
          ))}
        </div>
      )}
      {/* Independent used-state filter: combines with the pills above */}
      {data?.configured && (
        <div style={{ display: "flex", gap: 6, flexWrap: "wrap", alignItems: "center" }}>
          <span style={{ fontSize: 12, color: "var(--text-faint)" }}>是否使用</span>
          {(
            [
              ["all", "全部", data.items.length],
              ["unused", "未使用", data.items.filter((item) => !item.used).length],
              ["used", "已使用", data.items.filter((item) => item.used).length],
            ] as const
          ).map(([key, label, count]) => (
            <button
              key={key}
              type="button"
              className={usedFilter === key ? "primary" : "ghost"}
              style={{ padding: "4px 10px", fontSize: 12 }}
              onClick={() => setUsedFilter(key)}
            >
              {label} ({count})
            </button>
          ))}
        </div>
      )}

      {data?.configured && (
        <div style={{ display: "flex", gap: 8, flexWrap: "wrap", alignItems: "center", fontSize: 12 }}>
          <span style={{ color: "var(--text-faint)" }}>已选 {selectedItems.length} 个</span>
          <button
            type="button"
            className="ghost"
            style={{ padding: "4px 9px", fontSize: 12 }}
            disabled={!filteredItems.length}
            onClick={toggleSelectAllVisible}
          >
            {allVisibleSelected ? "取消全选当前" : "全选当前"}
          </button>
          <button
            type="button"
            className="primary"
            style={{ padding: "4px 10px", fontSize: 12 }}
            disabled={!selectedItems.length || batchExporting}
            onClick={() => void handleCopySelected()}
            title="复制所选账号：账号----密码----2FA种子（外部导入账号为恢复邮箱）----RT"
          >
            {batchExporting ? "导出处理中…" : `复制所选 (${selectedItems.length})`}
          </button>
          <button
            type="button"
            className="ghost"
            style={{ padding: "4px 10px", fontSize: 12 }}
            disabled={!selectedItems.length || batchExporting}
            onClick={() => void handleExportSelected()}
            title="导出所选账号到 TXT：账号----密码----2FA种子（外部导入账号为恢复邮箱）----RT"
          >
            导出所选 TXT
          </button>
          {effectiveMode === "server" && (
            <button
              type="button"
              className={selectedItems.length ? "primary" : "ghost"}
              style={{ padding: "4px 10px", fontSize: 12 }}
              disabled={Boolean(data?.offline)}
              onClick={() => void openGrantModal()}
              title="将所选 Vault 账号分配给云端成员子账户，或查看/回收已有分配"
            >
              {selectedItems.length ? `分配给成员 (${selectedItems.length})` : "分配给成员"}
            </button>
          )}
          <span style={{ color: "var(--text-faint)" }}>
            导出格式：账号----密码----2FA种子----RT（外部导入账号：账号----密码----恢复邮箱----RT）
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
                <th style={{ padding: "8px 4px", width: 28 }}>
                  <input
                    ref={selectAllRef}
                    type="checkbox"
                    aria-label="全选当前筛选账号"
                    title="全选当前筛选结果"
                    checked={allVisibleSelected}
                    disabled={!filteredItems.length}
                    onChange={toggleSelectAllVisible}
                  />
                </th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>邮箱 / 阶段</th>
                <th style={{ padding: "8px 10px", whiteSpace: "nowrap" }}>创建时间</th>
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
                const hasLocalLeaseInfo =
                  item.device.isLocalActive !== undefined || item.device.localLeaseStatus !== undefined;
                const isLocalLeaseActive =
                  item.device.isLocalActive === true || item.device.localLeaseStatus === "active";
                const isRemoteOccupiedOnly =
                  item.remoteLease?.status === "active" &&
                  !activeJobId &&
                  (hasLocalLeaseInfo ? !isLocalLeaseActive : false);
                const isActiveExternal =
                  item.device.leaseStatus === "active" && !activeJobId && !isRemoteOccupiedOnly;
                const lease = isRemoteOccupiedOnly
                  ? { text: "远端占用中", color: "var(--warn)" }
                  : leaseLabel(item.device.leaseStatus, item.device.leasePid, isActiveExternal);
                const elig = eligibilityBadge(item);
                const isBusy = busyEmails.has(item.email);
                const canCopyFull = canExportFullCredentials(item);
                const isRunningAny = Boolean(activeJobId) || isActiveExternal;
                const isProxyEditLocked =
                  isRunningAny || item.remoteLease?.status === "active" || Boolean(data?.offline) || isBusy;
                const exitSnClean = cleanAccountExitField(item.exit.sn);
                const exitIpClean = cleanAccountExitField(item.exit.ip);
                const exitOrgClean = cleanAccountExitField(item.exit.org);
                const exitCityClean = cleanAccountExitField(item.exit.city);
                const exitCountryClean = cleanAccountExitField(item.exit.country);
                const exitKind = resolveAccountExitKind(item.exit);
                const isExitBound = Boolean(exitSnClean || exitIpClean || exitKind !== "unbound");
                const proxyEditTooltip =
                  isRunningAny || item.remoteLease?.status === "active"
                    ? "运行中请先停止浏览器并保存登录态后再修改代理"
                    : data?.offline
                      ? "离线只读模式下无法修改代理"
                      : exitKind === "phone_tunnel"
                        ? "当前为手机反向隧道代理；点击可改为自定义 IP 代理（覆盖并停用手机隧道）或切换其他手机隧道"
                        : exitKind === "custom_proxy"
                          ? "当前为自定义 IP 代理（已停用手机隧道）；点击可修改代理或切回手机出口隧道"
                          : "为该账号设置自定义出口 IP 代理";
                const logJobId = job?.jobId || (isActiveExternal && item.device.primaryNativeProfileId ? `external:${item.device.primaryNativeProfileId}` : null);

                return (
                  <tr
                    key={item.email}
                    style={{
                      borderBottom: "1px solid var(--line)",
                      verticalAlign: "top",
                    }}
                  >
                    {/* Selection */}
                    <td style={{ padding: "8px 4px", verticalAlign: "top" }}>
                      <input
                        type="checkbox"
                        aria-label={`选择 ${item.email}`}
                        checked={selectedEmails.has(item.email)}
                        onChange={() => toggleEmailSelection(item.email)}
                      />
                    </td>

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
                        {(() => {
                          const pid = item.productId || "platform-studio";
                          const tooltip = buildSourceTooltip(item);
                          if (pid === "promo-cloud") {
                            return (
                              <span
                                title={tooltip}
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 4,
                                  fontSize: 11,
                                  padding: "1px 6px",
                                  borderRadius: 4,
                                  fontWeight: 600,
                                  color: "var(--warn)",
                                  background: "var(--raised)",
                                  border: "1px solid var(--warn)",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                <span>地推</span>
                                {item.sourceOperator && (
                                  <span style={{ fontFamily: "var(--mono)", fontWeight: 500, color: "var(--text-dim)" }}>
                                    {item.sourceOperator}
                                  </span>
                                )}
                              </span>
                            );
                          }
                          if (pid === "cloud-baas") {
                            const sub = item.sourceOperator || (item.tenantId && item.tenantId !== "default" ? item.tenantId : "");
                            return (
                              <span
                                title={tooltip}
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  gap: 4,
                                  fontSize: 11,
                                  padding: "1px 6px",
                                  borderRadius: 4,
                                  fontWeight: 600,
                                  color: "var(--ok)",
                                  background: "var(--raised)",
                                  border: "1px solid var(--ok)",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                <span>号池/云端</span>
                                {sub && (
                                  <span style={{ fontFamily: "var(--mono)", fontWeight: 500, color: "var(--text-dim)" }}>
                                    {sub}
                                  </span>
                                )}
                              </span>
                            );
                          }
                          if (pid === "platform-studio") {
                            return (
                              <span
                                title={tooltip}
                                style={{
                                  fontSize: 10,
                                  padding: "1px 5px",
                                  borderRadius: 4,
                                  color: "var(--text-faint)",
                                  background: "var(--surface)",
                                  border: "1px solid var(--line)",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                内部
                              </span>
                            );
                          }
                          return (
                            <span
                              title={tooltip}
                              style={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 4,
                                fontSize: 11,
                                padding: "1px 6px",
                                borderRadius: 4,
                                color: "var(--text-dim)",
                                background: "var(--raised)",
                                border: "1px solid var(--line-strong)",
                                whiteSpace: "nowrap",
                              }}
                            >
                              <span>{pid}</span>
                              {item.sourceOperator && (
                                <span style={{ fontFamily: "var(--mono)" }}>{item.sourceOperator}</span>
                              )}
                            </span>
                          );
                        })()}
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
                        {item.externalImported && (
                          <span
                            className="badge"
                            title="外部导入账号（无 2FA，恢复邮箱验证）；导出格式：账号----密码----恢复邮箱----RT"
                            style={{ fontSize: 11, padding: "1px 6px", borderRadius: 4, background: "var(--raised)", border: "1px solid var(--line)" }}
                          >
                            外部导入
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
                        {item.used && (
                          <span
                            title={item.usedAt ? `已使用于 ${formatDateTime(item.usedAt)}` : "已标记已使用"}
                            style={{
                              display: "inline-flex",
                              alignItems: "center",
                              gap: 4,
                              padding: "2px 9px",
                              borderRadius: 999,
                              fontSize: 12,
                              fontWeight: 700,
                              color: "var(--accent)",
                              background: "var(--accent-dim)",
                              border: "1px solid var(--accent)",
                              whiteSpace: "nowrap",
                            }}
                          >
                            ● 已使用
                          </span>
                        )}
                      </div>
                    </td>

                    {/* Created at */}
                    <td style={{ padding: "8px 10px", whiteSpace: "nowrap", fontFamily: "var(--mono)", color: "var(--text-dim)" }} title={item.createdAt || ""}>
                      {formatDateTime(item.createdAt)}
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
                    <td style={{ padding: "8px 10px", minWidth: 205 }}>
                      {isExitBound ? (
                        <div style={{ display: "flex", flexDirection: "column", gap: 2 }}>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                            {exitSnClean && (
                              <span style={{ fontFamily: "var(--mono)", fontWeight: 500 }}>
                                {exitSnClean}
                              </span>
                            )}
                            {exitKind === "phone_tunnel" && (
                              <span
                                title="当前使用手机反向隧道代理（设备 SN）"
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  padding: "1px 6px",
                                  borderRadius: 999,
                                  fontSize: 10.5,
                                  fontWeight: 600,
                                  lineHeight: 1.35,
                                  color: "#38bdf8",
                                  background: "rgba(56, 189, 248, 0.14)",
                                  border: "1px solid rgba(56, 189, 248, 0.45)",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                手机代理
                              </span>
                            )}
                            {exitKind === "custom_proxy" && (
                              <span
                                title="当前使用手动配置的自定义代理，已停用手机隧道"
                                style={{
                                  display: "inline-flex",
                                  alignItems: "center",
                                  padding: "1px 6px",
                                  borderRadius: 999,
                                  fontSize: 10.5,
                                  fontWeight: 600,
                                  lineHeight: 1.35,
                                  color: "var(--ok)",
                                  background: "rgba(76, 175, 125, 0.14)",
                                  border: "1px solid rgba(76, 175, 125, 0.45)",
                                  whiteSpace: "nowrap",
                                }}
                              >
                                自定义代理
                              </span>
                            )}
                            {item.exit.tunnelLost && (
                              <span style={{ fontSize: 11, color: "var(--accent)", fontWeight: 600 }}>
                                失联
                              </span>
                            )}
                            <button
                              type="button"
                              className="ghost"
                              style={{ padding: "2px 7px", fontSize: 11 }}
                              onClick={() => void openExitQr(item)}
                              title="手机扫码连接该出口代理"
                            >
                              二维码
                            </button>
                            <button
                              type="button"
                              className="ghost"
                              style={{ padding: "2px 7px", fontSize: 11 }}
                              disabled={isProxyEditLocked}
                              onClick={() => setEditingProxyItem(item)}
                              title={proxyEditTooltip}
                            >
                              修改代理
                            </button>
                          </div>
                          {exitIpClean && (
                            <div style={{ fontSize: 11, fontFamily: "var(--mono)", color: "var(--text-dim)" }}>
                              {exitIpClean}
                              {exitCountryClean ? ` · ${exitCountryClean}` : ""}
                            </div>
                          )}
                          {(exitOrgClean || exitCityClean) && (
                            <div style={{ fontSize: 11, color: "var(--text-faint)" }}>
                              {[exitOrgClean, exitCityClean].filter(Boolean).join(" · ")}
                            </div>
                          )}
                        </div>
                      ) : (
                        <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                          <span style={{ color: "var(--text-faint)" }}>未绑定出口</span>
                          <button
                            type="button"
                            className="ghost"
                            style={{ padding: "2px 7px", fontSize: 11 }}
                            disabled={isProxyEditLocked}
                            onClick={() => setEditingProxyItem(item)}
                            title={proxyEditTooltip}
                          >
                            设置代理
                          </button>
                        </div>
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
                      {item.remoteLease?.status === "active" && (
                        <div style={{ fontSize: 11, color: "var(--text-dim)", marginTop: 2 }}>
                          <div>
                            持锁：{item.remoteLease.holderHostname || item.remoteLease.holderMachineId || "未知"}
                            {item.remoteLease.holderActor ? ` (${item.remoteLease.holderActor})` : ""}
                          </div>
                          <div style={{ color: "var(--text-faint)" }}>
                            PID {item.remoteLease.holderPid ?? "—"} · 过期 {formatTime(item.remoteLease.expiresAt)}
                          </div>
                          {item.remoteLease.uncleanExitFlag && (
                            <div style={{ color: "var(--warn)" }}>上次异常过期</div>
                          )}
                          {!data?.offline && (
                            <button
                              type="button"
                              className="ghost"
                              style={{ padding: "1px 6px", fontSize: 10, marginTop: 3, color: "var(--accent)" }}
                              onClick={() => {
                                setForceReleaseTarget(item);
                                setForceReleaseReason("");
                              }}
                            >
                              强制释放
                            </button>
                          )}
                        </div>
                      )}
                      {item.dirtyOffline && (
                        <div style={{ fontSize: 11, color: "var(--warn)", marginTop: 2 }}>
                          离线应急待裁决
                        </div>
                      )}
                      {item.pendingUpload && (
                        <div style={{ fontSize: 11, color: item.pendingUpload.conflict ? "var(--accent)" : "var(--warn)", marginTop: 2 }}>
                          {item.pendingUpload.conflict ? "回传冲突" : "待补推同步"}
                        </div>
                      )}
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
                          disabled={!canCopyFull || exportingEmails.has(item.email) || batchExporting}
                          onClick={() => void handleCopyFullCredentials(item)}
                          title={canCopyFull ? (item.externalImported ? "复制 账号----密码----恢复邮箱----RT" : "复制 账号----密码----2FA种子----RT") : "缺少密码 / 2FA种子（或恢复邮箱） / RT，无法复制全套"}
                        >
                          {exportingEmails.has(item.email) ? "复制中…" : "复制全套"}
                        </button>
                        <button
                          type="button"
                          className="ghost"
                          style={{ padding: "4px 8px", fontSize: 11 }}
                          disabled={markingEmails.has(item.email)}
                          onClick={() => void handleToggleUsed(item)}
                          title={item.used ? "取消该账号的已使用标记" : "将该账号标记为已使用"}
                        >
                          {markingEmails.has(item.email) ? "处理中…" : item.used ? "取消已使用" : "标记已使用"}
                        </button>
                        <button
                          type="button"
                          className="ghost"
                          style={{ padding: "4px 8px", fontSize: 11 }}
                          disabled={isProxyEditLocked}
                          onClick={() => setEditingProxyItem(item)}
                          title={proxyEditTooltip}
                        >
                          代理
                        </button>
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
                        {effectiveMode === "server" && (
                          <button
                            type="button"
                            className="ghost"
                            style={{ padding: "4px 8px", fontSize: 11 }}
                            disabled={Boolean(data?.offline)}
                            onClick={() => void openGrantModal([item])}
                            title="将该 Vault 账号分配给云端子账户"
                          >
                            分配
                          </button>
                        )}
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
                  <td colSpan={11} style={{ padding: 24, textAlign: "center", color: "var(--text-faint)" }}>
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

      {/* Offline emergency double-confirm modal */}
      {emergencyLaunchItem && (
        <div className="scrim" onClick={() => setEmergencyLaunchItem(null)}>
          <div
            className="modal"
            style={{ maxWidth: 480 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modalHead">
              <h2>离线应急单机启动二次确认</h2>
            </div>
            <div className="modalBody" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div>
                无法连接服务端 Account Vault，无法为账号{" "}
                <strong style={{ fontFamily: "var(--mono)" }}>{emergencyLaunchItem.email}</strong>{" "}
                获取分布式租约。
              </div>
              <div
                style={{
                  padding: "8px 10px",
                  borderRadius: "var(--r-sm)",
                  border: "1px solid var(--accent)",
                  background: "var(--accent-dim)",
                  fontSize: 12,
                }}
              >
                <strong>风险警告</strong>：如果另一台机器当前同时打开了同一个账号，离线强行启动会导致 Google 风控或双机登录态互相覆盖。仅限确认没有其他机器占用时应急使用。
              </div>
              <div style={{ fontSize: 12, color: "var(--text-dim)" }}>
                启动后本地设备会被标记为 <code style={{ fontFamily: "var(--mono)" }}>.offline-dirty.json</code>，恢复联网后不会自动覆盖服务端，须人工对比确认。
              </div>
              <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12, cursor: "pointer" }}>
                <input
                  type="checkbox"
                  checked={emergencyConfirmedRisk}
                  onChange={(e) => setEmergencyConfirmedRisk(e.target.checked)}
                />
                我已确认离线应急单机启动风险，确认当前仅本机操作此账号
              </label>
            </div>
            <div className="modalFoot">
              <button type="button" className="ghost" onClick={() => setEmergencyLaunchItem(null)}>
                取消
              </button>
              <button
                type="button"
                className="danger"
                disabled={!emergencyConfirmedRisk}
                onClick={() => {
                  const target = emergencyLaunchItem;
                  setEmergencyLaunchItem(null);
                  setEmergencyConfirmedRisk(false);
                  void executeLaunch(target, true);
                }}
              >
                确认离线应急启动
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Admin force-release lease modal */}
      {forceReleaseTarget && (
        <div className="scrim" onClick={() => setForceReleaseTarget(null)}>
          <div
            className="modal"
            style={{ maxWidth: 460 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modalHead">
              <h2>管理员强制释放远端租约</h2>
            </div>
            <div className="modalBody" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div>
                将强制收回账号{" "}
                <strong style={{ fontFamily: "var(--mono)" }}>{forceReleaseTarget.email}</strong>{" "}
                的跨机租约并递增 fencing token（旧机器后续心跳/上传将被服务端 409 拒绝并触发退出）。
              </div>
              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span>释放原因（必填，将记入不可变审计日志）</span>
                <input
                  type="text"
                  value={forceReleaseReason}
                  onChange={(e) => setForceReleaseReason(e.target.value)}
                  placeholder="例如：Mac-A 已关机或进程卡死，接管继续操作"
                  style={{
                    padding: "6px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--line-strong)",
                    background: "var(--bg)",
                    fontSize: 12,
                  }}
                />
              </label>
            </div>
            <div className="modalFoot">
              <button type="button" className="ghost" onClick={() => setForceReleaseTarget(null)}>
                取消
              </button>
              <button
                type="button"
                className="danger"
                disabled={forceReleasing || !forceReleaseReason.trim()}
                onClick={() => void handleForceReleaseSubmit()}
              >
                {forceReleasing ? "释放中…" : "确认强制释放"}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Offline dirty state comparison & resolution modal */}
      {dirtyResolveTarget && (
        <div className="scrim" onClick={() => setDirtyResolveTarget(null)}>
          <div
            className="modal"
            style={{ maxWidth: 480 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modalHead">
              <h2>离线应急改动差异裁决</h2>
            </div>
            <div className="modalBody" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              <div>
                账号 <strong style={{ fontFamily: "var(--mono)" }}>{dirtyResolveTarget.email}</strong>{" "}
                （设备 <span style={{ fontFamily: "var(--mono)" }}>{dirtyResolveTarget.device.primaryNativeProfileId}</span>）存在离线应急标记：
              </div>
              <div
                style={{
                  padding: "8px 10px",
                  borderRadius: "var(--r-sm)",
                  border: "1px solid var(--line-strong)",
                  background: "var(--bg)",
                  fontSize: 12,
                }}
              >
                <div>本机离线应急时间：{formatTime(dirtyResolveTarget.dirtyOffline?.markedAt || null)}</div>
                <div>本机登录 Cookie：{dirtyResolveTarget.dirtyOffline?.localLoginCookieCount ?? "未知"} 条</div>
                <div>服务端登录 Cookie：{dirtyResolveTarget.device.loginCookieCount} 条（good：{dirtyResolveTarget.device.goodCookieCount}）</div>
              </div>
            </div>
            <div className="modalFoot" style={{ justifyContent: "space-between" }}>
              <button type="button" className="ghost" onClick={() => setDirtyResolveTarget(null)}>
                暂不处理
              </button>
              <div style={{ display: "flex", gap: 8 }}>
                <button
                  type="button"
                  className="ghost"
                  disabled={resolvingDirty}
                  onClick={() => void handleResolveDirty("discard")}
                >
                  放弃本地并重拉服务端
                </button>
                <button
                  type="button"
                  className="danger"
                  disabled={resolvingDirty}
                  onClick={() => void handleResolveDirty("overwrite_server")}
                >
                  用本机覆盖服务端
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
      {/* Subaccount Vault Workspace Grant Management Modal */}
      {showGrantModal && (
        <div
          className="scrim"
          onClick={() => {
            if (!grantSubmitting && !grantRevokingId && !grantClearingProxyId && !grantRotatingProxyId) {
              setShowGrantModal(false);
            }
          }}
        >
          <div
            className="modal"
            style={{ maxWidth: 780, width: "92vw", maxHeight: "90vh", display: "flex", flexDirection: "column" }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="modalHead">
              <h2>分配 Vault 账号给子账户</h2>
              <button
                type="button"
                className="ghost"
                style={{ padding: "4px 10px", fontSize: 12 }}
                disabled={
                  grantSubmitting ||
                  Boolean(grantRevokingId) ||
                  Boolean(grantClearingProxyId) ||
                  Boolean(grantRotatingProxyId)
                }
                onClick={() => setShowGrantModal(false)}
              >
                关闭
              </button>
            </div>
            <div
              className="modalBody"
              style={{ display: "flex", flexDirection: "column", gap: 12, overflowY: "auto" }}
            >
              {grantError && (
                <div
                  style={{
                    padding: "8px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--danger)",
                    background: "rgba(239, 68, 68, 0.12)",
                    color: "var(--danger)",
                    fontSize: 12,
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 10,
                    flexWrap: "wrap",
                  }}
                >
                  <span>{grantError}</span>
                  <button
                    type="button"
                    className="ghost"
                    style={{ padding: "2px 8px", fontSize: 11 }}
                    disabled={grantLoadingMembers || grantLoadingList}
                    onClick={() => void loadGrantMembersAndActive(grantSelectedUserId)}
                  >
                    重试加载
                  </button>
                </div>
              )}
              {grantSuccess && (
                <div
                  style={{
                    padding: "8px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--ok)",
                    background: "rgba(34, 197, 94, 0.12)",
                    color: "var(--ok)",
                    fontSize: 12,
                  }}
                >
                  {grantSuccess}
                </div>
              )}
              {grantWarning && (
                <div
                  style={{
                    padding: "8px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--warn)",
                    background: "rgba(245, 158, 11, 0.12)",
                    color: "var(--warn)",
                    fontSize: 12,
                  }}
                >
                  {grantWarning}
                </div>
              )}

              {/* Member selector */}
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-dim)" }}>
                  1. 选择目标成员子账户（子成员 role=member 优先高亮）
                </div>
                {grantLoadingMembers ? (
                  <div style={{ fontSize: 12, color: "var(--text-faint)" }}>正在加载云端成员列表…</div>
                ) : grantMembers.length === 0 ? (
                  <div style={{ fontSize: 12, color: "var(--text-faint)" }}>
                    {grantNeedsAdminLogin
                      ? "请先在桌面管理端登录/解锁云端管理员会话，然后点击上方「重试加载」。"
                      : grantError
                        ? "成员列表加载失败，请排查错误后点击「重试加载」。"
                        : "暂无可分配的非 Owner 子账户，请先在云端控制台创建子账号。"}
                  </div>
                ) : (
                  <>
                    <select
                      value={grantSelectedUserId}
                      onChange={(e) => handleGrantUserChange(e.target.value)}
                      style={{
                        padding: "6px 10px",
                        borderRadius: "var(--r-sm)",
                        border: "1px solid var(--line-strong)",
                        background: "var(--surface)",
                        fontSize: 12,
                      }}
                    >
                      {grantMembers.map((m) => (
                        <option key={m.id} value={m.id}>
                          {m.role === "member" ? "[成员] " : `[${m.role}] `}
                          {m.username}
                          {m.display_name ? ` (${m.display_name})` : ""}
                          {m.banned ? " [已封禁]" : m.disabled ? " [已禁用]" : ""}
                        </option>
                      ))}
                    </select>
                    <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                      {grantMembers.slice(0, 12).map((m) => {
                        const isSelected = m.id === grantSelectedUserId;
                        const isMember = m.role === "member";
                        return (
                          <button
                            key={m.id}
                            type="button"
                            className={isSelected ? "primary" : "ghost"}
                            style={{
                              padding: "3px 9px",
                              fontSize: 11,
                              borderColor: !isSelected && isMember ? "var(--accent)" : undefined,
                            }}
                            onClick={() => handleGrantUserChange(m.id)}
                          >
                            <span style={{ fontFamily: "var(--mono)" }}>{m.username}</span>
                            {isMember ? " · 成员" : ` · ${m.role}`}
                          </button>
                        );
                      })}
                    </div>
                  </>
                )}
              </div>

              {/* Selected accounts + quick picker */}
              <div style={{ display: "flex", flexDirection: "column", gap: 6 }}>
                <div
                  style={{
                    display: "flex",
                    alignItems: "center",
                    justifyContent: "space-between",
                    gap: 8,
                    flexWrap: "wrap",
                  }}
                >
                  <span style={{ fontSize: 12, fontWeight: 600, color: "var(--text-dim)" }}>
                    2. 待分配的 Vault 账号（已选 {grantSelectedAccountIds.length} 个，显示完整邮箱）
                  </span>
                  {grantSelectedAccountIds.length > 0 && (
                    <button
                      type="button"
                      className="ghost"
                      style={{ padding: "2px 8px", fontSize: 11 }}
                      onClick={() => setGrantSelectedAccountIds([])}
                    >
                      清空已选
                    </button>
                  )}
                </div>
                {grantSelectedAccountIds.length > 0 && (
                  <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
                    {grantSelectedAccountIds.map((aid) => {
                      const matched = accountLookupByGrantKey.get(aid);
                      const label = matched?.email || aid;
                      return (
                        <span
                          key={aid}
                          style={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 6,
                            padding: "3px 8px",
                            borderRadius: 999,
                            border: "1px solid var(--line-strong)",
                            background: "var(--raised)",
                            fontSize: 11,
                            fontFamily: "var(--mono)",
                          }}
                        >
                          <span>{label}</span>
                          <button
                            type="button"
                            className="ghost"
                            style={{ padding: "0 4px", fontSize: 11, lineHeight: 1 }}
                            onClick={() => toggleGrantAccountId(aid)}
                            title="移除该账号"
                          >
                            ×
                          </button>
                        </span>
                      );
                    })}
                  </div>
                )}
                <input
                  type="search"
                  placeholder="搜索并勾选更多 Vault 账号（邮箱 / acctId / 设备 ID / 出口）…"
                  value={grantPickerQuery}
                  onChange={(e) => setGrantPickerQuery(e.target.value)}
                  style={{
                    padding: "6px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--line-strong)",
                    background: "var(--surface)",
                    fontSize: 12,
                  }}
                />
                <div
                  style={{
                    maxHeight: 160,
                    overflowY: "auto",
                    border: "1px solid var(--line-strong)",
                    borderRadius: "var(--r-sm)",
                    background: "var(--bg)",
                  }}
                >
                  {grantPickerItems.length === 0 ? (
                    <div style={{ padding: 10, fontSize: 12, color: "var(--text-faint)", textAlign: "center" }}>
                      暂无匹配账号
                    </div>
                  ) : (
                    grantPickerItems.map((it) => {
                      const key = accountKeyForGrant(it);
                      const checked = grantSelectedAccountIds.includes(key);
                      const alreadyGranted = grantActiveGrants.some(
                        (g) => g.accountId === it.id || g.email === it.email,
                      );
                      return (
                        <label
                          key={key}
                          style={{
                            display: "flex",
                            alignItems: "center",
                            gap: 8,
                            padding: "6px 10px",
                            borderBottom: "1px solid var(--line)",
                            cursor: "pointer",
                            fontSize: 12,
                          }}
                        >
                          <input
                            type="checkbox"
                            style={{ width: 14, height: 14, padding: 0, margin: 0, flex: "0 0 auto" }}
                            checked={checked}
                            onChange={() => toggleGrantAccountId(key)}
                          />
                          <span style={{ fontFamily: "var(--mono)", wordBreak: "break-all" }}>{it.email}</span>
                          {alreadyGranted && (
                            <span style={{ fontSize: 10, color: "var(--ok)", fontWeight: 600 }}>已分配</span>
                          )}
                          <span style={{ marginLeft: "auto", fontSize: 11, color: "var(--text-faint)" }}>
                            {[it.stage, it.device.primaryNativeProfileId, cleanAccountExitField(it.exit.country)]
                              .filter(Boolean)
                              .join(" · ")}
                          </span>
                        </label>
                      );
                    })
                  )}
                </div>
              </div>

              {/* Grant parameters */}
              <div
                style={{
                  display: "grid",
                  gridTemplateColumns: "repeat(auto-fit, minmax(180px, 1fr))",
                  gap: 10,
                }}
              >
                <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                  <span style={{ color: "var(--text-dim)" }}>单次会话时长上限（5-1440 分钟）</span>
                  <input
                    type="number"
                    min={5}
                    max={1440}
                    value={grantMaxSessionMinutes}
                    onChange={(e) => setGrantMaxSessionMinutes(e.target.value)}
                    style={{
                      padding: "6px 10px",
                      borderRadius: "var(--r-sm)",
                      border: "1px solid var(--line-strong)",
                      background: "var(--surface)",
                      fontSize: 12,
                    }}
                  />
                </label>
                <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                  <span style={{ color: "var(--text-dim)" }}>授权有效期</span>
                  <select
                    value={grantExpiresPreset}
                    onChange={(e) =>
                      setGrantExpiresPreset(e.target.value as "never" | "24h" | "7d" | "30d" | "custom")
                    }
                    style={{
                      padding: "6px 10px",
                      borderRadius: "var(--r-sm)",
                      border: "1px solid var(--line-strong)",
                      background: "var(--surface)",
                      fontSize: 12,
                    }}
                  >
                    <option value="never">永久有效</option>
                    <option value="24h">24 小时后过期</option>
                    <option value="7d">7 天后过期</option>
                    <option value="30d">30 天后过期</option>
                    <option value="custom">自定义过期时间</option>
                  </select>
                </label>
                {grantExpiresPreset === "custom" && (
                  <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                    <span style={{ color: "var(--text-dim)" }}>自定义到期时间</span>
                    <input
                      type="datetime-local"
                      value={grantExpiresCustom}
                      onChange={(e) => setGrantExpiresCustom(e.target.value)}
                      style={{
                        padding: "6px 10px",
                        borderRadius: "var(--r-sm)",
                        border: "1px solid var(--line-strong)",
                        background: "var(--surface)",
                        fontSize: 12,
                      }}
                    />
                  </label>
                )}
              </div>

              <label style={{ display: "flex", flexDirection: "column", gap: 4, fontSize: 12 }}>
                <span style={{ color: "var(--text-dim)" }}>分配备注（可选）</span>
                <input
                  type="text"
                  placeholder="例如：项目测试、限制一周使用…"
                  value={grantNote}
                  onChange={(e) => setGrantNote(e.target.value)}
                  maxLength={200}
                  style={{
                    padding: "6px 10px",
                    borderRadius: "var(--r-sm)",
                    border: "1px solid var(--line-strong)",
                    background: "var(--surface)",
                    fontSize: 12,
                  }}
                />
              </label>

              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: 8,
                  fontSize: 12,
                  cursor: "pointer",
                  color: "var(--text-dim)",
                }}
                title="默认强制要求成员自定义代理与账号所属国家一致以降低风控；勾选后允许跨国家代理覆盖，但 ProfileSpecV2 不可变指纹仍保持锁定"
              >
                <input
                  type="checkbox"
                  style={{ width: 14, height: 14, padding: 0, margin: 0, flex: "0 0 auto" }}
                  checked={grantAllowProxyGeoMismatch}
                  onChange={(e) => setGrantAllowProxyGeoMismatch(e.target.checked)}
                />
                <span>允许跨国家代理覆盖</span>
                <span style={{ fontSize: 11, color: "var(--text-faint)" }}>
                  （默认关闭；跨国家出口可能触发目标站点风控）
                </span>
              </label>

              <div style={{ display: "flex", justifyContent: "flex-end" }}>
                <button
                  type="button"
                  className="primary"
                  disabled={grantSubmitting || !grantSelectedUserId || !grantSelectedAccountIds.length}
                  onClick={() => void handleGrantSubmit()}
                >
                  {grantSubmitting ? "正在分配…" : `确认分配 (${grantSelectedAccountIds.length})`}
                </button>
              </div>

              {/* Existing active grants for selected member */}
              <div
                style={{
                  borderTop: "1px solid var(--line-strong)",
                  paddingTop: 10,
                  display: "flex",
                  flexDirection: "column",
                  gap: 6,
                }}
              >
                <div style={{ fontSize: 12, fontWeight: 600, color: "var(--text-dim)" }}>
                  该成员当前已分配账号（{grantActiveGrants.length}）
                </div>
                {grantLoadingList ? (
                  <div style={{ fontSize: 12, color: "var(--text-faint)" }}>正在加载已有分配记录…</div>
                ) : grantActiveGrants.length === 0 ? (
                  <div style={{ fontSize: 12, color: "var(--text-faint)" }}>该成员当前没有活跃的 Vault 账号分配。</div>
                ) : (
                  <div style={{ display: "flex", flexDirection: "column", gap: 6, maxHeight: 200, overflowY: "auto" }}>
                    {grantActiveGrants.map((g) => {
                      const po =
                        g.proxyOverride &&
                        g.proxyOverride.enabled !== false &&
                        (g.proxyOverride.type || g.proxyOverride.host)
                          ? g.proxyOverride
                          : null;
                      const poType = String(po?.type || "socks5").toLowerCase();
                      const poEndpoint = po
                        ? po.host && po.port
                          ? `${poType}://${po.host}:${po.port}`
                          : po.host
                            ? `${poType}://${po.host}`
                            : poType
                        : "";
                      const poProbe = [po?.lastProbe?.ip, po?.lastProbe?.country].filter(Boolean).join(" · ");
                      const hasRotateUrl = Boolean(po && String(po.ipRotationUrl || "").trim());
                      const isRowBusy =
                        grantRotatingProxyId === g.id ||
                        grantClearingProxyId === g.id ||
                        grantRevokingId === g.id;
                      return (
                        <div
                          key={g.id}
                          style={{
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "space-between",
                            gap: 10,
                            padding: "7px 10px",
                            borderRadius: "var(--r-sm)",
                            border: "1px solid var(--line-strong)",
                            background: "var(--bg)",
                            fontSize: 12,
                          }}
                        >
                          <div style={{ minWidth: 0 }}>
                            <div
                              style={{
                                display: "flex",
                                alignItems: "center",
                                gap: 6,
                                flexWrap: "wrap",
                              }}
                            >
                              <span style={{ fontFamily: "var(--mono)", fontWeight: 600, wordBreak: "break-all" }}>
                                {g.email || g.accountId}
                              </span>
                              {po ? (
                                <span
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    padding: "1px 6px",
                                    borderRadius: 999,
                                    fontSize: 10,
                                    fontFamily: "var(--mono)",
                                    border: "1px solid var(--accent)",
                                    background: "var(--accent-dim)",
                                    color: "var(--accent)",
                                  }}
                                  title={po.label ? `备注: ${po.label}` : "成员已配置自定义代理覆盖"}
                                >
                                  自定义代理: {poEndpoint}
                                  {poProbe ? ` (${poProbe})` : ""}
                                </span>
                              ) : (
                                <span
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    padding: "1px 6px",
                                    borderRadius: 999,
                                    fontSize: 10,
                                    border: "1px solid var(--line-strong)",
                                    color: "var(--text-faint)",
                                  }}
                                >
                                  默认出口
                                </span>
                              )}
                              {g.allowProxyGeoMismatch && (
                                <span
                                  style={{
                                    display: "inline-flex",
                                    alignItems: "center",
                                    padding: "1px 6px",
                                    borderRadius: 999,
                                    fontSize: 10,
                                    border: "1px solid var(--warn)",
                                    color: "var(--warn)",
                                  }}
                                >
                                  允许跨国家
                                </span>
                              )}
                            </div>
                            <div style={{ fontSize: 11, color: "var(--text-faint)", marginTop: 2 }}>
                              {[
                                g.acctId ? `ACCT: ${g.acctId}` : "",
                                g.primaryDeviceId ? `设备: ${g.primaryDeviceId}` : "",
                                `单次上限 ${g.maxSessionMinutes} 分钟`,
                                g.expiresAt ? `到期: ${formatTime(g.expiresAt)}` : "长期有效",
                                po?.lastRotatedAt ? `上次轮换: ${formatTime(po.lastRotatedAt)}` : "",
                                g.note ? `备注: ${g.note}` : "",
                              ]
                                .filter(Boolean)
                                .join(" · ")}
                            </div>
                          </div>
                          <div style={{ display: "flex", alignItems: "center", gap: 6, flex: "0 0 auto" }}>
                            {po && (
                              <button
                                type="button"
                                className="ghost"
                                style={{ padding: "3px 9px", fontSize: 11 }}
                                disabled={!hasRotateUrl || isRowBusy}
                                onClick={() => void handleGrantRotateProxy(g.id)}
                                title={
                                  grantRotatingProxyId === g.id
                                    ? "轮换并探测中…"
                                    : !hasRotateUrl
                                      ? "该代理覆盖未配置 IP 轮换 URL"
                                      : "手动触发 IP 轮换并立即探测新出口（下次启动生效）"
                                }
                              >
                                {grantRotatingProxyId === g.id ? "轮换并探测中…" : "轮换 IP"}
                              </button>
                            )}
                            {po && (
                              <button
                                type="button"
                                className="ghost"
                                style={{ padding: "3px 9px", fontSize: 11 }}
                                disabled={isRowBusy}
                                onClick={() => void handleGrantClearProxy(g.id)}
                                title="清空该成员为此账号设置的代理覆盖，恢复默认出口"
                              >
                                {grantClearingProxyId === g.id ? "清空中…" : "清空代理"}
                              </button>
                            )}
                            <button
                              type="button"
                              className="danger"
                              style={{ padding: "3px 9px", fontSize: 11 }}
                              disabled={isRowBusy}
                              onClick={() => void handleGrantRevoke(g.id)}
                            >
                              {grantRevokingId === g.id ? "回收中…" : "回收"}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            </div>
            <div className="modalFoot">
              <button
                type="button"
                className="ghost"
                disabled={
                  grantSubmitting ||
                  Boolean(grantRevokingId) ||
                  Boolean(grantClearingProxyId) ||
                  Boolean(grantRotatingProxyId)
                }
                onClick={() => setShowGrantModal(false)}
              >
                关闭
              </button>
            </div>
          </div>
        </div>
      )}
      {qrProxy && <ProxyQrModal proxy={qrProxy} onClose={() => setQrProxy(null)} />}
      {editingProxyItem && (
        <AccountProxyModal
          item={editingProxyItem}
          onClose={() => setEditingProxyItem(null)}
          onSaved={(res, meta) => void handleProxySaved(res, meta)}
        />
      )}
    </div>
  );
}
