// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure-cloud standalone web workspace for Camoufox Promo Cloud
// (knock-free operator login, persistent cloud browsers, and one-way account submission).

import { StrictMode, useCallback, useEffect, useMemo, useState } from "react";
import type { FormEvent } from "react";
import { createRoot } from "react-dom/client";
import {
  coreMessages,
  createPackTranslator,
  detectBrowserLocale,
} from "../i18n/core";
import type { PackLocale } from "../i18n/core";
import { promoMessages } from "../i18n/promo";
import { PLATFORM_MODE, openExternalUrl } from "../platform/web-shim";

type ViewerStatus =
  | "idle"
  | "connecting"
  | "ready"
  | "connected"
  | "disconnected"
  | "stopped"
  | "expired";

type WorkspaceTab = "environments" | "submissions";

interface LifecycleRecord {
  readonly id: number;
  readonly event: string;
  readonly at: string;
  readonly detail: string;
}

interface PromoOperator {
  readonly id: string;
  readonly username: string;
  readonly displayName: string;
  readonly tenantId: string;
}

interface PromoOperatorStats {
  readonly environmentsTotal: number;
  readonly runningSessions: number;
  readonly submissionsTotal: number;
  readonly submissionsSynced: number;
  readonly submissionsFailed: number;
  readonly submissionsPending: number;
}

interface PromoSubmissionItem {
  readonly id: string;
  readonly operatorId: string;
  readonly operatorUsername: string;
  readonly tenantId: string;
  readonly productId: string;
  readonly email: string;
  readonly acctId: string;
  readonly environmentSubjectId: string;
  readonly sessionId: string | null;
  readonly platformType: string;
  readonly note: string;
  readonly vaultSyncStatus: "pending" | "synced" | "failed" | "unconfigured" | string;
  readonly vaultAccountId: string | null;
  readonly vaultDeviceId: string | null;
  readonly vaultBundleSynced: boolean;
  readonly vaultSyncError: string | null;
  readonly createdAt: string;
  readonly updatedAt: string;
}

interface PromoEnvironmentItem {
  readonly subjectId: string;
  readonly subjectLabel: string;
  readonly profileId: string;
  readonly status: string;
  readonly isRunning: boolean;
  readonly activeSessionId: string | null;
  readonly sessionCount: number;
  readonly lastUsedAt: string | null;
  readonly createdAt: string | null;
  readonly latestSubmission: PromoSubmissionItem | null;
}

interface ActiveCloudBrowser {
  readonly sessionId: string;
  readonly subjectId: string;
  readonly subjectLabel: string;
  readonly viewerUrl: string;
}

const SESSION_TOKEN_STORAGE_KEY = "cfx_promo_portal_token";

const PRODUCT_ID =
  typeof __CAMOUFOX_PRODUCT__ !== "undefined" ? __CAMOUFOX_PRODUCT__ : "promo-cloud";
const DISPLAY_NAME =
  typeof __CAMOUFOX_DISPLAY_NAME__ !== "undefined"
    ? __CAMOUFOX_DISPLAY_NAME__
    : "Camoufox Promo Cloud";
const PRODUCT_VERSION =
  typeof __CAMOUFOX_VERSION__ !== "undefined" ? __CAMOUFOX_VERSION__ : "1.0.0";
const CORE_VERSION =
  typeof __CAMOUFOX_CORE_VERSION__ !== "undefined" ? __CAMOUFOX_CORE_VERSION__ : "1.0.0";
const EXECUTION_POLICY =
  typeof __CAMOUFOX_EXECUTION_POLICY__ !== "undefined"
    ? __CAMOUFOX_EXECUTION_POLICY__
    : "cloud_only";
const STREAM_VIEWER_ENABLED =
  typeof __FEAT_CLOUD_STREAM_VIEWER__ !== "undefined" ? __FEAT_CLOUD_STREAM_VIEWER__ : true;

const KNOWN_EVENTS = new Set([
  "cfx:ready",
  "cfx:connected",
  "cfx:disconnected",
  "cfx:stopped",
  "cfx:expired",
]);

function readStoredToken(): string {
  try {
    return String(window.sessionStorage.getItem(SESSION_TOKEN_STORAGE_KEY) || "").trim();
  } catch {
    return "";
  }
}

function writeStoredToken(token: string): void {
  try {
    if (token) window.sessionStorage.setItem(SESSION_TOKEN_STORAGE_KEY, token);
    else window.sessionStorage.removeItem(SESSION_TOKEN_STORAGE_KEY);
  } catch {
    // ignore restricted storage contexts
  }
}

function extractTicketFromInput(raw: string): string {
  const trimmed = String(raw || "").trim();
  if (!trimmed) return "";
  if (trimmed.includes("ticket=")) {
    try {
      const base =
        typeof window !== "undefined" ? window.location.origin : "https://example.invalid";
      const parsed = new URL(trimmed, base);
      const fromParam = String(parsed.searchParams.get("ticket") || "").trim();
      if (fromParam) return fromParam;
    } catch {
      const match = /[?&]ticket=([^&#]+)/.exec(trimmed);
      if (match?.[1]) {
        try {
          return decodeURIComponent(match[1]).trim();
        } catch {
          return match[1].trim();
        }
      }
    }
  }
  return trimmed;
}

function buildViewerUrl(ticket: string, embed: boolean): string {
  const query = new URLSearchParams({ ticket });
  if (embed) query.set("embed", "1");
  return `/viewer.html?${query.toString()}`;
}

function parseLifecycleMessage(data: unknown): { event: string; detail: string } | null {
  if (typeof data === "string" && KNOWN_EVENTS.has(data)) {
    return { event: data, detail: "" };
  }
  if (!data || typeof data !== "object") return null;
  const rec = data as Record<string, unknown>;
  const rawType = String(rec.type ?? rec.event ?? "").trim();
  if (!KNOWN_EVENTS.has(rawType)) return null;
  const parts: string[] = [];
  if (typeof rec.sessionId === "string" && rec.sessionId.trim()) {
    parts.push(`session=${rec.sessionId.trim().slice(0, 12)}`);
  }
  if (typeof rec.reason === "string" && rec.reason.trim()) {
    parts.push(rec.reason.trim());
  }
  return { event: rawType, detail: parts.join(" · ") };
}

function statusFromEvent(eventName: string): ViewerStatus {
  switch (eventName) {
    case "cfx:ready":
      return "ready";
    case "cfx:connected":
      return "connected";
    case "cfx:disconnected":
      return "disconnected";
    case "cfx:stopped":
      return "stopped";
    case "cfx:expired":
      return "expired";
    default:
      return "connecting";
  }
}

function statusTone(status: ViewerStatus): string {
  if (status === "connected" || status === "ready") return "#34d399";
  if (status === "connecting") return "#fbbf24";
  if (status === "disconnected" || status === "expired") return "#f87171";
  return "#94a3b8";
}

function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return String(iso);
  return d.toLocaleString([], {
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
}

function syncBadgeStyle(syncStatus: string): { bg: string; border: string; color: string } {
  if (syncStatus === "synced") {
    return {
      bg: "rgba(16, 185, 129, 0.16)",
      border: "rgba(52, 211, 153, 0.42)",
      color: "#6ee7b7",
    };
  }
  if (syncStatus === "failed") {
    return {
      bg: "rgba(239, 68, 68, 0.16)",
      border: "rgba(248, 113, 113, 0.42)",
      color: "#fca5a5",
    };
  }
  if (syncStatus === "pending") {
    return {
      bg: "rgba(251, 191, 36, 0.14)",
      border: "rgba(251, 191, 36, 0.38)",
      color: "#fde68a",
    };
  }
  return {
    bg: "rgba(148, 163, 184, 0.14)",
    border: "rgba(148, 163, 184, 0.32)",
    color: "#cbd5e1",
  };
}

interface ApiResult<T> {
  readonly ok: boolean;
  readonly status: number;
  readonly data: T | null;
  readonly error: string;
}

async function promoApiRequest<T>(
  path: string,
  options: {
    method?: string;
    token?: string;
    body?: Record<string, unknown>;
  } = {},
): Promise<ApiResult<T>> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.token) {
    headers.Authorization = `Bearer ${options.token}`;
  }
  const init: RequestInit = {
    method: options.method || "GET",
    headers,
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json; charset=utf-8";
    init.body = JSON.stringify(options.body);
  }
  try {
    const res = await fetch(path, init);
    let parsed: Record<string, unknown> | null = null;
    try {
      parsed = (await res.json()) as Record<string, unknown>;
    } catch {
      parsed = null;
    }
    if (!res.ok) {
      const errMsg =
        (parsed && typeof parsed.error === "string" && parsed.error) ||
        `HTTP ${res.status}`;
      return { ok: false, status: res.status, data: null, error: errMsg };
    }
    return { ok: true, status: res.status, data: parsed as T, error: "" };
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Network error";
    return { ok: false, status: 0, data: null, error: msg };
  }
}

function PromoCloudApp() {
  const [locale, setLocale] = useState<PackLocale>(() => detectBrowserLocale());

  // Legacy one-time ticket direct viewer state
  const [ticketInput, setTicketInput] = useState("");
  const [directViewerSrc, setDirectViewerSrc] = useState<string | null>(null);
  const [ticketFoldOpen, setTicketFoldOpen] = useState(false);

  // Viewer lifecycle state
  const [status, setStatus] = useState<ViewerStatus>("idle");
  const [errorText, setErrorText] = useState("");
  const [noticeText, setNoticeText] = useState("");
  const [events, setEvents] = useState<LifecycleRecord[]>([]);

  // Operator auth & workspace state
  const [token, setToken] = useState<string>(() => readStoredToken());
  const [operator, setOperator] = useState<PromoOperator | null>(null);
  const [stats, setStats] = useState<PromoOperatorStats | null>(null);
  const [vaultBridgeConfigured, setVaultBridgeConfigured] = useState(false);
  const [authChecking, setAuthChecking] = useState<boolean>(() => Boolean(readStoredToken()));

  // Login form
  const [loginUsername, setLoginUsername] = useState("");
  const [loginPassword, setLoginPassword] = useState("");
  const [loginBusy, setLoginBusy] = useState(false);

  // Workspace lists
  const [activeTab, setActiveTab] = useState<WorkspaceTab>("environments");
  const [environments, setEnvironments] = useState<PromoEnvironmentItem[]>([]);
  const [submissions, setSubmissions] = useState<PromoSubmissionItem[]>([]);
  const [loadingLists, setLoadingLists] = useState(false);

  // Launch browser form
  const [launchLabel, setLaunchLabel] = useState("");
  const [launchStartUrl, setLaunchStartUrl] = useState("");
  const [launchProxy, setLaunchProxy] = useState("");
  const [launchBusy, setLaunchBusy] = useState(false);
  const [activeBrowser, setActiveBrowser] = useState<ActiveCloudBrowser | null>(null);
  const [stoppingSessionId, setStoppingSessionId] = useState<string | null>(null);

  // Submit account modal/panel
  const [submitModalOpen, setSubmitModalOpen] = useState(false);
  const [submitEnvId, setSubmitEnvId] = useState("");
  const [submitSessionId, setSubmitSessionId] = useState<string | null>(null);
  const [submitEmail, setSubmitEmail] = useState("");
  const [submitPassword, setSubmitPassword] = useState("");
  const [submitTotp, setSubmitTotp] = useState("");
  const [submitRecoveryEmail, setSubmitRecoveryEmail] = useState("");
  const [submitRecoveryPhone, setSubmitRecoveryPhone] = useState("");
  const [submitPlatform, setSubmitPlatform] = useState("google");
  const [submitNote, setSubmitNote] = useState("");
  const [submitStopFirst, setSubmitStopFirst] = useState(true);
  const [submitBusy, setSubmitBusy] = useState(false);
  const [retryingSubmissionId, setRetryingSubmissionId] = useState<string | null>(null);

  const t = useMemo(
    () => createPackTranslator([coreMessages, promoMessages], locale),
    [locale],
  );

  // Handle ?ticket=... direct open on mount (100% backward compatible)
  useEffect(() => {
    document.title = DISPLAY_NAME;
    const params = new URLSearchParams(window.location.search);
    const initialTicket = String(params.get("ticket") || "").trim();
    const openMode = String(params.get("mode") || params.get("open") || "").trim().toLowerCase();
    if (!initialTicket) return;

    params.delete("ticket");
    const nextSearch = params.toString();
    const cleanUrl = `${window.location.pathname}${nextSearch ? `?${nextSearch}` : ""}${window.location.hash}`;
    try {
      window.history.replaceState({}, "", cleanUrl);
    } catch {
      // ignore history restrictions in sandboxed contexts
    }

    if (openMode === "redirect" || openMode === "tab") {
      window.location.assign(buildViewerUrl(initialTicket, false));
      return;
    }

    setDirectViewerSrc(buildViewerUrl(initialTicket, true));
    setStatus("connecting");
  }, []);

  // Listen to cfx:* viewer lifecycle messages from same-origin /viewer.html iframe
  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== window.location.origin) return;
      const parsed = parseLifecycleMessage(event.data);
      if (!parsed) return;
      setStatus(statusFromEvent(parsed.event));
      const now = new Date().toLocaleTimeString([], {
        hour12: false,
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      });
      setEvents((prev) => [
        { id: Date.now() + prev.length, event: parsed.event, at: now, detail: parsed.detail },
        ...prev.slice(0, 19),
      ]);
    };
    window.addEventListener("message", onMessage);
    return () => window.removeEventListener("message", onMessage);
  }, []);

  const clearAuthState = useCallback((expiredMsg = "") => {
    writeStoredToken("");
    setToken("");
    setOperator(null);
    setStats(null);
    setEnvironments([]);
    setSubmissions([]);
    setActiveBrowser(null);
    setSubmitModalOpen(false);
    if (expiredMsg) setErrorText(expiredMsg);
  }, []);

  const loadWorkspaceData = useCallback(
    async (activeToken: string) => {
      if (!activeToken) return;
      setLoadingLists(true);
      const [meRes, envRes, subRes] = await Promise.all([
        promoApiRequest<{
          operator: PromoOperator;
          stats: PromoOperatorStats;
          vaultBridgeConfigured: boolean;
        }>("/api/ext/promo/auth/me", { token: activeToken }),
        promoApiRequest<{ items: PromoEnvironmentItem[] }>("/api/ext/promo/my/environments", {
          token: activeToken,
        }),
        promoApiRequest<{ items: PromoSubmissionItem[] }>("/api/ext/promo/my/submissions", {
          token: activeToken,
        }),
      ]);
      setLoadingLists(false);
      setAuthChecking(false);

      if (!meRes.ok) {
        if (meRes.status === 401 || meRes.status === 403) {
          clearAuthState(t("promo.errorAuthExpired"));
        } else {
          setErrorText(meRes.error || t("promo.errorRequestFailed"));
        }
        return;
      }

      if (meRes.data) {
        setOperator(meRes.data.operator);
        setStats(meRes.data.stats);
        setVaultBridgeConfigured(Boolean(meRes.data.vaultBridgeConfigured));
      }
      if (envRes.ok && envRes.data && Array.isArray(envRes.data.items)) {
        setEnvironments(envRes.data.items);
      }
      if (subRes.ok && subRes.data && Array.isArray(subRes.data.items)) {
        setSubmissions(subRes.data.items);
      }
    },
    [clearAuthState, t],
  );

  // Restore session on mount if sessionStorage has token
  useEffect(() => {
    if (!token || directViewerSrc) {
      setAuthChecking(false);
      return;
    }
    void loadWorkspaceData(token);
  }, [token, directViewerSrc, loadWorkspaceData]);

  const handleLogin = async (ev: FormEvent) => {
    ev.preventDefault();
    setErrorText("");
    setNoticeText("");
    setLoginBusy(true);
    const res = await promoApiRequest<{
      token: string;
      operator: PromoOperator;
    }>("/api/ext/promo/auth/login", {
      method: "POST",
      body: {
        username: loginUsername.trim(),
        password: loginPassword,
      },
    });
    setLoginBusy(false);
    if (!res.ok || !res.data?.token) {
      setErrorText(res.error || t("promo.errorRequestFailed"));
      return;
    }
    setLoginPassword("");
    writeStoredToken(res.data.token);
    setOperator(res.data.operator);
    setToken(res.data.token);
  };

  const handleLogout = async () => {
    const currentToken = token;
    clearAuthState("");
    setNoticeText("");
    setErrorText("");
    if (currentToken) {
      await promoApiRequest("/api/ext/promo/auth/logout", {
        method: "POST",
        token: currentToken,
      });
    }
  };

  const launchCloudBrowser = async (opts: {
    subjectId?: string;
    subjectLabel?: string;
    startUrl?: string;
    proxy?: string;
  }) => {
    if (!token) return;
    setErrorText("");
    setNoticeText("");
    setLaunchBusy(true);
    const body: Record<string, unknown> = { embed: true };
    if (opts.subjectId) body.subjectId = opts.subjectId;
    if (opts.subjectLabel) body.subjectLabel = opts.subjectLabel;
    if (opts.startUrl) body.startUrl = opts.startUrl;
    if (opts.proxy) body.proxy = opts.proxy;

    const res = await promoApiRequest<{
      sessionId: string;
      subjectId: string;
      subjectLabel: string;
      viewerUrl: string;
      launchTicket: string;
    }>("/api/ext/promo/browsers/launch", {
      method: "POST",
      token,
      body,
    });
    setLaunchBusy(false);

    if (!res.ok || !res.data) {
      if (res.status === 401) {
        clearAuthState(t("promo.errorAuthExpired"));
      } else {
        setErrorText(res.error || t("promo.errorRequestFailed"));
      }
      return;
    }

    const viewerUrl = res.data.viewerUrl || buildViewerUrl(res.data.launchTicket, true);

    setStatus("connecting");
    setActiveBrowser({
      sessionId: res.data.sessionId,
      subjectId: res.data.subjectId,
      subjectLabel: res.data.subjectLabel || res.data.subjectId,
      viewerUrl,
    });
    setLaunchLabel("");
    setLaunchStartUrl("");
    setLaunchProxy("");
    void loadWorkspaceData(token);
  };

  const handleOpenActiveInNewTab = async () => {
    if (!token || !activeBrowser) return;
    setErrorText("");
    const res = await promoApiRequest<{
      viewerUrl: string;
      launchTicket: string;
    }>("/api/ext/promo/browsers/launch", {
      method: "POST",
      token,
      body: {
        subjectId: activeBrowser.subjectId,
        subjectLabel: activeBrowser.subjectLabel,
        embed: false,
      },
    });
    if (!res.ok || !res.data) {
      if (res.status === 401) {
        clearAuthState(t("promo.errorAuthExpired"));
      } else {
        setErrorText(res.error || t("promo.errorRequestFailed"));
      }
      return;
    }
    const freshTabUrl = res.data.launchTicket
      ? buildViewerUrl(res.data.launchTicket, false)
      : res.data.viewerUrl;
    if (freshTabUrl) {
      await openExternalUrl(freshTabUrl);
    }
  };

  const handleLaunchFormSubmit = (ev: FormEvent) => {
    ev.preventDefault();
    void launchCloudBrowser({
      subjectLabel: launchLabel.trim() || undefined,
      startUrl: launchStartUrl.trim() || undefined,
      proxy: launchProxy.trim() || undefined,
    });
  };

  const handleStopSession = async (sessionId: string) => {
    if (!token || !sessionId) return;
    setErrorText("");
    setStoppingSessionId(sessionId);
    const res = await promoApiRequest(`/api/ext/promo/browsers/${encodeURIComponent(sessionId)}/stop`, {
      method: "POST",
      token,
      body: { reason: "operator_stopped" },
    });
    setStoppingSessionId(null);
    if (!res.ok) {
      if (res.status === 401) {
        clearAuthState(t("promo.errorAuthExpired"));
      } else {
        setErrorText(res.error || t("promo.errorRequestFailed"));
      }
      return;
    }
    if (activeBrowser?.sessionId === sessionId) {
      setActiveBrowser(null);
      setStatus("stopped");
    }
    void loadWorkspaceData(token);
  };

  const openSubmitFormForEnv = (envSubjectId: string, sessionId: string | null) => {
    setErrorText("");
    setNoticeText("");
    setSubmitEnvId(envSubjectId);
    setSubmitSessionId(sessionId);
    setSubmitEmail("");
    setSubmitPassword("");
    setSubmitTotp("");
    setSubmitRecoveryEmail("");
    setSubmitRecoveryPhone("");
    setSubmitPlatform("google");
    setSubmitNote("");
    setSubmitStopFirst(true);
    setSubmitModalOpen(true);
  };

  const handleSubmitAccount = async (ev: FormEvent) => {
    ev.preventDefault();
    if (!token) return;
    setErrorText("");
    setNoticeText("");
    setSubmitBusy(true);

    const body: Record<string, unknown> = {
      email: submitEmail.trim(),
      subjectId: submitEnvId.trim(),
      platformType: submitPlatform.trim() || "google",
      stopSessionFirst: submitStopFirst,
    };
    if (submitSessionId) body.sessionId = submitSessionId;
    if (submitPassword) body.password = submitPassword;
    if (submitTotp.trim()) body.totpSecret = submitTotp.trim();
    if (submitRecoveryEmail.trim()) body.recoveryEmail = submitRecoveryEmail.trim();
    if (submitRecoveryPhone.trim()) body.recoveryPhone = submitRecoveryPhone.trim();
    if (submitNote.trim()) body.note = submitNote.trim();

    const res = await promoApiRequest<{ submission: PromoSubmissionItem }>(
      "/api/ext/promo/accounts/submit",
      {
        method: "POST",
        token,
        body,
      },
    );
    setSubmitBusy(false);

    if (!res.ok || !res.data?.submission) {
      if (res.status === 401) {
        clearAuthState(t("promo.errorAuthExpired"));
      } else {
        setErrorText(res.error || t("promo.errorRequestFailed"));
      }
      return;
    }

    const sub = res.data.submission;
    setSubmitPassword("");
    setSubmitTotp("");
    setSubmitModalOpen(false);
    if (submitStopFirst && activeBrowser && activeBrowser.subjectId === sub.environmentSubjectId) {
      setActiveBrowser(null);
      setStatus("stopped");
    }

    if (sub.vaultSyncStatus === "synced") {
      setNoticeText(t("promo.submitSuccessSynced", { email: sub.email }));
    } else if (sub.vaultSyncStatus === "unconfigured") {
      setNoticeText(t("promo.submitSuccessUnconfigured", { email: sub.email }));
    } else {
      setNoticeText(t("promo.submitSuccessFailed", { email: sub.email }));
    }
    setActiveTab("submissions");
    void loadWorkspaceData(token);
  };

  const handleRetrySubmission = async (submissionId: string) => {
    if (!token || !submissionId) return;
    setErrorText("");
    setNoticeText("");
    setRetryingSubmissionId(submissionId);
    const res = await promoApiRequest<{ submission: PromoSubmissionItem }>(
      `/api/ext/promo/submissions/${encodeURIComponent(submissionId)}/retry`,
      {
        method: "POST",
        token,
      },
    );
    setRetryingSubmissionId(null);
    if (!res.ok) {
      if (res.status === 401) {
        clearAuthState(t("promo.errorAuthExpired"));
      } else {
        setErrorText(res.error || t("promo.errorRequestFailed"));
      }
      return;
    }
    if (res.data?.submission?.vaultSyncStatus === "synced") {
      setNoticeText(t("promo.submitSuccessSynced", { email: res.data.submission.email }));
    }
    void loadWorkspaceData(token);
  };

  // Legacy one-time ticket launcher handlers
  const handleOpenInlineTicket = (ev: FormEvent) => {
    ev.preventDefault();
    const ticket = extractTicketFromInput(ticketInput);
    if (!ticket) {
      setErrorText(t("core.invalidTicket"));
      return;
    }
    setErrorText("");
    setTicketInput("");
    setStatus("connecting");
    setDirectViewerSrc(buildViewerUrl(ticket, true));
  };

  const handleOpenNewTabTicket = async () => {
    const ticket = extractTicketFromInput(ticketInput);
    if (!ticket) {
      setErrorText(t("core.invalidTicket"));
      return;
    }
    setErrorText("");
    setTicketInput("");
    await openExternalUrl(buildViewerUrl(ticket, false));
  };

  const handleCloseDirectViewer = () => {
    setDirectViewerSrc(null);
    setStatus("stopped");
  };

  const syncStatusLabel = (syncStatus: string): string => {
    if (syncStatus === "synced") return t("promo.syncSynced");
    if (syncStatus === "failed") return t("promo.syncFailed");
    if (syncStatus === "pending") return t("promo.syncPending");
    return t("promo.syncUnconfigured");
  };

  const inputStyle = {
    marginTop: "6px",
    width: "100%",
    boxSizing: "border-box" as const,
    padding: "10px 12px",
    borderRadius: "10px",
    border: "1px solid rgba(148, 163, 184, 0.28)",
    background: "#020617",
    color: "#f8fafc",
    fontSize: "13.5px",
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        background: "linear-gradient(160deg, #0b1120 0%, #111827 55%, #0f172a 100%)",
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
          padding: "12px 20px",
          borderBottom: "1px solid rgba(148, 163, 184, 0.16)",
          background: "rgba(15, 23, 42, 0.88)",
          backdropFilter: "blur(8px)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
          <strong style={{ fontSize: "16px", letterSpacing: "0.01em", color: "#f8fafc" }}>
            {DISPLAY_NAME}
          </strong>
          <span
            style={{
              fontSize: "12px",
              padding: "3px 10px",
              borderRadius: "999px",
              background: "rgba(16, 185, 129, 0.16)",
              border: "1px solid rgba(52, 211, 153, 0.42)",
              color: "#6ee7b7",
              fontWeight: 600,
            }}
          >
            {t("core.policyBadge")}
          </span>
          <span
            style={{
              fontSize: "12px",
              padding: "3px 9px",
              borderRadius: "999px",
              background: "rgba(56, 189, 248, 0.14)",
              border: "1px solid rgba(56, 189, 248, 0.35)",
              color: "#7dd3fc",
            }}
          >
            {t("promo.badge")}
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap", fontSize: "12px" }}>
          {operator && (
            <>
              <span
                style={{
                  padding: "3px 10px",
                  borderRadius: "999px",
                  background: vaultBridgeConfigured
                    ? "rgba(16, 185, 129, 0.14)"
                    : "rgba(148, 163, 184, 0.14)",
                  border: vaultBridgeConfigured
                    ? "1px solid rgba(52, 211, 153, 0.35)"
                    : "1px solid rgba(148, 163, 184, 0.28)",
                  color: vaultBridgeConfigured ? "#6ee7b7" : "#94a3b8",
                }}
              >
                {vaultBridgeConfigured ? t("promo.bridgeReady") : t("promo.bridgeUnconfigured")}
              </span>
              <span style={{ color: "#e2e8f0", fontWeight: 600 }}>
                {operator.displayName} ({operator.username})
              </span>
            </>
          )}

          {!operator && (
            <span style={{ color: "#94a3b8" }}>
              {t("core.versionLabel")} v{PRODUCT_VERSION} · {t("core.coreVersionLabel")} {CORE_VERSION}
            </span>
          )}

          {(directViewerSrc || activeBrowser) && (
            <span
              style={{
                display: "inline-flex",
                alignItems: "center",
                gap: "6px",
                padding: "3px 10px",
                borderRadius: "999px",
                background: "rgba(30, 41, 59, 0.9)",
                border: "1px solid rgba(148, 163, 184, 0.25)",
                color: statusTone(status),
                fontWeight: 600,
              }}
            >
              <span
                style={{
                  width: "7px",
                  height: "7px",
                  borderRadius: "50%",
                  background: statusTone(status),
                }}
              />
              {t(`core.status.${status}`)}
            </span>
          )}

          {directViewerSrc && (
            <button
              type="button"
              onClick={handleCloseDirectViewer}
              style={{
                padding: "5px 11px",
                borderRadius: "8px",
                border: "1px solid rgba(248, 113, 113, 0.45)",
                background: "rgba(239, 68, 68, 0.15)",
                color: "#fca5a5",
                cursor: "pointer",
                fontSize: "12px",
                fontWeight: 600,
              }}
            >
              {t("core.closeViewer")}
            </button>
          )}

          {operator && (
            <button
              type="button"
              onClick={() => void handleLogout()}
              style={{
                padding: "5px 10px",
                borderRadius: "8px",
                border: "1px solid rgba(148, 163, 184, 0.3)",
                background: "rgba(30, 41, 59, 0.75)",
                color: "#e2e8f0",
                cursor: "pointer",
                fontSize: "12px",
              }}
            >
              {t("promo.logoutButton")}
            </button>
          )}

          <button
            type="button"
            onClick={() => setLocale((cur) => (cur === "zh" ? "en" : "zh"))}
            style={{
              padding: "5px 10px",
              borderRadius: "8px",
              border: "1px solid rgba(148, 163, 184, 0.28)",
              background: "rgba(30, 41, 59, 0.75)",
              color: "#e2e8f0",
              cursor: "pointer",
              fontSize: "12px",
            }}
          >
            {t("core.langSwitch")}
          </button>
        </div>
      </header>

      {/* Mode 1: Direct ?ticket=... viewer (100% backward compatible) */}
      {directViewerSrc && STREAM_VIEWER_ENABLED ? (
        <main style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}>
          <iframe
            src={directViewerSrc}
            title={t("core.viewerFrameTitle")}
            allow="clipboard-read; clipboard-write"
            style={{
              flex: 1,
              width: "100%",
              minHeight: "calc(100vh - 110px)",
              border: "none",
              background: "#020617",
            }}
          />
          {(status === "stopped" || status === "expired") && (
            <div
              style={{
                padding: "10px 20px",
                background: "rgba(239, 68, 68, 0.12)",
                borderTop: "1px solid rgba(248, 113, 113, 0.35)",
                color: "#fecaca",
                fontSize: "13px",
              }}
            >
              {t("core.endedHint")}
            </div>
          )}
        </main>
      ) : !operator ? (
        /* Mode 2: Operator Login Screen + Collapsible Ticket Direct Open */
        <main
          style={{
            flex: 1,
            width: "100%",
            maxWidth: "560px",
            margin: "0 auto",
            padding: "36px 20px 48px",
            display: "grid",
            gap: "18px",
            alignContent: "start",
          }}
        >
          <section
            style={{
              padding: "26px",
              borderRadius: "16px",
              background: "rgba(15, 23, 42, 0.82)",
              border: "1px solid rgba(148, 163, 184, 0.18)",
            }}
          >
            <h1 style={{ margin: "0 0 8px", fontSize: "22px", color: "#f8fafc" }}>
              {t("promo.title")}
            </h1>
            <p style={{ margin: "0 0 20px", fontSize: "13.5px", lineHeight: 1.6, color: "#94a3b8" }}>
              {t("promo.subtitle")}
            </p>

            <h2 style={{ margin: "0 0 6px", fontSize: "15px", color: "#e2e8f0" }}>
              {t("promo.loginHeading")}
            </h2>
            <p style={{ margin: "0 0 14px", fontSize: "12.5px", color: "#94a3b8" }}>
              {t("promo.loginDesc")}
            </p>

            <form onSubmit={(e) => void handleLogin(e)} style={{ display: "grid", gap: "12px" }}>
              <label style={{ fontSize: "13px", fontWeight: 600, color: "#cbd5e1" }}>
                {t("promo.usernameLabel")}
                <input
                  type="text"
                  value={loginUsername}
                  onChange={(e) => setLoginUsername(e.target.value)}
                  placeholder={t("promo.usernamePlaceholder")}
                  autoComplete="username"
                  required
                  style={inputStyle}
                />
              </label>

              <label style={{ fontSize: "13px", fontWeight: 600, color: "#cbd5e1" }}>
                {t("promo.passwordLabel")}
                <input
                  type="password"
                  value={loginPassword}
                  onChange={(e) => setLoginPassword(e.target.value)}
                  placeholder={t("promo.passwordPlaceholder")}
                  autoComplete="current-password"
                  required
                  style={inputStyle}
                />
              </label>

              {errorText && (
                <div
                  style={{
                    padding: "9px 12px",
                    borderRadius: "8px",
                    background: "rgba(239, 68, 68, 0.14)",
                    border: "1px solid rgba(248, 113, 113, 0.35)",
                    color: "#fca5a5",
                    fontSize: "13px",
                  }}
                >
                  {errorText}
                </div>
              )}

              <button
                type="submit"
                disabled={loginBusy || authChecking}
                style={{
                  marginTop: "4px",
                  padding: "11px 18px",
                  borderRadius: "10px",
                  border: "none",
                  background: "linear-gradient(135deg, #0ea5e9 0%, #10b981 100%)",
                  color: "#020617",
                  fontWeight: 700,
                  fontSize: "14px",
                  cursor: loginBusy || authChecking ? "wait" : "pointer",
                  opacity: loginBusy || authChecking ? 0.7 : 1,
                }}
              >
                {loginBusy ? t("promo.loggingIn") : t("promo.loginButton")}
              </button>
            </form>

            <div style={{ marginTop: "14px", fontSize: "12px", color: "#64748b" }}>
              {t("core.productLabel")}: {PRODUCT_ID} · {t("core.runtimeLabel")}: {PLATFORM_MODE} /{" "}
              {EXECUTION_POLICY}
            </div>
          </section>

          <section
            style={{
              padding: "16px 20px",
              borderRadius: "14px",
              background: "rgba(15, 23, 42, 0.7)",
              border: "1px solid rgba(148, 163, 184, 0.16)",
            }}
          >
            <button
              type="button"
              onClick={() => setTicketFoldOpen((prev) => !prev)}
              style={{
                width: "100%",
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                background: "transparent",
                border: "none",
                color: "#cbd5e1",
                fontSize: "13px",
                fontWeight: 600,
                cursor: "pointer",
                padding: 0,
              }}
            >
              <span>{t("promo.ticketFoldTitle")}</span>
              <span>{ticketFoldOpen ? "▲" : "▼"}</span>
            </button>

            {ticketFoldOpen && (
              <form onSubmit={handleOpenInlineTicket} style={{ display: "grid", gap: "10px", marginTop: "14px" }}>
                <label style={{ fontSize: "12.5px", color: "#94a3b8" }}>
                  {t("core.ticketInputLabel")}
                  <input
                    type="text"
                    value={ticketInput}
                    onChange={(e) => setTicketInput(e.target.value)}
                    placeholder={t("core.ticketPlaceholder")}
                    autoComplete="off"
                    spellCheck={false}
                    style={{
                      ...inputStyle,
                      fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                    }}
                  />
                </label>
                <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                  <button
                    type="submit"
                    style={{
                      padding: "8px 14px",
                      borderRadius: "8px",
                      border: "none",
                      background: "#0ea5e9",
                      color: "#020617",
                      fontWeight: 700,
                      fontSize: "13px",
                      cursor: "pointer",
                    }}
                  >
                    {t("core.openInline")}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleOpenNewTabTicket()}
                    style={{
                      padding: "8px 14px",
                      borderRadius: "8px",
                      border: "1px solid rgba(148, 163, 184, 0.3)",
                      background: "rgba(30, 41, 59, 0.8)",
                      color: "#e2e8f0",
                      fontWeight: 600,
                      fontSize: "13px",
                      cursor: "pointer",
                    }}
                  >
                    {t("core.openNewTab")}
                  </button>
                </div>
              </form>
            )}
          </section>
        </main>
      ) : activeBrowser && STREAM_VIEWER_ENABLED ? (
        /* Mode 3: Logged-in Operator Active Cloud Browser View */
        <main style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}>
          <div
            style={{
              display: "flex",
              flexWrap: "wrap",
              alignItems: "center",
              justifyContent: "space-between",
              gap: "10px",
              padding: "10px 20px",
              background: "rgba(15, 23, 42, 0.94)",
              borderBottom: "1px solid rgba(148, 163, 184, 0.16)",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: "10px", flexWrap: "wrap" }}>
              <button
                type="button"
                onClick={() => setActiveBrowser(null)}
                style={{
                  padding: "6px 12px",
                  borderRadius: "8px",
                  border: "1px solid rgba(148, 163, 184, 0.3)",
                  background: "rgba(30, 41, 59, 0.8)",
                  color: "#e2e8f0",
                  fontSize: "12.5px",
                  cursor: "pointer",
                }}
              >
                ← {t("promo.browserBack")}
              </button>
              <span style={{ fontSize: "13px", color: "#cbd5e1" }}>
                {t("promo.browserToolbarEnv")}:{" "}
                <strong style={{ color: "#f8fafc" }}>{activeBrowser.subjectLabel}</strong>{" "}
                <code style={{ color: "#7dd3fc", fontSize: "12px" }}>
                  ({activeBrowser.subjectId})
                </code>
              </span>
            </div>

            <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
              <button
                type="button"
                onClick={() => openSubmitFormForEnv(activeBrowser.subjectId, activeBrowser.sessionId)}
                style={{
                  padding: "7px 14px",
                  borderRadius: "8px",
                  border: "none",
                  background: "linear-gradient(135deg, #0ea5e9 0%, #10b981 100%)",
                  color: "#020617",
                  fontWeight: 700,
                  fontSize: "12.5px",
                  cursor: "pointer",
                }}
              >
                {t("promo.browserSubmit")}
              </button>
              <button
                type="button"
                onClick={() => void handleOpenActiveInNewTab()}
                style={{
                  padding: "7px 12px",
                  borderRadius: "8px",
                  border: "1px solid rgba(148, 163, 184, 0.3)",
                  background: "rgba(30, 41, 59, 0.8)",
                  color: "#e2e8f0",
                  fontSize: "12.5px",
                  cursor: "pointer",
                }}
              >
                {t("promo.browserOpenTab")}
              </button>
              <button
                type="button"
                disabled={stoppingSessionId === activeBrowser.sessionId}
                onClick={() => void handleStopSession(activeBrowser.sessionId)}
                style={{
                  padding: "7px 12px",
                  borderRadius: "8px",
                  border: "1px solid rgba(248, 113, 113, 0.45)",
                  background: "rgba(239, 68, 68, 0.16)",
                  color: "#fca5a5",
                  fontWeight: 600,
                  fontSize: "12.5px",
                  cursor: "pointer",
                }}
              >
                {t("promo.browserStop")}
              </button>
            </div>
          </div>

          <iframe
            src={activeBrowser.viewerUrl}
            title={t("core.viewerFrameTitle")}
            allow="clipboard-read; clipboard-write"
            style={{
              flex: 1,
              width: "100%",
              minHeight: "calc(100vh - 120px)",
              border: "none",
              background: "#020617",
            }}
          />
        </main>
      ) : (
        /* Mode 4: Logged-in Operator Dashboard */
        <main
          style={{
            flex: 1,
            width: "100%",
            maxWidth: "1080px",
            margin: "0 auto",
            padding: "24px 20px 48px",
            display: "grid",
            gap: "20px",
            alignContent: "start",
          }}
        >
          {stats && (
            <div style={{ fontSize: "13px", color: "#94a3b8" }}>
              {t("promo.statsSummary", {
                envs: stats.environmentsTotal,
                subs: stats.submissionsTotal,
                synced: stats.submissionsSynced,
              })}
            </div>
          )}

          {errorText && (
            <div
              style={{
                padding: "10px 14px",
                borderRadius: "10px",
                background: "rgba(239, 68, 68, 0.14)",
                border: "1px solid rgba(248, 113, 113, 0.35)",
                color: "#fca5a5",
                fontSize: "13px",
              }}
            >
              {errorText}
            </div>
          )}

          {noticeText && (
            <div
              style={{
                padding: "10px 14px",
                borderRadius: "10px",
                background: "rgba(16, 185, 129, 0.14)",
                border: "1px solid rgba(52, 211, 153, 0.38)",
                color: "#6ee7b7",
                fontSize: "13px",
              }}
            >
              {noticeText}
            </div>
          )}

          {/* New Cloud Browser Launcher */}
          <section
            style={{
              padding: "20px 22px",
              borderRadius: "16px",
              background: "rgba(15, 23, 42, 0.8)",
              border: "1px solid rgba(148, 163, 184, 0.18)",
            }}
          >
            <h2 style={{ margin: "0 0 6px", fontSize: "17px", color: "#f8fafc" }}>
              {t("promo.launchCardTitle")}
            </h2>
            <p style={{ margin: "0 0 14px", fontSize: "13px", color: "#94a3b8" }}>
              {t("promo.launchCardDesc")}
            </p>

            <form
              onSubmit={handleLaunchFormSubmit}
              style={{
                display: "grid",
                gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))",
                gap: "12px",
                alignItems: "end",
              }}
            >
              <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                {t("promo.envNameLabel")}
                <input
                  type="text"
                  value={launchLabel}
                  onChange={(e) => setLaunchLabel(e.target.value)}
                  placeholder={t("promo.envNamePlaceholder")}
                  style={inputStyle}
                />
              </label>

              <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                {t("promo.startUrlLabel")}
                <input
                  type="url"
                  value={launchStartUrl}
                  onChange={(e) => setLaunchStartUrl(e.target.value)}
                  placeholder={t("promo.startUrlPlaceholder")}
                  style={inputStyle}
                />
              </label>

              <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                {t("promo.proxyLabel")}
                <input
                  type="text"
                  value={launchProxy}
                  onChange={(e) => setLaunchProxy(e.target.value)}
                  placeholder={t("promo.proxyPlaceholder")}
                  autoComplete="off"
                  spellCheck={false}
                  style={inputStyle}
                />
              </label>

              <div>
                <button
                  type="submit"
                  disabled={launchBusy}
                  style={{
                    width: "100%",
                    padding: "10px 16px",
                    borderRadius: "10px",
                    border: "none",
                    background: "linear-gradient(135deg, #0ea5e9 0%, #10b981 100%)",
                    color: "#020617",
                    fontWeight: 700,
                    fontSize: "13.5px",
                    cursor: launchBusy ? "wait" : "pointer",
                    opacity: launchBusy ? 0.7 : 1,
                  }}
                >
                  {launchBusy ? t("promo.launching") : t("promo.launchButton")}
                </button>
              </div>
            </form>
          </section>

          {/* Tabs: My Environments / My Submissions */}
          <section
            style={{
              padding: "20px 22px",
              borderRadius: "16px",
              background: "rgba(15, 23, 42, 0.78)",
              border: "1px solid rgba(148, 163, 184, 0.16)",
            }}
          >
            <div
              style={{
                display: "flex",
                justifyContent: "space-between",
                alignItems: "center",
                flexWrap: "wrap",
                gap: "10px",
                marginBottom: "16px",
              }}
            >
              <div style={{ display: "flex", gap: "8px" }}>
                <button
                  type="button"
                  onClick={() => setActiveTab("environments")}
                  style={{
                    padding: "8px 14px",
                    borderRadius: "9px",
                    border:
                      activeTab === "environments"
                        ? "1px solid rgba(56, 189, 248, 0.55)"
                        : "1px solid rgba(148, 163, 184, 0.22)",
                    background:
                      activeTab === "environments"
                        ? "rgba(14, 165, 233, 0.2)"
                        : "rgba(30, 41, 59, 0.55)",
                    color: activeTab === "environments" ? "#7dd3fc" : "#cbd5e1",
                    fontWeight: 600,
                    fontSize: "13px",
                    cursor: "pointer",
                  }}
                >
                  {t("promo.tabEnvironments")} ({environments.length})
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTab("submissions")}
                  style={{
                    padding: "8px 14px",
                    borderRadius: "9px",
                    border:
                      activeTab === "submissions"
                        ? "1px solid rgba(56, 189, 248, 0.55)"
                        : "1px solid rgba(148, 163, 184, 0.22)",
                    background:
                      activeTab === "submissions"
                        ? "rgba(14, 165, 233, 0.2)"
                        : "rgba(30, 41, 59, 0.55)",
                    color: activeTab === "submissions" ? "#7dd3fc" : "#cbd5e1",
                    fontWeight: 600,
                    fontSize: "13px",
                    cursor: "pointer",
                  }}
                >
                  {t("promo.tabSubmissions")} ({submissions.length})
                </button>
              </div>

              <button
                type="button"
                disabled={loadingLists}
                onClick={() => void loadWorkspaceData(token)}
                style={{
                  padding: "6px 12px",
                  borderRadius: "8px",
                  border: "1px solid rgba(148, 163, 184, 0.28)",
                  background: "rgba(30, 41, 59, 0.7)",
                  color: "#cbd5e1",
                  fontSize: "12.5px",
                  cursor: "pointer",
                }}
              >
                {t("promo.refresh")}
              </button>
            </div>

            {activeTab === "environments" ? (
              environments.length === 0 ? (
                <div style={{ padding: "24px 0", textAlign: "center", fontSize: "13px", color: "#64748b" }}>
                  {t("promo.envsEmpty")}
                </div>
              ) : (
                <div style={{ display: "grid", gap: "10px" }}>
                  {environments.map((env) => {
                    const latestSub = env.latestSubmission;
                    const badge = latestSub ? syncBadgeStyle(latestSub.vaultSyncStatus) : null;
                    return (
                      <div
                        key={env.subjectId}
                        style={{
                          display: "flex",
                          flexWrap: "wrap",
                          justifyContent: "space-between",
                          alignItems: "center",
                          gap: "12px",
                          padding: "14px 16px",
                          borderRadius: "12px",
                          background: "rgba(2, 6, 23, 0.55)",
                          border: "1px solid rgba(148, 163, 184, 0.15)",
                        }}
                      >
                        <div style={{ display: "grid", gap: "4px" }}>
                          <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                            <strong style={{ color: "#f8fafc", fontSize: "14px" }}>
                              {env.subjectLabel || env.subjectId}
                            </strong>
                            <code style={{ color: "#7dd3fc", fontSize: "12px" }}>{env.subjectId}</code>
                            <span
                              style={{
                                fontSize: "11.5px",
                                padding: "2px 8px",
                                borderRadius: "999px",
                                background: env.isRunning
                                  ? "rgba(16, 185, 129, 0.16)"
                                  : "rgba(148, 163, 184, 0.14)",
                                border: env.isRunning
                                  ? "1px solid rgba(52, 211, 153, 0.42)"
                                  : "1px solid rgba(148, 163, 184, 0.28)",
                                color: env.isRunning ? "#6ee7b7" : "#94a3b8",
                              }}
                            >
                              {env.isRunning ? t("promo.envRunning") : t("promo.envIdle")}
                            </span>
                            {latestSub && badge && (
                              <span
                                style={{
                                  fontSize: "11.5px",
                                  padding: "2px 8px",
                                  borderRadius: "999px",
                                  background: badge.bg,
                                  border: `1px solid ${badge.border}`,
                                  color: badge.color,
                                }}
                              >
                                {latestSub.email} · {syncStatusLabel(latestSub.vaultSyncStatus)}
                              </span>
                            )}
                          </div>
                          <div style={{ fontSize: "12px", color: "#94a3b8" }}>
                            {t("promo.envLastUsed")}: {formatDateTime(env.lastUsedAt || env.createdAt)} ·{" "}
                            {t("promo.envSessions")}: {env.sessionCount}
                          </div>
                        </div>

                        <div style={{ display: "flex", gap: "8px", flexWrap: "wrap" }}>
                          <button
                            type="button"
                            disabled={launchBusy}
                            onClick={() =>
                              void launchCloudBrowser({
                                subjectId: env.subjectId,
                                subjectLabel: env.subjectLabel,
                              })
                            }
                            style={{
                              padding: "7px 12px",
                              borderRadius: "8px",
                              border: "none",
                              background: "#0ea5e9",
                              color: "#020617",
                              fontWeight: 700,
                              fontSize: "12.5px",
                              cursor: "pointer",
                            }}
                          >
                            {t("promo.envReopen")}
                          </button>
                          {env.isRunning && env.activeSessionId && (
                            <button
                              type="button"
                              disabled={stoppingSessionId === env.activeSessionId}
                              onClick={() => void handleStopSession(env.activeSessionId || "")}
                              style={{
                                padding: "7px 12px",
                                borderRadius: "8px",
                                border: "1px solid rgba(248, 113, 113, 0.4)",
                                background: "rgba(239, 68, 68, 0.15)",
                                color: "#fca5a5",
                                fontSize: "12.5px",
                                cursor: "pointer",
                              }}
                            >
                              {t("promo.envStop")}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => openSubmitFormForEnv(env.subjectId, env.activeSessionId)}
                            style={{
                              padding: "7px 12px",
                              borderRadius: "8px",
                              border: "1px solid rgba(52, 211, 153, 0.4)",
                              background: "rgba(16, 185, 129, 0.14)",
                              color: "#6ee7b7",
                              fontWeight: 600,
                              fontSize: "12.5px",
                              cursor: "pointer",
                            }}
                          >
                            {t("promo.envSubmit")}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )
            ) : submissions.length === 0 ? (
              <div style={{ padding: "24px 0", textAlign: "center", fontSize: "13px", color: "#64748b" }}>
                {t("promo.subsEmpty")}
              </div>
            ) : (
              <div style={{ display: "grid", gap: "10px" }}>
                {submissions.map((sub) => {
                  const badge = syncBadgeStyle(sub.vaultSyncStatus);
                  const canRetry =
                    vaultBridgeConfigured &&
                    (sub.vaultSyncStatus === "failed" ||
                      sub.vaultSyncStatus === "pending" ||
                      (sub.vaultSyncStatus === "synced" && !sub.vaultBundleSynced));
                  return (
                    <div
                      key={sub.id}
                      style={{
                        display: "flex",
                        flexWrap: "wrap",
                        justifyContent: "space-between",
                        alignItems: "center",
                        gap: "12px",
                        padding: "14px 16px",
                        borderRadius: "12px",
                        background: "rgba(2, 6, 23, 0.55)",
                        border: "1px solid rgba(148, 163, 184, 0.15)",
                      }}
                    >
                      <div style={{ display: "grid", gap: "4px" }}>
                        <div style={{ display: "flex", alignItems: "center", gap: "8px", flexWrap: "wrap" }}>
                          <strong style={{ color: "#f8fafc", fontSize: "14px" }}>{sub.email}</strong>
                          <code style={{ color: "#94a3b8", fontSize: "12px" }}>{sub.acctId}</code>
                          <span
                            style={{
                              fontSize: "11.5px",
                              padding: "2px 8px",
                              borderRadius: "999px",
                              background: badge.bg,
                              border: `1px solid ${badge.border}`,
                              color: badge.color,
                            }}
                          >
                            {syncStatusLabel(sub.vaultSyncStatus)}
                          </span>
                          <span style={{ fontSize: "11.5px", color: "#94a3b8" }}>
                            {sub.vaultBundleSynced ? t("promo.bundleSynced") : t("promo.bundlePending")}
                          </span>
                        </div>
                        <div style={{ fontSize: "12px", color: "#94a3b8" }}>
                          {sub.environmentSubjectId} · {sub.platformType} · {formatDateTime(sub.createdAt)}
                          {sub.note ? ` · ${sub.note}` : ""}
                        </div>
                        {sub.vaultSyncError && (
                          <div style={{ fontSize: "12px", color: "#fca5a5" }}>
                            {sub.vaultSyncError}
                          </div>
                        )}
                      </div>

                      {canRetry && (
                        <button
                          type="button"
                          disabled={retryingSubmissionId === sub.id}
                          onClick={() => void handleRetrySubmission(sub.id)}
                          style={{
                            padding: "7px 12px",
                            borderRadius: "8px",
                            border: "1px solid rgba(56, 189, 248, 0.45)",
                            background: "rgba(14, 165, 233, 0.16)",
                            color: "#7dd3fc",
                            fontWeight: 600,
                            fontSize: "12.5px",
                            cursor: "pointer",
                          }}
                        >
                          {retryingSubmissionId === sub.id ? t("promo.retrying") : t("promo.retrySync")}
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>

          {events.length > 0 && (
            <section
              style={{
                padding: "16px 20px",
                borderRadius: "14px",
                background: "rgba(15, 23, 42, 0.72)",
                border: "1px solid rgba(148, 163, 184, 0.16)",
              }}
            >
              <strong style={{ display: "block", fontSize: "13.5px", color: "#f8fafc", marginBottom: "8px" }}>
                {t("core.eventsTitle")}
              </strong>
              <ul
                style={{
                  margin: 0,
                  padding: 0,
                  listStyle: "none",
                  display: "grid",
                  gap: "6px",
                  fontSize: "12px",
                  fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                }}
              >
                {events.map((item) => (
                  <li
                    key={item.id}
                    style={{
                      display: "flex",
                      justifyContent: "space-between",
                      gap: "8px",
                      padding: "5px 8px",
                      borderRadius: "6px",
                      background: "rgba(2, 6, 23, 0.55)",
                    }}
                  >
                    <span style={{ color: "#38bdf8" }}>{item.event}</span>
                    <span style={{ color: "#94a3b8" }}>
                      {item.detail ? `${item.detail} · ${item.at}` : item.at}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </main>
      )}

      {/* Submit Account Modal */}
      {submitModalOpen && operator && (
        <div
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(2, 6, 23, 0.76)",
            backdropFilter: "blur(4px)",
            display: "flex",
            alignItems: "center",
            justifyContent: "center",
            padding: "20px",
            zIndex: 50,
          }}
        >
          <div
            style={{
              width: "100%",
              maxWidth: "540px",
              maxHeight: "90vh",
              overflowY: "auto",
              padding: "24px",
              borderRadius: "16px",
              background: "#0f172a",
              border: "1px solid rgba(148, 163, 184, 0.24)",
            }}
          >
            <h2 style={{ margin: "0 0 6px", fontSize: "18px", color: "#f8fafc" }}>
              {t("promo.submitTitle")}
            </h2>
            <p style={{ margin: "0 0 16px", fontSize: "12.5px", lineHeight: 1.5, color: "#94a3b8" }}>
              {t("promo.submitDesc")}
            </p>

            <form onSubmit={(e) => void handleSubmitAccount(e)} style={{ display: "grid", gap: "11px" }}>
              <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                {t("promo.submitEnvLabel")}
                <input
                  type="text"
                  value={submitEnvId}
                  onChange={(e) => setSubmitEnvId(e.target.value)}
                  required
                  style={{ ...inputStyle, fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace" }}
                />
              </label>

              <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                {t("promo.submitEmailLabel")}
                <input
                  type="email"
                  value={submitEmail}
                  onChange={(e) => setSubmitEmail(e.target.value)}
                  placeholder={t("promo.submitEmailPlaceholder")}
                  required
                  style={inputStyle}
                />
              </label>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                  {t("promo.submitPwdLabel")}
                  <input
                    type="password"
                    value={submitPassword}
                    onChange={(e) => setSubmitPassword(e.target.value)}
                    placeholder={t("promo.submitPwdPlaceholder")}
                    autoComplete="new-password"
                    style={inputStyle}
                  />
                </label>
                <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                  {t("promo.submitTotpLabel")}
                  <input
                    type="text"
                    value={submitTotp}
                    onChange={(e) => setSubmitTotp(e.target.value)}
                    placeholder={t("promo.submitTotpPlaceholder")}
                    autoComplete="off"
                    style={inputStyle}
                  />
                </label>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: "10px" }}>
                <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                  {t("promo.submitRecEmailLabel")}
                  <input
                    type="email"
                    value={submitRecoveryEmail}
                    onChange={(e) => setSubmitRecoveryEmail(e.target.value)}
                    style={inputStyle}
                  />
                </label>
                <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                  {t("promo.submitRecPhoneLabel")}
                  <input
                    type="text"
                    value={submitRecoveryPhone}
                    onChange={(e) => setSubmitRecoveryPhone(e.target.value)}
                    style={inputStyle}
                  />
                </label>
              </div>

              <div style={{ display: "grid", gridTemplateColumns: "140px 1fr", gap: "10px" }}>
                <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                  {t("promo.submitPlatformLabel")}
                  <input
                    type="text"
                    value={submitPlatform}
                    onChange={(e) => setSubmitPlatform(e.target.value)}
                    style={inputStyle}
                  />
                </label>
                <label style={{ fontSize: "12.5px", color: "#cbd5e1" }}>
                  {t("promo.submitNoteLabel")}
                  <input
                    type="text"
                    value={submitNote}
                    onChange={(e) => setSubmitNote(e.target.value)}
                    placeholder={t("promo.submitNotePlaceholder")}
                    style={inputStyle}
                  />
                </label>
              </div>

              <label
                style={{
                  display: "flex",
                  alignItems: "center",
                  gap: "8px",
                  fontSize: "12.5px",
                  color: "#cbd5e1",
                  marginTop: "2px",
                }}
              >
                <input
                  type="checkbox"
                  checked={submitStopFirst}
                  onChange={(e) => setSubmitStopFirst(e.target.checked)}
                />
                <span>{t("promo.submitStopFirst")}</span>
              </label>

              {errorText && (
                <div style={{ color: "#fca5a5", fontSize: "12.5px" }}>{errorText}</div>
              )}

              <div style={{ display: "flex", justifyContent: "flex-end", gap: "10px", marginTop: "6px" }}>
                <button
                  type="button"
                  onClick={() => setSubmitModalOpen(false)}
                  style={{
                    padding: "9px 14px",
                    borderRadius: "9px",
                    border: "1px solid rgba(148, 163, 184, 0.3)",
                    background: "rgba(30, 41, 59, 0.7)",
                    color: "#e2e8f0",
                    fontSize: "13px",
                    cursor: "pointer",
                  }}
                >
                  {t("promo.cancel")}
                </button>
                <button
                  type="submit"
                  disabled={submitBusy}
                  style={{
                    padding: "9px 16px",
                    borderRadius: "9px",
                    border: "none",
                    background: "linear-gradient(135deg, #0ea5e9 0%, #10b981 100%)",
                    color: "#020617",
                    fontWeight: 700,
                    fontSize: "13px",
                    cursor: submitBusy ? "wait" : "pointer",
                    opacity: submitBusy ? 0.7 : 1,
                  }}
                >
                  {submitBusy ? t("promo.submitting") : t("promo.submitButton")}
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}

const rootElement = document.getElementById("root");
if (rootElement) {
  createRoot(rootElement).render(
    <StrictMode>
      <PromoCloudApp />
    </StrictMode>,
  );
}
