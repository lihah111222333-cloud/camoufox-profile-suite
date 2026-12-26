// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure-cloud web entry for Camoufox Promo Cloud (knock-free, cloud-only, zero local persistence).

import { StrictMode, useEffect, useMemo, useState } from "react";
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

interface LifecycleRecord {
  readonly id: number;
  readonly event: string;
  readonly at: string;
  readonly detail: string;
}

interface PromoPolicySummary {
  readonly synced: boolean;
  readonly clipboardMode: "to_remote_only" | "disabled" | "both";
  readonly forceWatermark: boolean;
  readonly maxDurationSec: number;
}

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

function PromoCloudApp() {
  const [locale, setLocale] = useState<PackLocale>(() => detectBrowserLocale());
  const [ticketInput, setTicketInput] = useState("");
  const [activeViewerSrc, setActiveViewerSrc] = useState<string | null>(null);
  const [status, setStatus] = useState<ViewerStatus>("idle");
  const [errorText, setErrorText] = useState("");
  const [events, setEvents] = useState<LifecycleRecord[]>([]);
  const [policy, setPolicy] = useState<PromoPolicySummary>({
    synced: false,
    clipboardMode: "to_remote_only",
    forceWatermark: true,
    maxDurationSec: 3600,
  });

  const t = useMemo(
    () => createPackTranslator([coreMessages, promoMessages], locale),
    [locale],
  );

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

    setActiveViewerSrc(buildViewerUrl(initialTicket, true));
    setStatus("connecting");
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetch("/api/ext/promo/policy", { credentials: "same-origin" })
      .then((res) => (res.ok ? res.json() : null))
      .then((body) => {
        if (cancelled || !body || typeof body !== "object") return;
        const raw = (body.policy && typeof body.policy === "object" ? body.policy : body) as Record<
          string,
          unknown
        >;
        const rawClip = String(raw.defaultClipboardMode ?? raw.clipboardMode ?? "to_remote_only");
        const clipboardMode =
          rawClip === "disabled" || rawClip === "both" ? rawClip : "to_remote_only";
        const maxDuration = Number(raw.maxDurationSec ?? raw.defaultMaxDurationSec ?? 3600);
        setPolicy({
          synced: true,
          clipboardMode,
          forceWatermark: raw.forceWatermark !== false,
          maxDurationSec: Number.isFinite(maxDuration) && maxDuration > 0 ? maxDuration : 3600,
        });
      })
      .catch(() => {
        // Policy endpoint is optional when rendering static shell standalone
      });
    return () => {
      cancelled = true;
    };
  }, []);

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

  const handleOpenInline = (ev: FormEvent) => {
    ev.preventDefault();
    const ticket = extractTicketFromInput(ticketInput);
    if (!ticket) {
      setErrorText(t("core.invalidTicket"));
      return;
    }
    setErrorText("");
    setTicketInput("");
    setStatus("connecting");
    setActiveViewerSrc(buildViewerUrl(ticket, true));
  };

  const handleOpenNewTab = async () => {
    const ticket = extractTicketFromInput(ticketInput);
    if (!ticket) {
      setErrorText(t("core.invalidTicket"));
      return;
    }
    setErrorText("");
    setTicketInput("");
    await openExternalUrl(buildViewerUrl(ticket, false));
  };

  const handleCloseViewer = () => {
    setActiveViewerSrc(null);
    setStatus("stopped");
  };

  const clipboardLabel =
    policy.clipboardMode === "disabled"
      ? t("promo.clipboardDisabled")
      : policy.clipboardMode === "both"
        ? t("promo.clipboardBoth")
        : t("promo.clipboardToRemote");

  const maxMinutes = Math.max(1, Math.round(policy.maxDurationSec / 60));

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
          padding: "14px 22px",
          borderBottom: "1px solid rgba(148, 163, 184, 0.16)",
          background: "rgba(15, 23, 42, 0.84)",
          backdropFilter: "blur(8px)",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "12px", flexWrap: "wrap" }}>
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

        <div style={{ display: "flex", alignItems: "center", gap: "10px", fontSize: "12px" }}>
          <span style={{ color: "#94a3b8" }}>
            {t("core.versionLabel")} v{PRODUCT_VERSION} · {t("core.coreVersionLabel")} {CORE_VERSION}
          </span>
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
          {activeViewerSrc && (
            <button
              type="button"
              onClick={handleCloseViewer}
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

      {activeViewerSrc && STREAM_VIEWER_ENABLED ? (
        <main style={{ flex: 1, display: "flex", flexDirection: "column", minHeight: 0 }}>
          <iframe
            src={activeViewerSrc}
            title={t("core.viewerFrameTitle")}
            allow="clipboard-write"
            style={{
              flex: 1,
              width: "100%",
              minHeight: "calc(100vh - 120px)",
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
      ) : (
        <main
          style={{
            flex: 1,
            width: "100%",
            maxWidth: "920px",
            margin: "0 auto",
            padding: "32px 20px 44px",
            display: "grid",
            gap: "20px",
            alignContent: "start",
          }}
        >
          <section
            style={{
              padding: "24px",
              borderRadius: "16px",
              background: "rgba(15, 23, 42, 0.78)",
              border: "1px solid rgba(148, 163, 184, 0.18)",
            }}
          >
            <h1 style={{ margin: "0 0 8px", fontSize: "22px", color: "#f8fafc" }}>
              {t("promo.title")}
            </h1>
            <p style={{ margin: "0 0 18px", fontSize: "14px", lineHeight: 1.6, color: "#94a3b8" }}>
              {t("promo.subtitle")}
            </p>

            <form onSubmit={handleOpenInline} style={{ display: "grid", gap: "12px" }}>
              <label style={{ fontSize: "13px", fontWeight: 600, color: "#cbd5e1" }}>
                {t("core.ticketInputLabel")}
                <input
                  type="text"
                  value={ticketInput}
                  onChange={(e) => setTicketInput(e.target.value)}
                  placeholder={t("core.ticketPlaceholder")}
                  autoComplete="off"
                  spellCheck={false}
                  style={{
                    marginTop: "6px",
                    width: "100%",
                    boxSizing: "border-box",
                    padding: "11px 14px",
                    borderRadius: "10px",
                    border: "1px solid rgba(148, 163, 184, 0.28)",
                    background: "#020617",
                    color: "#f8fafc",
                    fontSize: "14px",
                    fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace",
                  }}
                />
              </label>

              {errorText && (
                <div style={{ color: "#fca5a5", fontSize: "13px" }}>{errorText}</div>
              )}

              <div style={{ display: "flex", flexWrap: "wrap", gap: "10px" }}>
                <button
                  type="submit"
                  style={{
                    padding: "10px 18px",
                    borderRadius: "10px",
                    border: "none",
                    background: "linear-gradient(135deg, #0ea5e9 0%, #10b981 100%)",
                    color: "#020617",
                    fontWeight: 700,
                    fontSize: "14px",
                    cursor: "pointer",
                  }}
                >
                  {t("core.openInline")}
                </button>
                <button
                  type="button"
                  onClick={() => void handleOpenNewTab()}
                  style={{
                    padding: "10px 16px",
                    borderRadius: "10px",
                    border: "1px solid rgba(148, 163, 184, 0.3)",
                    background: "rgba(30, 41, 59, 0.8)",
                    color: "#e2e8f0",
                    fontWeight: 600,
                    fontSize: "14px",
                    cursor: "pointer",
                  }}
                >
                  {t("core.openNewTab")}
                </button>
              </div>
            </form>
          </section>

          <div
            style={{
              display: "grid",
              gridTemplateColumns: "repeat(auto-fit, minmax(280px, 1fr))",
              gap: "16px",
            }}
          >
            <section
              style={{
                padding: "18px 20px",
                borderRadius: "14px",
                background: "rgba(15, 23, 42, 0.72)",
                border: "1px solid rgba(148, 163, 184, 0.16)",
              }}
            >
              <div
                style={{
                  display: "flex",
                  justifyContent: "space-between",
                  alignItems: "center",
                  marginBottom: "10px",
                }}
              >
                <strong style={{ fontSize: "14px", color: "#f8fafc" }}>
                  {t("promo.policyCardTitle")}
                </strong>
                <span style={{ fontSize: "11px", color: policy.synced ? "#6ee7b7" : "#94a3b8" }}>
                  {policy.synced ? t("promo.channelActive") : t("promo.channelDefault")}
                </span>
              </div>
              <ul
                style={{
                  margin: 0,
                  paddingLeft: "18px",
                  display: "grid",
                  gap: "6px",
                  fontSize: "13px",
                  color: "#cbd5e1",
                  lineHeight: 1.5,
                }}
              >
                {policy.forceWatermark && <li>{t("promo.watermarkRule")}</li>}
                <li>{t("promo.clipboardRule", { mode: clipboardLabel })}</li>
                <li>{t("promo.durationRule", { minutes: maxMinutes })}</li>
                <li>{t("promo.zeroDropRule")}</li>
              </ul>
              <div style={{ marginTop: "12px", fontSize: "12px", color: "#64748b" }}>
                {t("core.productLabel")}: {PRODUCT_ID} · {t("core.runtimeLabel")}: {PLATFORM_MODE} /{" "}
                {EXECUTION_POLICY}
              </div>
            </section>

            <section
              style={{
                padding: "18px 20px",
                borderRadius: "14px",
                background: "rgba(15, 23, 42, 0.72)",
                border: "1px solid rgba(148, 163, 184, 0.16)",
              }}
            >
              <strong style={{ display: "block", fontSize: "14px", color: "#f8fafc", marginBottom: "10px" }}>
                {t("core.eventsTitle")}
              </strong>
              {events.length === 0 ? (
                <div style={{ fontSize: "13px", color: "#64748b" }}>{t("core.eventsEmpty")}</div>
              ) : (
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
              )}
            </section>
          </div>
        </main>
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
