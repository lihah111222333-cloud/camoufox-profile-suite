// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { api, type IpReputationProviderResult, type IpReputationReport } from "../api";

const PROVIDER_ORDER: Array<{
  id: keyof IpReputationReport["providers"];
  name: string;
  descZh: string;
  descEn: string;
  fallbackUrl: (ip?: string | null) => string;
}> = [
  {
    id: "ippure",
    name: "IPPure",
    descZh: "纯净度 · 原生 · 住宅",
    descEn: "Purity · Native · Residential",
    fallbackUrl: () => "https://ippure.com/",
  },
  {
    id: "ping0",
    name: "Ping0",
    descZh: "住宅/机房 · 风控值",
    descEn: "Residential/IDC · Risk",
    fallbackUrl: (ip) => (ip ? `https://ping0.cc/ip/${encodeURIComponent(ip)}` : "https://ping0.cc/"),
  },
  {
    id: "scamalytics",
    name: "Scamalytics",
    descZh: "欺诈风险评分",
    descEn: "Fraud Risk Score",
    fallbackUrl: (ip) => (ip ? `https://scamalytics.com/ip/${encodeURIComponent(ip)}` : "https://scamalytics.com/"),
  },
  {
    id: "spamhaus",
    name: "Spamhaus",
    descZh: "ZEN 黑名单",
    descEn: "ZEN Blacklist",
    fallbackUrl: (ip) =>
      ip ? `https://check.spamhaus.org/listed/?searchterm=${encodeURIComponent(ip)}` : "https://check.spamhaus.org/",
  },
  {
    id: "whoer",
    name: "Whoer",
    descZh: "环境 · DNS/WebRTC",
    descEn: "Env · DNS/WebRTC",
    fallbackUrl: () => "https://whoer.net/",
  },
  {
    id: "skk",
    name: "ip.skk.moe",
    descZh: "分流 · 出口连通性",
    descEn: "Split-Routing · Egress",
    fallbackUrl: () => "https://ip.skk.moe/",
  },
];

export function recommendationTone(rec?: IpReputationReport["recommendation"] | null): "adopt" | "caution" | "reject" {
  if (rec === "adopt") return "adopt";
  if (rec === "reject") return "reject";
  return "caution";
}

export function deriveShortReason(rep: IpReputationReport, isZh: boolean): string {
  const direct = isZh ? rep.shortReasonZh : rep.shortReasonEn;
  if (direct && direct.trim()) return direct.trim();
  const reasons = isZh ? rep.reasonsZh : rep.reasonsEn;
  if (Array.isArray(reasons) && reasons.length > 0) {
    const compact = reasons.slice(0, 2).map((r) =>
      isZh
        ? r
            .replace(/机房\/非住宅 IP/g, "机房IP")
            .replace(/广播 IP（非原生）/g, "广播IP")
            .replace(/分流出口 IP 不一致/g, "分流不一致")
            .replace(/环境时区与出口 IP 不一致/g, "时区偏差")
            .replace(/Google 连通性失败/g, "Google不通")
            .replace(/Google 连通正常/g, "连通正常")
            .replace(/Spamhaus 干净/g, "干净")
            .replace(/命中 Spamhaus 黑名单.*/g, "黑名单")
        : r,
    );
    return compact.join(" · ");
  }
  const full = isZh ? rep.verdictReasonZh : rep.verdictReasonEn;
  if (full && full.trim()) {
    return full.length > 22 ? `${full.slice(0, 22)}…` : full;
  }
  if (rep.recommendation === "adopt") return isZh ? "纯净度良好" : "Clean";
  if (rep.recommendation === "reject") return isZh ? "风险过高" : "High risk";
  return isZh ? "存在风控提示" : "Caution";
}

export function formatReputationTooltip(rep: IpReputationReport, isZh: boolean): string {
  const head = isZh
    ? `IP 综合分 ${rep.overallScore ?? "?"}/100 · ${rep.verdictLabelZh} — ${rep.verdictReasonZh}`
    : `IP Score ${rep.overallScore ?? "?"}/100 · ${rep.verdictLabelEn} — ${rep.verdictReasonEn}`;
  const lines = PROVIDER_ORDER.map((def) => {
    const p = rep.providers?.[def.id];
    if (!p) return null;
    const summary = isZh ? p.summaryZh : p.summaryEn;
    return `${def.name}: ${summary}`;
  }).filter(Boolean);
  return [head, ...lines].join("\n");
}

function providerBadgeMeta(p: IpReputationProviderResult | null | undefined, isZh: boolean) {
  if (!p) return { text: isZh ? "未检" : "N/A", cls: "idle" };
  if (p.status === "ok" && typeof p.score === "number") {
    return {
      text: isZh ? `${p.score} 分` : `${p.score}/100`,
      cls: p.score >= 75 ? "adopt" : p.score >= 45 ? "caution" : "reject",
    };
  }
  if (p.status === "ok") return { text: isZh ? "通过" : "OK", cls: "adopt" };
  if (p.status === "partial") {
    if (typeof p.score === "number") {
      return {
        text: isZh ? `${p.score} 分` : `${p.score}/100`,
        cls: p.score >= 75 ? "adopt" : p.score >= 45 ? "caution" : "reject",
      };
    }
    return { text: isZh ? "部分" : "Partial", cls: "caution" };
  }
  if (p.status === "challenge") return { text: isZh ? "需验证" : "Challenge", cls: "caution" };
  return { text: isZh ? "失败" : "Error", cls: "reject" };
}

/** Compact inline badge shown in ProfileTable & Proxies rows:
 *  - Idle: shows score + adopt/caution/reject label + short reason inline.
 *  - Hover: shows floating detail popover with full verdict reason and all 6 providers.
 *  - Click: opens the full NetworkReport modal. */
export function IpReputationPill({
  reputation,
  isZh,
  onClick,
}: {
  reputation?: IpReputationReport | null;
  isZh: boolean;
  onClick?: () => void;
}) {
  const [hovered, setHovered] = useState(false);
  const [popPos, setPopPos] = useState<{ top: number; left: number; above: boolean } | null>(null);
  const triggerRef = useRef<HTMLSpanElement | null>(null);
  const closeTimerRef = useRef<number | null>(null);
  const lastTriggerTsRef = useRef(0);

  const fireOpen = (e: { stopPropagation: () => void; preventDefault?: () => void }) => {
    e.stopPropagation();
    if (!onClick) return;
    const now = Date.now();
    if (now - lastTriggerTsRef.current < 250) return;
    lastTriggerTsRef.current = now;
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    setHovered(false);
    onClick();
  };

  useEffect(() => {
    return () => {
      if (closeTimerRef.current !== null) window.clearTimeout(closeTimerRef.current);
    };
  }, []);

  if (!reputation) return null;

  const tone = recommendationTone(reputation.recommendation);
  const icon = tone === "adopt" ? "✓" : tone === "reject" ? "✕" : "!";
  const label = isZh ? reputation.verdictLabelZh : reputation.verdictLabelEn;
  const shortReason = deriveShortReason(reputation, isZh);
  const fullReason = isZh ? reputation.verdictReasonZh : reputation.verdictReasonEn;
  const scoreText = reputation.overallScore !== null && reputation.overallScore !== undefined
    ? `${reputation.overallScore}`
    : "?";

  const openPopover = () => {
    if (closeTimerRef.current !== null) {
      window.clearTimeout(closeTimerRef.current);
      closeTimerRef.current = null;
    }
    const el = triggerRef.current;
    if (el) {
      const rect = el.getBoundingClientRect();
      const popW = 360;
      const popH = 290;
      const spaceBelow = window.innerHeight - rect.bottom;
      const above = spaceBelow < popH && rect.top > popH;
      const rawLeft = rect.left;
      const clampedLeft = Math.max(12, Math.min(window.innerWidth - popW - 12, rawLeft));
      setPopPos({
        top: above ? rect.top - 8 : rect.bottom + 6,
        left: clampedLeft,
        above,
      });
    }
    setHovered(true);
  };

  const scheduleClose = () => {
    if (closeTimerRef.current !== null) window.clearTimeout(closeTimerRef.current);
    closeTimerRef.current = window.setTimeout(() => {
      setHovered(false);
    }, 240);
  };

  const popoverNode = hovered && popPos ? (
    <div
      className={`ipRepPopover ipRepPopover-${tone}${popPos.above ? " above" : ""}`}
      style={{ top: popPos.top, left: popPos.left, cursor: onClick ? "pointer" : "default" }}
      onMouseEnter={openPopover}
      onMouseLeave={scheduleClose}
      onMouseDown={(e) => {
        if (e.button === 0 && onClick) {
          e.preventDefault();
          fireOpen(e);
        }
      }}
      onClick={(e) => {
        if (onClick) fireOpen(e);
        else e.stopPropagation();
      }}
    >
      <div className="ipRepPopHead">
        <div>
          <div className="ipRepPopTitle">
            {icon} {scoreText}/100 · {label}
          </div>
          <div className="ipRepPopReason">{fullReason}</div>
        </div>
        {reputation.ip && <span className="mono ipRepPopIp">{reputation.ip}</span>}
      </div>

      <div className="ipRepPopList">
        {PROVIDER_ORDER.map((def) => {
          const p = reputation.providers?.[def.id] ?? null;
          const badge = providerBadgeMeta(p, isZh);
          const summary = p ? (isZh ? p.summaryZh : p.summaryEn) : (isZh ? "暂无数据" : "No data");
          return (
            <div key={def.id} className="ipRepPopRow">
              <span className="ipRepPopProv">{def.name}</span>
              <span className={`ipRepTag ipRepTag-${badge.cls}`}>{badge.text}</span>
              <span className="ipRepPopSummary">{summary}</span>
            </div>
          );
        })}
      </div>

      {onClick && (
        <div className="ipRepPopFoot">
          <button
            type="button"
            className="linky"
            onMouseDown={(e) => {
              if (e.button === 0) {
                e.preventDefault();
                fireOpen(e);
              }
            }}
            onClick={(e) => fireOpen(e)}
          >
            {isZh ? "点击查看完整 6 源详细评测 ↗" : "Click for full 6-source evaluation ↗"}
          </button>
        </div>
      )}
    </div>
  ) : null;

  return (
    <span
      ref={triggerRef}
      className="ipRepWrap"
      onMouseEnter={openPopover}
      onMouseLeave={scheduleClose}
      onMouseDown={onClick ? (e) => {
        if (e.button === 0) {
          e.preventDefault();
          fireOpen(e);
        }
      } : undefined}
      onClick={onClick ? (e) => fireOpen(e) : undefined}
    >
      <span
        className={`ipRepPill ipRepPill-${tone}`}
        role={onClick ? "button" : undefined}
      >
        <span className="ipRepPillScore">{icon} {scoreText}</span>
        <span className="ipRepPillLabel">{label}</span>
        {shortReason && <span className="ipRepPillReason">· {shortReason}</span>}
      </span>
      {popoverNode && typeof document !== "undefined" ? createPortal(popoverNode, document.body) : popoverNode}
    </span>
  );
}

function renderProviderDetailChips(
  id: string,
  p: IpReputationProviderResult | null | undefined,
  isZh: boolean,
): Array<{ label: string; tone?: "ok" | "warn" | "bad" | "neutral" }> {
  const d = (p?.details ?? {}) as Record<string, any>;
  const chips: Array<{ label: string; tone?: "ok" | "warn" | "bad" | "neutral" }> = [];
  if (!p) return chips;

  if (id === "ippure") {
    if (d.asn) chips.push({ label: `AS${d.asn}`, tone: "neutral" });
    if (d.org) chips.push({ label: String(d.org), tone: "neutral" });
    if (d.isResidential === true) chips.push({ label: isZh ? "住宅 IP" : "Residential", tone: "ok" });
    else if (d.isResidential === false) chips.push({ label: isZh ? "非住宅/机房" : "Non-Resi", tone: "warn" });
    if (d.isNative === true) chips.push({ label: isZh ? "原生 IP" : "Native", tone: "ok" });
    else if (d.isNative === false) chips.push({ label: isZh ? "广播 IP" : "Broadcast", tone: "warn" });
    if (typeof d.fraudScore === "number") {
      chips.push({
        label: isZh ? `风险值 ${d.fraudScore}/100` : `Risk ${d.fraudScore}/100`,
        tone: d.fraudScore <= 25 ? "ok" : d.fraudScore <= 60 ? "warn" : "bad",
      });
    }
    if (d.timezone) chips.push({ label: String(d.timezone), tone: "neutral" });
  } else if (id === "ping0") {
    if (d.asn) chips.push({ label: String(d.asn), tone: "neutral" });
    if (d.org) chips.push({ label: String(d.org), tone: "neutral" });
    if (d.ipType === "residential") chips.push({ label: isZh ? "家庭宽带" : "Residential", tone: "ok" });
    else if (d.ipType === "datacenter") chips.push({ label: isZh ? "IDC 机房" : "Datacenter", tone: "warn" });
    if (d.isNative === true) chips.push({ label: isZh ? "原生 IP" : "Native", tone: "ok" });
    else if (d.isNative === false) chips.push({ label: isZh ? "广播 IP" : "Broadcast", tone: "warn" });
    if (typeof d.riskPercent === "number") {
      chips.push({
        label: isZh ? `风控 ${d.riskPercent}%${d.riskLabel ? ` · ${d.riskLabel}` : ""}` : `Risk ${d.riskPercent}%`,
        tone: d.riskPercent <= 25 ? "ok" : d.riskPercent <= 50 ? "warn" : "bad",
      });
    }
    if (d.challenge && (!d.gate || d.gate === "none")) {
      chips.push({ label: isZh ? "详情页 Turnstile 门控" : "Turnstile gated", tone: "warn" });
    }
  } else if (id === "scamalytics") {
    if (typeof d.fraudScore === "number") {
      chips.push({
        label: isZh ? `欺诈分 ${d.fraudScore}/100` : `Fraud ${d.fraudScore}/100`,
        tone: d.fraudScore < 25 ? "ok" : d.fraudScore < 50 ? "warn" : "bad",
      });
    }
    const f = d.flags || {};
    if (f.vpn === true) chips.push({ label: "VPN: Yes", tone: "warn" });
    else if (f.vpn === false) chips.push({ label: "VPN: No", tone: "ok" });
    if (f.tor === true) chips.push({ label: "Tor: Yes", tone: "bad" });
    else if (f.tor === false) chips.push({ label: "Tor: No", tone: "ok" });
    if (f.publicProxy === true || f.webProxy === true) chips.push({ label: isZh ? "公共代理: Yes" : "Proxy: Yes", tone: "bad" });
    else if (f.publicProxy === false) chips.push({ label: isZh ? "公共代理: No" : "Proxy: No", tone: "ok" });
    if (f.server === true) chips.push({ label: "Server: Yes", tone: "warn" });
    else if (f.server === false) chips.push({ label: "Server: No", tone: "ok" });
    if (d.isBlacklistedExternal === true) chips.push({ label: isZh ? "外部黑名单" : "Blacklisted", tone: "bad" });
  } else if (id === "spamhaus") {
    if (d.listed) {
      chips.push({ label: isZh ? `命中 ${(d.hits || []).join("/")}` : `Listed ${(d.hits || []).join("/")}`, tone: "bad" });
    } else {
      chips.push({ label: isZh ? "SBL/XBL/DROP 未命中" : "SBL/XBL/DROP Clean", tone: "ok" });
    }
    if (d.pblOnly) chips.push({ label: isZh ? "PBL 住宅宽带段" : "PBL Residential", tone: "ok" });
    if (Array.isArray(d.rawCodes) && d.rawCodes.length > 0) {
      chips.push({ label: d.rawCodes.join(", "), tone: "neutral" });
    }
  } else if (id === "whoer") {
    chips.push({
      label: d.tzMismatch ? (isZh ? "时区不一致" : "TZ Mismatch") : (isZh ? "时区一致" : "TZ Match"),
      tone: d.tzMismatch ? "warn" : "ok",
    });
    chips.push({
      label: d.remoteDnsProtected ? (isZh ? "远端加密 DNS 保护" : "Remote DNS OK") : (isZh ? "DNS 未确认" : "DNS Unverified"),
      tone: d.remoteDnsProtected ? "ok" : "warn",
    });
    if (d.exitTimezone) chips.push({ label: String(d.exitTimezone), tone: "neutral" });
    if (d.browserWebRtcPending) chips.push({ label: isZh ? "启动页同步实测 WebRTC" : "Live WebRTC in start page", tone: "neutral" });
  } else if (id === "skk") {
    if (d.colo) chips.push({ label: `CF ${d.colo}${d.loc ? ` (${d.loc})` : ""}`, tone: "neutral" });
    if (d.googleReachable === true) {
      chips.push({
        label: isZh ? `Google 连通 ${d.googleMs ?? "?"}ms` : `Google OK ${d.googleMs ?? "?"}ms`,
        tone: (d.googleMs ?? 0) > 2500 ? "warn" : "ok",
      });
    } else if (d.googleReachable === false) {
      chips.push({ label: isZh ? "Google 不可达" : "Google Blocked", tone: "bad" });
    }
    chips.push({
      label: d.splitRoutingMismatch ? (isZh ? "分流出口不一致" : "Split IP Mismatch") : (isZh ? "分流出口一致" : "Exit Consistent"),
      tone: d.splitRoutingMismatch ? "warn" : "ok",
    });
    if (d.warp && d.warp !== "off") chips.push({ label: `WARP: ${d.warp}`, tone: "warn" });
    if (d.tls) chips.push({ label: String(d.tls), tone: "neutral" });
  }
  if (typeof d.gate === "string" && d.gate !== "none") {
    chips.push({
      label: isZh ? "已降级 /geo · 其余 5 源正常" : "Fallback /geo · 5 other sources OK",
      tone: "warn",
    });
  }
  return chips;
}

/** Full 6-provider reputation panel with adopt/reject reminder banner, metric chips and quick links. */
export function IpReputationPanel({
  reputation,
  isZh,
  compact = false,
}: {
  reputation: IpReputationReport;
  isZh: boolean;
  compact?: boolean;
}) {
  const tone = recommendationTone(reputation.recommendation);
  const score = reputation.overallScore !== null && reputation.overallScore !== undefined
    ? Math.round(reputation.overallScore)
    : null;
  const title = isZh
    ? tone === "adopt"
      ? `建议采用此 IP（综合评分 ${score ?? "?"}/100 · 等级 ${reputation.grade}）`
      : tone === "reject"
        ? `不建议采用此 IP，请更换代理！（综合评分 ${score ?? "?"}/100 · 等级 ${reputation.grade}）`
        : `谨慎使用此 IP（综合评分 ${score ?? "?"}/100 · 等级 ${reputation.grade}）`
    : tone === "adopt"
      ? `Recommended to adopt this IP (Score ${score ?? "?"}/100 · Grade ${reputation.grade})`
      : tone === "reject"
        ? `Do NOT adopt this IP — rotate/replace proxy (Score ${score ?? "?"}/100 · Grade ${reputation.grade})`
        : `Use this IP with caution (Score ${score ?? "?"}/100 · Grade ${reputation.grade})`;
  const reason = isZh ? reputation.verdictReasonZh : reputation.verdictReasonEn;
  const checkedTime = reputation.checkedAt
    ? new Date(reputation.checkedAt).toLocaleString(isZh ? "zh-CN" : "en-US", { hour12: false })
    : null;

  return (
    <div className={`ipRepPanel${compact ? " compact" : ""}`}>
      <div className={`ipRepBanner ipRepBanner-${tone}`}>
        <div className="ipRepBannerText">
          <div className="ipRepBannerTitle">{title}</div>
          <div className="ipRepBannerReason">{reason}</div>
          {!compact && (
            <div className="ipRepBannerMeta">
              <span>{isZh ? `检测覆盖 ${reputation.sourcesAvailable}/${reputation.sourcesTotal} 源` : `${reputation.sourcesAvailable}/${reputation.sourcesTotal} sources`}</span>
              {reputation.ip && <span className="mono">IP: {reputation.ip}</span>}
              {checkedTime && <span>{isZh ? `检测时间 ${checkedTime}` : `Checked ${checkedTime}`}</span>}
            </div>
          )}
        </div>
        <div className="ipRepScoreChip">
          <div className="ipRepScoreNum">{score ?? "—"}</div>
          <div className="ipRepScoreCap">{isZh ? "IP 评分" : "IP Score"}</div>
        </div>
      </div>

      <div className="ipRepGrid">
        {PROVIDER_ORDER.map((def) => {
          const p = reputation.providers?.[def.id] ?? null;
          const badge = providerBadgeMeta(p, isZh);
          const targetUrl = p?.url || def.fallbackUrl(reputation.ip);
          const summary = p ? (isZh ? p.summaryZh : p.summaryEn) : (isZh ? "暂无数据" : "No data");
          const gate = p?.details?.gate;
          const isGated = typeof gate === "string" && gate !== "none";
          const chips = compact
            ? (isGated
              ? [{ label: isZh ? "已降级 /geo · 其余 5 源正常" : "Fallback /geo · 5 other sources OK", tone: "warn" as const }]
              : [])
            : renderProviderDetailChips(def.id, p, isZh);
          return (
            <div key={def.id} className="ipRepCard">
              <div className="ipRepCardHead">
                <div className="ipRepCardTitle">
                  <strong>{def.name}</strong>
                  <span className="muted">{isZh ? def.descZh : def.descEn}</span>
                </div>
                <div className="ipRepCardRight">
                  <span className={`ipRepTag ipRepTag-${badge.cls}`}>{badge.text}</span>
                  <button
                    type="button"
                    className="linky ipRepOpenBtn"
                    onClick={() => void api.openUrl(targetUrl)}
                    title={targetUrl}
                  >
                    {isZh ? "原站 ↗" : "Open ↗"}
                  </button>
                </div>
              </div>
              <div className="ipRepCardBody" title={summary}>
                {summary}
                {typeof p?.ms === "number" && p.ms > 0 ? <span className="muted"> · {p.ms}ms</span> : null}
              </div>
              {chips.length > 0 && (
                <div className="ipRepChips">
                  {chips.map((c, idx) => (
                    <span key={idx} className={`ipRepChip ipRepChip-${c.tone ?? "neutral"}`}>
                      {c.label}
                    </span>
                  ))}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
