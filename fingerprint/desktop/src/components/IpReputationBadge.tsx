// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useRef, useState } from "react";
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
    }, 120);
  };

  return (
    <span
      ref={triggerRef}
      className="ipRepWrap"
      onMouseEnter={openPopover}
      onMouseLeave={scheduleClose}
      onClick={onClick ? (e) => { e.stopPropagation(); setHovered(false); onClick(); } : undefined}
    >
      <span
        className={`ipRepPill ipRepPill-${tone}`}
        role={onClick ? "button" : undefined}
      >
        <span className="ipRepPillScore">{icon} {scoreText}</span>
        <span className="ipRepPillLabel">{label}</span>
        {shortReason && <span className="ipRepPillReason">· {shortReason}</span>}
      </span>

      {hovered && popPos && (
        <div
          className={`ipRepPopover ipRepPopover-${tone}${popPos.above ? " above" : ""}`}
          style={{ top: popPos.top, left: popPos.left }}
          onMouseEnter={openPopover}
          onMouseLeave={scheduleClose}
          onClick={(e) => e.stopPropagation()}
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
                onClick={(e) => {
                  e.stopPropagation();
                  setHovered(false);
                  onClick();
                }}
              >
                {isZh ? "点击查看完整 6 源诊断报告 ↗" : "Click for full 6-source report ↗"}
              </button>
            </div>
          )}
        </div>
      )}
    </span>
  );
}

/** Full 6-provider reputation panel with adopt/reject reminder banner and quick links. */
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

  return (
    <div className={`ipRepPanel${compact ? " compact" : ""}`}>
      <div className={`ipRepBanner ipRepBanner-${tone}`}>
        <div className="ipRepBannerText">
          <div className="ipRepBannerTitle">{title}</div>
          <div className="ipRepBannerReason">{reason}</div>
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
                    ↗
                  </button>
                </div>
              </div>
              <div className="ipRepCardBody" title={summary}>
                {summary}
                {typeof p?.ms === "number" && p.ms > 0 ? <span className="muted"> · {p.ms}ms</span> : null}
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
