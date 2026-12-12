// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useCallback, useEffect, useState } from "react";
import { api, type Diagnosis, type ProxySummary } from "../api";
import { useI18n } from "../i18n";
import { IpReputationPanel } from "./IpReputationBadge";

/** Detailed network & 6-source IP evaluation dialog.
 *  Shows cached 6-source evaluation immediately when available (zero wait),
 *  and lets the operator trigger a live full re-diagnosis at any time. */
export function NetworkReport({
  url,
  proxy,
  checkerUrl,
  onClose,
  onCompleted,
}: {
  url?: string;
  proxy?: ProxySummary | null;
  checkerUrl?: string | null;
  onClose: () => void;
  onCompleted?: (report: Diagnosis) => void;
}) {
  const { t, say, resolved } = useI18n();
  const isZh = resolved === "zh";
  const cachedRep = proxy?.last_reputation ?? null;
  const [report, setReport] = useState<Diagnosis | null>(null);
  const [running, setRunning] = useState<boolean>(!cachedRep);
  const [error, setError] = useState<string | null>(null);

  const runLiveDiagnosis = useCallback(() => {
    let cancelled = false;
    setRunning(true);
    setError(null);
    api
      .diagnoseProxy(url ?? "", checkerUrl ?? null, proxy?.id ?? null)
      .then((r) => {
        if (cancelled) return;
        setReport(r);
        setRunning(false);
        onCompleted?.(r);
      })
      .catch((e) => {
        if (cancelled) return;
        setError(say(e));
        setRunning(false);
      });
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, proxy?.id, checkerUrl]);

  // If no cached 6-source evaluation exists yet, run live diagnosis automatically on open
  useEffect(() => {
    if (cachedRep) return;
    return runLiveDiagnosis();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [url, proxy?.id, checkerUrl]);

  const activeReputation = report?.reputation ?? cachedRep;
  const displayIp = report?.exit.ip ?? activeReputation?.ip ?? proxy?.last_ip ?? null;
  const displayWhere = report
    ? [report.exit.country, report.exit.region, report.exit.city].filter(Boolean).join(" / ")
    : [proxy?.country, (activeReputation?.providers?.ippure?.details as any)?.city].filter(Boolean).join(" / ");
  const displayOrg =
    report?.exit.org ??
    (activeReputation?.providers?.ippure?.details as any)?.org ??
    (activeReputation?.providers?.ping0?.details as any)?.org ??
    null;
  const displayTz =
    report?.exit.timezone ??
    proxy?.last_timezone ??
    (activeReputation?.providers?.ippure?.details as any)?.timezone ??
    null;

  const stepName = (s: string) => {
    if (s === "reputation") return isZh ? "IP 六维风控" : "IP Reputation";
    const key = `net.step.${s}`;
    const translated = t(key as never);
    return translated === key ? s : translated;
  };
  const code = (c: string | null | undefined, fallback: string) => {
    if (!c) return fallback;
    const key = `net.code.${c}`;
    const translated = t(key as never);
    return translated === key ? fallback : translated;
  };

  return (
    <div className="scrim" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div className="modal" style={{ height: "auto", maxHeight: "90vh", width: 740 }} role="dialog" aria-modal="true">
        <div className="modalHead">
          <h2>{t("net.title", { name: proxy?.name ?? proxy?.display ?? url ?? "" })}</h2>
        </div>
        <div className="form" style={{ paddingTop: "var(--s-4)", overflowY: "auto" }}>
          {running && !activeReputation && !error && <p className="hint">{t("net.running")}</p>}
          {error && <p className="error">{error}</p>}

          {(displayIp || displayWhere || displayOrg || displayTz) && (
            <dl className="kv" style={{ marginBottom: "var(--s-4)" }}>
              <dt>{t("net.ip")}</dt>
              <dd className="mono">{displayIp ?? "?"}</dd>
              <dt>{t("net.where")}</dt>
              <dd>{displayWhere || "?"}</dd>
              <dt>{t("net.network")}</dt>
              <dd className="small">{displayOrg ?? "?"}</dd>
              <dt>{t("net.timezone")}</dt>
              <dd>{displayTz ?? "?"}</dd>
            </dl>
          )}

          {activeReputation && (
            <div style={{ marginBottom: "var(--s-4)" }}>
              <IpReputationPanel reputation={activeReputation} isZh={isZh} />
            </div>
          )}

          {report && (
            <>
              <ol className="reportSteps">
                {report.steps.map((s) => (
                  <li key={s.step} className={s.ok ? "ok" : "bad"}>
                    <span className="stepMark">{s.ok ? "✓" : "✕"}</span>
                    <span className="stepName">{stepName(s.step)}</span>
                    <span className="stepDetail">
                      {s.ok ? s.detail : code(s.code, s.detail)}
                      {s.ms !== null && s.ms !== undefined && <span className="muted"> · {s.ms} ms</span>}
                    </span>
                    {!s.ok && s.code && s.code !== "not_a_proxy" && (
                      <div className="hint">{s.detail}</div>
                    )}
                  </li>
                ))}
              </ol>
              {report.notes.length > 0 && (
                <div style={{ marginTop: "var(--s-4)" }}>
                  {report.notes.map((n) => (
                    <p key={n.code} className="hint">
                      {code(n.code, n.detail)}
                    </p>
                  ))}
                </div>
              )}
            </>
          )}
        </div>
        <div className="modalFoot">
          <button
            className="ghost"
            disabled={running}
            onClick={() => {
              runLiveDiagnosis();
            }}
          >
            {running
              ? (isZh ? "正在实时重新检测 6 源…" : "Re-testing 6 sources…")
              : (isZh ? "重新实时检测" : "Re-check live")}
          </button>
          <div className="spacer" />
          <button onClick={onClose}>{t("ui.close")}</button>
        </div>
      </div>
    </div>
  );
}
