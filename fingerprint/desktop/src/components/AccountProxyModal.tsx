// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Studio Admin Edition — Account Manual Proxy & Exit Tunnel Editor Modal

import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  type AccountManagerItem,
  type AccountProfileProxyInfo,
  type AccountSetProxyResult,
  type Diagnosis,
  type IpReputationReport,
  type LocalProxy,
  type ProxySummary,
} from "../api";
import { countryPrefix } from "../flag";
import { useI18n } from "../i18n";
import { spreadPastedProxy } from "../proxyLine";
import { proxyUrl } from "../proxyUrl";
import { IpReputationPanel } from "./IpReputationBadge";
import { NetworkReport } from "./NetworkReport";
import { Select } from "./Select";

const ACCOUNT_PROXY_KINDS = ["socks5", "http", "https"] as const;
type AccountProxyKind = (typeof ACCOUNT_PROXY_KINDS)[number];
type SourceTab = "manual" | "saved" | "tunnel";

interface ProxyCheckState {
  ok: boolean;
  error?: string;
  ip?: string;
  country?: string;
  city?: string;
  timezone?: string;
  org?: string;
  ms?: number;
  suggested_kind?: string | null;
  error_code?: string | null;
  error_detail?: string | null;
  checker_country?: string | null;
  reputation?: IpReputationReport | null;
}

interface EdgeTunnelEntry {
  kind: string;
  host?: string;
  port?: number;
  username?: string;
  password?: string;
  sn?: string | null;
  region?: string | null;
  entry?: string;
}

export interface AccountProxySavedMeta {
  savedToLibrary?: boolean;
  libraryError?: string | null;
}

export function cleanAccountExitField(value: string | null | undefined): string {
  const trimmed = String(value ?? "").trim();
  return trimmed === "-" ? "" : trimmed;
}

export function resolveAccountExitKind(
  exit: AccountManagerItem["exit"] | null | undefined,
  profileProxy?: AccountProfileProxyInfo | null,
): "phone_tunnel" | "custom_proxy" | "unbound" {
  const sn = cleanAccountExitField(exit?.sn);
  const ip = cleanAccountExitField(exit?.ip);

  if (profileProxy) {
    if (profileProxy.manual) return "custom_proxy";
    if (
      profileProxy.isPhoneTunnel ||
      /scanner\+([A-Z0-9]+)/i.test(profileProxy.username || "") ||
      /cnetios\.cc/i.test(profileProxy.host || "")
    ) {
      return "phone_tunnel";
    }
    if (cleanAccountExitField(profileProxy.host)) {
      return "custom_proxy";
    }
  }

  if (exit?.kind === "phone_tunnel" || exit?.kind === "custom_proxy") {
    return exit.kind;
  }
  if (exit?.kind === "unbound" && !sn && !ip) {
    return "unbound";
  }
  if (exit?.isCustomProxy) return "custom_proxy";
  if (exit?.isPhoneTunnel) return "phone_tunnel";

  if (!sn && !ip) return "unbound";
  if (
    /^(?:socks5?h?|https?|custom|manual|proxy)[-:]/i.test(sn) ||
    sn.includes(":") ||
    sn.includes(".")
  ) {
    return "custom_proxy";
  }
  if (/^[A-Z0-9]{8,20}$/.test(sn)) {
    return "phone_tunnel";
  }
  return sn ? "custom_proxy" : "phone_tunnel";
}

function normalizeSupportedKind(raw?: string | null): AccountProxyKind {
  const k = String(raw || "socks5").trim().toLowerCase();
  if (k === "http") return "http";
  if (k === "https") return "https";
  return "socks5";
}

function isSupportedAccountProxyKind(raw?: string | null): boolean {
  const k = String(raw || "").trim().toLowerCase();
  return k === "socks5" || k === "socks5h" || k === "socks" || k === "http" || k === "https";
}

function extractCheckOrg(check: ProxyCheckState | null): string | null {
  if (!check || !check.ok) return null;
  if (check.org && check.org.trim()) return check.org.trim();
  const ippureOrg = (check.reputation?.providers?.ippure?.details as Record<string, unknown> | undefined)?.org;
  if (typeof ippureOrg === "string" && ippureOrg.trim()) return ippureOrg.trim();
  const ping0Org = (check.reputation?.providers?.ping0?.details as Record<string, unknown> | undefined)?.org;
  if (typeof ping0Org === "string" && ping0Org.trim()) return ping0Org.trim();
  return null;
}

function tunnelOptionKey(entry: EdgeTunnelEntry, idx: number): string {
  if (entry.sn && entry.sn.trim()) return `sn:${entry.sn.trim()}`;
  return `ep:${entry.host || ""}:${entry.port || 0}:${entry.username || idx}`;
}

export function AccountProxyModal({
  item,
  onClose,
  onSaved,
}: {
  item: AccountManagerItem;
  onClose: () => void;
  onSaved: (result: AccountSetProxyResult, meta?: AccountProxySavedMeta) => void;
}) {
  const { t, say, resolved } = useI18n();
  const isZh = resolved === "zh";

  const [sourceTab, setSourceTab] = useState<SourceTab>("manual");
  const [loadingInitial, setLoadingInitial] = useState(true);
  const [existingProfileProxy, setExistingProfileProxy] = useState<AccountProfileProxyInfo | null>(null);
  const [existingProxySource, setExistingProxySource] = useState<string | null>(null);
  const manualDirtyRef = useRef(false);

  // Mode A: manual / paste proxy fields (same feel as ProxyForm.tsx)
  const [kind, setKind] = useState<AccountProxyKind>("socks5");
  const [sniffed, setSniffed] = useState<string | null>(null);
  const kindTouched = useRef(false);
  const [host, setHost] = useState("");
  const [port, setPort] = useState("");
  const [user, setUser] = useState("");
  const [pass, setPass] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [label, setLabel] = useState("");
  const [rotateUrl, setRotateUrl] = useState("");
  const [checkerUrl, setCheckerUrl] = useState("");
  const [saveToLibrary, setSaveToLibrary] = useState(false);
  const [allowDynamicIp, setAllowDynamicIp] = useState(false);
  const [requireReachable, setRequireReachable] = useState(true);
  const [manualCheck, setManualCheck] = useState<ProxyCheckState | null>(null);

  // Mode B: pick saved proxy from local proxy library
  const [savedProxies, setSavedProxies] = useState<LocalProxy[]>([]);
  const [loadingSaved, setLoadingSaved] = useState(false);
  const [selectedProxyId, setSelectedProxyId] = useState("");
  const [savedCheck, setSavedCheck] = useState<ProxyCheckState | null>(null);

  // Mode C: switch back to or pick a phone-edge tunnel
  const [tunnels, setTunnels] = useState<EdgeTunnelEntry[]>([]);
  const [loadingTunnels, setLoadingTunnels] = useState(false);
  const [tunnelsError, setTunnelsError] = useState<string | null>(null);
  const [selectedTunnelKey, setSelectedTunnelKey] = useState("");
  const [tunnelCheck, setTunnelCheck] = useState<ProxyCheckState | null>(null);

  // Operational state
  const [checking, setChecking] = useState(false);
  const [diagnoseTarget, setDiagnoseTarget] = useState<{
    url: string;
    checkerUrl: string | null;
    proxy: ProxySummary | null;
  } | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const applyProfileProxyToManualForm = useCallback((px: AccountProfileProxyInfo) => {
    setKind(normalizeSupportedKind(px.kind));
    setHost(px.host || "");
    setPort(px.port ? String(px.port) : "");
    setUser(px.username || "");
    setPass(px.password || "");
    setLabel(px.label || "");
    setRotateUrl(px.rotateUrl || px.rotate_url || "");
    setCheckerUrl(px.checkerUrl || px.checker_url || "");
    setAllowDynamicIp(Boolean(px.allowDynamicIp));
    setSniffed(null);
    setManualCheck(null);
  }, []);

  // Load existing bound proxy from local profile / Vault device bundle on open
  useEffect(() => {
    let cancelled = false;
    setLoadingInitial(true);
    api
      .accountsProfileProxy(item.email)
      .then((res) => {
        if (cancelled) return;
        if (res.ok && res.proxy && res.proxy.host) {
          setExistingProfileProxy(res.proxy);
          setExistingProxySource(res.source ?? res.proxy.source ?? null);
          const isPhoneTunnelProxy =
            resolveAccountExitKind(item.exit, res.proxy) === "phone_tunnel";
          if (!isPhoneTunnelProxy && !manualDirtyRef.current) {
            applyProfileProxyToManualForm(res.proxy);
          }
        }
      })
      .catch(() => {
        // Account may not have a local profile or proxy yet; leave form blank for setup.
      })
      .finally(() => {
        if (!cancelled) setLoadingInitial(false);
      });
    return () => {
      cancelled = true;
    };
  }, [item.email, applyProfileProxyToManualForm]);

  const loadSavedProxies = useCallback(async () => {
    setLoadingSaved(true);
    try {
      const list = await api.proxies("local");
      const eligible = (Array.isArray(list) ? list : []).filter((p) =>
        isSupportedAccountProxyKind(p.kind),
      );
      setSavedProxies(eligible);
      setSelectedProxyId((cur) => {
        if (cur && eligible.some((p) => p.id === cur)) return cur;
        return eligible[0]?.id ?? "";
      });
    } catch (e) {
      setError(say(e));
    } finally {
      setLoadingSaved(false);
    }
  }, [say]);

  const loadEdgeTunnels = useCallback(async () => {
    setLoadingTunnels(true);
    setTunnelsError(null);
    try {
      const res = await Promise.race([
        api.edgeTunnelEgress(2000),
        new Promise<never>((_, rej) =>
          setTimeout(() => rej(new Error("phone-edge 连接超时（127.0.0.1:18083 / 18081 / 18080 无响应）")), 8000),
        ),
      ]);
      const valid = (res.egress || []).filter(
        (e) => e && e.host && Number(e.port) > 0 && isSupportedAccountProxyKind(e.kind || "socks5"),
      );
      setTunnels(valid);
      const boundSn = cleanAccountExitField(item.exit.sn);
      setSelectedTunnelKey((cur) => {
        if (cur && valid.some((e, i) => tunnelOptionKey(e, i) === cur)) return cur;
        if (boundSn) {
          const idx = valid.findIndex((e) => e.sn === boundSn);
          if (idx >= 0) return tunnelOptionKey(valid[idx], idx);
        }
        return valid.length > 0 ? tunnelOptionKey(valid[0], 0) : "";
      });
      if (valid.length === 0) {
        setTunnelsError("当前 phone-edge 在线列表为空（没有活跃的手机反向隧道）");
      }
    } catch (e) {
      setTunnels([]);
      setTunnelsError(
        e instanceof Error ? e.message : "无法连接 phone-edge 获取在线手机隧道列表",
      );
    } finally {
      setLoadingTunnels(false);
    }
  }, [item.exit.sn]);

  useEffect(() => {
    if (sourceTab === "saved" && savedProxies.length === 0 && !loadingSaved) {
      void loadSavedProxies();
    } else if (sourceTab === "tunnel" && tunnels.length === 0 && !loadingTunnels && !tunnelsError) {
      void loadEdgeTunnels();
    }
  }, [
    sourceTab,
    savedProxies.length,
    loadingSaved,
    loadSavedProxies,
    tunnels.length,
    loadingTunnels,
    tunnelsError,
    loadEdgeTunnels,
  ]);

  // Close on Escape when not busy or inside sub-modal
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving && !diagnoseTarget) {
        onClose();
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [saving, diagnoseTarget, onClose]);

  const selectedSavedProxy = useMemo(
    () => savedProxies.find((p) => p.id === selectedProxyId) ?? null,
    [savedProxies, selectedProxyId],
  );

  const selectedTunnel = useMemo(
    () => tunnels.find((entry, idx) => tunnelOptionKey(entry, idx) === selectedTunnelKey) ?? null,
    [tunnels, selectedTunnelKey],
  );

  const manualComplete = host.trim() !== "" && Number(port) > 0 && Number(port) <= 65535;
  const buildManualUrl = (k: AccountProxyKind = kind) =>
    proxyUrl(k, host.trim(), Number(port), user.trim() || null, pass || null);

  const runManualCheck = async (k: AccountProxyKind = kind) => {
    setChecking(true);
    setManualCheck(null);
    setError(null);
    try {
      const res = await api.checkProxy(buildManualUrl(k), checkerUrl.trim() || null, null);
      setManualCheck(res);
    } catch (e) {
      setError(say(e));
    } finally {
      setChecking(false);
    }
  };

  const runSavedCheck = async (target: LocalProxy) => {
    setChecking(true);
    setSavedCheck(null);
    setError(null);
    try {
      const targetUrl = proxyUrl(
        normalizeSupportedKind(target.kind),
        target.host,
        target.port,
        target.username,
        target.password,
      );
      const res = await api.checkProxy(targetUrl, target.checker_url || null, target.id, "local");
      setSavedCheck(res);
    } catch (e) {
      setError(say(e));
    } finally {
      setChecking(false);
    }
  };

  const runTunnelCheck = async (target: EdgeTunnelEntry) => {
    if (!target.host || !target.port) return;
    setChecking(true);
    setTunnelCheck(null);
    setError(null);
    try {
      const targetUrl = proxyUrl(
        normalizeSupportedKind(target.kind),
        target.host,
        target.port,
        target.username || null,
        target.password || null,
      );
      const res = await api.checkProxy(targetUrl, null, null);
      setTunnelCheck(res);
    } catch (e) {
      setError(say(e));
    } finally {
      setChecking(false);
    }
  };

  const handleDiagnosisCompleted = useCallback(
    (report: Diagnosis) => {
      if (!report.ok || !report.exit.ip) return;
      const synthesized: ProxyCheckState = {
        ok: true,
        ip: report.exit.ip,
        country: report.exit.country ?? undefined,
        city: report.exit.city ?? undefined,
        timezone: report.exit.timezone ?? undefined,
        org: report.exit.org ?? undefined,
        reputation: report.reputation ?? null,
      };
      if (sourceTab === "manual") setManualCheck((prev) => prev ?? synthesized);
      else if (sourceTab === "saved") setSavedCheck((prev) => prev ?? synthesized);
      else if (sourceTab === "tunnel") setTunnelCheck((prev) => prev ?? synthesized);
    },
    [sourceTab],
  );

  const exitKind = useMemo(
    () => resolveAccountExitKind(item.exit, existingProfileProxy),
    [item.exit, existingProfileProxy],
  );

  const existingIsPhoneTunnel = Boolean(
    existingProfileProxy && exitKind === "phone_tunnel",
  );

  const currentExitSummary = useMemo(() => {
    const sn = cleanAccountExitField(item.exit.sn);
    const ip = cleanAccountExitField(item.exit.ip);
    const org = cleanAccountExitField(item.exit.org);
    const city = cleanAccountExitField(item.exit.city);
    const country = cleanAccountExitField(item.exit.country);
    const endpointPart = existingProfileProxy?.host
      ? `${existingProfileProxy.kind}://${existingProfileProxy.host}:${existingProfileProxy.port}`
      : "";

    if (exitKind === "unbound") {
      return {
        tag: "未绑定出口",
        badgeColor: "var(--text-faint)",
        badgeBg: "var(--raised)",
        badgeBorder: "1px solid var(--line-strong)",
        cardBg: "var(--bg)",
        cardBorder: "1px solid var(--line-strong)",
        detail: "当前尚未绑定手机隧道或自定义代理",
      };
    }

    if (exitKind === "phone_tunnel") {
      const scannerSn =
        existingProfileProxy?.username?.match(/scanner\+([A-Z0-9]+)/i)?.[1] ?? "";
      const resolvedSn =
        sn || cleanAccountExitField(existingProfileProxy?.exitSn) || scannerSn;
      const parts = [
        resolvedSn ? `手机设备 SN: ${resolvedSn}` : "",
        ip,
        country,
        city,
        org,
        endpointPart ? `隧道入口 ${endpointPart}` : "",
      ].filter(Boolean);

      if (item.exit.tunnelLost) {
        return {
          tag: "📱 手机代理 · 隧道失联",
          badgeColor: "var(--accent)",
          badgeBg: "var(--accent-dim)",
          badgeBorder: "1px solid var(--accent)",
          cardBg: "rgba(224, 85, 47, 0.08)",
          cardBorder: "1px solid var(--accent)",
          detail: parts.join(" · ") || "已绑定手机反向隧道代理（当前隧道离线）",
        };
      }

      return {
        tag: "📱 手机代理（手机隧道）",
        badgeColor: "#38bdf8",
        badgeBg: "rgba(56, 189, 248, 0.14)",
        badgeBorder: "1px solid rgba(56, 189, 248, 0.5)",
        cardBg: "rgba(56, 189, 248, 0.06)",
        cardBorder: "1px solid rgba(56, 189, 248, 0.38)",
        detail: parts.join(" · ") || "已绑定手机反向隧道代理",
      };
    }

    const customLabel = cleanAccountExitField(existingProfileProxy?.label) || sn;
    const customParts = [
      customLabel && customLabel !== ip ? customLabel : "",
      ip,
      country,
      city,
      org,
      endpointPart ? `代理入口 ${endpointPart}` : "",
    ].filter(Boolean);

    return {
      tag: "🌐 自定义代理",
      badgeColor: "var(--ok)",
      badgeBg: "rgba(76, 175, 125, 0.14)",
      badgeBorder: "1px solid rgba(76, 175, 125, 0.5)",
      cardBg: "rgba(76, 175, 125, 0.06)",
      cardBorder: "1px solid rgba(76, 175, 125, 0.38)",
      detail: customParts.join(" · ") || "已配置自定义代理（已停用手机隧道）",
    };
  }, [item.exit, existingProfileProxy, exitKind]);

  const canSubmit =
    !saving &&
    !checking &&
    (sourceTab === "manual"
      ? manualComplete
      : sourceTab === "saved"
        ? Boolean(selectedSavedProxy)
        : Boolean(selectedTunnel && selectedTunnel.host && Number(selectedTunnel.port) > 0));

  const handleSubmit = async () => {
    setSaving(true);
    setError(null);
    try {
      if (sourceTab === "manual") {
        const trimmedHost = host.trim();
        const numPort = Number(port);
        const trimmedUser = user.trim();
        const trimmedLabel = label.trim();
        const trimmedRotate = rotateUrl.trim();
        const trimmedChecker = checkerUrl.trim();

        const res = await api.accountsSetProxy({
          email: item.email,
          source: "manual",
          label: trimmedLabel || undefined,
          rotateUrl: trimmedRotate || null,
          checkerUrl: trimmedChecker || null,
          allowDynamicIp,
          requireReachable,
          probed:
            manualCheck?.ok && manualCheck.ip
              ? {
                  ip: manualCheck.ip,
                  country: manualCheck.country ?? null,
                  city: manualCheck.city ?? null,
                  org: extractCheckOrg(manualCheck),
                  timezone: manualCheck.timezone ?? null,
                }
              : null,
          proxy: {
            kind,
            host: trimmedHost,
            port: numPort,
            username: trimmedUser,
            password: pass,
            label: trimmedLabel || undefined,
            allowDynamicIp,
            rotateUrl: trimmedRotate || null,
            checkerUrl: trimmedChecker || null,
          },
        });

        let savedToLibraryFlag = false;
        let libraryError: string | null = null;
        if (saveToLibrary) {
          try {
            await api.saveProxy(
              {
                id: "",
                name: trimmedLabel || `${trimmedHost}:${numPort}`,
                kind,
                host: trimmedHost,
                port: numPort,
                username: trimmedUser || null,
                password: pass || null,
                last_country:
                  (manualCheck?.ok ? manualCheck.country : cleanAccountExitField(res.exit?.country)) || null,
                last_ip:
                  (manualCheck?.ok ? manualCheck.ip : cleanAccountExitField(res.exit?.ip)) || null,
                last_timezone: manualCheck?.ok ? (manualCheck.timezone ?? null) : null,
                last_reputation: manualCheck?.ok ? (manualCheck.reputation ?? null) : null,
                rotate_url: trimmedRotate || null,
                checker_url: trimmedChecker || null,
              },
              "local",
            );
            savedToLibraryFlag = true;
          } catch (libErr) {
            libraryError = say(libErr);
          }
        }

        onSaved(res, { savedToLibrary: savedToLibraryFlag, libraryError });
        return;
      }

      if (sourceTab === "saved") {
        if (!selectedSavedProxy) return;
        const normKind = normalizeSupportedKind(selectedSavedProxy.kind);
        const proxyLabel =
          selectedSavedProxy.name.trim() || `${selectedSavedProxy.host}:${selectedSavedProxy.port}`;
        const res = await api.accountsSetProxy({
          email: item.email,
          source: "manual",
          label: proxyLabel,
          rotateUrl: selectedSavedProxy.rotate_url || null,
          checkerUrl: selectedSavedProxy.checker_url || null,
          allowDynamicIp,
          requireReachable,
          probed:
            savedCheck?.ok && savedCheck.ip
              ? {
                  ip: savedCheck.ip,
                  country: savedCheck.country ?? null,
                  city: savedCheck.city ?? null,
                  org: extractCheckOrg(savedCheck),
                  timezone: savedCheck.timezone ?? null,
                }
              : null,
          proxy: {
            kind: normKind,
            host: selectedSavedProxy.host,
            port: Number(selectedSavedProxy.port),
            username: selectedSavedProxy.username ?? "",
            password: selectedSavedProxy.password ?? "",
            label: proxyLabel,
            allowDynamicIp,
            rotateUrl: selectedSavedProxy.rotate_url || null,
            checkerUrl: selectedSavedProxy.checker_url || null,
          },
        });
        onSaved(res);
        return;
      }

      if (sourceTab === "tunnel") {
        if (!selectedTunnel || !selectedTunnel.host || !selectedTunnel.port) return;
        const normKind = normalizeSupportedKind(selectedTunnel.kind);
        const res = await api.accountsSetProxy({
          email: item.email,
          source: "tunnel",
          mode: "clear_manual",
          tunnelSn: selectedTunnel.sn || undefined,
          requireReachable,
          probed:
            tunnelCheck?.ok && tunnelCheck.ip
              ? {
                  ip: tunnelCheck.ip,
                  country: tunnelCheck.country ?? selectedTunnel.region ?? null,
                  city: tunnelCheck.city ?? null,
                  org: extractCheckOrg(tunnelCheck),
                  timezone: tunnelCheck.timezone ?? null,
                }
              : null,
          proxy: {
            kind: normKind,
            host: selectedTunnel.host,
            port: Number(selectedTunnel.port),
            username: selectedTunnel.username || "",
            password: selectedTunnel.password || "",
          },
        });
        onSaved(res);
      }
    } catch (e) {
      setError(say(e));
    } finally {
      setSaving(false);
    }
  };

  const renderCheckFeedback = (
    activeCheck: ProxyCheckState | null,
    currentKind: AccountProxyKind,
    onSwitchSuggestedKind?: (suggested: AccountProxyKind) => void,
    fallbackReputation?: IpReputationReport | null,
  ) => (
    <>
      {activeCheck && (
        <div
          className={activeCheck.ok ? "verdict good" : "verdict bad"}
          style={{ marginTop: "var(--s-2)" }}
        >
          {activeCheck.ok
            ? [
                activeCheck.ip,
                activeCheck.country,
                activeCheck.city,
                activeCheck.timezone,
                typeof activeCheck.ms === "number" ? `${activeCheck.ms} ms` : "",
              ]
                .filter(Boolean)
                .join(" · ")
            : say({
                code: activeCheck.error_code ? `pxc.${activeCheck.error_code}` : null,
                message: activeCheck.error,
                vars: { why: activeCheck.error_detail ?? "" },
              })}
          {activeCheck.ok && activeCheck.checker_country && (
            <div className="small" title={t("px.serverInWhy")}>
              {t("px.serverIn", { country: activeCheck.checker_country })}
            </div>
          )}
        </div>
      )}
      {activeCheck &&
        !activeCheck.ok &&
        activeCheck.suggested_kind &&
        isSupportedAccountProxyKind(activeCheck.suggested_kind) &&
        onSwitchSuggestedKind && (
          <div className="hint" style={{ marginTop: "var(--s-1)" }}>
            {t("px.wrongKind", { kind: activeCheck.suggested_kind, was: currentKind })}
            <button
              type="button"
              className="ghost"
              style={{ marginLeft: "var(--s-2)", whiteSpace: "nowrap" }}
              disabled={checking || saving}
              onClick={() => onSwitchSuggestedKind(normalizeSupportedKind(activeCheck.suggested_kind))}
            >
              {t("px.switchKind", { kind: activeCheck.suggested_kind })}
            </button>
          </div>
        )}
      {activeCheck?.ok && activeCheck.reputation && (
        <div style={{ marginTop: "var(--s-2)" }}>
          <IpReputationPanel reputation={activeCheck.reputation} isZh={isZh} compact />
        </div>
      )}
      {!activeCheck && fallbackReputation && (
        <div style={{ marginTop: "var(--s-2)" }}>
          <IpReputationPanel reputation={fallbackReputation} isZh={isZh} compact />
        </div>
      )}
    </>
  );

  return (
    <div
      className="scrim"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !saving) onClose();
      }}
    >
      <div
        className="modal"
        style={{ width: "min(760px, 94vw)", height: "auto", maxHeight: "90vh" }}
        role="dialog"
        aria-modal="true"
        aria-label={`配置账号出口代理 · ${item.email}`}
      >
        <div className="modalHead" style={{ justifyContent: "space-between", paddingBottom: 10 }}>
          <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
            <h2>
              {exitKind !== "unbound" ? "修改账号出口代理" : "设置账号出口代理"}
            </h2>
            <div
              style={{
                display: "flex",
                alignItems: "center",
                gap: 8,
                flexWrap: "wrap",
                fontSize: 12,
              }}
            >
              <span style={{ fontFamily: "var(--mono)", fontWeight: 600 }}>{item.email}</span>
              <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text-faint)" }}>
                {item.acctId}
              </span>
              {item.device.primaryNativeProfileId && (
                <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text-dim)" }}>
                  设备 {item.device.primaryNativeProfileId}
                </span>
              )}
              {existingProxySource && (
                <span style={{ fontSize: 11, color: "var(--text-faint)" }}>
                  来源：{existingProxySource}
                </span>
              )}
            </div>
          </div>
          <button
            type="button"
            className="ghost"
            style={{ padding: "4px 10px", fontSize: 12 }}
            disabled={saving}
            onClick={onClose}
          >
            关闭
          </button>
        </div>

        {/* Current bound exit summary + explicit tunnel isolation reassurance banner */}
        <div
          style={{
            margin: "0 var(--s-5)",
            display: "flex",
            flexDirection: "column",
            gap: 8,
          }}
        >
          <div
            style={{
              padding: "8px 12px",
              borderRadius: "var(--r-sm)",
              border: currentExitSummary.cardBorder,
              background: currentExitSummary.cardBg,
              fontSize: 12,
              display: "flex",
              alignItems: "center",
              justifyContent: "space-between",
              gap: 10,
              flexWrap: "wrap",
            }}
          >
            <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap", minWidth: 0 }}>
              <span
                style={{
                  padding: "2px 8px",
                  borderRadius: 999,
                  fontSize: 11.5,
                  fontWeight: 600,
                  border: currentExitSummary.badgeBorder,
                  background: currentExitSummary.badgeBg,
                  color: currentExitSummary.badgeColor,
                  whiteSpace: "nowrap",
                }}
              >
                {currentExitSummary.tag}
              </span>
              <span style={{ fontFamily: "var(--mono)", color: "var(--text)", wordBreak: "break-all" }}>
                {exitKind === "unbound" && loadingInitial
                  ? "正在读取档案代理…"
                  : `${currentExitSummary.detail}${loadingInitial ? "（正在读取档案连接参数…）" : ""}`}
              </span>
            </div>
            {existingIsPhoneTunnel && existingProfileProxy && sourceTab === "manual" && (
              <button
                type="button"
                className="ghost"
                style={{ padding: "2px 8px", fontSize: 11 }}
                onClick={() => {
                  manualDirtyRef.current = true;
                  applyProfileProxyToManualForm(existingProfileProxy);
                }}
                title="将当前手机隧道连接参数带入下方表单查看"
              >
                带入当前隧道参数
              </button>
            )}
          </div>

          <div
            style={{
              padding: "9px 12px",
              borderRadius: "var(--r-sm)",
              border: "1px solid rgba(76, 175, 125, 0.35)",
              background: "rgba(76, 175, 125, 0.08)",
              color: "var(--text)",
              fontSize: 12,
              lineHeight: 1.5,
            }}
          >
            {exitKind === "phone_tunnel"
              ? "当前该账号使用手机代理（手机反向隧道）。保存下方自定义代理后将直接覆盖该账号设备档案与 Vault 权威出口，后续启动浏览器严格走新代理，不再使用原手机隧道（且代理不通时绝不回退手机隧道或本地直连）。"
              : exitKind === "custom_proxy"
                ? "当前该账号已使用自定义代理（已停用手机隧道）。更新后将继续严格走指定出口，绝不回退手机隧道或本地直连；如需恢复手机反向隧道可切到右侧「切换手机出口隧道」。"
                : "保存自定义代理后将直接写入该账号设备档案与 Vault 权威出口，后续启动浏览器将严格走此代理，不再使用原手机隧道代理（且代理不通时绝不回退手机隧道或本地直连）。"}
          </div>
        </div>

        {/* 3 clean source tabs */}
        <div className="tabs" role="tablist" style={{ marginTop: 10 }}>
          <button
            type="button"
            className="tab"
            role="tab"
            aria-selected={sourceTab === "manual"}
            onClick={() => {
              setSourceTab("manual");
              setError(null);
            }}
          >
            手动填写 / 粘贴代理
          </button>
          <button
            type="button"
            className="tab"
            role="tab"
            aria-selected={sourceTab === "saved"}
            onClick={() => {
              setSourceTab("saved");
              setError(null);
            }}
          >
            从「代理」库选择
          </button>
          <button
            type="button"
            className="tab"
            role="tab"
            aria-selected={sourceTab === "tunnel"}
            onClick={() => {
              setSourceTab("tunnel");
              setError(null);
            }}
          >
            切换手机出口隧道
          </button>
        </div>

        <div className="form" style={{ paddingTop: "var(--s-4)", flex: 1, minHeight: 0 }}>
          {sourceTab === "manual" && (
            <>
              <div className="field">
                <label>协议类型</label>
                <div>
                  <div className="segmented">
                    {ACCOUNT_PROXY_KINDS.map((k) => (
                      <button
                        key={k}
                        type="button"
                        aria-pressed={kind === k}
                        onClick={() => {
                          manualDirtyRef.current = true;
                          setKind(k);
                          kindTouched.current = true;
                          setSniffed(null);
                          setManualCheck(null);
                        }}
                      >
                        {k}
                      </button>
                    ))}
                  </div>
                  {sniffed && <div className="hint">{t("px.kindSniffed", { kind: sniffed })}</div>}
                </div>
              </div>

              <div className="field">
                <label htmlFor="acct-px-host">代理地址</label>
                <div>
                  <div className="row">
                    <input
                      id="acct-px-host"
                      value={host}
                      autoFocus
                      placeholder="主机 / IP（支持直接粘贴 ip:port:user:pass 或 socks5://... 自动拆分）"
                      onChange={(e) => {
                        manualDirtyRef.current = true;
                        setHost(e.target.value);
                        setManualCheck(null);
                      }}
                      onPaste={spreadPastedProxy(
                        (p) => {
                          manualDirtyRef.current = true;
                          kindTouched.current = false;
                          setSniffed(null);
                          setManualCheck(null);
                          setHost(p.host);
                          if (p.port) {
                            setPort(p.port);
                            setUser(p.username ?? "");
                            setPass(p.password ?? "");
                          } else {
                            if (p.username !== undefined) setUser(p.username);
                            if (p.password !== undefined) setPass(p.password);
                          }
                          if (p.kind && isSupportedAccountProxyKind(p.kind)) {
                            setKind(normalizeSupportedKind(p.kind));
                          }
                        },
                        (k) => {
                          if (kindTouched.current) return;
                          setKind(normalizeSupportedKind(k));
                          setSniffed(k);
                          setManualCheck(null);
                        },
                      )}
                    />
                    <input
                      style={{ width: 96 }}
                      value={port}
                      placeholder="1080"
                      inputMode="numeric"
                      onChange={(e) => {
                        manualDirtyRef.current = true;
                        setPort(e.target.value.replace(/\D/g, ""));
                        setManualCheck(null);
                      }}
                    />
                    <button
                      type="button"
                      style={{ whiteSpace: "nowrap" }}
                      disabled={checking || saving || !manualComplete}
                      onClick={() => void runManualCheck()}
                    >
                      {checking ? "检测中…" : "检测出口"}
                    </button>
                    <button
                      type="button"
                      className="ghost"
                      style={{ whiteSpace: "nowrap" }}
                      disabled={checking || saving || !manualComplete}
                      onClick={() =>
                        setDiagnoseTarget({
                          url: buildManualUrl(),
                          checkerUrl: checkerUrl.trim() || null,
                          proxy: null,
                        })
                      }
                    >
                      网络诊断
                    </button>
                  </div>
                  <p className="hint">
                    支持在主机框一键粘贴 <code className="mono">ip:port:user:pass</code>、
                    <code className="mono">socks5://user:pass@host:port</code>、
                    <code className="mono">user:pass@host:port</code> 或{" "}
                    <code className="mono">host:port</code>，自动拆分协议、端口与账号密码并嗅探协议。
                  </p>
                  {renderCheckFeedback(manualCheck, kind, (suggested) => {
                    setKind(suggested);
                    setSniffed(null);
                    void runManualCheck(suggested);
                  })}
                </div>
              </div>

              <div className="field">
                <label htmlFor="acct-px-user">认证凭据</label>
                <div>
                  <div className="row">
                    <input
                      id="acct-px-user"
                      value={user}
                      placeholder="用户名（可选）"
                      autoComplete="off"
                      onChange={(e) => {
                        manualDirtyRef.current = true;
                        setUser(e.target.value);
                        setManualCheck(null);
                      }}
                    />
                    <input
                      value={pass}
                      type={showPass ? "text" : "password"}
                      placeholder="密码（可选）"
                      autoComplete="off"
                      onChange={(e) => {
                        manualDirtyRef.current = true;
                        setPass(e.target.value);
                        setManualCheck(null);
                      }}
                    />
                    <button
                      type="button"
                      className="ghost"
                      style={{ whiteSpace: "nowrap" }}
                      onClick={() => setShowPass((v) => !v)}
                    >
                      {showPass ? "隐藏" : "显示"}
                    </button>
                  </div>
                </div>
              </div>

              <div className="field">
                <label htmlFor="acct-px-label">标识名称</label>
                <div>
                  <input
                    id="acct-px-label"
                    value={label}
                    placeholder={
                      host.trim()
                        ? `如：US-静态住宅（留空默认显示 ${kind}-${host.trim()}:${port || "1080"} 或出口 IP）`
                        : "可选，显示在账号列表「出口隧道」列的标识名"
                    }
                    onChange={(e) => {
                      manualDirtyRef.current = true;
                      setLabel(e.target.value);
                    }}
                  />
                </div>
              </div>

              <div className="field">
                <label htmlFor="acct-px-rotate">IP 轮换链接</label>
                <div>
                  <input
                    id="acct-px-rotate"
                    value={rotateUrl}
                    autoComplete="off"
                    placeholder="https://provider.example/rotate?key=…（可选）"
                    onChange={(e) => {
                      manualDirtyRef.current = true;
                      setRotateUrl(e.target.value);
                    }}
                  />
                </div>
              </div>

              <div className="field">
                <label htmlFor="acct-px-checker">检测接口</label>
                <div>
                  <input
                    id="acct-px-checker"
                    value={checkerUrl}
                    autoComplete="off"
                    placeholder="默认（ipinfo.io + DB-IP，可选自定义出口检测 URL）"
                    onChange={(e) => {
                      manualDirtyRef.current = true;
                      setCheckerUrl(e.target.value);
                    }}
                  />
                </div>
              </div>

              <div className="field" style={{ marginBottom: 0 }}>
                <label>保存与护栏</label>
                <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      style={{ width: 14, height: 14, accentColor: "var(--accent)", margin: 0, flex: "0 0 auto" }}
                      checked={saveToLibrary}
                      onChange={(e) => setSaveToLibrary(e.target.checked)}
                    />
                    <span>同时保存到「代理」库，方便其他环境复用</span>
                  </label>

                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      style={{ width: 14, height: 14, accentColor: "var(--accent)", margin: 0, flex: "0 0 auto" }}
                      checked={allowDynamicIp}
                      onChange={(e) => setAllowDynamicIp(e.target.checked)}
                    />
                    <span>允许动态住宅 IP 跨城市漂移（跳过启动时同城强锁）</span>
                  </label>

                  <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
                    <input
                      type="checkbox"
                      style={{ width: 14, height: 14, accentColor: "var(--accent)", margin: 0, flex: "0 0 auto" }}
                      checked={requireReachable}
                      onChange={(e) => setRequireReachable(e.target.checked)}
                    />
                    <span>保存前验证代理连通性</span>
                  </label>
                </div>
              </div>
            </>
          )}

          {sourceTab === "saved" && (
            <>
              <div className="field">
                <label htmlFor="acct-saved-proxy">选择已存代理</label>
                <div>
                  {loadingSaved ? (
                    <p className="hint">正在读取本地「代理」库…</p>
                  ) : savedProxies.length === 0 ? (
                    <div
                      style={{
                        padding: "10px 12px",
                        borderRadius: "var(--r-sm)",
                        border: "1px solid var(--line-strong)",
                        background: "var(--bg)",
                        fontSize: 12,
                        display: "flex",
                        alignItems: "center",
                        justifyContent: "space-between",
                        gap: 10,
                        flexWrap: "wrap",
                      }}
                    >
                      <span style={{ color: "var(--text-dim)" }}>
                        本地「代理」库暂无可用的 SOCKS5 / HTTP / HTTPS 代理。
                      </span>
                      <button
                        type="button"
                        className="ghost"
                        style={{ padding: "3px 9px", fontSize: 12 }}
                        onClick={() => setSourceTab("manual")}
                      >
                        去手动填写 / 粘贴 →
                      </button>
                    </div>
                  ) : (
                    <>
                      <div className="row">
                        <Select
                          id="acct-saved-proxy"
                          value={selectedProxyId}
                          searchable
                          searchPlaceholder="搜索代理名称 / 国家 / IP / 端口…"
                          emptySearchText="没有匹配的已保存代理"
                          onChange={(e) => {
                            setSelectedProxyId(e.target.value);
                            setSavedCheck(null);
                          }}
                        >
                          {savedProxies.map((p) => (
                            <option key={p.id} value={p.id}>
                              {countryPrefix(p.last_country)}
                              {p.name} · {p.kind}://{p.host}:{p.port}
                              {p.last_ip ? ` (${p.last_ip})` : ""}
                            </option>
                          ))}
                        </Select>
                        <button
                          type="button"
                          className="ghost"
                          style={{ whiteSpace: "nowrap" }}
                          disabled={loadingSaved || checking || saving}
                          onClick={() => void loadSavedProxies()}
                        >
                          刷新列表
                        </button>
                      </div>
                      <p className="hint">
                        选中后会将该代理连接参数直接写入此账号的设备档案与 Vault 权威出口，与原代理库条目解耦独立生效。
                      </p>
                    </>
                  )}
                </div>
              </div>

              {selectedSavedProxy && (
                <>
                  <div className="field">
                    <label>代理预览与检测</label>
                    <div>
                      <div
                        style={{
                          padding: "10px 12px",
                          borderRadius: "var(--r-sm)",
                          border: "1px solid var(--line-strong)",
                          background: "var(--bg)",
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                          flexWrap: "wrap",
                        }}
                      >
                        <div style={{ display: "flex", flexDirection: "column", gap: 3, minWidth: 0 }}>
                          <div style={{ fontWeight: 600, fontSize: 12.5 }}>
                            {countryPrefix(selectedSavedProxy.last_country)}
                            {selectedSavedProxy.name}
                          </div>
                          <div className="mono" style={{ fontSize: 12, color: "var(--text-dim)" }}>
                            {selectedSavedProxy.kind}://{selectedSavedProxy.host}:{selectedSavedProxy.port}
                            {selectedSavedProxy.username ? ` · 用户 ${selectedSavedProxy.username}` : " · 免密"}
                          </div>
                          {(selectedSavedProxy.last_ip || selectedSavedProxy.last_timezone) && (
                            <div style={{ fontSize: 11, color: "var(--text-faint)" }}>
                              上次记录：
                              {[
                                selectedSavedProxy.last_ip,
                                selectedSavedProxy.last_country,
                                selectedSavedProxy.last_timezone,
                              ]
                                .filter(Boolean)
                                .join(" · ")}
                            </div>
                          )}
                        </div>
                        <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                          <button
                            type="button"
                            disabled={checking || saving}
                            onClick={() => void runSavedCheck(selectedSavedProxy)}
                          >
                            {checking ? "检测中…" : "检测出口"}
                          </button>
                          <button
                            type="button"
                            className="ghost"
                            disabled={checking || saving}
                            onClick={() =>
                              setDiagnoseTarget({
                                url: proxyUrl(
                                  normalizeSupportedKind(selectedSavedProxy.kind),
                                  selectedSavedProxy.host,
                                  selectedSavedProxy.port,
                                  selectedSavedProxy.username,
                                  selectedSavedProxy.password,
                                ),
                                checkerUrl: selectedSavedProxy.checker_url || null,
                                proxy: {
                                  id: selectedSavedProxy.id,
                                  name: selectedSavedProxy.name,
                                  kind: selectedSavedProxy.kind,
                                  display: `${selectedSavedProxy.host}:${selectedSavedProxy.port}`,
                                  country: selectedSavedProxy.last_country,
                                  last_ip: selectedSavedProxy.last_ip,
                                  last_timezone: selectedSavedProxy.last_timezone,
                                  last_reputation: selectedSavedProxy.last_reputation,
                                },
                              })
                            }
                          >
                            网络诊断
                          </button>
                          <button
                            type="button"
                            className="ghost"
                            onClick={() => {
                              manualDirtyRef.current = true;
                              setKind(normalizeSupportedKind(selectedSavedProxy.kind));
                              setHost(selectedSavedProxy.host);
                              setPort(String(selectedSavedProxy.port));
                              setUser(selectedSavedProxy.username ?? "");
                              setPass(selectedSavedProxy.password ?? "");
                              setLabel(selectedSavedProxy.name);
                              setRotateUrl(selectedSavedProxy.rotate_url ?? "");
                              setCheckerUrl(selectedSavedProxy.checker_url ?? "");
                              setManualCheck(savedCheck);
                              setSourceTab("manual");
                            }}
                          >
                            转入手动微调
                          </button>
                        </div>
                      </div>
                      {renderCheckFeedback(
                        savedCheck,
                        normalizeSupportedKind(selectedSavedProxy.kind),
                        undefined,
                        selectedSavedProxy.last_reputation,
                      )}
                    </div>
                  </div>

                  <div className="field" style={{ marginBottom: 0 }}>
                    <label>护栏选项</label>
                    <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
                      <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          style={{ width: 14, height: 14, accentColor: "var(--accent)", margin: 0, flex: "0 0 auto" }}
                          checked={allowDynamicIp}
                          onChange={(e) => setAllowDynamicIp(e.target.checked)}
                        />
                        <span>允许动态住宅 IP 跨城市漂移（跳过启动时同城强锁）</span>
                      </label>
                      <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          style={{ width: 14, height: 14, accentColor: "var(--accent)", margin: 0, flex: "0 0 auto" }}
                          checked={requireReachable}
                          onChange={(e) => setRequireReachable(e.target.checked)}
                        />
                        <span>保存前验证代理连通性</span>
                      </label>
                    </div>
                  </div>
                </>
              )}
            </>
          )}

          {sourceTab === "tunnel" && (
            <>
              <div className="field">
                <label htmlFor="acct-tunnel-select">在线手机隧道</label>
                <div>
                  <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 8 }}>
                    <button
                      type="button"
                      className="ghost"
                      style={{ padding: "4px 10px", fontSize: 12 }}
                      disabled={loadingTunnels || checking || saving}
                      onClick={() => void loadEdgeTunnels()}
                    >
                      {loadingTunnels ? "正在扫描 phone-edge…" : "重新扫描在线隧道"}
                    </button>
                    <span style={{ fontSize: 12, color: "var(--text-faint)" }}>
                      {loadingTunnels ? "" : `当前在线 ${tunnels.length} 条`}
                    </span>
                  </div>

                  {tunnelsError && (
                    <div
                      style={{
                        padding: "10px 12px",
                        borderRadius: "var(--r-sm)",
                        border: "1px solid var(--warn)",
                        background: "var(--raised)",
                        fontSize: 12,
                        lineHeight: 1.55,
                        marginBottom: 8,
                        display: "flex",
                        flexDirection: "column",
                        gap: 6,
                      }}
                    >
                      <div style={{ color: "var(--warn)", fontWeight: 600 }}>{tunnelsError}</div>
                      <div style={{ color: "var(--text-dim)" }}>
                        说明：<code className="mono">phone-edge</code> 网关运行在远端 <code className="mono">tp5</code> 上，Mac 本机通过本地 SSH 端口转发{" "}
                        <code className="mono">127.0.0.1:18083</code>（launchd 服务 <code className="mono">com.pojia.edge-fwd</code>）访问在线手机隧道列表。
                      </div>
                      <div style={{ color: "var(--text)" }}>
                        如要改用你自己的静态/住宅 IP 代理，无需开启 phone-edge，直接切到左侧「手动填写 / 粘贴代理」或「从代理库选择」保存即可覆盖原手机代理。
                      </div>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap", marginTop: 2 }}>
                        <button
                          type="button"
                          className="ghost"
                          style={{ padding: "3px 9px", fontSize: 11.5 }}
                          onClick={() => {
                            setSourceTab("manual");
                            setError(null);
                          }}
                        >
                          去手动填写 / 粘贴代理 →
                        </button>
                        <button
                          type="button"
                          className="ghost"
                          style={{ padding: "3px 9px", fontSize: 11.5 }}
                          onClick={() => {
                            setSourceTab("saved");
                            setError(null);
                          }}
                        >
                          从代理库选择 →
                        </button>
                      </div>
                    </div>
                  )}

                  {tunnels.length > 0 && (
                    <Select
                      id="acct-tunnel-select"
                      value={selectedTunnelKey}
                      searchable
                      searchPlaceholder="搜索隧道 SN / 区域 / 端口…"
                      emptySearchText="没有匹配的在线手机隧道"
                      onChange={(e) => {
                        setSelectedTunnelKey(e.target.value);
                        setTunnelCheck(null);
                      }}
                    >
                      {tunnels.map((entry, idx) => {
                        const key = tunnelOptionKey(entry, idx);
                        return (
                          <option key={key} value={key}>
                            {countryPrefix(entry.region ?? null)}
                            {entry.sn || "未命名隧道"} · {(entry.kind || "socks5").toLowerCase()}://
                            {entry.host}:{entry.port}
                            {entry.region ? ` · ${entry.region}` : ""}
                          </option>
                        );
                      })}
                    </Select>
                  )}

                  <p className="hint">
                    切换回手机出口隧道将自动清除该账号的自定义手动代理标记（<code className="mono">.manual-proxy.json</code>），恢复由{" "}
                    <code className="mono">phone-edge</code> 手机反向隧道提供出口。
                  </p>
                </div>
              </div>

              {selectedTunnel && (
                <>
                  <div className="field">
                    <label>隧道检测</label>
                    <div>
                      <div
                        style={{
                          padding: "10px 12px",
                          borderRadius: "var(--r-sm)",
                          border: "1px solid var(--line-strong)",
                          background: "var(--bg)",
                          display: "flex",
                          alignItems: "center",
                          justifyContent: "space-between",
                          gap: 10,
                          flexWrap: "wrap",
                        }}
                      >
                        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                          <div style={{ fontFamily: "var(--mono)", fontWeight: 600, fontSize: 12.5 }}>
                            {countryPrefix(selectedTunnel.region ?? null)}
                            {selectedTunnel.sn || `${selectedTunnel.host}:${selectedTunnel.port}`}
                          </div>
                          <div className="mono" style={{ fontSize: 12, color: "var(--text-dim)" }}>
                            {(selectedTunnel.kind || "socks5").toLowerCase()}://{selectedTunnel.host}:
                            {selectedTunnel.port}
                            {selectedTunnel.username ? ` · ${selectedTunnel.username}` : ""}
                          </div>
                        </div>
                        <div style={{ display: "flex", gap: 6 }}>
                          <button
                            type="button"
                            disabled={checking || saving}
                            onClick={() => void runTunnelCheck(selectedTunnel)}
                          >
                            {checking ? "检测中…" : "检测出口"}
                          </button>
                          {selectedTunnel.host && selectedTunnel.port && (
                            <button
                              type="button"
                              className="ghost"
                              disabled={checking || saving}
                              onClick={() =>
                                setDiagnoseTarget({
                                  url: proxyUrl(
                                    normalizeSupportedKind(selectedTunnel.kind),
                                    selectedTunnel.host!,
                                    selectedTunnel.port!,
                                    selectedTunnel.username || null,
                                    selectedTunnel.password || null,
                                  ),
                                  checkerUrl: null,
                                  proxy: null,
                                })
                              }
                            >
                              网络诊断
                            </button>
                          )}
                        </div>
                      </div>
                      {renderCheckFeedback(tunnelCheck, normalizeSupportedKind(selectedTunnel.kind))}
                    </div>
                  </div>

                  <div className="field" style={{ marginBottom: 0 }}>
                    <label>连通校验</label>
                    <div>
                      <label style={{ display: "flex", alignItems: "center", gap: 8, fontSize: 12.5, cursor: "pointer" }}>
                        <input
                          type="checkbox"
                          style={{ width: 14, height: 14, accentColor: "var(--accent)", margin: 0, flex: "0 0 auto" }}
                          checked={requireReachable}
                          onChange={(e) => setRequireReachable(e.target.checked)}
                        />
                        <span>保存前验证代理连通性</span>
                      </label>
                    </div>
                  </div>
                </>
              )}
            </>
          )}
        </div>

        <div className="modalFoot">
          {error && <span className="error" style={{ flex: 1, minWidth: 0 }}>{error}</span>}
          {!error && <div className="spacer" />}
          <button type="button" className="ghost" disabled={saving} onClick={onClose}>
            取消
          </button>
          <button
            type="button"
            className="primary"
            disabled={!canSubmit}
            onClick={() => void handleSubmit()}
          >
            {saving
              ? requireReachable
                ? "正在验证并保存…"
                : "正在保存…"
              : sourceTab === "tunnel"
                ? "切换到所选手机隧道"
                : sourceTab === "saved"
                  ? "绑定所选代理并保存"
                  : "保存自定义代理"}
          </button>
        </div>
      </div>

      {diagnoseTarget && (
        <NetworkReport
          url={diagnoseTarget.url}
          proxy={diagnoseTarget.proxy}
          checkerUrl={diagnoseTarget.checkerUrl}
          onClose={() => setDiagnoseTarget(null)}
          onCompleted={handleDiagnosisCompleted}
        />
      )}
    </div>
  );
}
