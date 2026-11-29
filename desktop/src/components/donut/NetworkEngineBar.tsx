// SPDX-License-Identifier: AGPL-3.0-or-later
// xfrpc-ios (NexusEdge netd) Network Engine Control Panel
// Exposes Proxy engine selection, DoT DNS disguise, UDP / TCP<->UDP (0xF1/0xF2) controls, and live active relay ports.

import { useCallback, useEffect, useState } from "react";
import { api, type SuiteNetworkConfig, type SuiteNetworkStatus } from "../../api";
import { Select } from "../Select";

export function NetworkEngineBar({ isZh }: { isZh: boolean }) {
  const [status, setStatus] = useState<SuiteNetworkStatus | null>(null);
  const [draft, setDraft] = useState<SuiteNetworkConfig | null>(null);
  const [saving, setSaving] = useState(false);
  const [savedToast, setSavedToast] = useState(false);
  const [expanded, setExpanded] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const res = await api.suiteNetworkStatus();
      setStatus(res);
      setDraft((prev) => prev ?? res.defaults);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = window.setInterval(() => void refresh(), 5000);
    return () => window.clearInterval(timer);
  }, [refresh]);

  const saveConfig = async (next: SuiteNetworkConfig) => {
    setDraft(next);
    setSaving(true);
    setError(null);
    try {
      const res = await api.suiteSaveNetworkDefaults(next);
      setDraft(res.defaults);
      setStatus((prev) => (prev ? { ...prev, defaults: res.defaults } : prev));
      setSavedToast(true);
      window.setTimeout(() => setSavedToast(false), 1800);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  };

  if (!status || !draft) return null;

  const netdReady = status.netd.available;
  const dohReady = Boolean(status.netd.dohAvailable);
  const shortCommit = status.netd.linkedCommit ? status.netd.linkedCommit.slice(0, 8) : null;
  const activeCount = status.active_relays.length;

  return (
    <section className="netdCard">
      <div className="netdHead">
        <div className="netdTitleGroup">
          <span className={`netdDot ${netdReady ? "ok" : "warn"}`} />
          <div>
            <div className="netdTitleRow">
              <strong>
                {isZh ? "xfrpc-ios (netd) 代理 · 私有加密 DNS · TCP↔UDP 引擎" : "xfrpc-ios (netd) Proxy · Private Encrypted DNS · TCP↔UDP"}
              </strong>
              <span className="netdPill ok">
                {netdReady
                  ? (isZh ? `原生 C23 netd${shortCommit ? ` @ ${shortCommit}` : ""}` : `Native netd${shortCommit ? ` @ ${shortCommit}` : ""}`)
                  : (isZh ? "Node 中继模式" : "Node Relay")}
              </span>
              <span className="netdPill accent">SOCKS5 TCP+UDP</span>
              <span className="netdPill blue">
                {dohReady
                  ? (isZh ? "私有加密 DNS (nexus-doh + DoT)" : "Private DNS (nexus-doh + DoT)")
                  : "DoT RFC 7858"}
              </span>
              {draft.tcp2udp_enable && <span className="netdPill purple">0xF1/0xF2 TCP↔UDP</span>}
              {activeCount > 0 && (
                <span className="netdPill">
                  {isZh ? `${activeCount} 个活动隧道` : `${activeCount} active`}
                </span>
              )}
            </div>
            <div className="muted small">
              {isZh
                ? "自动链接 xfrpc-ios 编译产物；每个环境拉起独立回环混合代理与自建私有加密 DNS（nexus-doh RFC 8484 + DoT RFC 7858，严格经由代理出口隧道加密解析，零本地 ISP 泄漏）。"
                : "Auto-linked from xfrpc-ios; spawns an isolated loopback mixed proxy and private encrypted DNS (nexus-doh RFC 8484 + DoT RFC 7858) tunnelled strictly through the profile proxy."}
            </div>
          </div>
        </div>
        <div className="netdHeadActions">
          {savedToast && <span className="netdSaved">{isZh ? "已保存（下次打开环境生效）" : "Saved"}</span>}
          <button type="button" className="ghost" onClick={() => setExpanded((v) => !v)}>
            {expanded ? (isZh ? "收起配置" : "Collapse") : (isZh ? "展开配置" : "Configure")}
          </button>
        </div>
      </div>

      {error && <div className="warn small" style={{ marginTop: 8 }}>{error}</div>}

      {expanded && (
        <>
          <div className="netdGrid">
            <label className="netdField">
              <span>{isZh ? "代理核心引擎" : "Proxy Engine"}</span>
              <Select
                value={draft.engine}
                disabled={saving}
                onChange={(e) => void saveConfig({ ...draft, engine: e.target.value as SuiteNetworkConfig["engine"] })}
              >
                <option value="xfrpc-netd" disabled={!netdReady}>
                  {isZh ? "xfrpc-ios 原生 netd（推荐 · 4 插件全开）" : "xfrpc-ios native netd (Recommended)"}
                </option>
                <option value="node-relay">
                  {isZh ? "纯 Node.js SOCKS5/HTTP 中继" : "Pure Node.js SOCKS5/HTTP Relay"}
                </option>
              </Select>
            </label>

            <label className="netdField">
              <span>{isZh ? "DNS 伪装策略 (DoT Fail-Closed)" : "DNS Disguise (DoT)"}</span>
              <Select
                value={draft.dns_disguise}
                disabled={saving}
                onChange={(e) => void saveConfig({ ...draft, dns_disguise: e.target.value })}
              >
                {status.dns_presets.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.label}
                  </option>
                ))}
              </Select>
            </label>

            <label className="netdField">
              <span>{isZh ? "UDP 代理 / WebRTC 模式" : "UDP / WebRTC Mode"}</span>
              <Select
                value={draft.udp_mode}
                disabled={saving}
                onChange={(e) => void saveConfig({ ...draft, udp_mode: e.target.value as SuiteNetworkConfig["udp_mode"] })}
              >
                <option value="socks5-udp">
                  {isZh ? "SOCKS5 UDP ASSOCIATE + WebRTC 中继防泄漏" : "SOCKS5 UDP ASSOCIATE + WebRTC Guard"}
                </option>
                <option value="udp-over-tcp">
                  {isZh ? "UDP-over-TCP (0xF1/0xF2 TCP↔UDP 隧道)" : "UDP-over-TCP (0xF1/0xF2)"}
                </option>
                <option value="block-udp">
                  {isZh ? "严格阻断直连 UDP（仅 TCP/Relay）" : "Block Direct UDP (TCP/Relay Only)"}
                </option>
              </Select>
            </label>

            <label className="netdField">
              <span>{isZh ? "出口协议族 (Egress)" : "Egress Family"}</span>
              <Select
                value={draft.egress}
                disabled={saving}
                onChange={(e) => void saveConfig({ ...draft, egress: e.target.value as SuiteNetworkConfig["egress"] })}
              >
                <option value="prefer_v4">{isZh ? "优先 IPv4 (prefer_v4)" : "Prefer IPv4"}</option>
                <option value="v4">{isZh ? "严格 IPv4 (v4)" : "Strict IPv4"}</option>
                <option value="prefer_v6">{isZh ? "优先 IPv6 (prefer_v6)" : "Prefer IPv6"}</option>
                <option value="v6">{isZh ? "严格 IPv6 (v6)" : "Strict IPv6"}</option>
              </Select>
            </label>
          </div>

          <div className="netdSubRow">
            <label className="row" style={{ gap: 8 }}>
              <input
                type="checkbox"
                style={{ width: 14, height: 14, accentColor: "var(--accent)" }}
                checked={draft.tcp2udp_enable}
                disabled={saving}
                onChange={(e) => void saveConfig({ ...draft, tcp2udp_enable: e.target.checked })}
              />
              <span className="small">
                {isZh
                  ? "启用每环境独立 TCP↔UDP 转换端口（兼容 xfrpc-ios 0xF1 UDP_CONN / 0xF2 UDP_MUX 帧协议）"
                  : "Enable per-profile TCP↔UDP converter port (xfrpc-ios 0xF1/0xF2 framing)"}
              </span>
            </label>

            <div className="netdSplitInput" style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 8, width: "100%" }}>
              <input
                value={draft.dns_custom_servers || ""}
                placeholder={
                  isZh
                    ? "可选：自定义私有加密 DNS（DoH https://dns.yourdomain/dns-query 或 DoT IP:853#SNI，逗号分隔）"
                    : "Optional private encrypted DNS (DoH https://.../dns-query or DoT IP:853#SNI)"
                }
                onChange={(e) => setDraft({ ...draft, dns_custom_servers: e.target.value })}
                onBlur={() => {
                  if ((draft.dns_custom_servers || "") !== (status.defaults.dns_custom_servers || "")) {
                    void saveConfig(draft);
                  }
                }}
              />
              <input
                value={draft.dns_custom_ca_file || ""}
                placeholder={
                  isZh
                    ? "可选：私有加密 DNS 根证书绝对路径 (/path/to/ca.pem)"
                    : "Optional private DNS CA PEM absolute path (/path/to/ca.pem)"
                }
                onChange={(e) => setDraft({ ...draft, dns_custom_ca_file: e.target.value })}
                onBlur={() => {
                  if ((draft.dns_custom_ca_file || "") !== (status.defaults.dns_custom_ca_file || "")) {
                    void saveConfig(draft);
                  }
                }}
              />
            </div>

            <div className="netdSplitInput">
              <input
                value={draft.dns_split_rules}
                placeholder={isZh ? "可选 Split-DNS 分流规则，如 *.internal->127.0.0.1:5353" : "Optional split_dns rules"}
                onChange={(e) => setDraft({ ...draft, dns_split_rules: e.target.value })}
                onBlur={() => {
                  if (draft.dns_split_rules !== status.defaults.dns_split_rules) {
                    void saveConfig(draft);
                  }
                }}
              />
            </div>
          </div>

          {status.active_relays.length > 0 && (
            <div className="netdActiveList">
              {status.active_relays.map((r) => (
                <div key={r.profile_id} className="netdRelayItem">
                  <strong>{r.profile_name}</strong>
                  <span className="mono small">SOCKS5/HTTP 127.0.0.1:{r.proxy_port}</span>
                  {r.doh_port && <span className="mono small">Private DoH 127.0.0.1:{r.doh_port}</span>}
                  {r.dns_stub_port && <span className="mono small">DoT Stub 127.0.0.1:{r.dns_stub_port}</span>}
                  {r.tcp2udp_port && <span className="mono small">TCP↔UDP 127.0.0.1:{r.tcp2udp_port}</span>}
                  <span className="muted small">
                    {r.engine} · {r.dns_mode || r.dns_disguise} · {r.upstream_mode}
                  </span>
                </div>
              ))}
            </div>
          )}
        </>
      )}
    </section>
  );
}
