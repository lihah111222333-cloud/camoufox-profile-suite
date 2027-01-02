// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useEffect, useLayoutEffect, useRef, useState } from "react";
import { flag } from "../flag";
import { canManage, managed } from "../localProfile";
import { useI18n } from "../i18n";
import { Icon, IconButton } from "./Icon";
import type { Me, Profile } from "../api";
import {
  DEFAULT_PROFILE_SORT,
  isProfileActive,
  PROFILE_SORT_KEYS,
  PROFILE_SORT_STORAGE_KEY,
  profileSerialNumber,
  resolveProfileAccountEntries,
  type CloudProfileRow,
  type ProfileSortKey,
} from "../profileList";
import { platformOf } from "../platform";
import { assess } from "../consistency";
import { isSuggested, statusHue } from "../status";
import { sortRows, useSort } from "../sort";
import { useWhenStyle, when } from "../when";
import { SortTh } from "./SortTh";
import { proxyActionKey, proxyExit, proxyReputation, type ProxyAction } from "../proxyAction";
import { api } from "../api";
import { computeLiveTotp, type LiveTotp } from "../totp";
import { IpReputationPill } from "./IpReputationBadge";
import { isQrSupportedProxyKind } from "../proxyQr";

function accountPlatformPillStyle(platform: string): {
  background: string;
  color: string;
  border: string;
} {
  const key = platform.trim().toLowerCase();
  if (key === "google" || key === "gmail") {
    return { background: "rgba(59, 130, 246, 0.16)", color: "#93c5fd", border: "1px solid rgba(59, 130, 246, 0.35)" };
  }
  if (key === "claude" || key === "anthropic") {
    return { background: "rgba(217, 119, 87, 0.18)", color: "#fdba74", border: "1px solid rgba(217, 119, 87, 0.4)" };
  }
  if (key === "gpt" || key === "chatgpt" || key === "openai") {
    return { background: "rgba(16, 185, 129, 0.16)", color: "#6ee7b7", border: "1px solid rgba(16, 185, 129, 0.36)" };
  }
  if (key === "proton" || key === "protonmail") {
    return { background: "rgba(139, 92, 246, 0.16)", color: "#c4b5fd", border: "1px solid rgba(139, 92, 246, 0.36)" };
  }
  if (key === "github") {
    return { background: "rgba(148, 163, 184, 0.16)", color: "#cbd5e1", border: "1px solid rgba(148, 163, 184, 0.35)" };
  }
  return { background: "rgba(20, 184, 166, 0.14)", color: "#5eead4", border: "1px solid rgba(20, 184, 166, 0.34)" };
}

function formatRevealedVtPreview(rt: string): string {
  const s = rt.trim();
  if (s.length <= 22) return s;
  return `${s.slice(0, 12)}…${s.slice(-6)}`;
}

function LiveTotpBadge({
  secret,
  copied,
  isZh,
  onCopy,
}: {
  secret: string;
  copied: boolean;
  isZh: boolean;
  onCopy: (code: string) => void;
}) {
  const [totp, setTotp] = useState<LiveTotp | null>(null);
  useEffect(() => {
    let alive = true;
    const tick = () => {
      void computeLiveTotp(secret).then((res) => {
        if (alive) setTotp(res);
      });
    };
    tick();
    const id = window.setInterval(tick, 1000);
    return () => {
      alive = false;
      window.clearInterval(id);
    };
  }, [secret]);

  if (!totp) return null;
  const urgent = totp.remaining <= 6;
  return (
    <button
      type="button"
      className={`totpCellBtn${urgent ? " urgent" : ""}`}
      title={isZh ? "点击复制当前 6 位 2FA 动态验证码" : "Click to copy live 6-digit 2FA code"}
      onClick={() => onCopy(totp.code)}
    >
      <span className="totpCellTag">2FA</span>
      <span className="mono totpCellCode">{totp.code.slice(0, 3)} {totp.code.slice(3)}</span>
      <span className="mono totpCellRem">{copied ? (isZh ? "已复制" : "Copied") : `${totp.remaining}s`}</span>
    </button>
  );
}

type SortKey = ProfileSortKey;

/** Every row's controls follow the permissions the SERVER resolved. Hiding a
 *  button is presentation, not protection — the server refuses regardless — but
 *  showing a control that will always fail is its own kind of lie.
 *
 *  In local mode there are no permissions to resolve, and the state that
 *  matters is different: not "who holds this" but "is it open right now". */
/** Is this profile open on THIS machine, right now?
 *
 *  Two different questions behind one answer, and which one applies depends on
 *  where the profile lives. A local profile is open when its browser process is
 *  running here, which the agent reports. A team profile is open when the
 *  server's lock is held by this user ON THIS MACHINE — matching on the user
 *  alone was wrong, because the same person signed in on a laptop and a desktop
 *  would see the laptop's live lock labelled "open here", with a Close button
 *  that worked and released a lock whose browser was still running elsewhere.
 *
 *  Exported because the window outside this table needs the same answer — a
 *  notice about a launch has to stop being shown when that launch has ended —
 *  and two spellings of "is it open" would drift the first time one changed. */
export function isOpenHere(
  p: Profile,
  where: { local: boolean; userId?: string; machine: string },
): boolean {
  // By where the profile lives, as the comment says, and not by the shell's
  // mode: connected to a server, a profile of this machine's was asked about
  // its (absent) lock, so one that was running showed Free and Open
  // (14.10.2026).
  if (where.local || p.origin === "local") return p.running;
  return (
    p.lock !== null &&
    p.lock.user_id === where.userId &&
    p.lock.machine_name === where.machine
  );
}

/** 5.4 MB, 820 KB: one decimal under ten, none above. */
function formatSize(bytes: number): string {
  if (bytes < 1024 * 1024) return `${Math.max(1, Math.round(bytes / 1024))} KB`;
  const mb = bytes / (1024 * 1024);
  return `${mb < 10 ? mb.toFixed(1) : Math.round(mb)} MB`;
}

export function ProfileTable({
  profiles: given,
  cloudProfiles = [],
  onCloudConsole,
  onPullCloudProfile,
  pullingCloudIds,
  allProfiles,
  me,
  thisMachine,
  local,
  busy,
  launching,
  onLaunch,
  onStop,
  onEdit,
  onEditDisplay,
  onEditProxy,
  onCheckProxy,
  onRotateProxy,
  onProxyQr,
  proxyActions,
  onDelete,
  onExtensions,
  onShare,
  onNetwork,
  onClone,
  personas,
  sharing,
  selected,
  onToggle,
  onToggleAll,
  showProject,
}: {
  profiles: Profile[];
  cloudProfiles?: CloudProfileRow[];
  onCloudConsole?: () => void;
  onPullCloudProfile?: (p: CloudProfileRow) => void;
  pullingCloudIds?: Set<string>;
  /** Full unfiltered profiles list for cross-profile consistency checks (e.g. same-account country conflict). */
  allProfiles?: Profile[];
  me: Me | null;
  thisMachine: string;
  local: boolean;
  busy: boolean;
  /** Profiles whose launch is in flight: only their own buttons wait. */
  launching?: Set<string>;
  onLaunch: (p: Profile, force?: boolean) => void;
  onStop: (p: Profile) => void;
  /** Local mode only: with a server, editing belongs where the permissions
   *  live, and that screen does not exist yet. */
  onEdit?: (p: Profile) => void;
  onEditDisplay?: (p: Profile) => void;
  /** Opens the profile editor on its saved-proxy tab. */
  onEditProxy?: (p: Profile) => void;
  /** Checks the proxy assigned to a visible profile. */
  onCheckProxy?: (p: Profile) => void;
  onRotateProxy?: (p: Profile) => void;
  /** Opens a scannable mobile QR code modal for the profile's proxy. */
  onProxyQr?: (p: Profile) => void;
  proxyActions?: Map<string, ProxyAction>;
  onDelete?: (p: Profile) => void;
  /** Extensions and disk usage — the two things beside the browser data. */
  onExtensions?: (p: Profile) => void;
  /** Give someone access to this one profile. On the row, in words, because
   *  as an unlabelled icon that appeared only once a row was ticked nobody
   *  found it -- the owner asked where it was (08.10.2026). Absent when there
   *  is no server to share through. */
  onShare?: (p: Profile) => void;
  /** What network this profile is on, step by step. Opens from the proxy cell. */
  onNetwork?: (p: Profile) => void;
  /** Copies of this one — the same dialog the selection bar opens (5.24). */
  onClone?: (p: Profile) => void;
  /** The catalogue's persona ids, so a row on a persona that no longer exists
   *  says so before Open is pressed. Null while unknown. */
  personas?: Set<string> | null;
  /** Profile id → how many profiles come out of the same exit (consistency.ts). */
  sharing?: Map<string, number>;
  selected: Set<string>;
  onToggle: (id: string) => void;
  onToggleAll: () => void;
  /** Shown when the list spans projects — inside one, the column would repeat
   *  the same value on every row. */
  showProject: boolean;
}) {
  const { t, resolved } = useI18n();
  const isZh = resolved === "zh";
  const [whenStyle] = useWhenStyle();
  const [revealedPass, setRevealedPass] = useState<Set<string>>(() => new Set());
  const [copiedCell, setCopiedCell] = useState<string | null>(null);
  const [autofillingKey, setAutofillingKey] = useState<string | null>(null);
  const [translateBadge, setTranslateBadge] = useState<Record<string, string>>({});
  const [cameraTestBadge, setCameraTestBadge] = useState<Record<string, string>>({});
  const copyCell = (key: string, value: string) => {
    void navigator.clipboard?.writeText(value).catch(() => {});
    setCopiedCell(key);
    window.setTimeout(() => setCopiedCell((cur) => (cur === key ? null : cur)), 1400);
  };
  const triggerAutofill = async (
    profileId: string,
    field: "email" | "password" | "totp" | "rt",
    entryId?: string,
  ) => {
    const k = `${profileId}:${entryId ?? "primary"}:${field}`;
    setAutofillingKey(k);
    try {
      await api.autofillProfile(profileId, field, entryId);
    } catch {
      // ignore
    } finally {
      window.setTimeout(() => setAutofillingKey((cur) => (cur === k ? null : cur)), 900);
    }
  };
  const triggerTranslate = async (profileId: string) => {
    const k = `${profileId}:translate`;
    if (autofillingKey === k) return;
    setAutofillingKey(k);
    setTranslateBadge((prev) => ({ ...prev, [profileId]: isZh ? "⏳ 翻译中" : "⏳ Translating" }));
    try {
      const res = await api.translateProfilePage(profileId, "zh-CN");
      const pages = res.pageCount ?? 1;
      let doneText = isZh ? "⚠ 未更改" : "⚠ Unchanged";
      if (res.partial) doneText = isZh ? "⚠ 部分失败" : "⚠ Partial";
      else if (res.mode === "empty") doneText = isZh ? "⚠ 无网页" : "⚠ Empty";
      else if (res.mode === "already_zh") doneText = isZh ? "✓ 已是中文" : "✓ Chinese";
      else if (res.mode === "restored" && res.translatedCount > 0)
        doneText = isZh ? `↩ 还原${pages}页` : `↩ Restored ${pages}`;
      else if (res.mode === "translated" && res.translatedCount > 0)
        doneText = isZh ? `✓ 已译${pages}页` : `✓ Translated ${pages}`;
      setTranslateBadge((prev) => ({ ...prev, [profileId]: doneText }));
    } catch {
      setTranslateBadge((prev) => ({ ...prev, [profileId]: isZh ? "⚠ 失败" : "⚠ Failed" }));
    } finally {
      setAutofillingKey((cur) => (cur === k ? null : cur));
      window.setTimeout(() => {
        setTranslateBadge((prev) => {
          if (!prev[profileId]) return prev;
          const next = { ...prev };
          delete next[profileId];
          return next;
        });
      }, 1600);
    }
  };
  const triggerCameraTest = async (p: Profile) => {
    const k = `${p.id}:camtest`;
    if (autofillingKey === k) return;
    setAutofillingKey(k);
    setCameraTestBadge((prev) => ({ ...prev, [p.id]: isZh ? "⏳ 打开中" : "⏳ Opening" }));
    try {
      const res = await fetch("/api/camera/test-page", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ profileId: p.id, profile: p.name })
      });
      const body = await res.json().catch(() => ({}));
      const text = res.ok && body?.ok !== false
        ? (isZh ? "✓ 测试页已开" : "✓ Opened")
        : (body?.message || (isZh ? "⚠ 失败" : "⚠ Failed"));
      setCameraTestBadge((prev) => ({ ...prev, [p.id]: text }));
    } catch {
      setCameraTestBadge((prev) => ({ ...prev, [p.id]: isZh ? "⚠ 失败" : "⚠ Failed" }));
    } finally {
      setAutofillingKey((cur) => (cur === k ? null : cur));
      window.setTimeout(() => {
        setCameraTestBadge((prev) => {
          if (!prev[p.id]) return prev;
          const next = { ...prev };
          delete next[p.id];
          return next;
        });
      }, 2200);
    }
  };
  const togglePass = (id: string) => {
    setRevealedPass((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };
  // Marked whenever there IS a server and the row is not on it.
  //
  // The first rule was "only when the list holds both kinds", and it was wrong
  // the moment somebody signed up: a brand new organisation has no profiles, so
  // the list was entirely local, nothing was marked, and the one row on screen
  // gave no hint that it was invisible to the team. The question the badge
  // answers is "is this on the server", and that question exists as soon as
  // there is a server.
  const hasServer = !local;

  // Sorted here, before windowing, so the window is a slice of the sorted
  // list. Selection is by id, so a re-sort keeps what was ticked.
  const sort = useSort<SortKey>(PROFILE_SORT_STORAGE_KEY, PROFILE_SORT_KEYS, DEFAULT_PROFILE_SORT);
  const profiles = sortRows([...cloudProfiles, ...given], sort, (p, key) => {
    switch (key) {
      case "serial":
        return [profileSerialNumber(p), p.name, p.id];
      case "name":
        return [p.name, profileSerialNumber(p)];
      case "account": {
        const firstEmail = resolveProfileAccountEntries(p)[0]?.email ?? p.account_email ?? "";
        return [firstEmail, p.name];
      }
      case "project":
        return [p.project_name, p.name];
      case "proxy": {
        if (p.origin === "cloud") return [null, p.proxy_label, p.name];
        // Exit country first, then the saved label that identifies it.
        const action = p.proxy && (p.origin === "local" || p.origin === "team")
          ? proxyActions?.get(proxyActionKey(p.origin, p.proxy.id))
          : undefined;
        const exit = proxyExit(action, { country: p.proxy?.country, ip: p.proxy?.last_ip });
        return [exit?.country, p.proxy?.name || p.proxy?.display, p.name];
      }
      case "status": {
        // The account's stage first: that is what a farm sorts by. Then
        // open here, in use elsewhere, idle.
        if (p.origin === "cloud") return [(p.status ?? "").trim().toLowerCase(), isProfileActive(p) ? 1 : 2, p.name];
        const open = isOpenHere(p, { local, userId: me?.user_id, machine: thisMachine });
        return [(p.status ?? "").trim().toLowerCase(), open ? 0 : p.lock ? 1 : 2, p.name];
      }
      case "lastOpened":
        return p.last_opened_at ? Date.parse(p.last_opened_at) : null;
    }
  });

  // Windowing (docs/16 5.8). Measured before it was written: a full render
  // of 2 000 rows cost ~120 ms and 4 MB of DOM, and the list re-renders on
  // every 5-second poll. Below WINDOW_FROM rows nothing changes — a short
  // list is rendered whole, so it cannot jitter. Above it, only the rows in
  // view plus a buffer are rendered, with two spacer rows holding the scroll
  // height. Row height is an estimate corrected from what is on screen;
  // rows differ by a tags line or a stage pill, so the estimate is an
  // average, and the buffer absorbs the difference.
  const tableRef = useRef<HTMLTableElement>(null);
  const [rowHeight, setRowHeight] = useState(58);
  const [range, setRange] = useState({ start: 0, end: WINDOW_FROM });
  const windowed = profiles.length > WINDOW_FROM;
  useEffect(() => {
    if (!windowed) return;
    const scroller = tableRef.current?.parentElement;
    if (!scroller) return;
    const update = () => {
      const top = scroller.scrollTop;
      const view = scroller.clientHeight || 600;
      const start = Math.max(0, Math.floor(top / rowHeight) - BUFFER);
      const end = Math.min(profiles.length, Math.ceil((top + view) / rowHeight) + BUFFER);
      setRange((r) => (r.start === start && r.end === end ? r : { start, end }));
    };
    update();
    scroller.addEventListener("scroll", update, { passive: true });
    const ro = new ResizeObserver(update);
    ro.observe(scroller);
    return () => {
      scroller.removeEventListener("scroll", update);
      ro.disconnect();
    };
  }, [windowed, rowHeight, profiles.length]);
  useLayoutEffect(() => {
    if (!windowed) return;
    // Correct the estimate from the rows actually on screen.
    const rows = tableRef.current?.querySelectorAll<HTMLTableRowElement>("tbody tr[data-row]");
    if (!rows || rows.length === 0) return;
    let sum = 0;
    rows.forEach((r) => (sum += r.getBoundingClientRect().height));
    const avg = sum / rows.length;
    if (avg > 20 && Math.abs(avg - rowHeight) > 2) setRowHeight(avg);
  });

  if (profiles.length === 0) {
    return <p className="empty pad">{t("row.emptyProject")}</p>;
  }

  const visible = windowed ? profiles.slice(range.start, range.end) : profiles;
  const selectedCount = given.filter(p => selected.has(p.id)).length;
  const columns = 7 + (showProject ? 1 : 0);

  return (
    <table className="grid" ref={tableRef}>
      <thead>
        <tr>
          <th className="checkCol">
            <input
              type="checkbox"
              aria-label={cloudProfiles.length ? (isZh ? "全选本机环境" : "Select all local profiles") : "select all"}
              disabled={!given.length}
              checked={selectedCount > 0 && selectedCount === given.length}
              // Neither on nor off: some rows are picked. Without this the box
              // reads as "nothing selected" while a bulk action is armed.
              ref={(el) => {
                if (el) el.indeterminate = selectedCount > 0 && selectedCount < given.length;
              }}
              onChange={onToggleAll}
            />
          </th>
          <th
            aria-sort={
              sort.key === "serial" || sort.key === "name"
                ? (sort.dir === "asc" ? "ascending" : "descending")
                : "none"
            }
          >
            <div className="sortHeadGroup">
              <button
                type="button"
                className={`sortHead${sort.key === "serial" ? " on" : ""}`}
                title={
                  isZh
                    ? (sort.key === "serial" && sort.dir === "asc"
                        ? "当前：按编号从小到大（点击切换从大到小）"
                        : "按编号排序（默认从大到小，点击切换从小到大）")
                    : (sort.key === "serial" && sort.dir === "asc"
                        ? "Sorted by # ascending (click for descending)"
                        : "Sort by # (default descending; click for ascending)")
                }
                onClick={() => sort.click("serial", "desc")}
              >
                {isZh ? "编号" : "#"}
                <span className="sortArrow" aria-hidden="true">
                  {sort.key === "serial" ? (sort.dir === "asc" ? "▲" : "▼") : "▼"}
                </span>
              </button>
              <span className="sortHeadSep" aria-hidden="true">/</span>
              <button
                type="button"
                className={`sortHead${sort.key === "name" ? " on" : ""}`}
                onClick={() => sort.click("name", "asc")}
              >
                {t("col.name")}
                <span className="sortArrow" aria-hidden="true">
                  {sort.key === "name" ? (sort.dir === "asc" ? "▲" : "▼") : "▲"}
                </span>
              </button>
            </div>
          </th>
          <SortTh k="account" sort={sort}>{isZh ? "账号 / 密码 / 2FA / VT" : "Accounts / 2FA / VT"}</SortTh>
          {/* Only when the list spans projects. Inside one project the column
              would repeat the same value on every row. */}
          {showProject && <SortTh k="project" sort={sort}>{t("col.project")}</SortTh>}
          <SortTh k="proxy" sort={sort}>{t("col.proxy")}</SortTh>
          <SortTh k="status" sort={sort}>{t("col.status")}</SortTh>
          <SortTh k="lastOpened" sort={sort} first="desc">{t("col.lastOpened")}</SortTh>
          <th />
        </tr>
      </thead>
      <tbody>
        {windowed && range.start > 0 && (
          <tr aria-hidden="true" style={{ height: range.start * rowHeight }}>
            <td colSpan={columns} style={{ padding: 0, border: 0 }} />
          </tr>
        )}
        {visible.map((p) => {
          if (p.origin === "cloud") {
            const lastOpened = p.last_opened_at ? when(p.last_opened_at, whenStyle, resolved) : null;
            const pulling = pullingCloudIds?.has(p.id) ?? false;
            return (
              <tr key={p.id} data-row data-origin="cloud">
                <td className="checkCol" />
                <td>
                  <div className="name">
                    {p.serial_number != null && <span className="serialBadge">#{p.serial_number}</span>}
                    {p.name}
                    <span className="mark tag navPillKey">{isZh ? "仅云端" : "Cloud only"}</span>
                  </div>
                  {p.tags.length > 0 && <div className="tags">{p.tags.map(tag => <span key={tag}>{tag}</span>)}</div>}
                  {p.notes && <div className="muted small" style={{ overflowWrap: "anywhere" }}>{isZh ? "备注: " : "Note: "}{p.notes}</div>}
                </td>
                <td>
                  {(() => {
                    const cloudEntries = resolveProfileAccountEntries(p);
                    if (cloudEntries.length > 1) {
                      return (
                        <div style={{ display: "flex", flexDirection: "column", gap: 3 }}>
                          {cloudEntries.map((ce, cIdx) => {
                            const pillLabel = ce.platform.trim() || `#${cIdx + 1}`;
                            const pStyle = accountPlatformPillStyle(ce.platform);
                            return (
                              <div key={`${p.id}:cloud:${ce.id || cIdx}`} style={{ display: "flex", alignItems: "center", gap: 5, flexWrap: "wrap" }}>
                                <span
                                  style={{
                                    padding: "1px 6px",
                                    borderRadius: 999,
                                    fontSize: 10.5,
                                    fontWeight: 600,
                                    ...pStyle,
                                  }}
                                >
                                  {pillLabel}
                                </span>
                                <span className="small">{ce.email || "—"}</span>
                              </div>
                            );
                          })}
                        </div>
                      );
                    }
                    return p.account_email || cloudEntries[0]?.email || "—";
                  })()}
                </td>
                {showProject && <td>{p.project_name || "—"}</td>}
                <td className="mono small">{p.proxy_label || "—"}</td>
                <td>
                  {p.running ? <span className="state lock">{isZh ? "云端运行中" : "Running in cloud"}</span>
                    : p.local_session_active ? <span className="state lock">{isZh ? "设备占用中" : "In use on a device"}</span>
                    : p.local_session_active === false ? <span className="state free">{t("row.idle")}</span> : "—"}
                  {p.status && <div className="stage">{isSuggested(p.status) ? t(`status.${p.status.trim().toLowerCase()}` as never) : p.status}</div>}
                </td>
                <td className="muted small">
                  {lastOpened ? <span title={lastOpened.title}>{lastOpened.text}</span> : "—"}
                </td>
                <td className="actions">
                  <div className="rowActions">
                    {onPullCloudProfile && (
                      <button
                        type="button"
                        disabled={pulling}
                        title={
                          isZh
                            ? "将该云端环境的配置、代理与浏览器数据 Zstd 压缩下载并导入本机"
                            : "Download and import this cloud profile into local Studio"
                        }
                        onClick={() => onPullCloudProfile(p)}
                      >
                        {pulling
                          ? (isZh ? "同步中…" : "Syncing…")
                          : (isZh ? "⬇ 同步到本地" : "⬇ Sync to Local")}
                      </button>
                    )}
                    {onCloudConsole && (
                      <button type="button" className="ghost" onClick={onCloudConsole}>
                        {isZh ? "云端控制台" : "Cloud Console"}
                      </button>
                    )}
                  </div>
                </td>
              </tr>
            );
          }
          const canLaunch = p.permissions.includes("launch");
          const canForce = p.permissions.includes("manage_access");
          const canReveal = p.permissions.includes("reveal_secrets");
          const canDelete = p.permissions.includes("delete_profile");
          const canEdit = p.permissions.includes("edit_profile");
          const proxyAction = p.proxy && (p.origin === "local" || p.origin === "team")
            ? proxyActions?.get(proxyActionKey(p.origin, p.proxy.id))
            : undefined;
          const check = proxyAction?.action === "check" ? proxyAction : undefined;
          const rotation = proxyAction?.action === "rotate" ? proxyAction : undefined;
          const canCheckProxy = (p.origin === "local" || p.origin === "team")
            && (p.origin === "local" || me?.role === "owner" || me?.role === "admin");
          const canRotateProxy = p.origin === "local" && !!p.proxy?.has_rotation && canEdit;
          const checkLabel = check?.status === "pending" ? t("px.checking") : t("px.check");
          const checkTitle = check?.status === "ok"
            ? t("px.checkOk", { ms: check.ms ?? 0 })
            : check?.status === "error"
              ? check.error ?? t("px.checkBad")
              : checkLabel;
          const rotationLabel = rotation?.status === "pending" ? t("px.rotating") : t("px.rotateNow");
          const rotationTitle = rotation?.status === "error"
              ? rotation.error ?? t("px.rotateFailed")
              : rotationLabel;
          const exit = proxyExit(proxyAction, { country: p.proxy?.country, ip: p.proxy?.last_ip });
          const rep = proxyReputation(proxyAction, p.proxy?.last_reputation ?? null);
          const locked = p.lock !== null;
          const open = isOpenHere(p, { local, userId: me?.user_id, machine: thisMachine });
          const starting = launching?.has(p.id) ?? false;
          // What the row says about itself (docs/12 B). A red verdict disables
          // Open with the reason: the contradiction is the ban, not the
          // fingerprint, and a warning that scrolls past is not a guard.
          const shared = sharing?.get(p.id) ?? 0;
          const verdict = assess(p, personas ?? null, allProfiles ?? given);
          const verdictText = [
            ...verdict.notes.map((n) => t(n.key, n.vars)),
            ...(verdict.customNotes?.map((cn) => (isZh ? cn.zh : cn.en)) ?? []),
          ].join(" · ");

          return (
            <tr key={p.id} data-row className={selected.has(p.id) ? "picked" : undefined}>
              <td className="checkCol">
                <input
                  type="checkbox"
                  aria-label={p.name}
                  checked={selected.has(p.id)}
                  onChange={() => onToggle(p.id)}
                />
              </td>
              <td>
                <div className="name">
                  {/* Where the profile opens, as a two-letter badge in the
                      platform's colour, so a list of forty scans by platform.
                      Derived from the start URLs, never fetched: see
                      platform.ts for why a favicon request would be a leak. */}
                  {(() => {
                    const pl = platformOf(p.start_urls);
                    return pl ? (
                      <span
                        className="platform"
                        title={pl.name}
                        style={{ background: `hsl(${pl.hue} 45% 30%)`, color: `hsl(${pl.hue} 80% 88%)` }}
                      >
                        {pl.mark}
                      </span>
                    ) : null;
                  })()}
                  {p.serial_number != null && (
                    <span className="serialBadge" title={isZh ? `环境编号 #${p.serial_number}` : `Profile #${p.serial_number}`}>
                      #{p.serial_number}
                    </span>
                  )}
                  {p.name}
                  {/* Only the local ones are marked, and only when the list is
                      mixed. Connected to a server, every row without this badge
                      is the team's; on a machine with no server every row would
                      carry it, which is noise rather than information. */}
                  {/* Marks rather than words. A row is read at a glance and a
                      list of them is read as a column, so two glyphs in a fixed
                      place carry more than two labels of different lengths
                      pushing the name around. Both keep their sentence on
                      hover. */}
                  {hasServer && p.origin === "local" && (
                    <span className="mark" title={t("col.onlyHereWhy")}>
                      <Icon name="laptop" size={13} />
                    </span>
                  )}
                  {p.shared_with > 0 && (
                    <span
                      className="mark"
                      title={t("col.sharedWith", { n: String(p.shared_with) })}
                    >
                      <Icon name="people" size={13} />
                      <span className="markN">{p.shared_with}</span>
                    </span>
                  )}
                  {/* The consistency verdict, only when there is one to give.
                      A tick on every consistent row would be a column of
                      ticks; silence is the tick. */}
                  {verdict.level !== "ok" && (
                    <span className={`mark verdict ${verdict.level}`} title={verdictText}>
                      <Icon name="alert" size={13} />
                    </span>
                  )}
                </div>
                {onEditDisplay && managed(p) && canEdit && (
                  <button type="button" className="ghost" style={{ padding: "2px 0", fontSize: 12 }}
                    disabled={busy || !canManage(p, "edit", starting)}
                    title={starting || locked || open ? t("row.closeFirst") : undefined}
                    onClick={() => onEditDisplay(p)}>
                    {isZh ? "名称与分组" : "Name & project"}
                  </button>
                )}
                {p.tags.length > 0 && (
                  <div className="tags">{p.tags.map((t) => <span key={t}>{t}</span>)}</div>
                )}
                {p.notes && p.notes.trim() && (
                  <div
                    className="muted small"
                    title={p.notes}
                    style={{
                      marginTop: 4,
                      whiteSpace: "pre-wrap",
                      wordBreak: "break-word",
                      cursor: onEdit && canEdit ? "pointer" : undefined,
                    }}
                    onClick={onEdit && canEdit ? () => onEdit(p) : undefined}
                  >
                    {isZh ? "备注: " : "Note: "}{p.notes}
                  </div>
                )}
                {open && (
                  <div style={{ marginTop: 6 }}>
                    <button
                      type="button"
                      disabled={autofillingKey === `${p.id}:camtest`}
                      style={{
                        background: "#e8720c",
                        color: "#fff",
                        border: "none",
                        fontWeight: 600,
                        padding: "3px 10px",
                        fontSize: 12,
                        borderRadius: 6
                      }}
                      title={isZh ? "在运行中的环境打开摄像头自检页（http://127.0.0.1:18080/）" : "Open camera self-test page in this running browser"}
                      onClick={() => void triggerCameraTest(p)}
                    >
                      {cameraTestBadge[p.id] || (isZh ? "📷 摄像头自检" : "📷 Camera Test")}
                    </button>
                  </div>
                )}
              </td>
              <td>
                {(() => {
                  const entries = resolveProfileAccountEntries(p);
                  const allowSecretReveal = p.origin === "local" || canReveal;
                  if (entries.length === 0) {
                    return onEdit && canEdit ? (
                      <button
                        type="button"
                        className="acctEmptyBtn"
                        disabled={busy}
                        onClick={() => onEdit(p)}
                      >
                        {isZh ? "+ 填写账号" : "+ Add account"}
                      </button>
                    ) : (
                      <span className="dim">—</span>
                    );
                  }
                  const multi = entries.length > 1;
                  return (
                    <div className="acctCell" style={{ gap: multi ? 6 : 4, maxWidth: 280 }}>
                      {entries.map((entry, idx) => {
                        const entryId = entry.id || `acct-${idx + 1}`;
                        const entryKey = `${p.id}:${entryId}`;
                        const pwRevealKey = `${entryKey}:pw`;
                        const rtRevealKey = `${entryKey}:rt`;
                        const pwRevealed = revealedPass.has(pwRevealKey);
                        const rtRevealed = revealedPass.has(rtRevealKey);
                        const pillLabel = entry.platform.trim() || (multi ? `#${idx + 1}` : "");
                        const pillStyle = pillLabel ? accountPlatformPillStyle(entry.platform) : null;
                        const hasRawPw = Boolean(entry.password && entry.password !== "••••••••");
                        const hasRawTotp = Boolean(entry.totp && entry.totp !== "••••••••");
                        const hasRawRt = Boolean(entry.rt && entry.rt !== "••••••••");

                        return (
                          <div
                            key={entryKey}
                            style={
                              multi
                                ? {
                                    display: "flex",
                                    flexDirection: "column",
                                    gap: 3,
                                    padding: "5px 7px",
                                    borderRadius: 7,
                                    border: "1px solid var(--line)",
                                    background: "color-mix(in srgb, var(--raised) 70%, transparent)",
                                  }
                                : { display: "flex", flexDirection: "column", gap: 4 }
                            }
                          >
                            {(pillLabel || entry.email) && (
                              <div style={{ display: "flex", alignItems: "center", gap: 5, minWidth: 0 }}>
                                {pillLabel && pillStyle && (
                                  <span
                                    style={{
                                      flexShrink: 0,
                                      padding: "1px 6px",
                                      borderRadius: 999,
                                      fontSize: 10.5,
                                      fontWeight: 700,
                                      lineHeight: 1.4,
                                      ...pillStyle,
                                    }}
                                  >
                                    {pillLabel}
                                  </span>
                                )}
                                {entry.email && (
                                  <button
                                    type="button"
                                    className="acctEmailBtn"
                                    style={pillLabel ? { marginLeft: 0, minWidth: 0 } : { minWidth: 0 }}
                                    title={isZh ? "点击复制账号/邮箱" : "Click to copy account"}
                                    onClick={() => copyCell(`e:${entryKey}`, entry.email)}
                                  >
                                    <span className="acctEmailText">{entry.email}</span>
                                    {copiedCell === `e:${entryKey}` && (
                                      <span className="acctCopied">{isZh ? "已复制" : "Copied"}</span>
                                    )}
                                  </button>
                                )}
                              </div>
                            )}

                            {entry.password && (
                              <div className="acctPassRow">
                                <span className="mono acctPassMask">
                                  {allowSecretReveal && hasRawPw && pwRevealed ? entry.password : "••••••••"}
                                </span>
                                {allowSecretReveal && hasRawPw && (
                                  <>
                                    <button
                                      type="button"
                                      className="acctMiniBtn"
                                      onClick={() => togglePass(pwRevealKey)}
                                    >
                                      {pwRevealed ? (isZh ? "隐藏" : "Hide") : (isZh ? "显示" : "Show")}
                                    </button>
                                    <button
                                      type="button"
                                      className="acctMiniBtn"
                                      onClick={() => copyCell(`p:${entryKey}`, entry.password!)}
                                    >
                                      {copiedCell === `p:${entryKey}` ? (isZh ? "已复制" : "Copied") : (isZh ? "复制" : "Copy")}
                                    </button>
                                  </>
                                )}
                              </div>
                            )}

                            {allowSecretReveal && hasRawTotp && (
                              <LiveTotpBadge
                                secret={entry.totp!}
                                copied={copiedCell === `t:${entryKey}`}
                                isZh={isZh}
                                onCopy={(code) => copyCell(`t:${entryKey}`, code)}
                              />
                            )}

                            {entry.rt && (
                              <div className="acctPassRow" style={{ flexWrap: "wrap", rowGap: 3 }}>
                                <span
                                  className="mono"
                                  style={{
                                    padding: "0 5px",
                                    borderRadius: 4,
                                    fontSize: 10.5,
                                    fontWeight: 700,
                                    background: "rgba(139, 92, 246, 0.16)",
                                    border: "1px solid rgba(139, 92, 246, 0.35)",
                                    color: "#c4b5fd",
                                  }}
                                >
                                  VT
                                </span>
                                <span
                                  className="mono acctPassMask"
                                  style={rtRevealed ? { maxWidth: 140 } : undefined}
                                  title={allowSecretReveal && hasRawRt && rtRevealed ? entry.rt : undefined}
                                >
                                  {allowSecretReveal && hasRawRt && rtRevealed
                                    ? formatRevealedVtPreview(entry.rt)
                                    : "••••••••"}
                                </span>
                                {allowSecretReveal && hasRawRt && (
                                  <>
                                    <button
                                      type="button"
                                      className="acctMiniBtn"
                                      onClick={() => togglePass(rtRevealKey)}
                                    >
                                      {rtRevealed ? (isZh ? "隐藏" : "Hide") : (isZh ? "显示" : "Show")}
                                    </button>
                                    <button
                                      type="button"
                                      className="acctMiniBtn"
                                      onClick={() => copyCell(`rt:${entryKey}`, entry.rt!)}
                                    >
                                      {copiedCell === `rt:${entryKey}`
                                        ? (isZh ? "已复制" : "Copied")
                                        : (isZh ? "复制 VT" : "Copy VT")}
                                    </button>
                                  </>
                                )}
                              </div>
                            )}

                            {open && (entry.email || (allowSecretReveal && (hasRawPw || hasRawTotp || hasRawRt))) && (
                              <div className="acctAutofillRow">
                                {entry.email && (
                                  <button
                                    type="button"
                                    className="acctFillBtn"
                                    disabled={autofillingKey === `${p.id}:${entryId}:email`}
                                    title={isZh ? "激活该浏览器窗口并自动粘贴账号" : "Focus browser & paste email"}
                                    onClick={() => void triggerAutofill(p.id, "email", entryId)}
                                  >
                                    {isZh ? "⚡填账号" : "Fill Email"}
                                  </button>
                                )}
                                {allowSecretReveal && hasRawPw && (
                                  <button
                                    type="button"
                                    className="acctFillBtn"
                                    disabled={autofillingKey === `${p.id}:${entryId}:password`}
                                    title={isZh ? "激活该浏览器窗口并自动粘贴密码" : "Focus browser & paste password"}
                                    onClick={() => void triggerAutofill(p.id, "password", entryId)}
                                  >
                                    {isZh ? "⚡填密码" : "Fill Pass"}
                                  </button>
                                )}
                                {allowSecretReveal && hasRawTotp && (
                                  <button
                                    type="button"
                                    className="acctFillBtn accent"
                                    disabled={autofillingKey === `${p.id}:${entryId}:totp`}
                                    title={isZh ? "激活该浏览器窗口并自动粘贴实时 2FA" : "Focus browser & paste live 2FA"}
                                    onClick={() => void triggerAutofill(p.id, "totp", entryId)}
                                  >
                                    {isZh ? "⚡填2FA" : "Fill 2FA"}
                                  </button>
                                )}
                                {allowSecretReveal && hasRawRt && (
                                  <button
                                    type="button"
                                    className="acctFillBtn"
                                    disabled={autofillingKey === `${p.id}:${entryId}:rt`}
                                    title={isZh ? "激活该浏览器窗口并自动粘贴 VT / RT" : "Focus browser & paste VT / RT"}
                                    onClick={() => void triggerAutofill(p.id, "rt", entryId)}
                                  >
                                    {isZh ? "⚡填VT" : "Fill VT"}
                                  </button>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                      {onEdit && canEdit && (
                        <button
                          type="button"
                          className="ghost"
                          disabled={busy}
                          style={{
                            alignSelf: "flex-start",
                            padding: "2px 6px",
                            fontSize: 11,
                            marginTop: 1,
                          }}
                          onClick={() => onEdit(p)}
                        >
                          {isZh ? "+ 添加/编辑账号" : "+ Add / Edit accounts"}
                        </button>
                      )}
                    </div>
                  );
                })()}
              </td>
              {showProject && (
                <td className="muted nowrap">
                  {p.project_name
                    ? <span className="projPill">{p.project_name}</span>
                    : <span className="dim">{t("col.noProject")}</span>}
                </td>
              )}
              <td
                className={p.proxy && onNetwork ? "clickable" : undefined}
                title={p.proxy && onNetwork && !rep ? t("net.current") : undefined}
                onClick={() => p.proxy && onNetwork?.(p)}
              >
                {p.proxy ? (
                  <div className="proxyCell">
                    <div className="proxyLabelRow">
                      {onCheckProxy && canCheckProxy && (
                        <span className={`proxyCheck proxyCheck-${check?.status ?? "idle"}`} onClick={(e) => e.stopPropagation()}>
                          <IconButton
                            icon="probe"
                            label={checkLabel}
                            title={checkTitle}
                            disabled={busy || proxyAction?.status === "pending"}
                            onClick={() => onCheckProxy(p)}
                          />
                        </span>
                      )}
                      {onRotateProxy && canRotateProxy && (
                        <span className={`proxyRotate proxyRotate-${rotation?.status ?? "idle"}`} onClick={(e) => e.stopPropagation()}>
                          <IconButton
                            icon="refresh"
                            label={rotationLabel}
                            title={rotationTitle}
                            disabled={busy || proxyAction?.status === "pending"}
                            onClick={() => onRotateProxy(p)}
                          />
                        </span>
                      )}
                      <div className="proxyLabel" title={p.proxy.name}>
                        {p.proxy.name || p.proxy.display}
                      </div>
                      {onProxyQr && canReveal && isQrSupportedProxyKind(p.proxy.kind) && (
                        <span className="proxyQr" onClick={(e) => e.stopPropagation()}>
                          <IconButton
                            icon="qr"
                            label={isZh ? "手机扫码连接代理" : "Proxy QR code"}
                            title={isZh ? "点击弹出二维码，手机扫码连接该 SOCKS5 代理" : "Show QR code to connect on mobile"}
                            onClick={() => onProxyQr(p)}
                          />
                        </span>
                      )}
                      {onEditProxy && canEdit && (
                        <span className="proxyEdit" onClick={(e) => e.stopPropagation()}>
                          <IconButton icon="pencil" label={t("px.edit")} disabled={busy} onClick={() => onEditProxy(p)} />
                        </span>
                      )}
                    </div>
                    {/* Until the proxy has been checked the line says so: a
                        label alone reads as a broken value rather than a fact
                        not yet known. */}
                    {!exit?.country && !exit?.ip && canReveal && shared < 2 && !check && !rotation && (
                      <div className="muted small">{t("row.proxyUnchecked")}</div>
                    )}
                    {(exit?.country || exit?.ip || !canReveal || shared >= 2) && (
                      <div className="muted small">
                        {exit?.country && <><span className="flag">{flag(exit.country)}</span> {exit.country}</>}
                        {exit?.country && exit?.ip && " · "}
                        {exit?.ip && <span className="mono">{exit.ip}</span>}
                        {!canReveal && <>{(exit?.country || exit?.ip) && " · "}{t("row.masked")}</>}
                        {shared >= 2 && <span>{(exit?.country || exit?.ip || !canReveal) && " · "}{t("row.sharedExit", { n: shared })}</span>}
                      </div>
                    )}
                    {rep ? (
                      <div style={{ marginTop: 3 }}>
                        <IpReputationPill
                          reputation={rep}
                          isZh={isZh}
                          onClick={onNetwork ? () => onNetwork(p) : undefined}
                        />
                      </div>
                    ) : check?.status === "pending" ? (
                      <div style={{ marginTop: 3 }}>
                        <span className="ipRepPill ipRepPill-pending">
                          {isZh ? "⏳ IP 自动检测中…" : "⏳ Checking IP…"}
                        </span>
                      </div>
                    ) : null}
                    {check?.status === "pending" && check.afterRotation && <div className="muted small">{t("px.checking")}</div>}
                    {check?.status === "error" && (
                      <div className="warn small" title={check.error}>
                        {t(check.errorCode === "noIp" ? "px.checkNoIp" : "px.checkBad")}
                      </div>
                    )}
                    {rotation?.status === "error" && (
                      <div className="warn small" title={rotation.error}>{rotation.error ?? t("px.rotateFailed")}</div>
                    )}
                  </div>
                ) : (
                  // Not cosmetic: the agent refuses to launch without one,
                  // unless this profile has been given permission — and then
                  // the row says so, because a profile that goes out from this
                  // machine is the one thing in the list somebody must not
                  // discover by accident.
                  <span className="warn">
                    {p.allow_no_proxy ? t("row.noProxyAllowed") : t("row.noProxy")}
                  </span>
                )}
              </td>
              <td>
                {/* A state, not an instruction.
                    This cell rendered `row.open` — the label on the button two
                    columns to the right — so a profile that was open said
                    "Open" in the column headed Status, next to a Close button.
                    Read as an offer to do something, which is what an
                    imperative is, and it was reported as exactly that: "if it
                    means it is open somewhere, then it is not Open". */}
                {open && <span className="state mineLock">{t("row.openHere")}</span>}
                {!open && locked && (
                  <span className="state lock">
                    {t("row.inUse", { who: p.lock!.user_email, machine: p.lock!.machine_name })}
                  </span>
                )}
                {!open && !locked && <span className="state free">{t("row.idle")}</span>}
                {/* The account's own stage beside the lock's state (5.5).
                    Known stages are translated and coloured; anything else is
                    shown as typed. */}
                {p.status && (() => {
                  const hue = statusHue(p.status);
                  return (
                    <div
                      className="stage"
                      style={hue === null ? undefined : { background: `hsl(${hue} 45% 22%)`, color: `hsl(${hue} 70% 80%)` }}
                    >
                      {isSuggested(p.status) ? t(`status.${p.status.trim().toLowerCase()}` as never) : p.status}
                    </div>
                  );
                })()}
              </td>
              <td className="muted small">
                {/* docs/12: the metric that matters to someone running accounts
                    is which profiles have gone stale. A profile untouched for
                    two months behaves differently from a live one. */}
                {p.last_opened_at
                  ? (() => {
                      const w = when(p.last_opened_at, whenStyle, resolved);
                      return <span title={w.title}>{w.text}</span>;
                    })()
                  : t("row.never")}
                {/* What it weighs where the team keeps it, and on hover what
                    that is. "How big will a profile be, and what goes to the
                    server -- cookies, history?" was a tester's question
                    (08.10.2026); the answer belongs where the profile is. */}
                {p.origin === "team" && p.bundle_bytes != null && (
                  <div title={t("row.onServerWhat")}>
                    {t("row.onServer", { size: formatSize(p.bundle_bytes) })}
                  </div>
                )}
              </td>
              <td className="actions">
                <div className="rowActions">
                {!open && !locked && canLaunch && (() => {
                  const hardBlocked = verdict.level === "block" && (verdict.hardBlock || !verdict.geoMismatch);
                  const geoBlocked = verdict.level === "block" && !hardBlocked && Boolean(verdict.geoMismatch);
                  const btnTitle = hardBlocked
                    ? `${t("row.fixFirst")}: ${verdictText}`
                    : geoBlocked
                      ? (isZh
                        ? `点击选择「同意转换环境」或「不转换打开」 · ${verdictText}`
                        : `Click to convert environment to proxy exit or open without converting · ${verdictText}`)
                      : undefined;
                  return (
                    <button
                      disabled={busy || starting || hardBlocked}
                      title={btnTitle}
                      onClick={() => onLaunch(p)}
                    >
                      {starting ? t("row.opening") : t("row.open")}
                    </button>
                  );
                })()}
                {open && (
                  <>
                    <button
                      type="button"
                      disabled={autofillingKey === `${p.id}:camtest`}
                      style={{ background: "#e8720c", color: "#fff", border: "none", fontWeight: 600 }}
                      title={isZh ? "在运行中的环境新开摄像头自检页（http://127.0.0.1:18080/）" : "Open camera self-test page in this running browser"}
                      onClick={() => void triggerCameraTest(p)}
                    >
                      {cameraTestBadge[p.id] || (isZh ? "📷 摄像头自检" : "📷 Camera Test")}
                    </button>
                    <button
                      type="button"
                      className="ghost"
                      disabled={autofillingKey === `${p.id}:translate`}
                      title={isZh ? "使用 Google 翻译本环境所有已打开的网页为简体中文（再点一次还原）" : "Translate all open web tabs in this profile to Simplified Chinese via Google Translate (click again to restore)"}
                      onClick={() => void triggerTranslate(p.id)}
                    >
                      {translateBadge[p.id] || (isZh ? "🌐 译中文" : "🌐 Translate")}
                    </button>
                    <button className="ghost" disabled={busy} onClick={() => onStop(p)}>
                      {t("row.close")}
                    </button>
                  </>
                )}
                {!open && locked && canForce && (
                  <button className="danger" disabled={busy || starting} onClick={() => onLaunch(p, true)}>
                    {t("row.takeOver")}
                  </button>
                )}
                {!open && locked && !canForce && (
                  <span className="muted small">{t("row.askThem")}</span>
                )}
                {/* Edit and delete are icons; open keeps its word.
                    Three text buttons on every row read as three equal
                    choices, and they are not: opening a profile is what
                    somebody came to do, editing is occasional and deleting is
                    rare and irreversible. The icons carry title and aria-label,
                    so the name is a hover away and a screen reader still gets
                    a word rather than a glyph. */}
                {onShare && (p.origin === "local" || p.permissions.includes("manage_access")) && (
                  <IconButton
                    icon="lock"
                    label={t("row.shareShort")}
                    title={t("row.shareHint")}
                    disabled={busy}
                    onClick={() => onShare(p)}
                  />
                )}
                {onExtensions && canEdit && (
                  <IconButton icon="puzzle" label={t("ext.extensions")} disabled={busy} onClick={() => onExtensions(p)} />
                )}
                {onEdit && canEdit && (
                  <IconButton icon="pencil" label={t("row.edit")} disabled={busy} onClick={() => onEdit(p)} />
                )}
                {onClone && canEdit && (
                  <IconButton icon="copy" label={t("bp.clone")} disabled={busy} onClick={() => onClone(p)} />
                )}
                {onDelete && canDelete && (
                  <IconButton
                    icon="trash"
                    danger
                    label={t("row.delete")}
                    title={open || starting || locked ? t("row.closeFirst") : t("row.delete")}
                    disabled={busy || open || (managed(p) && (!onEditDisplay || !canManage(p, "trash", starting)))}
                    onClick={() => onDelete(p)}
                  />
                )}
                </div>
              </td>
            </tr>
          );
        })}
        {windowed && range.end < profiles.length && (
          <tr aria-hidden="true" style={{ height: (profiles.length - range.end) * rowHeight }}>
            <td colSpan={columns} style={{ padding: 0, border: 0 }} />
          </tr>
        )}
      </tbody>
    </table>
  );
}

/** Lists longer than this are windowed; shorter ones are rendered whole. */
const WINDOW_FROM = 150;
/** Rows rendered beyond each edge of the viewport, so a wheel tick never
 *  reaches a blank row before the next range is set. */
const BUFFER = 12;
