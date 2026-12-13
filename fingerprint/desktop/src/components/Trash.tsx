// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useCallback, useEffect, useState } from "react";
import { api, type Profile } from "../api";
import { useI18n } from "../i18n";
import { useAsk } from "./Ask";
import { withStepUp } from "../stepUp";
import { canManage, deletionPrompt, latestLocalRefresh, localCommitNotice, localProfileFailure, managed, sameLocalTarget, singleLocalMutation, trashRefreshFailure } from "../localProfile";
import { useWhenStyle, when } from "../when";

/** Deleted profiles, and the two things you can do with one.
 *
 *  Deleting hides rather than destroys because a profile holds a warmed
 *  account, and the cost of losing one to a stray click is not symmetric with
 *  the cost of keeping a row nobody wanted. Emptying is the destructive
 *  operation, so it is the one that names what goes: the browser data too. */
export function Trash({ onChanged, localManagement }: { onChanged: () => void; localManagement: boolean }) {
  const { t, say, resolved } = useI18n();
  const zh = resolved === "zh";
  const [whenStyle] = useWhenStyle();
  const [rows, setRows] = useState<Profile[]>([]);
  const [submit] = useState(singleLocalMutation);
  const [beginRefresh] = useState(latestLocalRefresh);
  const [refreshFailed, setRefreshFailed] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // What emptying the trash could not remove. Not `error`, which replaces
  // the whole list: the rows that stayed are the ones the person needs to see.
  const [notice, setNotice] = useState<string | null>(null);
  const { ask, dialog } = useAsk();

  const load = useCallback(async () => {
    // An empty trash and an unreachable one look identical unless the failure
    // is shown. This one hid a deserialisation error for a whole release.
    const latest = beginRefresh();
    try {
      const next = await api.trash();
      if (!latest()) return;
      setRows(next);
      setRefreshFailed(false);
      setError(null);
    } catch {
      if (latest()) setRefreshFailed(true);
    }
  }, [beginRefresh]);

  useEffect(() => {
    void load();
  }, [load]);

  if (error || refreshFailed) {
    return (
      <div className="notice warnBar" role="status">
        {refreshFailed ? trashRefreshFailure(notice, zh) : error}
        <button type="button" onClick={() => void load()}>{t("app.retry")}</button>
      </div>
    );
  }

  if (rows.length === 0) {
    return (
      <div className="tableWrap">
        {dialog}
        {notice && <p role="status">{notice}</p>}
        <p className="empty pad">{t("trash.empty")}</p>
      </div>
    );
  }

  // Everything at once, one confirmation for all of it. Each row still goes
  // through the same purge as its own button, so a team profile this account
  // may not delete is refused by the server and the rest are not held up by
  // it: the ones that failed stay in the list, and the count says how many.
  // The server asks for a code before the first purge at most; it does not
  // ask again for ten minutes (docs/16 5.32), so the rest go straight through.
  const legacy = rows.filter(p => !managed(p));
  const hasManaged = legacy.length !== rows.length;
  const purgeAll = async () => {
    if (!legacy.length) return;
    const go = await ask({
      title: hasManaged ? (zh ? "删除其他未受保护的环境" : "Delete other unprotected profiles") : t("trash.purgeAll"),
      detail: hasManaged
        ? (zh ? `永久删除 ${legacy.length} 个未受保护环境及其浏览数据？操作不可撤销。受保护的本机环境不会被删除。` : `Permanently delete ${legacy.length} unprotected profiles and their browsing data? This cannot be undone. Protected local profiles are excluded.`)
        : t("trash.confirmPurgeAll", { n: legacy.length }),
      confirmLabel: t("ui.deleteForGood"),
      danger: true,
    });
    if (go === null) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    let failed = 0;
    let firstError: unknown = null;
    try {
      for (const p of legacy) {
        try {
          // `true` rather than the purge's own answer, so that null can only
          // mean the code was not given -- then stop rather than ask again
          // for every row.
          const done = await withStepUp(ask, t, async () => {
            await api.purgeProfile(p.id, p.origin);
            return true;
          });
          if (done === null) break;
        } catch (e) {
          failed += 1;
          firstError ??= e;
        }
      }
    } finally {
      await load();
      onChanged();
      setBusy(false);
    }
    if (failed > 0) {
      setNotice(t("trash.purgeAllFailed", { n: failed, reason: say(firstError) }));
    }
  };

  return (
    <>
      {dialog}
      <div className="trashHead">
        <p className="hint" style={{ margin: 0 }}>
          {hasManaged ? (zh ? "受保护的本机环境仅能逐项删除。移入回收站不清除配置、凭据或目录。" : "Protected local profiles require individual deletion. Trash retains settings, credentials and folders.") : t("trash.hint")}
        </p>
        {legacy.length > 0 && <button className="danger" disabled={busy} onClick={() => void purgeAll()}>
          {hasManaged ? (zh ? `删除其他未受保护环境 (${legacy.length})` : `Delete other unprotected profiles (${legacy.length})`) : t("trash.purgeAll")}
        </button>}
      </div>
      {notice && (
        <div className="notice warnBar" role="status" style={{ marginBottom: "var(--s-3)" }}>
          {notice}
        </div>
      )}
      <div className="tableWrap">
        <table className="grid">
          <thead>
            <tr>
              <th>{t("col.name")}</th>
              <th>{t("col.persona")}</th>
              <th>{t("trash.deletedAt")}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((p) => (
              <tr key={p.id}>
                <td>
                  <div className="name">{p.name}</div>
                  {managed(p) && <div className="mono muted small" style={{ userSelect: "text" }}>ID: {p.id}</div>}
                  {managed(p) && <div className="hint">{!localManagement
                    ? (zh ? "需在已解锁的本机管理端操作。" : "Use the unlocked local desktop.")
                    : p.local_purge_pending ? (zh ? "删除未完成，无法还原。请核对后重试永久删除。" : "Deletion incomplete. Restore blocked. Verify and retry deletion.")
                    : p.running || p.lock ? (zh ? "环境正在使用，请先关闭。" : "In use. Close first.")
                    : !p.local_purge_allowed ? (zh ? "缺少目录归属记录。请先还原，再从列表逐项移入回收站。" : "Missing ownership record. Restore first, then move individually to Trash.") : null}</div>}
                  {p.tags.length > 0 && (
                    <div className="tags">{p.tags.map((x) => <span key={x}>{x}</span>)}</div>
                  )}
                </td>
                <td className="mono muted">{p.persona_id}</td>
                <td className="muted small">
                  {(() => {
                    const deletedAt = p.deleted_at ?? (managed(p) ? null : p.last_opened_at);
                    if (!deletedAt) return "—";
                    const w = when(deletedAt, whenStyle, resolved);
                    return <span title={w.title}>{w.text}</span>;
                  })()}
                </td>
                <td className="actions">
                  <div>
                    <button
                      disabled={busy || (managed(p) && (!localManagement || !canManage(p, "restore")))}
                      onClick={() => void submit(async () => {
                        if (busy || (managed(p) && (!localManagement || !canManage(p, "restore")))) return;
                        setBusy(true); setNotice(null);
                        try {
                          const result = await api.restoreProfile(p.id, p.origin);
                          if (managed(p) && result) setNotice(localCommitNotice("restore", result, zh));
                        } catch (err) { setNotice(managed(p) ? localProfileFailure(err, zh) : say(err)); }
                        finally { await load(); setBusy(false); onChanged(); }
                      })}
                    >
                      {t("trash.restore")}
                    </button>
                    <button
                      className="danger"
                      disabled={busy || (managed(p) && (!localManagement || !canManage(p, "purge")))}
                      onClick={async () => {
                        if (managed(p)) {
                          return submit(async () => {
                            if (busy || !localManagement || !canManage(p, "purge")) return;
                            const confirmation = await ask(deletionPrompt(p, true, zh));
                            if (confirmation !== p.id) return;
                            setBusy(true); setNotice(null);
                            try {
                              // A second window may have restored and trashed the same ID during confirmation.
                              const target = (await api.trash()).find(row => row.origin === "local" && row.id === p.id);
                              if (!target || !sameLocalTarget(p, target) || !canManage(target, "purge")) {
                                setNotice(localProfileFailure({ code: "local_profile_invalid" }, zh));
                                return;
                              }
                              const result = await withStepUp(ask, t, () => api.purgeLocalProfile(p.id, confirmation));
                              if (result) setNotice(localCommitNotice("purge", result, zh));
                            } catch (err) { setNotice(localProfileFailure(err, zh)); }
                            finally { await load(); setBusy(false); onChanged(); }
                          });
                        }
                        const go = await ask({
                          title: t("trash.purge"),
                          detail: t("trash.confirmPurge", { name: p.name }),
                          confirmLabel: t("ui.deleteForGood"),
                          danger: true,
                        });
                        if (go === null) return;
                        setBusy(true);
                        setError(null);
                        try {
                          // The server may ask for a code first (docs/16 5.32).
                          const done = await withStepUp(ask, t, () => api.purgeProfile(p.id, p.origin));
                          if (done !== null) {
                            await load();
                            onChanged();
                          }
                        } catch (e) {
                          setError(say(e));
                        } finally {
                          setBusy(false);
                        }
                      }}
                    >
                      {t("trash.purge")}
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}
