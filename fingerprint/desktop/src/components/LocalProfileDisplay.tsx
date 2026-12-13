// SPDX-License-Identifier: AGPL-3.0-or-later
import { useState } from "react";
import { api, type Profile, type Project } from "../api";
import { canManage, localCommitNotice, localProfileFailure, singleLocalMutation, validDisplayName } from "../localProfile";
import { useI18n } from "../i18n";

type Display = Pick<Profile, "id" | "name" | "project_id">;

export function LocalProfileDisplay({ initial, current, projects, starting, onClose, onSaved }: {
  initial: Display; current?: Profile; projects: Project[]; starting: boolean;
  onClose: () => void; onSaved: (notice: string, name: string, projectId: string | null) => void;
}) {
  const { resolved, t } = useI18n();
  const zh = resolved === "zh";
  const [name, setName] = useState(initial.name);
  const [project, setProject] = useState(initial.project_id ?? "");
  const [submit] = useState(singleLocalMutation);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const groups = projects.filter(p => p.origin === "local");
  const stale = !current || current.name !== initial.name || current.project_id !== initial.project_id;
  const inUse = !current || !canManage(current, "edit", starting);
  const missing = !!project && !groups.some(group => group.id === project);
  const unchanged = initial.name === name.trim() && initial.project_id === (project || null);
  const blocked = saving || stale || inUse || missing || unchanged || !validDisplayName(name);
  return <div className="scrim">
    <form className="palette" role="dialog" aria-modal="true" aria-labelledby="display-title"
      onKeyDown={e => { e.stopPropagation(); if (!saving && e.key === "Escape") onClose(); }}
      onSubmit={async e => {
        e.preventDefault();
        if (blocked) return;
        await submit(async () => {
          setSaving(true); setError("");
          try {
            const result = await api.updateLocalProfileDisplay(initial.id, name.trim(), project || null);
            onSaved(localCommitNotice("edit", result, zh), name.trim(), project || null);
          } catch (err) { setError(localProfileFailure(err, zh)); setSaving(false); }
        });
      }}>
      <div style={{ padding: "var(--s-5)", display: "grid", gap: "var(--s-3)", overflowY: "auto" }}>
        <strong id="display-title">{zh ? "本机环境 · 名称与分组" : "Local profile · Name and project"}</strong>
        <span className="mono muted" style={{ overflowWrap: "anywhere" }}>ID: {initial.id}</span>
        <label htmlFor="display-name">{zh ? "环境名称（1–80 字）" : "Profile name (1–80 characters)"}</label>
        <input id="display-name" autoFocus required disabled={saving} value={name} onChange={e => setName(e.target.value)} />
        <label htmlFor="display-project">{zh ? "本机分组" : "Local project"}</label>
        <select id="display-project" disabled={saving} value={project} onChange={e => setProject(e.target.value)}>
          <option value="">{t("col.noProject")}</option>
          {missing && <option value={project} disabled>{zh ? "原分组不可用，请重选" : "Project unavailable. Select another."}</option>}
          {groups.map(group => <option key={group.id} value={group.id}>{group.name}</option>)}
        </select>
        <p className="hint">{zh ? "仅将名称和分组保存到本机配置，重启后保留。此操作不保存或恢复登录状态，也不改变浏览数据的清理规则。" : "Only the name and project are saved locally across restarts. This does not save or restore sign-ins or change browser data cleanup."}</p>
        {(stale || inUse || !validDisplayName(name) || error) && <p role="alert" className="error">{stale
          ? (zh ? "环境已变更，请关闭后重新核对。" : "Profile changed. Close and review again.")
          : inUse ? (zh ? "环境在用或不可编辑。" : "Profile in use or unavailable.")
          : !validDisplayName(name) ? (zh ? "名称须为 1–80 字且不含控制字符。" : "Use 1–80 characters without control characters.") : error}</p>}
      </div>
      <div className="modalFoot"><div className="spacer" />
        <button type="button" disabled={saving} onClick={onClose}>{t("ui.cancel")}</button>
        <button type="submit" disabled={blocked} className="primary">{zh ? "保存到本机" : "Save locally"}</button>
      </div>
    </form>
  </div>;
}
