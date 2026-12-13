// SPDX-License-Identifier: AGPL-3.0-or-later
import type { LocalProfileCommit, Profile } from "./api";

export function managed(p: Profile) {
  return p.origin === "local" && !!(p.local_profile_managed || p.local_purge_allowed || p.local_purge_pending);
}

export function canManage(p: Profile, action: "edit" | "trash" | "purge" | "restore", starting = false) {
  if (!managed(p) || p.shared_with !== 0 || starting || p.running || p.lock != null) return false;
  // Only Trash responses include this field. Older rows may have a null timestamp.
  const trashed = Object.hasOwn(p, "deleted_at");
  if (action === "restore") return trashed && !p.local_purge_pending;
  if (!p.permissions.includes(action === "edit" ? "edit_profile" : "delete_profile")) return false;
  if (action === "purge") return trashed && !!p.local_purge_allowed;
  return !trashed && !p.local_purge_pending && !p.local_purge_allowed;
}

export function sameLocalTarget(before: Profile, current?: Profile) {
  return !!current && current.origin === "local" && before.id === current.id && before.name === current.name &&
    before.project_id === current.project_id && before.deleted_at === current.deleted_at &&
    !!before.local_purge_allowed === !!current.local_purge_allowed && !!before.local_purge_pending === !!current.local_purge_pending;
}

// Guard the gap before React can commit disabled buttons, including the confirmation prompt.
export function singleLocalMutation() {
  let pending = false;
  return async (work: () => Promise<void>) => {
    if (pending) return;
    pending = true;
    try { await work(); } finally { pending = false; }
  };
}

export function latestLocalRefresh() {
  let generation = 0;
  return () => {
    const request = ++generation;
    return () => generation === request;
  };
}

export function trashRefreshFailure(notice: string | null, zh: boolean) {
  const hint = zh ? "回收站刷新失败。请重试刷新后再操作。" : "Trash refresh failed. Retry the refresh before continuing.";
  return notice ? `${notice} ${hint}` : hint;
}

export function validDisplayName(value: string) {
  return !!value.trim() && Array.from(value.trim()).length <= 80 && !/[\u0000-\u001f\u007f-\u009f]/u.test(value);
}

export function localCommitNotice(action: "edit" | "trash" | "restore" | "purge", result: LocalProfileCommit, zh: boolean) {
  if (result?.ok !== true) throw new Error("Unconfirmed local profile result");
  const text = {
    edit: zh ? "名称和分组已保存到本机。" : "Name and project saved locally.",
    trash: zh ? "环境已移入回收站。" : "Moved to Trash.",
    restore: zh ? "本机环境已还原。" : "Local profile restored.",
    purge: zh ? "已永久删除该本机环境。" : "Local profile permanently deleted.",
  }[action];
  if (!result.cleanup_pending) return text;
  return text + (zh ? "更改已提交，但清理尚未完成。请勿重复操作，刷新后核对状态。" : " Changes committed, but cleanup is pending. Do not repeat the operation. Refresh to check status.");
}

export function localProfileFailure(error: unknown, zh: boolean) {
  const code = (error as { code?: string } | null)?.code;
  switch (code) {
    case "local_profile_busy": return zh ? "环境正在使用或被锁定。请先关闭并等待释放。" : "Profile in use or locked. Close it and wait for release.";
    case "local_profile_invalid": return zh ? "环境或分组已变更，或输入无效。请刷新后重新确认。" : "Invalid input or changed profile or project. Refresh and review.";
    case "local_profile_unverified": return zh ? "无法核实环境归属或目录状态，操作已拒绝。" : "Could not verify ownership or folder state. Operation refused.";
    case "local_profile_partial": return zh ? "未全部删除。请刷新回收站，核对编号后重试永久删除。" : "Deletion incomplete. Refresh Trash and verify the ID before retrying permanent deletion.";
    default: return zh ? "无法确认操作结果，请刷新后核对。" : "Result unconfirmed. Refresh and check before retrying.";
  }
}

export function deletionPrompt(p: Profile, purge: boolean, zh: boolean) {
  const title = purge ? (zh ? "永久删除本机环境" : "Permanently delete local profile") : (zh ? "将本机环境移入回收站" : "Move local profile to Trash");
  const scope = purge
    ? (zh ? "不可撤销。删除该环境记录、专属目录内全部数据及该项保存的凭据和 Cookie。不清理外部缓存、日志、代理、项目、云端或备份。" : "Irreversible. Removes this record, its entire dedicated folder, saved credentials and cookies. External caches, logs, proxies, projects, cloud copies and backups are not removed.")
    : (zh ? "仅移入回收站，保留配置、目录及凭据，仍可还原。永久删除需在回收站单独确认。" : "Keeps settings, folder and credentials in recoverable Trash. Permanent deletion requires separate confirmation in Trash.");
  return {
    title,
    detail: `“${p.name}” · ID: ${p.id}\n${scope}`,
    placeholder: zh ? "输入上方完整环境 ID 确认" : "Type the full profile ID above to confirm",
    requiredValue: p.id,
    confirmLabel: title,
    danger: true,
  };
}
