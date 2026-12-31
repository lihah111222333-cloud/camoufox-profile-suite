// SPDX-License-Identifier: AGPL-3.0-or-later
import type { CloudSyncProfile, Profile, Project, Shell } from "./api";

// A cloud summary is display-only. It cannot be passed to an action expecting a Studio profile.
export type CloudProfileRow = CloudSyncProfile & { origin: "cloud" };
type Row = Profile | CloudProfileRow;

export function adminCloudScope(shell: Shell | null) {
  const user = shell?.admin_gate_user;
  if (shell?.edition !== "admin" || !shell.admin_gate_unlocked || !user?.username ||
      (user.role !== "admin" && user.role !== "owner")) return null;
  return JSON.stringify([shell.admin_gate_server_url, user.username, user.role]);
}

export function cloudOnlyProfiles(local: Profile[], cloud: CloudSyncProfile[], localIds: string[] = []): CloudProfileRow[] {
  // Sync preserves the ID. Serial numbers, names and email addresses can coincide across machines.
  const seen = new Set(localIds);
  for (const p of local) seen.add(p.id);
  const rows: CloudProfileRow[] = [];
  for (const p of cloud) {
    if (!p.id || seen.has(p.id)) continue;
    seen.add(p.id);
    const tags = Array.isArray(p.tags) ? p.tags.filter(tag => typeof tag === "string") : [];
    rows.push({ ...p, tags, origin: "cloud" });
  }
  return rows;
}

// Sync keeps the project ID when possible, but can reuse a pre-existing local
// folder by name. Never guess between duplicate names or merge into team folders.
export function groupCloudProfiles(projects: Project[], cloud: CloudSyncProfile[], rows: CloudProfileRow[]) {
  const local = projects.filter(p => p.origin === "local");
  const byId = new Set(local.map(p => p.id));
  const names = new Map<string, string | null>();
  const remote = new Map<string, string | null>();
  function remember(map: Map<string, string | null>, name: string | null, id: string | null) {
    const key = name?.trim().toLowerCase();
    if (key && id) map.set(key, map.has(key) && map.get(key) !== id ? null : id);
  }
  for (const p of local) remember(names, p.name, p.id);
  for (const p of cloud) remember(remote, p.project_name, p.project_id);
  const grouped = new Map<string, CloudProfileRow[]>();
  for (const row of rows) {
    if (!row.project_id) continue;
    const key = row.project_name?.trim().toLowerCase();
    const id = byId.has(row.project_id) ? row.project_id
      : key && remote.get(key) === row.project_id ? names.get(key) : null;
    if (!id) continue;
    if (!grouped.has(id)) grouped.set(id, []);
    grouped.get(id)!.push(row);
  }
  return grouped;
}

export function isProfileActive(p: Row) {
  return p.running || (p.origin === "cloud" && !!p.local_session_active);
}

export function filterProfiles<T extends Row>(
  profiles: T[], query: string, tag: string, stage: string, openOnly: boolean,
): T[] {
  const q = query.trim().toLowerCase();
  return profiles.filter(p => {
    if (openOnly && !isProfileActive(p)) return false;
    if (tag && (tag === "\u0000none" ? p.tags.length > 0 : !p.tags.includes(tag))) return false;
    if (stage && (stage === "\u0000none" ? !!p.status : (p.status ?? "").trim().toLowerCase() !== stage)) return false;
    return !q || [
      p.serial_number != null ? `#${p.serial_number}` : "",
      p.name, p.account_email, p.project_name,
      p.origin === "cloud" ? p.proxy_label : p.proxy?.display,
      p.origin === "cloud" ? "" : p.persona_id,
      ...p.tags,
    ].join(" ").toLowerCase().includes(q);
  });
}
