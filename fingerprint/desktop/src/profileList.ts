// SPDX-License-Identifier: AGPL-3.0-or-later
import type { CloudSyncProfile, Profile, Shell } from "./api";

// A cloud summary is display-only. It cannot be passed to an action expecting a Studio profile.
export type CloudProfileRow = CloudSyncProfile & { origin: "cloud" };
type Row = Profile | CloudProfileRow;

export function adminCloudScope(shell: Shell | null) {
  const user = shell?.admin_gate_user;
  if (shell?.edition !== "admin" || !shell.admin_gate_unlocked || !user?.username ||
      (user.role !== "admin" && user.role !== "owner")) return null;
  return JSON.stringify([shell.admin_gate_server_url, user.username, user.role]);
}

export function cloudOnlyProfiles(local: Profile[], cloud: CloudSyncProfile[]): CloudProfileRow[] {
  // Sync preserves the ID. Serial numbers, names and email addresses can coincide across machines.
  const seen = new Set(local.map(p => p.id));
  const rows: CloudProfileRow[] = [];
  for (const p of cloud) {
    if (!p.id || seen.has(p.id)) continue;
    seen.add(p.id);
    const tags = Array.isArray(p.tags) ? p.tags.filter(tag => typeof tag === "string") : [];
    rows.push({ ...p, tags, origin: "cloud" });
  }
  return rows;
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
