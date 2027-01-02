// SPDX-License-Identifier: AGPL-3.0-or-later
import type { CloudSyncProfile, Profile, Project, Shell } from "./api";

// A cloud summary is display-only. It cannot be passed to an action expecting a Studio profile.
export type CloudProfileRow = CloudSyncProfile & { origin: "cloud" };
type Row = Profile | CloudProfileRow;

export type SortDirection = "asc" | "desc";
export interface SortOrder<K extends string> {
  key: K | null;
  dir: SortDirection;
}

export const PROFILE_SORT_STORAGE_KEY = "fury.sort.profiles";
export const PROFILE_SORT_KEYS = [
  "serial",
  "name",
  "account",
  "project",
  "proxy",
  "status",
  "lastOpened",
] as const;
export type ProfileSortKey = (typeof PROFILE_SORT_KEYS)[number];
export const DEFAULT_PROFILE_SORT: Readonly<SortOrder<ProfileSortKey>> = {
  key: "serial",
  dir: "desc",
};

const serialNameCollator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

export function profileSerialNumber(p: { serial_number?: number | null }): number | null {
  return typeof p.serial_number === "number" && Number.isFinite(p.serial_number)
    ? p.serial_number
    : null;
}

/** Next sort state when clicking a table column header.
 *  - Clicking a different column starts in `first`.
 *  - Clicking the active column flips direction once.
 *  - Clicking a third time returns to `defaultSort` (or flips back to `first`
 *    when the clicked column IS the default sort, so numbered lists never drop
 *    into an unsorted insertion order). */
export function nextSortState<K extends string>(
  current: SortOrder<K>,
  key: K,
  first: SortDirection = "asc",
  defaultSort: SortOrder<K> = { key: null, dir: "asc" },
): SortOrder<K> {
  if (current.key !== key) return { key, dir: first };
  if (current.dir === first) return { key, dir: first === "asc" ? "desc" : "asc" };
  if (defaultSort.key !== null && key === defaultSort.key) return { key, dir: first };
  return { key: defaultSort.key, dir: defaultSort.dir };
}

/** Sort profiles by numeric serial_number (default: largest first).
 *  Rows without a valid serial_number always stay at the bottom in both directions. */
export function sortProfilesBySerial<
  T extends { serial_number?: number | null; name?: string | null; id?: string | null },
>(rows: readonly T[], dir: SortDirection = "desc"): T[] {
  const sign = dir === "asc" ? 1 : -1;
  return [...rows].sort((a, b) => {
    const sa = profileSerialNumber(a);
    const sb = profileSerialNumber(b);
    if (sa === null && sb === null) {
      const nc = serialNameCollator.compare(a.name ?? "", b.name ?? "");
      if (nc !== 0) return nc;
      return serialNameCollator.compare(a.id ?? "", b.id ?? "");
    }
    if (sa === null) return 1;
    if (sb === null) return -1;
    if (sa !== sb) return (sa - sb) * sign;
    const nc = serialNameCollator.compare(a.name ?? "", b.name ?? "");
    if (nc !== 0) return nc;
    return serialNameCollator.compare(a.id ?? "", b.id ?? "");
  });
}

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
