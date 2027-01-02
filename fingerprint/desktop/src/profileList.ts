// SPDX-License-Identifier: AGPL-3.0-or-later
import type { CloudSyncProfile, Profile, ProfileAccountEntry, Project, Shell } from "./api";

// A cloud summary is display-only. It cannot be passed to an action expecting a Studio profile.
export type CloudProfileRow = CloudSyncProfile & { origin: "cloud" };
type Row = Profile | CloudProfileRow;

export const PRESET_ACCOUNT_PLATFORMS = ["Google", "Claude", "GPT", "Proton", "GitHub"] as const;

const KNOWN_PLATFORM_ALIASES: Record<string, string> = {
  google: "Google",
  gmail: "Google",
  youtube: "Google",
  claude: "Claude",
  anthropic: "Claude",
  gpt: "GPT",
  chatgpt: "GPT",
  openai: "GPT",
  proton: "Proton",
  protonmail: "Proton",
  github: "GitHub",
  gh: "GitHub",
  cursor: "Cursor",
  microsoft: "Microsoft",
  outlook: "Microsoft",
  apple: "Apple",
  discord: "Discord",
  telegram: "Telegram",
  x: "X",
  twitter: "X",
};

export function normalizeAccountPlatform(raw: string): string {
  const trimmed = String(raw ?? "").replace(/\0/g, "").trim();
  if (!trimmed) return "";
  return KNOWN_PLATFORM_ALIASES[trimmed.toLowerCase()] ?? trimmed;
}

export function resolveProfileAccountEntries(
  p?: {
    account_email?: string | null;
    account_password?: string | null;
    account_totp?: string | null;
    account_rt?: string | null;
    account_entries?: ProfileAccountEntry[] | null;
  } | null,
): ProfileAccountEntry[] {
  if (!p) return [];
  if (Array.isArray(p.account_entries) && p.account_entries.length > 0) {
    return p.account_entries
      .filter((e) => Boolean(e && (e.email || e.password || e.totp || e.rt)))
      .map((e, idx) => ({
        id: (e.id && String(e.id).trim()) || `acct-${idx + 1}`,
        platform: typeof e.platform === "string" ? e.platform : "",
        email: e.email ?? "",
        password: e.password ?? "",
        totp: e.totp ?? "",
        rt: e.rt ?? "",
        ...(e.has_password !== undefined ? { has_password: e.has_password } : {}),
        ...(e.has_totp !== undefined ? { has_totp: e.has_totp } : {}),
        ...(e.has_rt !== undefined ? { has_rt: e.has_rt } : {}),
      }));
  }
  if (p.account_email || p.account_password || p.account_totp || p.account_rt) {
    return [
      {
        id: "primary",
        platform: "",
        email: p.account_email ?? "",
        password: p.account_password ?? "",
        totp: p.account_totp ?? "",
        rt: p.account_rt ?? "",
      },
    ];
  }
  return [];
}

export interface ParsedSmartAccountEntry {
  raw: string;
  platform: string;
  email: string;
  password: string;
  totp: string;
  rt: string;
  proxyLine: string;
}

function isEmailToken(token: string): boolean {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(token.trim());
}

function isProxyToken(token: string): boolean {
  const s = token.trim();
  if (!s) return false;
  if (/^(?:socks5h?|socks4a?|https?):\/\/[^\s]+$/i.test(s)) return true;
  if (/^(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}(?::[^\s:]+:[^\s:]+|@[^\s]+)?$/.test(s)) return true;
  if (/^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,15}:\d{2,5}(?::[^\s:]+:[^\s:]+|@[^\s]+)?$/.test(s)) return true;
  return false;
}

function isTotpToken(token: string): boolean {
  const raw = token.trim();
  if (!raw) return false;
  if (raw.toLowerCase().startsWith("otpauth://")) return true;
  const cleaned = raw.toUpperCase().replace(/[\s-]+/g, "");
  return /^[A-Z2-7]{12,64}=*$/.test(cleaned) && /[A-Z]/.test(cleaned) && !raw.includes("@") && !raw.includes(":");
}

function isLikelyRtOnlyToken(token: string): boolean {
  const raw = token.trim();
  if (!raw || isEmailToken(raw) || isProxyToken(raw) || isTotpToken(raw)) return false;
  if (/^(?:1\/\/|sk-ant-|eyJ[A-Za-z0-9_-]+\.|rt_|sess-|refresh_)/i.test(raw)) return true;
  return raw.length >= 44 && /[/_.-]/.test(raw);
}

/**
 * Smart single-line parser supporting:
 * - `邮箱----密码----2FA----VT [可选代理]`
 * - `[平台] 邮箱----密码----2FA----VT` or `平台----邮箱----密码----2FA----VT`
 * - Tab / `|` / `,` / `;` / space / `:` separated lines, plus empty slot preservation (`email----pass--------vt`).
 */
export function parseSmartAccountEntryLine(rawLine: string): ParsedSmartAccountEntry | null {
  let line = String(rawLine ?? "").replace(/\0/g, "").trim();
  if (!line || line.startsWith("#")) return null;

  let platform = "";
  const bracketMatch = /^\[\s*([^\]]{1,40})\s*\]\s*(.+)$/.exec(line);
  if (bracketMatch) {
    platform = normalizeAccountPlatform(bracketMatch[1]);
    line = bracketMatch[2].trim();
  }

  let rawSlots: string[];
  let structured = false;
  if (line.includes("----")) {
    rawSlots = line.split("----").map((x) => x.trim());
    structured = true;
  } else if (line.includes("\t")) {
    rawSlots = line.split("\t").map((x) => x.trim());
    structured = true;
  } else if (line.includes("|")) {
    rawSlots = line.split("|").map((x) => x.trim());
    structured = true;
  } else if (line.includes(",") && !line.includes(" ")) {
    rawSlots = line.split(",").map((x) => x.trim());
    structured = true;
  } else if (line.includes(";") && !line.includes(" ")) {
    rawSlots = line.split(";").map((x) => x.trim());
    structured = true;
  } else if (/\s+/.test(line)) {
    const words = line.split(/\s+/).filter(Boolean);
    // Merge spaced 4-char Base32 TOTP groups (e.g. "JBSW Y3DP EHPK 3PXP") in whitespace-delimited lines
    const merged: string[] = [];
    for (let i = 0; i < words.length; i++) {
      if (i >= 2 && /^[A-Z2-7]{4}$/i.test(words[i])) {
        let j = i;
        while (j < words.length && /^[A-Z2-7]{4}$/i.test(words[j]) && j - i < 8) j++;
        if (j - i >= 4) {
          merged.push(words.slice(i, j).join(" "));
          i = j - 1;
          continue;
        }
      }
      merged.push(words[i]);
    }
    rawSlots = merged;
  } else if (line.includes(":") && !line.toLowerCase().startsWith("otpauth://")) {
    if (isProxyToken(line)) {
      return { raw: rawLine.trim(), platform, email: "", password: "", totp: "", rt: "", proxyLine: line };
    }
    const otpIdx = line.toLowerCase().indexOf(":otpauth://");
    if (otpIdx > 0) {
      const head = line.slice(0, otpIdx).split(":").map((x) => x.trim());
      const tail = line.slice(otpIdx + 1).trim();
      rawSlots = [...head, tail];
    } else {
      rawSlots = line.split(":").map((x) => x.trim());
    }
    structured = true;
  } else {
    rawSlots = [line];
  }

  let proxyLine = "";
  const slots: string[] = [];
  for (const tok of rawSlots) {
    if (tok && !proxyLine && isProxyToken(tok)) {
      proxyLine = tok;
    } else {
      slots.push(tok);
    }
  }

  // Detect leading platform column when followed by an email column (e.g. "Claude----user@x.com----pass...")
  if (
    !platform &&
    slots.length >= 2 &&
    slots[0] &&
    !isEmailToken(slots[0]) &&
    !isTotpToken(slots[0]) &&
    !isLikelyRtOnlyToken(slots[0]) &&
    slots[0].length <= 32 &&
    (isEmailToken(slots[1]) || KNOWN_PLATFORM_ALIASES[slots[0].toLowerCase()] !== undefined)
  ) {
    if (isEmailToken(slots[1])) {
      platform = normalizeAccountPlatform(slots.shift()!);
    }
  }

  let email = "";
  let password = "";
  let totp = "";
  let rt = "";

  if (structured) {
    const emailIdx = slots.findIndex((s) => Boolean(s && isEmailToken(s)));
    if (emailIdx >= 0) {
      email = slots[emailIdx];
      const after = slots.slice(emailIdx + 1);
      password = after[0] ?? "";
      const rest = after.slice(1);
      // Skip optional recovery email column if followed by TOTP or RT (e.g. email----pass----recovery@x.com----totp----rt)
      if (rest.length >= 2 && rest[0] && isEmailToken(rest[0])) {
        rest.shift();
      }
      if (rest.length === 1) {
        const only = rest[0] ?? "";
        if (isLikelyRtOnlyToken(only)) {
          rt = only;
        } else {
          totp = only;
        }
      } else if (rest.length >= 2) {
        const c1 = rest[0] ?? "";
        const c2 = rest.slice(1).find((x) => x.length > 0) ?? "";
        if (!c1 && c2) {
          rt = c2;
        } else if (c1 && !c2 && isLikelyRtOnlyToken(c1)) {
          rt = c1;
        } else {
          totp = c1;
          rt = c2;
        }
      }
    } else {
      email = slots[0] ?? "";
      password = slots[1] ?? "";
      const c1 = slots[2] ?? "";
      const c2 = slots.slice(3).find((x) => x.length > 0) ?? "";
      if (!c1 && c2) {
        rt = c2;
      } else if (c1 && !c2 && isLikelyRtOnlyToken(c1)) {
        rt = c1;
      } else {
        totp = c1;
        rt = c2;
      }
    }
  } else {
    const remaining: string[] = [];
    for (const tok of slots) {
      if (!tok) continue;
      if (!email && isEmailToken(tok)) {
        email = tok;
      } else {
        remaining.push(tok);
      }
    }
    if (!email && remaining.length > 0 && !isTotpToken(remaining[0]) && !isLikelyRtOnlyToken(remaining[0])) {
      email = remaining.shift()!;
    }
    if (remaining.length > 0) {
      if (remaining.length === 1 && (isTotpToken(remaining[0]) || isLikelyRtOnlyToken(remaining[0]))) {
        const single = remaining.shift()!;
        if (isLikelyRtOnlyToken(single)) rt = single;
        else totp = single;
      } else {
        password = remaining.shift()!;
      }
    }
    for (const tok of remaining) {
      if (isEmailToken(tok) && remaining.length > 1) continue;
      if (!totp && isTotpToken(tok)) {
        totp = tok;
      } else if (!rt && isLikelyRtOnlyToken(tok)) {
        rt = tok;
      } else if (!totp) {
        totp = tok;
      } else if (!rt) {
        rt = tok;
      }
    }
  }

  if (!email && !password && !totp && !rt && !proxyLine) return null;
  return {
    raw: rawLine.trim(),
    platform,
    email,
    password,
    totp,
    rt,
    proxyLine,
  };
}

export function parseSmartAccountEntryBatch(text: string): ParsedSmartAccountEntry[] {
  const out: ParsedSmartAccountEntry[] = [];
  for (const line of String(text ?? "").split(/\r?\n/)) {
    const parsed = parseSmartAccountEntryLine(line);
    if (parsed) out.push(parsed);
  }
  return out;
}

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
  const qTerms = q ? q.split(/\s+/).filter(Boolean) : [];
  return profiles.filter(p => {
    if (openOnly && !isProfileActive(p)) return false;
    if (tag && (tag === "\u0000none" ? p.tags.length > 0 : !p.tags.includes(tag))) return false;
    if (stage && (stage === "\u0000none" ? !!p.status : (p.status ?? "").trim().toLowerCase() !== stage)) return false;
    if (!q) return true;
    const entryTokens: string[] = [];
    if (Array.isArray(p.account_entries)) {
      for (const entry of p.account_entries) {
        if (!entry) continue;
        if (entry.platform) entryTokens.push(entry.platform);
        if (entry.email) entryTokens.push(entry.email);
      }
    }
    const haystack = [
      p.serial_number != null ? `#${p.serial_number}` : "",
      p.name, p.account_email, ...entryTokens, p.project_name,
      p.origin === "cloud" ? p.proxy_label : p.proxy?.display,
      p.origin === "cloud" ? "" : p.persona_id,
      ...p.tags,
    ].join(" ").toLowerCase();
    return haystack.includes(q) || (qTerms.length > 1 && qTerms.every((term) => haystack.includes(term)));
  });
}
