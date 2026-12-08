// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import type { LocalProxy, Profile } from "./api";

/** What a row says about itself before it is opened (docs/12 B, docs/16 5.9).
 *
 *  The persona validator runs in the editor, where a person is already busy
 *  with one profile. The list is where the hundred-profile operator lives, and
 *  a contradiction that is only visible one editor at a time is invisible.
 *  These are the contradictions that can be read off the row itself, without
 *  a network call: the ones between what the profile claims and where its
 *  traffic comes out.
 *
 *  Two levels. `block` is the rule from docs/01 — a red badge disables Open
 *  with the reason, rather than warning and letting it happen. `warn` is a
 *  heuristic that is right more often than not and is never allowed to stop
 *  anybody. */
export type Level = "ok" | "warn" | "block";

export interface Verdict {
  level: Level;
  /** i18n keys with their variables, for the row's hover and the disabled Open. */
  notes: { key: "cons.personaUnknown" | "cons.tzMismatch" | "cons.langCountry"; vars?: Record<string, string | number> }[];
  /** Bilingual anti-fraud consistency diagnostics (cross-region duplicate accounts, engine fallback). */
  customNotes?: { zh: string; en: string }[];
  /** True when the row has hard non-geo blockers (e.g. missing persona or missing required proxy)
   *  that cannot be bypassed by confirming a timezone/geo conversion dialog. */
  hardBlock?: boolean;
  /** True when the row has a pinned timezone / proxy exit geo mismatch that the operator
   *  can choose to auto-convert (follow exit) or ignore and open as-is. */
  geoMismatch?: boolean;
}

/** Languages a person in this country plausibly has FIRST in their list.
 *  English is not here: an English-first browser exists everywhere, so it is
 *  never flagged. What is flagged is Russian-first on a US exit, or German-first
 *  on a Brazilian one — the mismatch anti-fraud sees at a glance. Conservative
 *  on purpose: a country not in this table is never flagged. */
const TZ_ALIAS_MAP: Record<string, string> = {
  "Asia/Saigon": "Asia/Ho_Chi_Minh",
  "Asia/Calcutta": "Asia/Kolkata",
  "Asia/Katmandu": "Asia/Kathmandu",
  "Asia/Rangoon": "Asia/Yangon",
  "Asia/Chongqing": "Asia/Shanghai",
  "Asia/Chungking": "Asia/Shanghai",
  "Asia/Harbin": "Asia/Shanghai",
  "Asia/Macao": "Asia/Macau",
  "Asia/Ujung_Pandang": "Asia/Makassar",
  "Asia/Dacca": "Asia/Dhaka",
  "Asia/Thimbu": "Asia/Thimphu",
  "Asia/Ashkhabad": "Asia/Ashgabat",
  "Asia/Tel_Aviv": "Asia/Jerusalem",
  "Europe/Kiev": "Europe/Kyiv",
  "Europe/Uzhgorod": "Europe/Kyiv",
  "Europe/Zaporozhye": "Europe/Kyiv",
  "America/Buenos_Aires": "America/Argentina/Buenos_Aires",
  "America/Catamarca": "America/Argentina/Catamarca",
  "America/Cordoba": "America/Argentina/Cordoba",
  "America/Jujuy": "America/Argentina/Jujuy",
  "America/Mendoza": "America/Argentina/Mendoza",
  "America/Montreal": "America/Toronto",
  "America/Indianapolis": "America/Indiana/Indianapolis",
  "America/Louisville": "America/Kentucky/Louisville",
  "Pacific/Ponape": "Pacific/Pohnpei",
  "Pacific/Truk": "Pacific/Chuuk",
  "Australia/ACT": "Australia/Sydney",
  "Australia/NSW": "Australia/Sydney",
  "Australia/Victoria": "Australia/Melbourne",
  "Australia/Queensland": "Australia/Brisbane",
  "Australia/South": "Australia/Adelaide",
  "Australia/West": "Australia/Perth",
  "Australia/Tasmania": "Australia/Hobart",
  "US/Eastern": "America/New_York",
  "US/Central": "America/Chicago",
  "US/Mountain": "America/Denver",
  "US/Pacific": "America/Los_Angeles",
  "US/Alaska": "America/Anchorage",
  "US/Hawaii": "Pacific/Honolulu",
  "Canada/Eastern": "America/Toronto",
  "Canada/Central": "America/Winnipeg",
  "Canada/Mountain": "America/Edmonton",
  "Canada/Pacific": "America/Vancouver",
  "Canada/Atlantic": "America/Halifax",
  "Canada/Newfoundland": "America/St_Johns",
  "GB": "Europe/London",
  "Eire": "Europe/Dublin",
  "Japan": "Asia/Tokyo",
  "ROK": "Asia/Seoul",
  "PRC": "Asia/Shanghai",
  "ROC": "Asia/Taipei",
  "Hongkong": "Asia/Hong_Kong",
  "Singapore": "Asia/Singapore",
  "Turkey": "Europe/Istanbul",
  "Israel": "Asia/Jerusalem",
  "Egypt": "Africa/Cairo",
  "NZ": "Pacific/Auckland",
  "Poland": "Europe/Warsaw",
  "Portugal": "Europe/Lisbon",
};

export function canonicalizeTimezone(tz: string | null | undefined): string | null {
  if (!tz) return null;
  const trimmed = tz.trim();
  if (!trimmed) return null;
  return TZ_ALIAS_MAP[trimmed] ?? trimmed;
}

const COUNTRY_TZ_PREFIXES: Record<string, string[]> = {
  US: [
    "America/New_York", "America/Chicago", "America/Denver", "America/Los_Angeles",
    "America/Phoenix", "America/Anchorage", "America/Detroit", "America/Indiana/",
    "America/Kentucky/", "America/Boise", "America/Juneau", "America/Adak",
    "America/Nome", "America/Sitka", "America/Yakutat", "America/Metlakatla",
    "America/Menominee", "America/North_Dakota/", "Pacific/Honolulu",
  ],
  CA: [
    "America/Toronto", "America/Vancouver", "America/Edmonton", "America/Winnipeg",
    "America/Halifax", "America/St_Johns", "America/Regina", "America/Moncton",
    "America/Whitehorse", "America/Yellowknife", "America/Dawson", "America/Glace_Bay",
    "America/Goose_Bay", "America/Iqaluit", "America/Rankin_Inlet", "America/Thunder_Bay",
  ],
  GB: ["Europe/London"],
  IE: ["Europe/Dublin"],
  DE: ["Europe/Berlin", "Europe/Busingen"],
  AT: ["Europe/Vienna"],
  CH: ["Europe/Zurich"],
  FR: ["Europe/Paris"],
  BE: ["Europe/Brussels"],
  NL: ["Europe/Amsterdam"],
  LU: ["Europe/Luxembourg"],
  ES: ["Europe/Madrid", "Atlantic/Canary", "Africa/Ceuta"],
  IT: ["Europe/Rome"],
  PT: ["Europe/Lisbon", "Atlantic/Madeira", "Atlantic/Azores"],
  PL: ["Europe/Warsaw"],
  CZ: ["Europe/Prague"],
  SK: ["Europe/Bratislava"],
  HU: ["Europe/Budapest"],
  RO: ["Europe/Bucharest"],
  BG: ["Europe/Sofia"],
  GR: ["Europe/Athens"],
  HR: ["Europe/Zagreb"],
  RS: ["Europe/Belgrade"],
  SE: ["Europe/Stockholm"],
  NO: ["Europe/Oslo"],
  FI: ["Europe/Helsinki"],
  DK: ["Europe/Copenhagen"],
  TR: ["Europe/Istanbul"],
  UA: ["Europe/Kyiv", "Europe/Simferopol"],
  RU: [
    "Europe/Moscow", "Europe/Kaliningrad", "Europe/Samara", "Europe/Volgograd",
    "Europe/Saratov", "Europe/Astrakhan", "Europe/Ulyanovsk", "Europe/Kirov",
    "Asia/Yekaterinburg", "Asia/Omsk", "Asia/Novosibirsk", "Asia/Barnaul",
    "Asia/Tomsk", "Asia/Novokuznetsk", "Asia/Krasnoyarsk", "Asia/Irkutsk",
    "Asia/Chita", "Asia/Yakutsk", "Asia/Khandyga", "Asia/Vladivostok",
    "Asia/Ust-Nera", "Asia/Magadan", "Asia/Sakhalin", "Asia/Srednekolymsk",
    "Asia/Kamchatka", "Asia/Anadyr",
  ],
  KZ: ["Asia/Almaty", "Asia/Qyzylorda", "Asia/Qostanay", "Asia/Aqtobe", "Asia/Aqtau", "Asia/Atyrau", "Asia/Oral"],
  JP: ["Asia/Tokyo"],
  KR: ["Asia/Seoul"],
  CN: ["Asia/Shanghai", "Asia/Urumqi"],
  TW: ["Asia/Taipei"],
  HK: ["Asia/Hong_Kong"],
  MO: ["Asia/Macau"],
  SG: ["Asia/Singapore"],
  MY: ["Asia/Kuala_Lumpur", "Asia/Kuching"],
  TH: ["Asia/Bangkok"],
  VN: ["Asia/Ho_Chi_Minh"],
  KH: ["Asia/Phnom_Penh"],
  LA: ["Asia/Vientiane"],
  MM: ["Asia/Yangon"],
  ID: ["Asia/Jakarta", "Asia/Pontianak", "Asia/Makassar", "Asia/Jayapura"],
  PH: ["Asia/Manila"],
  IN: ["Asia/Kolkata"],
  PK: ["Asia/Karachi"],
  BD: ["Asia/Dhaka"],
  AE: ["Asia/Dubai"],
  SA: ["Asia/Riyadh"],
  IL: ["Asia/Jerusalem"],
  EG: ["Africa/Cairo"],
  ZA: ["Africa/Johannesburg"],
  NG: ["Africa/Lagos"],
  AU: ["Australia/"],
  NZ: ["Pacific/Auckland", "Pacific/Chatham"],
  BR: [
    "America/Sao_Paulo", "America/Noronha", "America/Belem", "America/Fortaleza",
    "America/Recife", "America/Araguaina", "America/Maceio", "America/Bahia",
    "America/Campo_Grande", "America/Cuiaba", "America/Santarem", "America/Porto_Velho",
    "America/Boa_Vista", "America/Manaus", "America/Eirunepe", "America/Rio_Branco",
  ],
  MX: [
    "America/Mexico_City", "America/Cancun", "America/Merida", "America/Monterrey",
    "America/Matamoros", "America/Chihuahua", "America/Ciudad_Juarez", "America/Ojinaga",
    "America/Mazatlan", "America/Bahia_Banderas", "America/Hermosillo", "America/Tijuana",
  ],
  AR: ["America/Argentina/"],
  CO: ["America/Bogota"],
  CL: ["America/Santiago", "America/Punta_Arenas", "Pacific/Easter"],
  PE: ["America/Lima"],
};

const FIRST_LANGUAGES: Record<string, string[]> = {
  US: [], GB: [], CA: ["fr"], AU: [], NZ: [], IE: [],
  DE: ["de"], AT: ["de"], CH: ["de", "fr", "it"],
  FR: ["fr"], BE: ["fr", "nl"], NL: ["nl"], LU: ["fr", "de"],
  ES: ["es", "ca"], MX: ["es"], AR: ["es"], CO: ["es"], CL: ["es"], PE: ["es"],
  IT: ["it"], PT: ["pt"], BR: ["pt"],
  PL: ["pl"], CZ: ["cs"], SK: ["sk"], HU: ["hu"], RO: ["ro"], BG: ["bg"], GR: ["el"], HR: ["hr"], RS: ["sr"],
  RU: ["ru"], BY: ["ru", "be"], KZ: ["ru", "kk"], UA: ["uk", "ru"], MD: ["ro", "ru"], GE: ["ka", "ru"], AM: ["hy", "ru"], UZ: ["uz", "ru"],
  TR: ["tr"], IL: ["he", "ru"], AE: ["ar"], SA: ["ar"], EG: ["ar"],
  SE: ["sv"], NO: ["nb", "no"], DK: ["da"], FI: ["fi", "sv"],
  JP: ["ja"], KR: ["ko"], CN: ["zh"], TW: ["zh"], HK: ["zh"],
  ID: ["id"], VN: ["vi"], TH: ["th"], KH: ["km"], LA: ["lo"], MM: ["my"], MY: ["ms"], IN: ["hi"], PH: ["fil", "tl"], BD: ["bn"], PK: ["ur"],
};

/** Judge one row. `personas` is the catalogue's ids, or null while unknown.
 *
 *  How many profiles share an exit is not judged here any more. It was a
 *  warning from three on, and on a mobile proxy it was wrong: a carrier hands
 *  one address to thousands of real subscribers, sites expect many accounts
 *  behind it, and affiliates run 50 profiles on one US mobile exit (tester,
 *  18.11.2026). The triangle then lit every row and hid the warnings that are
 *  real. The count stays in the proxy cell as a plain fact (`exitSharing`). */
export function assess(
  p: Profile,
  personas: Set<string> | null,
  allProfiles?: Profile[] | null,
): Verdict {
  const notes: Verdict["notes"] = [];
  const customNotes: NonNullable<Verdict["customNotes"]> = [];
  let level: Level = "ok";
  let hardBlock = false;
  let geoMismatch = false;
  const raise = (to: Level) => {
    if (to === "block" || (to === "warn" && level === "ok")) level = to;
  };

  // A persona that left the catalogue — a contributed file withdrawn, a
  // rename — cannot be launched; the agent would refuse. Say so here.
  if (personas && !personas.has(p.persona_id)) {
    notes.push({ key: "cons.personaUnknown", vars: { id: p.persona_id } });
    hardBlock = true;
    raise("block");
  }

  // The cheapest check in the industry: a clock that does not match the exit.
  // Only when the profile pins a zone AND the proxy has been checked; a
  // profile that follows the exit cannot disagree with it.
  const exitTz = p.proxy?.last_timezone ?? null;
  const canonicalProfileTz = canonicalizeTimezone(p.timezone);
  const canonicalExitTz = canonicalizeTimezone(exitTz);
  if (canonicalProfileTz && canonicalExitTz && canonicalProfileTz !== canonicalExitTz) {
    notes.push({ key: "cons.tzMismatch", vars: { profile: p.timezone!, exit: exitTz! } });
    geoMismatch = true;
    raise("block");
  }

  // First language against the exit country. Heuristic, so a warning.
  const country = p.proxy?.country?.toUpperCase() ?? null;
  const first = p.languages?.[0]?.split("-")[0]?.toLowerCase() ?? null;
  if (country && first && first !== "en" && country in FIRST_LANGUAGES && !FIRST_LANGUAGES[country].includes(first)) {
    notes.push({ key: "cons.langCountry", vars: { lang: p.languages![0], country } });
    raise("warn");
  }

  // Enforce fail-closed direct-connection block when proxy was deleted or unassigned
  if (!p.proxy && p.allow_no_proxy === false) {
    customNotes.push({
      zh: "该环境已开启「禁止无代理直连」，当前未绑定有效代理，已拦截启动以防泄漏真实 IP",
      en: "Direct launch without a proxy is disabled for this profile — bind a proxy first",
    });
    hardBlock = true;
    raise("block");
  }

  // Country vs pinned IANA timezone continent/zone sanity check (even before live proxy check completes)
  const inferCountryFromTz = (tz: string | null | undefined): string | null => {
    const canon = canonicalizeTimezone(tz);
    if (!canon) return null;
    for (const [iso, prefs] of Object.entries(COUNTRY_TZ_PREFIXES)) {
      if (prefs.some((pref) => canon.startsWith(pref) || canon === pref)) return iso;
    }
    return null;
  };
  if (country && canonicalProfileTz && COUNTRY_TZ_PREFIXES[country]) {
    const okPrefix = COUNTRY_TZ_PREFIXES[country].some((pref) => canonicalProfileTz.startsWith(pref) || canonicalProfileTz === pref);
    if (!okPrefix) {
      customNotes.push({
        zh: `环境固定时区 (${p.timezone}) 与代理出口国家 (${country}) 地理矛盾，会导致系统时钟与 IP 归属国不一致`,
        en: `Pinned timezone (${p.timezone}) contradicts proxy country (${country})`,
      });
      geoMismatch = true;
      raise("block");
    }
  }
  if (p.proxy && !exitTz && !country) {
    customNotes.push({
      zh: "绑定代理尚未完成真实出口 IP/时区探测，建议先在「代理」页检测出口归属地",
      en: "Proxy exit IP/timezone has not been verified yet — run Check Proxy to confirm exit geolocation",
    });
    raise("warn");
  }

  // Cross-profile same-account multi-country / multi-timezone collision check:
  // Logging the exact same Google account simultaneously across JP and US exits
  // triggers Google Family Group country mismatch & BotGuard session challenges.
  const acct = (p.account_email ?? "").trim().toLowerCase();
  if (acct && Array.isArray(allProfiles) && allProfiles.length > 1) {
    const myTz = canonicalizeTimezone(p.timezone ?? exitTz);
    const myCountryNorm = country || inferCountryFromTz(myTz);
    const conflicts = allProfiles.filter((other) => {
      if (other.id === p.id) return false;
      const otherAcct = (other.account_email ?? "").trim().toLowerCase();
      if (otherAcct !== acct) return false;
      const otherTz = canonicalizeTimezone(other.timezone ?? other.proxy?.last_timezone);
      const otherCountryNorm = other.proxy?.country?.toUpperCase() || inferCountryFromTz(otherTz);
      if (myCountryNorm && otherCountryNorm) return myCountryNorm !== otherCountryNorm;
      return Boolean(myTz && otherTz && myTz !== otherTz);
    });
    if (conflicts.length > 0) {
      const labels = conflicts
        .map((c) => `${c.serial_number != null ? `#${c.serial_number}` : c.name} (${c.proxy?.country || c.timezone || "?"})`)
        .join(", ");
      const anyConcurrentOpen = p.running && conflicts.some((c) => c.running);
      customNotes.push({
        zh: `同一账号 ${p.account_email} 同时存在于不同国家/时区环境 [${labels}]${anyConcurrentOpen ? " 且正并发打开" : ""}，极易触发 Google 跨国风控与家庭组国家不匹配`,
        en: `Account ${p.account_email} is bound to conflicting country/timezone profile(s) [${labels}]${anyConcurrentOpen ? " and open concurrently" : ""} — triggers Google region mismatch`,
      });
      raise("warn");
    }
  }

  const out: Verdict = customNotes.length > 0 ? { level, notes, customNotes } : { level, notes };
  if (hardBlock) out.hardBlock = true;
  if (geoMismatch) out.geoMismatch = true;
  return out;
}

/** How many profiles share each exit. Keyed by the exit IP when the proxy has
 *  been checked — two proxies with the same exit are the same exit — and by
 *  the proxy otherwise. Counted over every profile, not the filtered view: the
 *  question is how many accounts a site sees from that address.
 *
 *  A proxy with a rotation link is not counted: its exit changes, so the
 *  address from the last check says nothing about where the next launch
 *  comes out, and such proxies are mostly mobile, where a shared address is
 *  normal anyway. */
export function exitSharing(all: Profile[], proxies: LocalProxy[] | null): Map<string, number> {
  const ipOf = new Map<string, string>();
  const rotating = new Set<string>();
  for (const x of proxies ?? []) {
    if (x.last_ip) ipOf.set(x.id, x.last_ip);
    if (x.rotate_url?.trim()) rotating.add(x.id);
  }
  const key = (p: Profile) =>
    p.proxy && !rotating.has(p.proxy.id) ? (ipOf.get(p.proxy.id) ?? `proxy:${p.proxy.id}`) : null;
  const counts = new Map<string, number>();
  for (const p of all) {
    const k = key(p);
    if (k) counts.set(k, (counts.get(k) ?? 0) + 1);
  }
  const out = new Map<string, number>();
  for (const p of all) {
    const k = key(p);
    out.set(p.id, k ? (counts.get(k) ?? 0) : 0);
  }
  return out;
}
