// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { useEffect, useState } from "react";
import { api } from "./api";
import { nextSortState, type SortDirection, type SortOrder } from "./profileList";

/** Sorting a table by its column headers.
 *
 *  A click on a header sorts by that column in the direction it is usually
 *  read (names A to Z, dates and numbers biggest first), a second click turns
 *  it round, and a third returns to the table's default order (or toggles the
 *  default column back to its initial direction). The choice is remembered per
 *  table on this machine only: it is a way of looking, not a property of the
 *  profiles, so it goes nowhere near the server.
 *
 *  Empty values (no proxy, never opened, no project, no serial number) stay at
 *  the bottom in either direction. Reversing a sort by date or number is asking
 *  for the oldest/smallest first, not for empty rows ahead of them. */
export type Dir = SortDirection;
export type SortState<K extends string> = SortOrder<K>;

const sortListeners = new Map<string, Set<() => void>>();
const sortMemory = new Map<string, string | null>();

function readStoredSort<K extends string>(
  storageKey: string,
  keys: readonly K[],
  defaultSort: SortState<K>,
): SortState<K> {
  try {
    const raw = sortMemory.has(storageKey) ? sortMemory.get(storageKey) : localStorage.getItem(storageKey);
    if (raw) {
      const v = JSON.parse(raw) as SortState<K>;
      if (v && keys.includes(v.key as K) && (v.dir === "asc" || v.dir === "desc")) return v;
    }
  } catch {
    // A blocked or corrupt store means the table's default order, nothing worse.
  }
  return defaultSort;
}

function serializeAllSorts(): string | null {
  const out: Record<string, unknown> = {};
  for (const [k, raw] of sortMemory.entries()) {
    if (!raw) continue;
    try {
      out[k] = JSON.parse(raw);
    } catch {
      // ignore invalid
    }
  }
  return Object.keys(out).length > 0 ? JSON.stringify(out) : null;
}

export function hydrateSortPrefs(raw: string | null | undefined): void {
  if (!raw) return;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object") return;
    for (const [k, v] of Object.entries(parsed)) {
      if (v && typeof v === "object") {
        const encoded = JSON.stringify(v);
        sortMemory.set(k, encoded);
        try {
          localStorage.setItem(k, encoded);
        } catch {
          // ignore
        }
        sortListeners.get(k)?.forEach((fn) => fn());
      }
    }
  } catch {
    // ignore corrupt prefs
  }
}

export function useSort<K extends string>(
  storageKey: string,
  keys: readonly K[],
  defaultSort: Readonly<SortState<K>> = { key: null, dir: "asc" },
) {
  const defaultKey = defaultSort.key;
  const defaultDir = defaultSort.dir;
  const [state, setState] = useState<SortState<K>>(() =>
    readStoredSort(storageKey, keys, { key: defaultKey, dir: defaultDir }),
  );

  useEffect(() => {
    const reload = () =>
      setState(readStoredSort(storageKey, keys, { key: defaultKey, dir: defaultDir }));
    let set = sortListeners.get(storageKey);
    if (!set) {
      set = new Set();
      sortListeners.set(storageKey, set);
    }
    set.add(reload);
    return () => {
      set?.delete(reload);
    };
  }, [storageKey, keys, defaultKey, defaultDir]);

  const apply = (next: SortState<K>) => {
    const encoded = next.key === null ? null : JSON.stringify(next);
    sortMemory.set(storageKey, encoded);
    try {
      if (encoded === null) localStorage.removeItem(storageKey);
      else localStorage.setItem(storageKey, encoded);
    } catch {
      // Remembered for this window only.
    }
    setState(next);
    sortListeners.get(storageKey)?.forEach((fn) => fn());
    void api.setUiPrefs({ sort: serializeAllSorts() }).catch(() => {});
  };

  const click = (key: K, first: Dir = "asc") => {
    const fallback: SortState<K> = { key: defaultKey, dir: defaultDir };
    const current = readStoredSort(storageKey, keys, fallback);
    apply(nextSortState(current, key, first, fallback));
  };

  const set = (key: K | null, dir: Dir = defaultDir) => {
    apply(key === null ? { key: defaultKey, dir: defaultDir } : { key, dir });
  };

  return { ...state, click, set };
}

/** Numeric-aware, case-blind: "Profile 2" before "Profile 10", "amazon" beside
 *  "Amazon". The interface language is not the collation's business. */
const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });

/** One comparable value, or several for tie-breaks. Null and "" are empty. */
export type SortValue = string | number | null | undefined;

function isEmpty(v: SortValue): boolean {
  return v === null || v === undefined || v === "";
}

function compareOne(a: SortValue, b: SortValue): number {
  if (typeof a === "number" && typeof b === "number") return a - b;
  return collator.compare(String(a), String(b));
}

/** A sorted copy. Stable, so rows that tie keep the order they came in. */
export function sortRows<T, K extends string>(
  rows: T[],
  state: SortState<K>,
  valueOf: (row: T, key: K) => SortValue | SortValue[],
): T[] {
  const key = state.key;
  if (key === null) return rows;
  const sign = state.dir === "asc" ? 1 : -1;
  const keyed = rows.map((row) => {
    const v = valueOf(row, key);
    return { row, v: Array.isArray(v) ? v : [v] };
  });
  keyed.sort((x, y) => {
    for (let i = 0; i < Math.max(x.v.length, y.v.length); i++) {
      const a = x.v[i];
      const b = y.v[i];
      const ea = isEmpty(a);
      const eb = isEmpty(b);
      if (ea && eb) continue;
      // Empty last whatever the direction; only the first value decides
      // where a row with nothing to sort by goes.
      if (ea) return 1;
      if (eb) return -1;
      const c = compareOne(a, b);
      if (c !== 0) return c * sign;
    }
    return 0;
  });
  return keyed.map((k) => k.row);
}
