// SPDX-License-Identifier: AGPL-3.0-or-later
// Adapted from Fury Browser (Copyright 2026 Bogdan Shapovalov and the Fury authors)

import { useEffect, useState } from "react";
import { api } from "./api";

export const themes = ["system", "dark", "light"] as const;
export type Theme = (typeof themes)[number];

const KEY = "fury.theme";
const listeners = new Set<(t: Theme) => void>();

function readStoredTheme(): Theme {
  try {
    const raw = localStorage.getItem(KEY) as Theme | null;
    if (raw && (themes as readonly string[]).includes(raw)) return raw;
  } catch {
    // ignore
  }
  return "dark";
}

export function hydrateTheme(raw: string | null | undefined): void {
  if (!raw || !(themes as readonly string[]).includes(raw)) return;
  const next = raw as Theme;
  try {
    localStorage.setItem(KEY, next);
  } catch {
    // ignore
  }
  listeners.forEach((fn) => fn(next));
}

export function useTheme(): [Theme, (t: Theme) => void] {
  const [theme, setStored] = useState<Theme>(readStoredTheme);

  useEffect(() => {
    listeners.add(setStored);
    return () => {
      listeners.delete(setStored);
    };
  }, []);

  useEffect(() => {
    const root = document.documentElement;
    const media = window.matchMedia("(prefers-color-scheme: light)");

    const apply = () => {
      const resolved = theme === "system" ? (media.matches ? "light" : "dark") : theme;
      root.setAttribute("data-theme", resolved);
    };
    apply();

    if (theme !== "system") return;
    media.addEventListener("change", apply);
    return () => media.removeEventListener("change", apply);
  }, [theme]);

  return [
    theme,
    (t: Theme) => {
      try {
        localStorage.setItem(KEY, t);
      } catch {
        // ignore
      }
      listeners.forEach((fn) => fn(t));
      void api.setUiPrefs({ theme: t }).catch(() => {});
    },
  ];
}
