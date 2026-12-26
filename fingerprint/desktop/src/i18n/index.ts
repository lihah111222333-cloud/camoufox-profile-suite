// SPDX-License-Identifier: AGPL-3.0-or-later
// Split i18n pack registry. Pure-cloud entries import ./core (and ./promo) directly
// so Rollup tree-shakes unused packs cleanly out of restricted bundles.

import { coreMessages, createPackTranslator, detectBrowserLocale, formatMessage } from "./core";
import type { I18nDictionary, PackLocale } from "./core";
import { promoMessages } from "./promo";
import { operatorMessages } from "./operator";
import { adminMessages } from "./admin";

export type I18nPackName = "core" | "promo" | "operator" | "admin";

export const i18nPacks: Record<I18nPackName, I18nDictionary> = {
  core: coreMessages,
  promo: promoMessages,
  operator: operatorMessages,
  admin: adminMessages,
};

export function loadI18nPacks(packNames: readonly I18nPackName[]): I18nDictionary[] {
  const seen = new Set<I18nPackName>();
  const out: I18nDictionary[] = [];
  for (const name of packNames) {
    if (seen.has(name)) continue;
    const pack = i18nPacks[name];
    if (!pack) continue;
    seen.add(name);
    out.push(pack);
  }
  return out;
}

export {
  coreMessages,
  promoMessages,
  operatorMessages,
  adminMessages,
  createPackTranslator,
  detectBrowserLocale,
  formatMessage,
};
export type { I18nDictionary, PackLocale };
