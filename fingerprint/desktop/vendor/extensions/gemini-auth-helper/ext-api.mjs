// Promise-based WebExtension API facade for Firefox/Camoufox MV2 & Chromium MV3.
export const ext = globalThis.browser || globalThis.chrome;

// Chrome extension ID derived from the upstream manifest.json RSA public key,
// kept consistent so customer pages verifying the extension ID match seamlessly.
export const COMPAT_EXTENSION_ID = 'hohgjfmlonbaigapjmkmdchkcjcojepi';

export function createSessionStorage() {
  if (ext?.storage?.session && typeof ext.storage.session.get === 'function') {
    try {
      ext.storage.session.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' })?.catch?.(() => {});
    } catch {}
    return ext.storage.session;
  }
  const mem = new Map();
  return {
    async get(key) {
      if (typeof key === 'string') {
        return mem.has(key) ? { [key]: structuredClone(mem.get(key)) } : {};
      }
      const out = {};
      for (const [k, v] of mem) out[k] = structuredClone(v);
      return out;
    },
    async set(obj) {
      for (const [k, v] of Object.entries(obj || {})) {
        mem.set(k, structuredClone(v));
      }
    }
  };
}
