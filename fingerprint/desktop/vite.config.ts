// SPDX-License-Identifier: AGPL-3.0-or-later
// Adapted from Fury Browser (Copyright 2026 Bogdan Shapovalov and the Fury authors)
// Product-aware Vite configuration with flattened compile-time feature flags,
// strict import isolation plugin, web-only shim aliasing, and isolated dist-profiles output.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import type { Alias, Plugin, UserConfig } from "vite";
import react from "@vitejs/plugin-react";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFAULT_PRODUCT_ID = "platform-studio";
const DEFAULT_PRODUCT_ALIASES: Record<string, string> = {
  admin: "platform-studio",
  client: "operator-client",
};

export interface ProductFrontendConfig {
  mode?: "web-only" | "tauri-desktop";
  entry?: string;
  outDir?: string;
  tauriAliasShim?: string | null;
  i18nPacks?: string[];
  forbiddenImportPatterns?: string[];
}

export interface ProductManifestLike {
  id: string;
  displayName?: string;
  version?: string;
  executionPolicy?: string;
  features?: Record<string, boolean>;
  frontend?: ProductFrontendConfig | null;
}

export interface BuildProductViteConfigOptions {
  product?: string;
  useProductOutDir?: boolean;
  repoRoot?: string;
  desktopDir?: string;
  env?: Record<string, string | undefined>;
}

function toPosixPath(value: string): string {
  return String(value || "").replace(/\\/g, "/");
}

function escapeHtmlText(value: string): string {
  return String(value || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function findDesktopDir(startDir: string): string {
  const candidates = [startDir, process.cwd()];
  for (const base of candidates) {
    let cur = path.resolve(base);
    for (let depth = 0; depth < 6; depth += 1) {
      if (
        fs.existsSync(path.join(cur, "index.html"))
        && fs.existsSync(path.join(cur, "vite.config.ts"))
      ) {
        return cur;
      }
      const next = path.dirname(cur);
      if (next === cur) break;
      cur = next;
    }
  }
  return startDir;
}

function findRepoRoot(desktopDir: string): string {
  let cur = path.resolve(desktopDir);
  for (let depth = 0; depth < 6; depth += 1) {
    if (fs.existsSync(path.join(cur, "products", "registry.json"))) {
      return cur;
    }
    const next = path.dirname(cur);
    if (next === cur) break;
    cur = next;
  }
  const parent = path.resolve(desktopDir, "..");
  const grandParent = path.resolve(desktopDir, "..", "..");
  if (!fs.existsSync(path.join(parent, "package.json")) && fs.existsSync(path.join(grandParent, "package.json"))) {
    return grandParent;
  }
  return parent;
}

export function toScreamingSnake(key: string): string {
  return String(key || "")
    .trim()
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/[^a-zA-Z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "")
    .toUpperCase();
}

function readJsonSafe<T>(filePath: string): T | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
  } catch {
    return null;
  }
}

export function resolveProductManifestForVite(options: {
  product?: string;
  repoRoot?: string;
  desktopDir?: string;
  env?: Record<string, string | undefined>;
} = {}): {
  productId: string;
  manifest: ProductManifestLike;
  coreVersion: string;
  explicitProduct: boolean;
} {
  const env = options.env ?? process.env;
  const desktopDir = options.desktopDir ?? findDesktopDir(__dirname);
  const repoRoot = options.repoRoot ?? findRepoRoot(desktopDir);

  const registry = readJsonSafe<{
    defaultProduct?: string;
    aliases?: Record<string, string>;
  }>(path.join(repoRoot, "products", "registry.json"));

  const aliases: Record<string, string> = {
    ...DEFAULT_PRODUCT_ALIASES,
    ...(registry?.aliases ?? {}),
  };

  const rawRequested = String(options.product ?? env.CAMOUFOX_PRODUCT ?? "").trim().toLowerCase();
  const defaultId = String(registry?.defaultProduct || DEFAULT_PRODUCT_ID).trim().toLowerCase();
  const explicitProduct = rawRequested.length > 0;
  const productId = rawRequested ? (aliases[rawRequested] || rawRequested) : defaultId;

  const manifestPath = path.join(repoRoot, "products", productId, "product.manifest.json");
  const loaded = readJsonSafe<ProductManifestLike>(manifestPath);

  let coreVersion = "1.0.0";
  try {
    const versionFile = path.join(repoRoot, "VERSION");
    if (fs.existsSync(versionFile)) {
      const text = fs.readFileSync(versionFile, "utf8").trim();
      if (text) coreVersion = text;
    }
  } catch {
    // ignore missing VERSION in isolated environments
  }

  if (loaded && typeof loaded === "object") {
    return {
      productId: loaded.id || productId,
      manifest: loaded,
      coreVersion,
      explicitProduct,
    };
  }

  if (explicitProduct && productId !== defaultId) {
    throw new Error(`[vite-product] Product manifest not found for "${productId}": ${manifestPath}`);
  }

  return {
    productId: defaultId,
    manifest: {
      id: defaultId,
      displayName: "Camoufox Studio",
      version: "1.1.95",
      executionPolicy: "hybrid",
      features: {
        cloudStreamViewer: true,
        s2sEmbedApi: false,
        localProfiles: true,
        cloudSyncProfiles: true,
        adminConsole: true,
        accountVaultAdmin: true,
        farmAutomation: true,
        rawSecretReveal: true,
        localCamoufoxEngine: true,
        netdSidecar: true,
      },
      frontend: {
        mode: "tauri-desktop",
        entry: "src/main.tsx",
        outDir: "dist-profiles/platform-studio",
        tauriAliasShim: null,
        i18nPacks: ["core", "admin", "operator"],
        forbiddenImportPatterns: [],
      },
    },
    coreVersion,
    explicitProduct,
  };
}

export function buildProductDefine(
  manifest: ProductManifestLike,
  coreVersion: string,
): Record<string, string> {
  const define: Record<string, string> = {
    __CAMOUFOX_PRODUCT__: JSON.stringify(String(manifest.id || DEFAULT_PRODUCT_ID)),
    __CAMOUFOX_DISPLAY_NAME__: JSON.stringify(String(manifest.displayName || "Camoufox Studio")),
    __CAMOUFOX_VERSION__: JSON.stringify(String(manifest.version || "1.0.0")),
    __CAMOUFOX_CORE_VERSION__: JSON.stringify(String(coreVersion || "1.0.0")),
    __CAMOUFOX_EXECUTION_POLICY__: JSON.stringify(String(manifest.executionPolicy || "hybrid")),
  };

  const features = manifest.features && typeof manifest.features === "object" ? manifest.features : {};
  for (const [key, val] of Object.entries(features)) {
    const constName = toScreamingSnake(key);
    if (!constName) continue;
    define[`__FEAT_${constName}__`] = JSON.stringify(Boolean(val));
  }

  return define;
}

function findMatchingForbiddenPattern(target: string, patterns: string[]): string | null {
  const cleanTarget = toPosixPath(String(target || "").split("?")[0]);
  if (!cleanTarget) return null;
  for (const pattern of patterns) {
    const cleanPattern = toPosixPath(String(pattern || "").trim());
    if (!cleanPattern) continue;
    if (cleanTarget.includes(cleanPattern)) {
      return cleanPattern;
    }
  }
  return null;
}

export function camoufoxProductIsolationPlugin(manifest: ProductManifestLike): Plugin {
  const productId = String(manifest?.id || DEFAULT_PRODUCT_ID);
  const patterns = Array.isArray(manifest?.frontend?.forbiddenImportPatterns)
    ? manifest.frontend.forbiddenImportPatterns.map((p) => String(p || "").trim()).filter(Boolean)
    : [];

  return {
    name: "camoufox-product-isolation",
    enforce: "pre",
    resolveId(source, importer) {
      if (patterns.length === 0) return null;

      const directHit = findMatchingForbiddenPattern(source, patterns);
      if (directHit) {
        throw new Error(
          `[product-isolation] Forbidden import "${source}" matched "${directHit}" for product "${productId}"`
          + (importer ? ` (imported by ${toPosixPath(importer)})` : ""),
        );
      }

      if (importer && source.startsWith(".")) {
        const cleanImporter = String(importer).split("?")[0];
        const resolved = path.resolve(path.dirname(cleanImporter), source);
        const resolvedHit = findMatchingForbiddenPattern(resolved, patterns);
        if (resolvedHit) {
          throw new Error(
            `[product-isolation] Forbidden import "${source}" -> "${toPosixPath(resolved)}" matched "${resolvedHit}" for product "${productId}" (imported by ${toPosixPath(cleanImporter)})`,
          );
        }
      }

      return null;
    },
    load(id) {
      if (patterns.length === 0) return null;
      const hit = findMatchingForbiddenPattern(id, patterns);
      if (hit) {
        throw new Error(
          `[product-isolation] Forbidden import "${toPosixPath(id)}" matched "${hit}" for product "${productId}"`,
        );
      }
      return null;
    },
  };
}

export function camoufoxProductHtmlPlugin(manifest: ProductManifestLike): Plugin {
  const rawEntry = String(manifest?.frontend?.entry || "src/main.tsx").trim();
  const normalizedEntry = `/${rawEntry.replace(/^\/+/, "")}`;
  const displayName = String(manifest?.displayName || "Camoufox Studio").trim();

  return {
    name: "camoufox-product-html",
    transformIndexHtml: {
      order: "pre",
      handler(html: string) {
        let next = html;
        if (normalizedEntry && normalizedEntry !== "/src/main.tsx") {
          next = next.replace(/src=(["'])\/src\/main\.tsx\1/g, `src=$1${normalizedEntry}$1`);
        }
        if (displayName) {
          next = next.replace(/<title>[\s\S]*?<\/title>/i, `<title>${escapeHtmlText(displayName)}</title>`);
        }
        return next;
      },
    },
  };
}

export function buildProductViteConfig(options: BuildProductViteConfigOptions = {}): UserConfig {
  const env = options.env ?? process.env;
  const desktopDir = options.desktopDir ?? findDesktopDir(__dirname);
  const { productId, manifest, coreVersion } = resolveProductManifestForVite({
    product: options.product,
    repoRoot: options.repoRoot,
    desktopDir,
    env,
  });

  const bridgeTarget = env.CAMOUFOX_UI_BRIDGE ?? "http://127.0.0.1:5274";
  const customCacheDir = env.CAMOUFOX_VITE_CACHE_DIR?.trim() || undefined;
  const isDefaultProduct = productId === DEFAULT_PRODUCT_ID;
  const useProductOutDir = Boolean(
    options.useProductOutDir
    || env.CAMOUFOX_USE_PRODUCT_OUTDIR === "1"
    || !isDefaultProduct,
  );
  const outDir = useProductOutDir
    ? String(manifest.frontend?.outDir || `dist-profiles/${productId}`).trim()
    : "dist";

  const aliases: Alias[] = [];
  if (manifest.frontend?.mode === "web-only") {
    const shimRel = String(manifest.frontend.tauriAliasShim || "src/platform/web-shim.ts").trim();
    const shimAbs = path.resolve(desktopDir, shimRel);
    aliases.push(
      { find: /^@tauri-apps\/api(?:\/.*)?$/, replacement: shimAbs },
      { find: /^@tauri-apps\/plugin-.*$/, replacement: shimAbs },
    );
  }

  return {
    ...(customCacheDir ? { cacheDir: customCacheDir } : {}),
    define: buildProductDefine(manifest, coreVersion),
    ...(aliases.length > 0 ? { resolve: { alias: aliases } } : {}),
    plugins: [
      camoufoxProductIsolationPlugin(manifest),
      camoufoxProductHtmlPlugin(manifest),
      react(),
    ],
    build: {
      target: "es2022",
      outDir,
      emptyOutDir: true,
      sourcemap: false,
      rollupOptions: {
        output: {
          manualChunks(id) {
            const posixId = toPosixPath(id);
            if (posixId.includes("node_modules/react") || posixId.includes("node_modules/scheduler")) {
              return "vendor-react";
            }
            if (posixId.includes("/src/i18n.ts") || posixId.includes("/src/i18n/core.ts")) {
              return "i18n-core";
            }
            if (posixId.includes("/src/i18n/promo.ts")) {
              return "i18n-promo";
            }
            if (posixId.includes("/src/i18n/operator.ts")) {
              return "i18n-operator";
            }
            if (posixId.includes("/src/i18n/admin.ts")) {
              return "i18n-admin";
            }
            return undefined;
          },
        },
      },
    },
    server: {
      host: "127.0.0.1",
      port: 5273,
      strictPort: true,
      proxy: {
        "/rpc": {
          target: bridgeTarget,
          changeOrigin: true,
        },
        "/api": {
          target: bridgeTarget,
          changeOrigin: true,
        },
      },
    },
  };
}

export default defineConfig(() => buildProductViteConfig());
