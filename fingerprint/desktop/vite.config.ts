// SPDX-License-Identifier: AGPL-3.0-or-later
// Adapted from Fury Browser (Copyright 2026 Bogdan Shapovalov and the Fury authors)

import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

const bridgeTarget = process.env.CAMOUFOX_UI_BRIDGE ?? "http://127.0.0.1:5274";
const customCacheDir = process.env.CAMOUFOX_VITE_CACHE_DIR?.trim() || undefined;

export default defineConfig({
  ...(customCacheDir ? { cacheDir: customCacheDir } : {}),
  plugins: [react()],
  build: {
    target: "es2022",
    emptyOutDir: true,
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes("node_modules/react") || id.includes("node_modules/scheduler")) {
            return "vendor-react";
          }
          if (id.includes("/src/i18n.ts")) {
            return "i18n-core";
          }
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
});
