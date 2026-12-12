// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright 2026 Bogdan Shapovalov and the Fury authors

import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { api } from "./api";
import "./styles.css";

const PRELOAD_RELOAD_KEY = "camoufox_preload_reload_at";
const PRELOAD_RELOAD_COOLDOWN_MS = 30_000;

window.addEventListener("vite:preloadError", (event) => {
  try {
    const customEv = event as CustomEvent & { payload?: unknown };
    const payload = customEv?.payload;
    const isErr = payload instanceof Error;
    const message = isErr
      ? payload.message
      : String(payload || "Vite preload chunk load failed");
    const stack = isErr ? payload.stack ?? null : null;
    const now = Date.now();
    const lastReloadAt = Number(sessionStorage.getItem(PRELOAD_RELOAD_KEY) || "0");
    const willReload = !Number.isFinite(lastReloadAt) || now - lastReloadAt >= PRELOAD_RELOAD_COOLDOWN_MS;
    void api.reportTelemetry({
      level: "warn",
      category: "frontend-preload-error",
      message,
      stack,
      context: {
        willReload,
        href: window.location.href,
        pathname: window.location.pathname,
        userAgent: navigator.userAgent,
      },
    });
    if (willReload) {
      event.preventDefault();
      sessionStorage.setItem(PRELOAD_RELOAD_KEY, String(now));
      window.location.reload();
    }
  } catch {
    // never throw from preload recovery handler
  }
});

window.addEventListener("error", (event) => {
  try {
    const err = event.error;
    const message =
      event.message ||
      (err instanceof Error ? err.message : String(err || "Uncaught frontend error"));
    const stack = err instanceof Error ? err.stack ?? null : null;
    void api.reportTelemetry({
      level: "error",
      category: "frontend-error",
      message,
      stack,
      context: {
        filename: event.filename || null,
        lineno: event.lineno || null,
        colno: event.colno || null,
        href: window.location.href,
        pathname: window.location.pathname,
        userAgent: navigator.userAgent,
      },
    });
  } catch {
    // never throw from error reporter
  }
});

window.addEventListener("unhandledrejection", (event) => {
  try {
    const reason = event.reason;
    const isErr = reason instanceof Error;
    const message = isErr
      ? reason.message
      : typeof reason === "string"
        ? reason
        : JSON.stringify(reason ?? "Unhandled promise rejection");
    const stack = isErr ? reason.stack ?? null : null;
    void api.reportTelemetry({
      level: "error",
      category: "frontend-unhandledrejection",
      message,
      stack,
      context: {
        reason: isErr ? { name: reason.name, message: reason.message } : reason,
        href: window.location.href,
        pathname: window.location.pathname,
        userAgent: navigator.userAgent,
      },
    });
  } catch {
    // never throw from rejection reporter
  }
});

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
