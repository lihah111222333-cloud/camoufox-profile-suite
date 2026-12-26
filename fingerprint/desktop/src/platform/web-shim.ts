// SPDX-License-Identifier: AGPL-3.0-or-later
// Pure-web runtime adapter for knock-free cloud browser products.
// Supplies safe browser-only shims with zero native shell dependencies.

export const PLATFORM_MODE = "web-only" as const;

export interface WebWindowHandle {
  readonly label: string;
  setTitle(title: string): Promise<void>;
}

export function isNativeDesktop(): boolean {
  return false;
}

export function isWebOnlyRuntime(): boolean {
  return true;
}

export async function invoke<T = never>(command: string, _args?: Record<string, unknown>): Promise<T> {
  throw new Error(`Native shell command "${String(command || "")}" is unavailable in pure web mode.`);
}

export async function listen<T = unknown>(
  _event: string,
  _handler: (event: { payload: T }) => void,
): Promise<() => void> {
  return () => {};
}

export async function emit(_event: string, _payload?: unknown): Promise<void> {
  // No-op in pure web runtime.
}

export async function openExternalUrl(rawUrl: string): Promise<boolean> {
  if (typeof window === "undefined") return false;
  const trimmed = String(rawUrl || "").trim();
  if (!trimmed) return false;
  if (
    !trimmed.startsWith("/")
    && !trimmed.startsWith("https://")
    && !trimmed.startsWith("http://")
  ) {
    return false;
  }
  const opened = window.open(trimmed, "_blank", "noopener,noreferrer");
  return opened !== null;
}

export async function writeClipboardText(text: string): Promise<boolean> {
  if (typeof navigator === "undefined" || !navigator.clipboard?.writeText) {
    return false;
  }
  try {
    await navigator.clipboard.writeText(String(text ?? ""));
    return true;
  } catch {
    return false;
  }
}

export async function readClipboardText(): Promise<string> {
  if (typeof navigator === "undefined" || !navigator.clipboard?.readText) {
    return "";
  }
  try {
    return await navigator.clipboard.readText();
  } catch {
    return "";
  }
}

export function getCurrentWindow(): WebWindowHandle {
  return {
    label: "web-main",
    async setTitle(title: string) {
      if (typeof document !== "undefined") {
        document.title = String(title || "");
      }
    },
  };
}

export default {
  PLATFORM_MODE,
  isNativeDesktop,
  isWebOnlyRuntime,
  invoke,
  listen,
  emit,
  openExternalUrl,
  writeClipboardText,
  readClipboardText,
  getCurrentWindow,
};
