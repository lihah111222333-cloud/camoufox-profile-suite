// SPDX-License-Identifier: AGPL-3.0-or-later
// Transient masked secret reveal control for Account Manager.
// Secrets live only in component state, auto re-mask after 15-20s, and are never stored in web storage.

import { useCallback, useEffect, useRef, useState } from "react";
import { api, type AccountSecretField } from "../api";

const DEFAULT_MASK_SECONDS = 18;

export function MaskedSecretCell({
  email,
  field,
  available,
  buttonLabel,
  emptyLabel = "—",
  compact = false,
  copyDirect = false,
}: {
  email: string;
  field: AccountSecretField;
  available: boolean;
  buttonLabel: string;
  emptyLabel?: string;
  compact?: boolean;
  copyDirect?: boolean;
}) {
  const [value, setValue] = useState<string | null>(null);
  const [totpRemaining, setTotpRemaining] = useState<number | null>(null);
  const [maskRemaining, setMaskRemaining] = useState<number>(0);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const timerRef = useRef<number | null>(null);
  const copiedTimerRef = useRef<number | null>(null);
  const mountedRef = useRef<boolean>(true);

  const clearSecret = useCallback(() => {
    if (timerRef.current !== null) {
      window.clearInterval(timerRef.current);
      timerRef.current = null;
    }
    if (!mountedRef.current) return;
    setValue(null);
    setTotpRemaining(null);
    setMaskRemaining(0);
  }, []);

  useEffect(() => {
    mountedRef.current = true;
    const onVisibility = () => {
      if (document.hidden) clearSecret();
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      mountedRef.current = false;
      document.removeEventListener("visibilitychange", onVisibility);
      if (timerRef.current !== null) {
        window.clearInterval(timerRef.current);
        timerRef.current = null;
      }
      if (copiedTimerRef.current !== null) {
        window.clearTimeout(copiedTimerRef.current);
        copiedTimerRef.current = null;
      }
    };
  }, [clearSecret]);

  const copyToClipboard = async (text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      if (!mountedRef.current) return;
      setCopied(true);
      if (copiedTimerRef.current !== null) window.clearTimeout(copiedTimerRef.current);
      copiedTimerRef.current = window.setTimeout(() => {
        if (mountedRef.current) setCopied(false);
      }, 1800);
    } catch {
      if (mountedRef.current) setError("复制失败");
    }
  };

  const reveal = async () => {
    if (!available || loading) return;
    setLoading(true);
    setError(null);
    try {
      const res = await api.accountsSecretReveal(email, field, true);
      if (!mountedRef.current) return;
      if (copyDirect) {
        await copyToClipboard(res.value);
        clearSecret();
        return;
      }
      const ttlMs = Math.min(20_000, Math.max(15_000, Number(res.expiresInMs) || DEFAULT_MASK_SECONDS * 1000));
      const expireAt = Date.now() + ttlMs;
      setValue(res.value);
      setTotpRemaining(typeof res.secondsRemaining === "number" ? res.secondsRemaining : null);
      setMaskRemaining(Math.ceil(ttlMs / 1000));

      if (timerRef.current !== null) window.clearInterval(timerRef.current);
      timerRef.current = window.setInterval(() => {
        if (!mountedRef.current) {
          if (timerRef.current !== null) {
            window.clearInterval(timerRef.current);
            timerRef.current = null;
          }
          return;
        }
        const leftMs = expireAt - Date.now();
        if (leftMs <= 0) {
          clearSecret();
        } else {
          setMaskRemaining(Math.ceil(leftMs / 1000));
          if (field === "totp_code") {
            setTotpRemaining(30 - (Math.floor(Date.now() / 1000) % 30));
          }
        }
      }, 1000);
    } catch (e: unknown) {
      if (!mountedRef.current) return;
      const msg = e instanceof Error ? e.message : String(e);
      setError(msg);
    } finally {
      if (mountedRef.current) setLoading(false);
    }
  };

  if (!available) {
    return <span style={{ color: "var(--text-faint)", fontSize: 12 }}>{emptyLabel}</span>;
  }

  if (value !== null) {
    const displayValue =
      field === "refresh_token" && value.length > 26
        ? `${value.slice(0, 12)}…${value.slice(-6)}`
        : value;
    return (
      <div
        style={{
          display: "inline-flex",
          alignItems: "center",
          gap: 6,
          flexWrap: "wrap",
          padding: "2px 6px",
          borderRadius: "var(--r-sm)",
          background: "var(--raised)",
          border: "1px solid var(--line-strong)",
          maxWidth: 260,
        }}
      >
        <code
          style={{
            fontFamily: "var(--mono)",
            fontSize: 12,
            letterSpacing: field === "totp_code" ? "0.08em" : undefined,
            userSelect: "all",
            wordBreak: "break-all",
          }}
        >
          {displayValue}
        </code>
        {field === "totp_code" && totpRemaining !== null && (
          <span style={{ fontSize: 11, color: "var(--warn)", fontVariantNumeric: "tabular-nums" }}>
            {totpRemaining}s
          </span>
        )}
        <span
          title="自动回遮倒计时"
          style={{ fontSize: 11, color: "var(--text-faint)", fontVariantNumeric: "tabular-nums" }}
        >
          ({maskRemaining}s)
        </span>
        <button
          type="button"
          className="ghost"
          style={{ padding: "1px 6px", fontSize: 11 }}
          onClick={() => void copyToClipboard(value)}
        >
          {copied ? "已复制" : "复制"}
        </button>
        <button
          type="button"
          className="ghost"
          style={{ padding: "1px 6px", fontSize: 11 }}
          onClick={clearSecret}
        >
          隐藏
        </button>
      </div>
    );
  }

  return (
    <span style={{ display: "inline-flex", alignItems: "center", gap: 4 }}>
      <button
        type="button"
        className="ghost"
        disabled={loading}
        style={{
          padding: compact ? "2px 6px" : "2px 8px",
          fontSize: 11,
          whiteSpace: "nowrap",
        }}
        onClick={() => void reveal()}
        title={copyDirect ? "按需读取并复制到剪贴板（不留存页面内存）" : "点击按需读取，18 秒后自动回遮"}
      >
        {loading ? "读取中…" : copied ? "已复制" : buttonLabel}
      </button>
      {error && (
        <span style={{ color: "var(--accent)", fontSize: 11 }} title={error}>
          失败
        </span>
      )}
    </span>
  );
}
