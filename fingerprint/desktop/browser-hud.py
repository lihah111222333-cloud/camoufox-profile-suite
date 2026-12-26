#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
# Native macOS non-activating floating 2FA & One-Click Autofill HUD for Camoufox Studio browser windows.
# - Uses NSWindowStyleMaskNonactivatingPanel so clicking Fill Email / Fill Password / Fill 2FA
#   NEVER steals focus from the active Firefox input field!
# - Computes live RFC 6238 SHA-1 TOTP codes locally every 500ms.
# - Only visible while its owning browser PID is frontmost (so 13 open browsers never stack 13 HUDs!).
# - Reads secrets from a 0600 payload file and deletes it immediately on startup (never exposed in ps args).

import base64
import hashlib
import hmac
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

import Foundation
_bundle_info = Foundation.NSBundle.mainBundle().infoDictionary()
if _bundle_info is not None:
    _bundle_info["LSUIElement"] = "1"
import AppKit
import objc

# The bundled PyObjC runtime includes Cocoa but may not have the Quartz package.
# Read only window ownership and geometry. No screen images or accessibility access.
_window_api = {}
try:
    objc.loadBundleFunctions(None, _window_api, [
        ("CGWindowListCopyWindowInfo", b"^{__CFArray=}II", "", {"retval": {"already_cfretained": True}}),
    ])
except Exception:
    # Keep the HUD usable even if this version of PyObjC cannot bind CoreGraphics.
    _window_api.clear()

# The QR→SMS downgrade performs 4 sequential Google round-trips through the residential proxy;
# 22s used to abort legitimate slow exits and collapse every failure into "转换失败".
DEFAULT_QR_RPC_TIMEOUT = 45.0
QR_TIMEOUT_ENV = "CAMOUFOX_QR_RPC_TIMEOUT"
DEFAULT_ACTION_RPC_TIMEOUT = 45.0
LEGACY_QR_ACTION_ENV = "CAMOUFOX_HUD_LEGACY_QR_ACTION"
DEFAULT_TRANSLATE_RPC_TIMEOUT = 120.0
TRANSLATE_TIMEOUT_ENV = "CAMOUFOX_TRANSLATE_RPC_TIMEOUT"
DEFAULT_DIAGNOSTIC_RPC_TIMEOUT = 15.0
DIAGNOSTIC_TIMEOUT_ENV = "CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT"

LEGACY_QR_ACTION_SPEC = {
    "id": "qr_to_sms",
    "label": "转短信",
    "icon": "📲",
    "buttonLabel": "📲 转短信",
    "busyLabel": "⏳ 处理中",
    "defaultSuccessLabel": "✓ 已转短信",
    "defaultErrorLabel": "⚠ 转换失败",
    "rpcMethod": "profile.verifyAccount",
    "resultMapper": "qr_failure_label",
    "timeoutEnv": QR_TIMEOUT_ENV,
    "timeoutPayloadKey": "qr_rpc_timeout",
    "defaultTimeoutSec": DEFAULT_QR_RPC_TIMEOUT,
    "bgColor": [0.52, 0.28, 0.86, 0.94],
    "width": 76,
    "tooltip": "将 Google 二维码验证降级为短信验证",
}


def compute_totp(secret_or_uri: str, step_offset: int = 0):
    raw = (secret_or_uri or "").strip()
    if not raw:
        return None, 0
    if raw.lower().startswith("otpauth://"):
        import urllib.parse
        q = urllib.parse.parse_qs(urllib.parse.urlparse(raw).query)
        raw = (q.get("secret") or [""])[0]
    cleaned = "".join(ch for ch in raw.upper() if ch in "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
    if len(cleaned) < 8:
        return None, 0
    pad = "=" * ((8 - len(cleaned) % 8) % 8)
    try:
        key = base64.b32decode(cleaned + pad)
    except Exception:
        return None, 0
    now = int(time.time())
    step = (now // 30) + step_offset
    remaining = 30 - (now % 30)
    msg = struct.pack(">Q", step)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}", remaining


def is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


_paste_seq = 0


def paste_into_active_input(text: str, press_enter: bool = False, on_fallback=None):
    """Copy text to pasteboard and send physical Cmd+V (key code 9, IME/layout-independent).

    Waits for osascript to complete before scheduling clipboard restoration so a slow
    osascript cold-start never reverts the clipboard before Cmd+V lands.
    """
    global _paste_seq
    if not text:
        return
    _paste_seq += 1
    my_seq = _paste_seq

    pb = AppKit.NSPasteboard.generalPasteboard()
    prev = pb.stringForType_(AppKit.NSPasteboardTypeString)
    pb.clearContents()
    pb.setString_forType_(text, AppKit.NSPasteboardTypeString)

    # Physical ANSI key code 9 = 'V' (works under Chinese/Japanese/non-Latin IMEs where keystroke "v" can fail)
    script = 'tell application "System Events" to key code 9 using command down'
    if press_enter:
        script = (
            'tell application "System Events"\n'
            '  key code 9 using command down\n'
            '  delay 0.08\n'
            '  key code 36\n'
            'end tell'
        )

    def schedule_restore(delay_sec: float):
        def _do_restore(_timer):
            if _paste_seq != my_seq:
                return
            if prev is not None:
                cur = pb.stringForType_(AppKit.NSPasteboardTypeString)
                if cur == text:
                    pb.clearContents()
                    pb.setString_forType_(prev, AppKit.NSPasteboardTypeString)

        Foundation.NSTimer.scheduledTimerWithTimeInterval_repeats_block_(delay_sec, False, _do_restore)

    def run_paste():
        ok = False
        try:
            proc = subprocess.run(
                ["osascript", "-e", script],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=3.0,
                check=False,
            )
            ok = proc.returncode == 0
        except Exception:
            ok = False

        if ok:
            # Restore previous clipboard only AFTER osascript finished delivering Cmd+V
            Foundation.NSOperationQueue.mainQueue().addOperationWithBlock_(
                lambda: schedule_restore(0.65)
            )
        else:
            # Keep text on clipboard for 6s so user can press Cmd+V manually if Accessibility blocked System Events
            if callable(on_fallback):
                Foundation.NSOperationQueue.mainQueue().addOperationWithBlock_(on_fallback)
            Foundation.NSOperationQueue.mainQueue().addOperationWithBlock_(
                lambda: schedule_restore(6.0)
            )

    threading.Thread(target=run_paste, daemon=True).start()


def resolve_qr_rpc_timeout(payload: dict) -> float:
    raw = payload.get("qr_rpc_timeout") or os.environ.get(QR_TIMEOUT_ENV) or ""
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_QR_RPC_TIMEOUT
    if value <= 0 or value > 600:
        return DEFAULT_QR_RPC_TIMEOUT
    return value


def resolve_translate_rpc_timeout(payload: dict) -> float:
    raw = payload.get("translate_rpc_timeout") or os.environ.get(TRANSLATE_TIMEOUT_ENV) or ""
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_TRANSLATE_RPC_TIMEOUT
    if value <= 0 or value > 600:
        return DEFAULT_TRANSLATE_RPC_TIMEOUT
    return value


def resolve_diagnostic_rpc_timeout(payload: dict) -> float:
    raw = payload.get("diagnostic_rpc_timeout") if isinstance(payload, dict) else None
    if raw is None or str(raw).strip() == "":
        raw = os.environ.get(DIAGNOSTIC_TIMEOUT_ENV) or ""
    try:
        value = float(str(raw).strip())
    except (TypeError, ValueError):
        return DEFAULT_DIAGNOSTIC_RPC_TIMEOUT
    if not (0 < value <= 600):
        return DEFAULT_DIAGNOSTIC_RPC_TIMEOUT
    return value


def diagnostic_result_label(res_json: dict) -> str:
    """Map a capture_page_diagnostic RPC response (success or error) to a concise button label."""
    if not isinstance(res_json, dict):
        return "⚠ 上报失败"

    result = res_json.get("result")
    result_dict = result if isinstance(result, dict) else {}

    if res_json.get("ok") is False or result_dict.get("ok") is False:
        code = str(result_dict.get("code") or res_json.get("code") or "").strip()
        by_code = {
            "window_not_open": "⚠ 窗口未开",
            "direct_launch_unsupported": "⚠ 降级不支持",
            "no_web_page": "⚠ 无网页",
            "diagnostic_timeout": "⚠ 抓拍超时",
        }
        return by_code.get(code, "⚠ 上报失败")

    if res_json.get("ok") is not True:
        return "⚠ 上报失败"

    has_flushed = "flushed" in result_dict or "flushed" in res_json
    if has_flushed:
        flushed_val = result_dict["flushed"] if "flushed" in result_dict else res_json["flushed"]
        if flushed_val is not True:
            return "⚠ 未上报"

    summary = result_dict.get("summary")
    if not isinstance(summary, dict):
        summary = res_json.get("summary")
    summary = summary if isinstance(summary, dict) else {}

    try:
        occluded_count = int(summary.get("occludedCount") or 0)
    except (TypeError, ValueError):
        occluded_count = 0
    has_challenge = bool(summary.get("hasChallenge"))

    if occluded_count > 0:
        return "✓ 发现遮挡"
    if has_challenge:
        return "✓ 发现验证"
    return "✓ 已上报"


def translate_result_label(res_json: dict) -> str:
    """Map a translate_profile_page RPC response (success or error) to a concise button label."""
    if not isinstance(res_json, dict):
        return "⚠ 翻译失败"
    if res_json.get("ok") is False:
        code = str(res_json.get("code") or "")
        detail = str(res_json.get("message") or res_json.get("error") or "")
        by_code = {
            "window_not_open": "⚠ 窗口未开",
            "proxy_not_ready": "⚠ 代理未就绪",
            "direct_launch_unsupported": "⚠ 不支持直启",
            "translate_rate_limited": "⚠ 翻译限流",
            "translate_forbidden": "⚠ 出口被拒",
            "translate_timeout": "⚠ 翻译超时",
            "translate_proxy_error": "⚠ 代理异常",
            "translate_page_timeout": "⚠ 页面无响应",
            "translate_scan_failed": "⚠ 读取失败",
            "translate_no_text": "⚠ 无可译文字",
            "translate_unchanged": "⚠ 译文未变",
            "translate_apply_failed": "⚠ 写入失败",
        }
        if code in by_code:
            return by_code[code]
        if detail:
            return f"⚠ {shorten_label(detail, 10)}"
        return "⚠ 翻译失败"

    result = res_json.get("result")
    result = result if isinstance(result, dict) else {}
    mode = str(result.get("mode") or "")
    count = int(result.get("translatedCount") or 0)
    if mode == "opened_tab":
        return "✓ 谷歌翻译"
    if mode == "empty":
        return "⚠ 无网页"
    if result.get("partial"):
        return "⚠ 部分失败"
    if mode == "already_zh":
        return "✓ 已是中文"
    if count <= 0:
        return "⚠ 未更改"
    pages = int(result.get("pageCount") or 0)
    if mode == "restored":
        return f"↩ 还原{pages}页" if pages else "↩ 已还原"
    return f"✓ 已译{pages}页" if pages else "✓ 已译中文"


def shorten_label(text: str, limit: int = 16) -> str:
    cleaned = " ".join(str(text or "").split())
    if not cleaned:
        return ""
    return cleaned if len(cleaned) <= limit else f"{cleaned[: limit - 1]}…"


def extract_finish_payload(payload, default_label: str):
    """Extract (label, detail) from an onFinish* payload across PyObjC versions.

    PyObjC 12+ (Python 3.13/3.14) unwraps OC_PythonDictionary back to a native Python
    dict when invoking Python methods via performSelectorOnMainThread, where
    hasattr(payload, "objectForKey_") is False. Older PyObjC bridges pass NSDictionary.
    """
    label = default_label
    detail = ""
    if payload is None:
        return label, detail
    try:
        if isinstance(payload, dict):
            raw_lbl = payload.get("label")
            raw_det = payload.get("detail")
            label = str(raw_lbl).strip() if raw_lbl else default_label
            detail = str(raw_det).strip() if raw_det else ""
            return label, detail
        if hasattr(payload, "objectForKey_"):
            raw_lbl = payload.objectForKey_("label")
            raw_det = payload.objectForKey_("detail")
            label = str(raw_lbl).strip() if raw_lbl else default_label
            detail = str(raw_det).strip() if raw_det else ""
            return label, detail
        text = str(payload).strip()
        if text:
            label = text
    except Exception:
        pass
    return label, detail


def qr_failure_label(res_json: dict) -> str:
    """Map a bridge RPC response to a *specific* button label (never a blanket "转换失败")."""
    result = res_json.get("result") if isinstance(res_json, dict) else None
    result = result if isinstance(result, dict) else {}

    if result.get("ok"):
        return "✓ 已转短信"

    code = str(result.get("code") or res_json.get("code") or "")
    detail = str(result.get("error") or res_json.get("message") or "")
    verdict = str(result.get("verdict") or "")

    # The server classifies every attempt, so the button can say "this environment can never pass"
    # instead of a generic failure that invites ten more clicks.
    by_verdict = {
        "sms-selection": "✓ 选短信",
        "sms-fallback": "✓ 到短信页",
        "environment-blocked": "⛔ 环境受限",
        "challenge-spent": "⚠ 挑战已废",
        "grant-failed": "⚠ 网络抖动",
        "no-challenge": "⚠ 无验证页",
    }
    if verdict in by_verdict:
        return by_verdict[verdict]

    by_code = {
        "no_qr_page": "⚠ 无验证页",
        "qr_not_found": "⚠ 无二维码",
        "rpc_failed": "⚠ 请求失败",
        "redirect_bounced": "⚠ 挑战已废",
    }
    if code in by_code:
        return by_code[code]
    if detail:
        return f"⚠ {shorten_label(detail, 12)}"
    return "⚠ 转换失败"


def resolve_action_rpc_timeout(action_spec: dict, payload=None) -> float:
    """Resolve RPC timeout for a declarative HUD action descriptor."""
    spec = action_spec if isinstance(action_spec, dict) else {}
    pay = payload if isinstance(payload, dict) else {}
    fallback_raw = spec.get("defaultTimeoutSec") or spec.get("default_timeout_sec")
    fallback = 45.0
    try:
        v = float(str(fallback_raw).strip())
        if 0 < v <= 600:
            fallback = v
    except (TypeError, ValueError):
        pass

    candidates = []
    if spec.get("timeoutSec") is not None:
        candidates.append(spec.get("timeoutSec"))
    if spec.get("timeout_sec") is not None:
        candidates.append(spec.get("timeout_sec"))
    payload_key = str(spec.get("timeoutPayloadKey") or spec.get("timeout_payload_key") or "").strip()
    if payload_key and pay.get(payload_key) is not None:
        candidates.append(pay.get(payload_key))
    timeout_env = str(spec.get("timeoutEnv") or spec.get("timeout_env") or "").strip()
    if timeout_env:
        env_mod = globals().get("os")
        if env_mod is not None:
            env_val = env_mod.environ.get(timeout_env)
            if env_val is not None and str(env_val).strip() != "":
                candidates.append(env_val)

    for raw in candidates:
        try:
            value = float(str(raw).strip())
        except (TypeError, ValueError):
            continue
        if 0 < value <= 600:
            return value
    return fallback


def normalize_hud_action(raw, payload=None):
    """Normalize a declarative HUD business-action descriptor."""
    if not isinstance(raw, dict):
        return None
    if raw.get("enabled") is False:
        return None

    action_id = str(raw.get("id") or "").strip()
    label = str(raw.get("label") or "").strip()
    rpc_method = str(raw.get("rpcMethod") or raw.get("rpc_method") or "").strip()
    if not action_id or not label or not rpc_method:
        return None

    icon = str(raw.get("icon") or "").strip()
    raw_btn_lbl = str(raw.get("buttonLabel") or raw.get("button_label") or "").strip()
    if raw_btn_lbl:
        button_label = raw_btn_lbl
    elif icon and not label.startswith(icon):
        button_label = f"{icon} {label}"
    else:
        button_label = label

    is_qr = action_id == "qr_to_sms" or rpc_method == "profile.verifyAccount"
    result_mapper = str(
        raw.get("resultMapper")
        or raw.get("result_mapper")
        or ("qr_failure_label" if is_qr else "generic")
    ).strip()

    busy_label = str(raw.get("busyLabel") or raw.get("busy_label") or "⏳ 处理中").strip() or "⏳ 处理中"
    default_success = str(
        raw.get("defaultSuccessLabel")
        or raw.get("default_success_label")
        or ("✓ 已转短信" if is_qr else "✓ 已完成")
    ).strip()
    default_error = str(
        raw.get("defaultErrorLabel")
        or raw.get("default_error_label")
        or ("⚠ 转换失败" if is_qr else "⚠ 执行失败")
    ).strip()

    raw_bg = raw.get("bgColor") if raw.get("bgColor") is not None else raw.get("bg_color")
    bg_color = (0.52, 0.28, 0.86, 0.94) if is_qr else (0.28, 0.42, 0.72, 0.94)
    if isinstance(raw_bg, (list, tuple)) and len(raw_bg) == 4:
        try:
            parsed_bg = tuple(max(0.0, min(1.0, float(c))) for c in raw_bg)
            bg_color = parsed_bg
        except (TypeError, ValueError):
            pass

    raw_width = raw.get("width")
    width = 76 if is_qr else max(76, min(160, 26 + len(button_label) * 9))
    if raw_width is not None:
        try:
            w_int = int(raw_width)
            if 56 <= w_int <= 180:
                width = w_int
        except (TypeError, ValueError):
            pass

    extra_params = raw.get("params")
    params = dict(extra_params) if isinstance(extra_params, dict) else {}

    return {
        "id": action_id,
        "label": label,
        "icon": icon,
        "button_label": button_label,
        "busy_label": busy_label,
        "default_success_label": default_success,
        "default_error_label": default_error,
        "rpc_method": rpc_method,
        "result_mapper": result_mapper,
        "timeout": resolve_action_rpc_timeout(raw, payload),
        "bg_color": bg_color,
        "width": width,
        "tooltip": str(raw.get("tooltip") or "").strip(),
        "params": params,
    }


def resolve_hud_actions(payload) -> list:
    """Resolve declarative custom HUD actions from startup payload.

    - If `actions` is present (including `actions: []`), strictly obey it (never inject hardcoded Google buttons).
    - If `actions` is absent, only enable legacy QR→SMS compatibility when an explicit legacy flag is set.
    """
    if not isinstance(payload, dict):
        return []

    if "actions" in payload:
        raw_actions = payload.get("actions")
        if not isinstance(raw_actions, list):
            return []
        seen = set()
        resolved = []
        for entry in raw_actions:
            norm = normalize_hud_action(entry, payload)
            if not norm or norm["id"] in seen:
                continue
            seen.add(norm["id"])
            resolved.append(norm)
        return resolved

    # Legacy payload compatibility (only when `actions` key is omitted AND explicitly opted in).
    if payload.get("show_qr_btn") is False or payload.get("enable_qr_to_sms") is False:
        return []
    env_mod = globals().get("os")
    legacy_env_key = globals().get("LEGACY_QR_ACTION_ENV", "CAMOUFOX_HUD_LEGACY_QR_ACTION")
    legacy_env_on = bool(
        env_mod is not None
        and str(env_mod.environ.get(legacy_env_key) or "").strip().lower() in ("1", "true", "yes")
    )
    legacy_opted_in = (
        payload.get("show_qr_btn") is True
        or payload.get("enable_qr_to_sms") is True
        or payload.get("legacy_qr_action") is True
        or legacy_env_on
    )
    if legacy_opted_in:
        legacy_spec = globals().get("LEGACY_QR_ACTION_SPEC") or {
            "id": "qr_to_sms",
            "label": "转短信",
            "icon": "📲",
            "rpcMethod": "profile.verifyAccount",
            "timeoutEnv": "CAMOUFOX_QR_RPC_TIMEOUT",
            "timeoutPayloadKey": "qr_rpc_timeout",
            "defaultTimeoutSec": 45.0,
        }
        norm = normalize_hud_action(legacy_spec, payload)
        return [norm] if norm else []
    return []


def format_custom_action_result(action_spec: dict, res_json: dict):
    """Map an action RPC response to `(button_label, tooltip_detail)`."""
    spec = action_spec if isinstance(action_spec, dict) else {}
    mapper = str(spec.get("result_mapper") or "").strip()
    rpc_method = str(spec.get("rpc_method") or "").strip()
    if mapper == "qr_failure_label" or rpc_method == "profile.verifyAccount":
        label = qr_failure_label(res_json)
        result_obj = res_json.get("result") if isinstance(res_json, dict) else None
        result_obj = result_obj if isinstance(result_obj, dict) else {}
        detail = result_obj.get("error") or (res_json.get("message") if isinstance(res_json, dict) else "") or ""
        hint = result_obj.get("hint") or ""
        return label, str(hint or detail or "")

    default_ok = str(spec.get("default_success_label") or "✓ 已完成")
    default_err = str(spec.get("default_error_label") or "⚠ 执行失败")
    if not isinstance(res_json, dict):
        return default_err, default_err

    result_obj = res_json.get("result")
    result_dict = result_obj if isinstance(result_obj, dict) else {}
    if res_json.get("ok") is False or result_dict.get("ok") is False:
        raw_msg = str(
            result_dict.get("label")
            or result_dict.get("error")
            or result_dict.get("message")
            or res_json.get("message")
            or res_json.get("error")
            or ""
        ).strip()
        if raw_msg.startswith(("⚠", "⛔")):
            label = raw_msg
        elif raw_msg:
            label = f"⚠ {shorten_label(raw_msg, 12)}"
        else:
            label = default_err
        detail = str(
            result_dict.get("hint")
            or result_dict.get("detail")
            or result_dict.get("error")
            or res_json.get("message")
            or raw_msg
            or label
        ).strip()
        return label, detail

    ok_label = str(result_dict.get("label") or result_dict.get("badge") or "").strip()
    label = ok_label if ok_label else default_ok
    detail = str(
        result_dict.get("hint")
        or result_dict.get("detail")
        or result_dict.get("message")
        or label
    ).strip()
    return label, detail


def extract_custom_action_finish_payload(payload, default_label: str):
    """Extract `(action_id, label, detail)` across PyObjC NSDictionary and native Python dict."""
    label, detail = extract_finish_payload(payload, default_label)
    action_id = ""
    try:
        if isinstance(payload, dict):
            action_id = str(payload.get("action_id") or "").strip()
        elif hasattr(payload, "objectForKey_"):
            raw_id = payload.objectForKey_("action_id")
            action_id = str(raw_id).strip() if raw_id else ""
    except Exception:
        action_id = ""
    return action_id, label, detail


def browser_screen_index(target_pid, windows, screens):
    """Match the frontmost normal browser window to the display with the most overlap."""
    if not screens:
        return None
    # CoreGraphics uses a top-left origin. AppKit uses the primary display's bottom left.
    primary_top = screens[0].origin.y + screens[0].size.height
    for window in windows:
        if window.get("kCGWindowOwnerPID") != target_pid or window.get("kCGWindowLayer") != 0:
            continue
        bounds = window.get("kCGWindowBounds") or {}
        width, height = bounds.get("Width", 0), bounds.get("Height", 0)
        if width <= 0 or height <= 0:
            continue
        left, top = bounds["X"], primary_top - bounds["Y"]
        best, area = None, 0
        for index, screen in enumerate(screens):
            x, y = screen.origin.x, screen.origin.y
            overlap_x = min(left + width, x + screen.size.width) - max(left, x)
            overlap_y = min(top, y + screen.size.height) - max(top - height, y)
            if overlap_x > 0 and overlap_y > 0 and overlap_x * overlap_y > area:
                best, area = index, overlap_x * overlap_y
        if best is not None:
            return best
    return None


class DraggableHudView(AppKit.NSView):
    def mouseDown_(self, event):
        win = self.window()
        if win:
            win.performWindowDragWithEvent_(event)


class HudController(Foundation.NSObject):
    def initWithPayload_(self, payload):
        self = objc.super(HudController, self).init()
        if self is None:
            return None
        self.payload = payload
        self.target_pid = int(payload.get("pid") or 0)
        self.profile_id = str(payload.get("profile_id") or "").strip()
        self.rpc_port = int(payload.get("rpc_port") or payload.get("bridge_port") or 0)
        self.rpc_token = str(payload.get("rpc_token") or "").strip()
        raw_show_diag = payload.get("show_diagnostic_btn")
        self.show_diagnostic_btn = True if raw_show_diag is None else bool(raw_show_diag)
        self.serial = str(payload.get("serial") or "•")
        self.email = str(payload.get("email") or "").strip()
        self.password = str(payload.get("password") or "")
        self.totp_secret = str(payload.get("totp") or "").strip()
        self.has_totp = compute_totp(self.totp_secret)[0] is not None
        self.dismissed = False
        self.flash_until = 0.0
        self.flash_text = ""
        self.translate_busy = False
        self.translate_started_at = 0.0
        self.translate_flash_until = 0.0
        self.translate_flash_text = ""
        self.translate_rpc_timeout = resolve_translate_rpc_timeout(payload)
        self.qr_busy = False
        self.qr_started_at = 0.0
        self.qr_flash_until = 0.0
        self.qr_flash_text = ""
        self.qr_rpc_timeout = resolve_qr_rpc_timeout(payload)
        self.custom_actions = resolve_hud_actions(payload)
        self.custom_action_states = {}
        self._custom_action_ids = {}
        self.diag_busy = False
        self.diag_started_at = 0.0
        self.diag_flash_until = 0.0
        self.diag_flash_text = ""
        self.diag_rpc_timeout = resolve_diagnostic_rpc_timeout(payload)
        # Never detour loopback 127.0.0.1 RPCs through macOS system HTTP/VPN proxies (e.g. 127.0.0.1:1082).
        self._loopback_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        self.panel = None
        self.panel_screen = None
        self.next_screen_check = 0.0
        self.translate_btn = None
        self.qr_btn = None
        self.diag_btn = None
        self.totp_btn = None
        self.status_lbl = None
        self._build_panel()
        return self

    @objc.python_method
    def _make_btn(self, title, x, y, w, h, action, bg_rgba, fg_rgba=(1.0, 1.0, 1.0, 0.96), font_size=11.5, mono=False):
        btn = AppKit.NSButton.alloc().initWithFrame_(Foundation.NSMakeRect(x, y, w, h))
        btn.setTitle_(title)
        btn.setBezelStyle_(AppKit.NSBezelStyleInline)
        btn.setBordered_(False)
        btn.setWantsLayer_(True)
        btn.layer().setBackgroundColor_(AppKit.NSColor.colorWithCalibratedRed_green_blue_alpha_(*bg_rgba).CGColor())
        btn.layer().setCornerRadius_(7.0)
        font = (
            AppKit.NSFont.monospacedDigitSystemFontOfSize_weight_(font_size, AppKit.NSFontWeightBold)
            if mono
            else AppKit.NSFont.systemFontOfSize_weight_(font_size, AppKit.NSFontWeightSemibold)
        )
        attrs = {
            AppKit.NSFontAttributeName: font,
            AppKit.NSForegroundColorAttributeName: AppKit.NSColor.colorWithCalibratedRed_green_blue_alpha_(*fg_rgba),
        }
        btn.setAttributedTitle_(Foundation.NSAttributedString.alloc().initWithString_attributes_(title, attrs))
        btn.setTarget_(self)
        btn.setAction_(action)
        return btn

    @objc.python_method
    def _set_btn_text(self, btn, title, fg_rgba=(1.0, 1.0, 1.0, 0.96), font_size=12.0, mono=True):
        font = (
            AppKit.NSFont.monospacedDigitSystemFontOfSize_weight_(font_size, AppKit.NSFontWeightBold)
            if mono
            else AppKit.NSFont.systemFontOfSize_weight_(font_size, AppKit.NSFontWeightSemibold)
        )
        attrs = {
            AppKit.NSFontAttributeName: font,
            AppKit.NSForegroundColorAttributeName: AppKit.NSColor.colorWithCalibratedRed_green_blue_alpha_(*fg_rgba),
        }
        btn.setAttributedTitle_(Foundation.NSAttributedString.alloc().initWithString_attributes_(title, attrs))

    @objc.python_method
    def _build_panel(self):
        # Compute dynamic width based on available fields
        h = 38
        x = 10
        controls = []

        # Serial badge
        badge_text = f"#{self.serial}"
        badge_w = max(36, 16 + len(badge_text) * 8)
        badge = AppKit.NSTextField.labelWithString_(badge_text)
        badge.setFrame_(Foundation.NSMakeRect(x, 8, badge_w, 22))
        badge.setAlignment_(AppKit.NSTextAlignmentCenter)
        badge.setFont_(AppKit.NSFont.boldSystemFontOfSize_(11.5))
        badge.setTextColor_(AppKit.NSColor.whiteColor())
        badge.setWantsLayer_(True)
        badge.layer().setBackgroundColor_(AppKit.NSColor.colorWithCalibratedRed_green_blue_alpha_(0.05, 0.58, 0.53, 1.0).CGColor())
        badge.layer().setCornerRadius_(11.0)
        controls.append(badge)
        x += badge_w + 8

        if self.rpc_port > 0 and self.profile_id:
            self.translate_btn = self._make_btn("🌐 译中文", x, 6, 76, 26, "onTranslateZh:", (0.11, 0.45, 0.86, 0.94))
            self.translate_btn.setToolTip_("使用 Google 翻译本环境所有已打开的网页，再点一次还原")
            controls.append(self.translate_btn)
            x += 82

            for idx, action_spec in enumerate(self.custom_actions):
                btn = self._make_btn(
                    action_spec["button_label"],
                    x,
                    6,
                    action_spec["width"],
                    26,
                    "onCustomAction:",
                    action_spec["bg_color"],
                )
                try:
                    btn.setTag_(idx)
                except Exception:
                    pass
                if action_spec.get("tooltip"):
                    try:
                        btn.setToolTip_(action_spec["tooltip"])
                    except Exception:
                        pass
                action_id = action_spec["id"]
                self._custom_action_ids[idx] = action_id
                self.custom_action_states[action_id] = {
                    "spec": action_spec,
                    "btn": btn,
                    "busy": False,
                    "started_at": 0.0,
                    "flash_until": 0.0,
                    "flash_text": "",
                    "timeout": action_spec["timeout"],
                }
                if action_id == "qr_to_sms":
                    self.qr_btn = btn
                controls.append(btn)
                x += action_spec["width"] + 6

            if self.show_diagnostic_btn:
                self.diag_btn = self._make_btn("🩺 抓现场", x, 6, 78, 26, "onCaptureDiagnostic:", (0.82, 0.44, 0.08, 0.94))
                try:
                    self.diag_btn.setToolTip_("一键抓拍当前页面只读诊断快照并上报云端")
                except Exception:
                    pass
                controls.append(self.diag_btn)
                x += 84

        if self.email:
            btn_email = self._make_btn("⚡ 填账号", x, 6, 70, 26, "onFillEmail:", (0.15, 0.39, 0.92, 0.92))
            controls.append(btn_email)
            x += 76

        if self.password:
            btn_pass = self._make_btn("⚡ 填密码", x, 6, 70, 26, "onFillPass:", (0.22, 0.25, 0.34, 0.95))
            controls.append(btn_pass)
            x += 76

        if self.has_totp:
            self.totp_btn = self._make_btn(
                "2FA ------ · --s", x, 6, 134, 26, "onCopyTotp:",
                (0.06, 0.34, 0.31, 0.95), (0.56, 0.98, 0.88, 1.0), 12.0, True
            )
            controls.append(self.totp_btn)
            x += 140

            btn_fill_totp = self._make_btn("⚡ 填2FA", x, 6, 66, 26, "onFillTotp:", (0.05, 0.58, 0.53, 0.95))
            controls.append(btn_fill_totp)
            x += 72

        close_btn = self._make_btn("×", x, 7, 24, 24, "onCloseHud:", (0.30, 0.32, 0.38, 0.65), (0.85, 0.88, 0.92, 0.9), 13.0, False)
        controls.append(close_btn)
        x += 32

        total_w = x
        style = (
            AppKit.NSWindowStyleMaskBorderless
            | AppKit.NSWindowStyleMaskNonactivatingPanel
            | AppKit.NSWindowStyleMaskUtilityWindow
        )
        panel = AppKit.NSPanel.alloc().initWithContentRect_styleMask_backing_defer_(
            Foundation.NSMakeRect(0, 0, total_w, h),
            style,
            AppKit.NSBackingStoreBuffered,
            False,
        )
        panel.setLevel_(AppKit.NSFloatingWindowLevel)
        panel.setFloatingPanel_(True)
        panel.setBecomesKeyOnlyIfNeeded_(True)
        panel.setHidesOnDeactivate_(False)
        panel.setOpaque_(False)
        panel.setBackgroundColor_(AppKit.NSColor.clearColor())
        panel.setHasShadow_(True)
        panel.setCollectionBehavior_(
            AppKit.NSWindowCollectionBehaviorCanJoinAllSpaces
            | AppKit.NSWindowCollectionBehaviorFullScreenAuxiliary
        )

        root = DraggableHudView.alloc().initWithFrame_(Foundation.NSMakeRect(0, 0, total_w, h))
        root.setWantsLayer_(True)
        root.layer().setBackgroundColor_(AppKit.NSColor.colorWithCalibratedRed_green_blue_alpha_(0.08, 0.10, 0.14, 0.93).CGColor())
        root.layer().setCornerRadius_(12.0)
        root.layer().setBorderWidth_(1.0)
        root.layer().setBorderColor_(AppKit.NSColor.colorWithCalibratedRed_green_blue_alpha_(0.13, 0.72, 0.65, 0.55).CGColor())

        for ctrl in controls:
            root.addSubview_(ctrl)

        panel.setContentView_(root)
        self.panel = panel
        self._refresh_totp()

    @objc.python_method
    def _place_on_browser_screen(self):
        screens = AppKit.NSScreen.screens()
        if not screens:
            return
        frames = [screen.frame() for screen in screens]
        index = 0 if len(screens) == 1 else None
        if len(screens) > 1:
            try:
                # On-screen only (1) and exclude desktop elements (16), front to back.
                windows = _window_api["CGWindowListCopyWindowInfo"](1 | 16, 0)
                index = browser_screen_index(self.target_pid, windows or [], frames)
            except Exception:
                # WindowServer can be unavailable during login or a display change.
                index = None
        if index is None:
            if self.panel_screen in frames:
                return
            mouse = AppKit.NSEvent.mouseLocation()
            index = next((i for i, frame in enumerate(frames) if Foundation.NSPointInRect(mouse, frame)), 0)
        if self.panel_screen == frames[index]:
            return  # Keep the user's drag position until the browser changes displays.
        sf = screens[index].visibleFrame()
        size = self.panel.frame().size
        x = sf.origin.x + max(0, sf.size.width - size.width - 28)
        y = sf.origin.y + max(0, sf.size.height - size.height - 18)
        self.panel.setFrameOrigin_(Foundation.NSMakePoint(x, y))
        self.panel_screen = frames[index]

    @objc.python_method
    def _flash(self, msg: str):
        self.flash_text = msg
        self.flash_until = time.time() + 1.1
        self._refresh_totp()

    @objc.python_method
    def _refresh_translate_btn(self):
        if not self.translate_btn:
            return
        if self.translate_busy:
            self._set_btn_text(self.translate_btn, "⏳ 翻译中", (0.96, 0.92, 0.55, 1.0), 11.2, False)
            return
        if time.time() < self.translate_flash_until and self.translate_flash_text:
            is_err = self.translate_flash_text.startswith(("⚠", "⛔"))
            fg = (1.0, 0.78, 0.52, 1.0) if is_err else (0.68, 0.99, 0.85, 1.0)
            self._set_btn_text(self.translate_btn, self.translate_flash_text, fg, 11.2, False)
            return
        self._set_btn_text(self.translate_btn, "🌐 译中文", (1.0, 1.0, 1.0, 0.96), 11.5, False)

    @objc.python_method
    def _refresh_custom_action_btn(self, action_id: str):
        states = getattr(self, "custom_action_states", None)
        if not states or action_id not in states:
            return
        st = states[action_id]
        btn = st.get("btn")
        if not btn:
            return
        spec = st["spec"]
        if st["busy"]:
            self._set_btn_text(btn, spec["busy_label"], (0.96, 0.92, 0.55, 1.0), 11.2, False)
            return
        if time.time() < st["flash_until"] and st["flash_text"]:
            is_err = st["flash_text"].startswith(("⚠", "⛔"))
            fg = (1.0, 0.78, 0.52, 1.0) if is_err else (0.68, 0.99, 0.85, 1.0)
            self._set_btn_text(btn, st["flash_text"], fg, 11.2, False)
            return
        self._set_btn_text(btn, spec["button_label"], (1.0, 1.0, 1.0, 0.96), 11.5, False)

    @objc.python_method
    def _refresh_custom_action_btns(self):
        states = getattr(self, "custom_action_states", None)
        if not states:
            return
        for action_id in list(states.keys()):
            self._refresh_custom_action_btn(action_id)

    @objc.python_method
    def _refresh_diag_btn(self):
        if not self.diag_btn:
            return
        if self.diag_busy:
            self._set_btn_text(self.diag_btn, "⏳ 抓拍中", (0.96, 0.92, 0.55, 1.0), 11.2, False)
            return
        if time.time() < self.diag_flash_until and self.diag_flash_text:
            is_err = self.diag_flash_text.startswith(("⚠", "⛔"))
            fg = (1.0, 0.78, 0.52, 1.0) if is_err else (0.68, 0.99, 0.85, 1.0)
            self._set_btn_text(self.diag_btn, self.diag_flash_text, fg, 11.2, False)
            return
        self._set_btn_text(self.diag_btn, "🩺 抓现场", (1.0, 1.0, 1.0, 0.96), 11.5, False)

    @objc.python_method
    def _refresh_totp(self):
        self._refresh_translate_btn()
        self._refresh_custom_action_btns()
        self._refresh_diag_btn()
        if not self.totp_btn:
            return
        if time.time() < self.flash_until and self.flash_text:
            self._set_btn_text(self.totp_btn, self.flash_text, (1.0, 0.96, 0.65, 1.0), 11.5, False)
            return
        code, rem = compute_totp(self.totp_secret)
        if code:
            formatted = f"2FA {code[:3]} {code[3:]} · {rem:02d}s"
            fg = (1.0, 0.72, 0.35, 1.0) if rem <= 6 else (0.56, 0.98, 0.88, 1.0)
            self._set_btn_text(self.totp_btn, formatted, fg, 12.0, True)

    @objc.python_method
    def _build_rpc_request(self, port: int, method: str, params: dict):
        url = f"http://127.0.0.1:{port}/rpc"
        body = json.dumps({"method": method, "params": params}).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Origin": f"http://127.0.0.1:{port}",
        }
        if self.rpc_token:
            headers["X-Camoufox-Internal-Token"] = self.rpc_token
        return urllib.request.Request(url, data=body, headers=headers, method="POST")

    def onFinishTranslate_(self, payload):
        label, detail = extract_finish_payload(payload, "⚠ 翻译失败")
        self.translate_busy = False
        self.translate_started_at = 0.0
        self.translate_flash_text = label
        is_err = label.startswith(("⚠", "⛔"))
        self.translate_flash_until = time.time() + (2.4 if is_err else 1.6)
        if self.translate_btn is not None:
            try:
                self.translate_btn.setToolTip_(detail or label)
            except Exception:
                pass
        self._refresh_translate_btn()

    def onTranslateZh_(self, _sender):
        if self.translate_busy or self.rpc_port <= 0 or not self.profile_id:
            return
        params = {"profileId": self.profile_id, "targetLang": "zh-CN"}
        self.translate_busy = True
        self.translate_started_at = time.time()
        self._refresh_translate_btn()
        port = self.rpc_port
        t_timeout = self.translate_rpc_timeout
        opener = self._loopback_opener

        def worker():
            label = "⚠ 翻译失败"
            detail = ""
            try:
                req = self._build_rpc_request(
                    port,
                    "translate_profile_page",
                    params,
                )
                with opener.open(req, timeout=t_timeout) as resp:
                    res_json = json.loads(resp.read().decode("utf-8"))
                label = translate_result_label(res_json)
                result_obj = res_json.get("result") if isinstance(res_json, dict) else None
                result_obj = result_obj if isinstance(result_obj, dict) else {}
                if res_json.get("ok") is False:
                    detail = str(res_json.get("message") or res_json.get("error") or label)
                elif result_obj.get("mode") in ("translated", "restored"):
                    action = "已还原" if result_obj["mode"] == "restored" else "已翻译"
                    pages = int(result_obj.get("pageCount") or 1)
                    detail = f"{action} {pages} 页，共 {int(result_obj.get('translatedCount') or 0)} 处"
                    failed = int(result_obj.get("failedPageCount") or 0)
                    if failed:
                        detail += f"，{failed} 页失败"
                    elif result_obj.get("partial"):
                        detail += "（部分片段请求失败）"
                else:
                    detail = label
            except urllib.error.HTTPError as err:
                payload = {}
                try:
                    payload = json.loads(err.read().decode("utf-8", "replace"))
                except Exception:
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                payload.setdefault("ok", False)
                label = translate_result_label(payload)
                detail = str(payload.get("message") or err.reason or f"HTTP {err.code}")
                print(
                    f"[browser-hud] Translate HTTP {err.code}: {detail}",
                    file=sys.stderr,
                    flush=True,
                )
            except (socket.timeout, TimeoutError):
                label = "⚠ 翻译超时"
                detail = f"RPC 超时（{t_timeout:.0f}s）"
                print(
                    f"[browser-hud] Translate timed out after {t_timeout:.0f}s",
                    file=sys.stderr,
                    flush=True,
                )
            except urllib.error.URLError as err:
                if isinstance(getattr(err, "reason", None), (socket.timeout, TimeoutError)):
                    label = "⚠ 翻译超时"
                else:
                    label = "⚠ 服务未响应"
                detail = str(getattr(err, "reason", None) or err)
                print(f"[browser-hud] Translate transport error: {err}", file=sys.stderr, flush=True)
            except Exception as err:  # noqa: BLE001 - never let the HUD thread die silently
                label = f"⚠ {shorten_label(err, 10)}" if str(err) else "⚠ 翻译失败"
                detail = str(err)
                print(f"[browser-hud] Translate failed: {err}", file=sys.stderr, flush=True)
            finally:
                try:
                    self.performSelectorOnMainThread_withObject_waitUntilDone_(
                        "onFinishTranslate:",
                        {"label": label, "detail": detail},
                        False,
                    )
                except Exception:
                    self.translate_busy = False
                    self.translate_started_at = 0.0
                    self.translate_flash_text = label
                    self.translate_flash_until = time.time() + 2.4

        threading.Thread(target=worker, daemon=True).start()

    def onFinishCustomAction_(self, payload):
        action_id, label, detail = extract_custom_action_finish_payload(payload, "✓ 已完成")
        states = getattr(self, "custom_action_states", None) or {}
        st = states.get(action_id)
        if st is None:
            return
        st["busy"] = False
        st["started_at"] = 0.0
        st["flash_text"] = label
        st["flash_until"] = time.time() + 2.2
        if action_id == "qr_to_sms":
            self.qr_busy = False
            self.qr_started_at = 0.0
            self.qr_flash_text = label
            self.qr_flash_until = st["flash_until"]
        btn = st.get("btn")
        if btn is not None:
            try:
                btn.setToolTip_(detail or label)
            except Exception:
                pass
        self._refresh_custom_action_btn(action_id)

    def onCustomAction_(self, sender):
        action_id = ""
        try:
            tag = int(sender.tag())
            action_id = getattr(self, "_custom_action_ids", {}).get(tag, "")
        except Exception:
            action_id = ""
        if action_id:
            self._trigger_custom_action(action_id)

    @objc.python_method
    def _trigger_custom_action(self, action_id: str):
        states = getattr(self, "custom_action_states", None) or {}
        st = states.get(action_id)
        if st is None or st["busy"] or self.rpc_port <= 0 or not self.profile_id:
            return
        spec = st["spec"]
        st["busy"] = True
        st["started_at"] = time.time()
        if action_id == "qr_to_sms":
            self.qr_busy = True
            self.qr_started_at = st["started_at"]
        self._refresh_custom_action_btn(action_id)
        port = self.rpc_port
        prof_id = self.profile_id
        q_timeout = st["timeout"]
        opener = self._loopback_opener
        rpc_method = spec["rpc_method"]
        req_params = dict(spec.get("params") or {})
        req_params.setdefault("profileId", prof_id)

        def worker():
            label = spec["default_error_label"]
            action_detail = ""
            try:
                req = self._build_rpc_request(port, rpc_method, req_params)
                with opener.open(req, timeout=q_timeout) as resp:
                    res_json = json.loads(resp.read().decode("utf-8"))
                label, action_detail = format_custom_action_result(spec, res_json)
                if action_detail and action_id == "qr_to_sms":
                    print(f"[browser-hud] QR downgrade detail: {action_detail}", file=sys.stderr, flush=True)
            except urllib.error.HTTPError as err:
                err_payload = {}
                try:
                    err_payload = json.loads(err.read().decode("utf-8", "replace"))
                except Exception:
                    err_payload = {}
                if not isinstance(err_payload, dict):
                    err_payload = {}
                err_payload.setdefault("ok", False)
                label, action_detail = format_custom_action_result(spec, err_payload)
                if not action_detail:
                    action_detail = str(err_payload.get("message") or err.reason or f"HTTP {err.code}")
                print(
                    f"[browser-hud] Action {action_id} ({rpc_method}) HTTP {err.code}: {action_detail}",
                    file=sys.stderr,
                    flush=True,
                )
            except (socket.timeout, TimeoutError):
                label = "⚠ 请求超时"
                action_detail = f"RPC 超时（{q_timeout:.0f}s）"
                print(
                    f"[browser-hud] Action {action_id} ({rpc_method}) timed out after {q_timeout:.0f}s",
                    file=sys.stderr,
                    flush=True,
                )
            except urllib.error.URLError as err:
                if isinstance(getattr(err, "reason", None), (socket.timeout, TimeoutError)):
                    label = "⚠ 请求超时"
                else:
                    label = "⚠ 服务未响应"
                action_detail = str(getattr(err, "reason", None) or err)
                print(
                    f"[browser-hud] Action {action_id} ({rpc_method}) transport error: {err}",
                    file=sys.stderr,
                    flush=True,
                )
            except Exception as err:  # noqa: BLE001 - never let the HUD thread die silently
                label = f"⚠ {shorten_label(err, 12)}" if str(err) else spec["default_error_label"]
                action_detail = str(err)
                print(
                    f"[browser-hud] Action {action_id} ({rpc_method}) failed: {err}",
                    file=sys.stderr,
                    flush=True,
                )
            finally:
                try:
                    self.performSelectorOnMainThread_withObject_waitUntilDone_(
                        "onFinishCustomAction:",
                        {"action_id": action_id, "label": label, "detail": action_detail},
                        False,
                    )
                except Exception:
                    st["busy"] = False
                    st["started_at"] = 0.0
                    st["flash_text"] = label
                    st["flash_until"] = time.time() + 2.2
                    if action_id == "qr_to_sms":
                        self.qr_busy = False
                        self.qr_started_at = 0.0
                        self.qr_flash_text = label
                        self.qr_flash_until = st["flash_until"]

        threading.Thread(target=worker, daemon=True).start()

    def onFinishDiagnostic_(self, payload):
        label, detail = extract_finish_payload(payload, "✓ 已上报")
        self.diag_busy = False
        self.diag_started_at = 0.0
        self.diag_flash_text = label
        is_err = label.startswith(("⚠", "⛔"))
        self.diag_flash_until = time.time() + (3.2 if is_err else 2.6)
        if self.diag_btn is not None:
            try:
                self.diag_btn.setToolTip_(detail or label)
            except Exception:
                pass
        self._refresh_diag_btn()

    def onCaptureDiagnostic_(self, _sender):
        if self.diag_busy or self.rpc_port <= 0 or not self.profile_id:
            return
        self.diag_busy = True
        self.diag_started_at = time.time()
        self._refresh_diag_btn()
        port = self.rpc_port
        prof_id = self.profile_id
        d_timeout = self.diag_rpc_timeout
        opener = self._loopback_opener

        def worker():
            label = "⚠ 上报失败"
            detail = ""
            try:
                req = self._build_rpc_request(
                    port,
                    "capture_page_diagnostic",
                    {"profileId": prof_id, "source": "hud"},
                )
                with opener.open(req, timeout=d_timeout) as resp:
                    res_json = json.loads(resp.read().decode("utf-8"))
                label = diagnostic_result_label(res_json)
                result_obj = res_json.get("result") if isinstance(res_json, dict) else None
                result_obj = result_obj if isinstance(result_obj, dict) else {}
                summary = result_obj.get("summary")
                if not isinstance(summary, dict) and isinstance(res_json, dict):
                    summary = res_json.get("summary")
                summary = summary if isinstance(summary, dict) else {}
                if not isinstance(res_json, dict) or res_json.get("ok") is False or result_obj.get("ok") is False:
                    detail = str(
                        result_obj.get("message")
                        or result_obj.get("error")
                        or (res_json.get("message") if isinstance(res_json, dict) else "")
                        or (res_json.get("error") if isinstance(res_json, dict) else "")
                        or label
                    )
                else:
                    parts = [label]
                    has_flushed = "flushed" in result_obj or "flushed" in res_json
                    flushed_val = (
                        result_obj["flushed"]
                        if "flushed" in result_obj
                        else (res_json.get("flushed") if isinstance(res_json, dict) else None)
                    )
                    if has_flushed and flushed_val is not True:
                        parts.append("遥测未启用或暂未送达云端")
                    try:
                        occ = int(summary.get("occludedCount") or 0)
                    except (TypeError, ValueError):
                        occ = 0
                    try:
                        net_err = int(summary.get("netErrorCount") or 0)
                    except (TypeError, ValueError):
                        net_err = 0
                    if occ > 0:
                        parts.append(f"遮挡 {occ}")
                    if summary.get("hasChallenge"):
                        parts.append("检测到验证")
                    if net_err > 0:
                        parts.append(f"网络错误 {net_err}")
                    event_id = str(result_obj.get("eventId") or res_json.get("eventId") or "").strip()
                    if event_id:
                        parts.append(f"ID:{event_id[:12]}")
                    detail = " · ".join(parts)
            except urllib.error.HTTPError as err:
                payload = {}
                try:
                    payload = json.loads(err.read().decode("utf-8", "replace"))
                except Exception:
                    payload = {}
                if not isinstance(payload, dict):
                    payload = {}
                payload.setdefault("ok", False)
                label = diagnostic_result_label(payload)
                detail = str(payload.get("message") or payload.get("error") or err.reason or f"HTTP {err.code}")
                print(
                    f"[browser-hud] Diagnostic HTTP {err.code}: {detail}",
                    file=sys.stderr,
                    flush=True,
                )
            except (socket.timeout, TimeoutError):
                label = "⚠ 抓拍超时"
                detail = f"RPC 超时（{d_timeout:.0f}s）"
                print(
                    f"[browser-hud] Diagnostic timed out after {d_timeout:.0f}s",
                    file=sys.stderr,
                    flush=True,
                )
            except urllib.error.URLError as err:
                if isinstance(getattr(err, "reason", None), (socket.timeout, TimeoutError)):
                    label = "⚠ 抓拍超时"
                else:
                    label = "⚠ 上报失败"
                detail = str(getattr(err, "reason", None) or err)
                print(f"[browser-hud] Diagnostic transport error: {err}", file=sys.stderr, flush=True)
            except Exception as err:  # noqa: BLE001 - never let the HUD thread die silently
                label = "⚠ 上报失败"
                detail = str(err)
                print(f"[browser-hud] Diagnostic failed: {err}", file=sys.stderr, flush=True)
            finally:
                try:
                    self.performSelectorOnMainThread_withObject_waitUntilDone_(
                        "onFinishDiagnostic:",
                        {"label": label, "detail": detail},
                        False,
                    )
                except Exception:
                    self.diag_busy = False
                    self.diag_started_at = 0.0
                    self.diag_flash_text = label
                    self.diag_flash_until = time.time() + 3.2

        threading.Thread(target=worker, daemon=True).start()

    def onFillEmail_(self, _sender):
        paste_into_active_input(
            self.email,
            press_enter=False,
            on_fallback=lambda: self._flash("✓ 已复制账号(⌘V)"),
        )
        self._flash("✓ 已填入账号")

    def onFillPass_(self, _sender):
        paste_into_active_input(
            self.password,
            press_enter=False,
            on_fallback=lambda: self._flash("✓ 已复制密码(⌘V)"),
        )
        self._flash("✓ 已填入密码")

    def onCopyTotp_(self, _sender):
        code, _rem = compute_totp(self.totp_secret)
        if code:
            pb = AppKit.NSPasteboard.generalPasteboard()
            pb.clearContents()
            pb.setString_forType_(code, AppKit.NSPasteboardTypeString)
            self._flash(f"✓ 已复制 {code}")

    def onFillTotp_(self, _sender):
        code, _rem = compute_totp(self.totp_secret)
        if code:
            paste_into_active_input(
                code,
                press_enter=False,
                on_fallback=lambda: self._flash(f"✓ 已复制 {code}(⌘V)"),
            )
            self._flash(f"✓ 已填 {code}")

    def onCloseHud_(self, _sender):
        self.dismissed = True
        if self.panel:
            self.panel.orderOut_(None)
        AppKit.NSApplication.sharedApplication().terminate_(None)

    def onTick_(self, _timer):
        if self.dismissed or not is_pid_alive(self.target_pid):
            AppKit.NSApplication.sharedApplication().terminate_(None)
            return
        now = time.time()
        if self.translate_busy and self.translate_started_at > 0 and (now - self.translate_started_at) > (self.translate_rpc_timeout + 10.0):
            self.translate_busy = False
            self.translate_started_at = 0.0
            self.translate_flash_text = "⚠ 翻译超时"
            self.translate_flash_until = now + 2.4
        for action_id, st in (getattr(self, "custom_action_states", None) or {}).items():
            if st["busy"] and st["started_at"] > 0 and (now - st["started_at"]) > (st["timeout"] + 10.0):
                st["busy"] = False
                st["started_at"] = 0.0
                st["flash_text"] = "⚠ 请求超时"
                st["flash_until"] = now + 2.2
                if action_id == "qr_to_sms":
                    self.qr_busy = False
                    self.qr_started_at = 0.0
                    self.qr_flash_text = "⚠ 请求超时"
                    self.qr_flash_until = now + 2.2
        if self.diag_busy and self.diag_started_at > 0 and (now - self.diag_started_at) > (self.diag_rpc_timeout + 10.0):
            self.diag_busy = False
            self.diag_started_at = 0.0
            self.diag_flash_text = "⚠ 抓拍超时"
            self.diag_flash_until = now + 3.2
        self._refresh_totp()
        front = AppKit.NSWorkspace.sharedWorkspace().frontmostApplication()
        front_pid = front.processIdentifier() if front else -1
        if front_pid == self.target_pid:
            if not self.panel.isVisible() or now >= self.next_screen_check:
                self.next_screen_check = now + 1.2
                self._place_on_browser_screen()
            if not self.panel.isVisible():
                self.panel.orderFrontRegardless()
        else:
            if self.panel.isVisible():
                self.panel.orderOut_(None)


def main():
    if len(sys.argv) < 2:
        sys.exit(1)
    payload_path = sys.argv[1]
    try:
        with open(payload_path, "r", encoding="utf-8") as f:
            payload = json.load(f)
    finally:
        try:
            os.remove(payload_path)
        except OSError:
            pass

    app = AppKit.NSApplication.sharedApplication()
    # Accessory policy = no Dock icon, no menu bar takeover
    app.setActivationPolicy_(AppKit.NSApplicationActivationPolicyAccessory)

    ctrl = HudController.alloc().initWithPayload_(payload)
    Foundation.NSTimer.scheduledTimerWithTimeInterval_target_selector_userInfo_repeats_(
        0.4, ctrl, "onTick:", None, True
    )
    app.run()


if __name__ == "__main__":
    main()
