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
import urllib.parse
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
DEFAULT_TRANSLATE_RPC_TIMEOUT = 35.0
TRANSLATE_TIMEOUT_ENV = "CAMOUFOX_TRANSLATE_RPC_TIMEOUT"
DEFAULT_DIAGNOSTIC_RPC_TIMEOUT = 15.0
DIAGNOSTIC_TIMEOUT_ENV = "CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT"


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
            "translate_tab_changed": "⚠ 请重选",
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
    if mode == "choose_tab":
        return "请选择网页"
    if mode == "already_zh":
        return "✓ 已是中文"
    if count <= 0:
        return "⚠ 未更改"
    if mode == "restored":
        return "↩ 已还原"
    return "✓ 已译中文"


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


def browser_title_hashes(target_pid, windows):
    """Use only the front browser window. Never pass a raw window title to RPC."""
    for window in windows:
        if window.get("kCGWindowOwnerPID") != target_pid or window.get("kCGWindowLayer") != 0:
            continue
        bounds = window.get("kCGWindowBounds") or {}
        if bounds.get("Height", 0) < 100 or bounds.get("Width", 0) < 120:
            continue
        title = str(window.get("kCGWindowName") or "").strip()
        if not title:
            return []
        names = [title]
        for suffix in (" — Camoufox", " — Mozilla Firefox", " - Camoufox", " - Mozilla Firefox"):
            if title.endswith(suffix):
                names.append(title[:-len(suffix)].strip())
                break
        return [hashlib.sha256(name.encode("utf-8")).hexdigest() for name in names if name]
    return []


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
            controls.append(self.translate_btn)
            x += 82

            self.qr_btn = self._make_btn("📲 转短信", x, 6, 76, 26, "onQrToSms:", (0.52, 0.28, 0.86, 0.94))
            controls.append(self.qr_btn)
            x += 82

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
    def _refresh_qr_btn(self):
        if not self.qr_btn:
            return
        if self.qr_busy:
            self._set_btn_text(self.qr_btn, "⏳ 处理中", (0.96, 0.92, 0.55, 1.0), 11.2, False)
            return
        if time.time() < self.qr_flash_until and self.qr_flash_text:
            is_err = self.qr_flash_text.startswith(("⚠", "⛔"))
            fg = (1.0, 0.78, 0.52, 1.0) if is_err else (0.68, 0.99, 0.85, 1.0)
            self._set_btn_text(self.qr_btn, self.qr_flash_text, fg, 11.2, False)
            return
        self._set_btn_text(self.qr_btn, "📲 转短信", (1.0, 1.0, 1.0, 0.96), 11.5, False)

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
        self._refresh_qr_btn()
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
        tabs = payload.get("tabs") if hasattr(payload, "get") else None
        if not tabs and hasattr(payload, "objectForKey_"):
            tabs = payload.objectForKey_("tabs")
        if tabs and self.translate_btn:
            menu = AppKit.NSMenu.alloc().initWithTitle_("选择要翻译的网页")
            for index, tab in enumerate(tabs, 1):
                item = menu.addItemWithTitle_action_keyEquivalent_(
                    f"{index}. {tab['label']}", "onChooseTranslateTab:", ""
                )
                item.setRepresentedObject_(tab["id"])
                item.setTarget_(self)
            menu.popUpMenuPositioningItem_atLocation_inView_(
                None, Foundation.NSMakePoint(0, 0), self.translate_btn
            )

    def onTranslateZh_(self, _sender):
        self._start_translation()

    def onChooseTranslateTab_(self, sender):
        self._start_translation(str(sender.representedObject()))

    @objc.python_method
    def _start_translation(self, tab_choice=None):
        if self.translate_busy or self.rpc_port <= 0 or not self.profile_id:
            return
        params = {"profileId": self.profile_id, "targetLang": "zh-CN"}
        if tab_choice:
            params["tabChoice"] = tab_choice
        else:
            try:
                windows = _window_api["CGWindowListCopyWindowInfo"](1 | 16, 0)
                params["windowTitleHashes"] = browser_title_hashes(self.target_pid, windows or [])
            except Exception:
                # Window titles may be unavailable on macOS. No extra permission is required.
                pass
        self.translate_busy = True
        self.translate_started_at = time.time()
        self._refresh_translate_btn()
        port = self.rpc_port
        t_timeout = self.translate_rpc_timeout
        opener = self._loopback_opener

        def worker():
            label = "⚠ 翻译失败"
            detail = ""
            tabs = []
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
                elif result_obj.get("mode") == "choose_tab":
                    tabs = result_obj.get("tabs") or []
                    detail = "多个标签页同时可见，请选择要翻译的网页"
                elif result_obj.get("mode") == "translated":
                    host = urllib.parse.urlsplit(result_obj.get("url") or "").hostname or ""
                    detail = f"{host} 已翻译 {int(result_obj.get('translatedCount') or 0)} 处"
                    if result_obj.get("partial"):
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
                        {"label": label, "detail": detail, "tabs": tabs},
                        False,
                    )
                except Exception:
                    self.translate_busy = False
                    self.translate_started_at = 0.0
                    self.translate_flash_text = label
                    self.translate_flash_until = time.time() + 2.4

        threading.Thread(target=worker, daemon=True).start()

    def onFinishQrToSms_(self, payload):
        label, detail = extract_finish_payload(payload, "✓ 已转短信")
        self.qr_busy = False
        self.qr_started_at = 0.0
        self.qr_flash_text = label
        self.qr_flash_until = time.time() + 2.2
        # The bridge error text is longer than the 76px button: keep it discoverable as a tooltip.
        if self.qr_btn is not None:
            try:
                self.qr_btn.setToolTip_(detail or label)
            except Exception:
                pass
        self._refresh_qr_btn()

    def onQrToSms_(self, _sender):
        if self.qr_busy or self.rpc_port <= 0 or not self.profile_id:
            return
        self.qr_busy = True
        self.qr_started_at = time.time()
        self._refresh_qr_btn()
        port = self.rpc_port
        prof_id = self.profile_id
        q_timeout = self.qr_rpc_timeout
        opener = self._loopback_opener

        def worker():
            label = "⚠ 转换失败"
            qr_detail = ""
            try:
                req = self._build_rpc_request(
                    port,
                    "profile.verifyAccount",
                    {"profileId": prof_id},
                )
                with opener.open(req, timeout=q_timeout) as resp:
                    res_json = json.loads(resp.read().decode("utf-8"))
                label = qr_failure_label(res_json)
                result_obj = res_json.get("result") or {}
                detail = result_obj.get("error") or res_json.get("message") or ""
                hint = result_obj.get("hint") or ""
                qr_detail = str(hint or detail or "")
                if detail:
                    print(f"[browser-hud] QR downgrade detail: {detail}", file=sys.stderr, flush=True)
            except urllib.error.HTTPError as err:
                payload = {}
                try:
                    payload = json.loads(err.read().decode("utf-8", "replace"))
                except Exception:
                    payload = {}
                label = qr_failure_label(payload if isinstance(payload, dict) else {})
                message = payload.get("message") if isinstance(payload, dict) else ""
                qr_detail = str(message or err.reason or "")
                print(
                    f"[browser-hud] QR downgrade HTTP {err.code}: {message or err.reason}",
                    file=sys.stderr,
                    flush=True,
                )
            except (socket.timeout, TimeoutError):
                label = "⚠ 请求超时"
                qr_detail = f"RPC 超时（{q_timeout:.0f}s）"
                print(
                    f"[browser-hud] QR downgrade timed out after {q_timeout:.0f}s",
                    file=sys.stderr,
                    flush=True,
                )
            except urllib.error.URLError as err:
                if isinstance(getattr(err, "reason", None), (socket.timeout, TimeoutError)):
                    label = "⚠ 请求超时"
                else:
                    label = "⚠ 服务未响应"
                qr_detail = str(getattr(err, "reason", None) or err)
                print(f"[browser-hud] QR downgrade transport error: {err}", file=sys.stderr, flush=True)
            except Exception as err:  # noqa: BLE001 - never let the HUD thread die silently
                label = f"⚠ {shorten_label(err, 12)}" or "⚠ 转换失败"
                qr_detail = str(err)
                print(f"[browser-hud] QR downgrade failed: {err}", file=sys.stderr, flush=True)
            finally:
                try:
                    self.performSelectorOnMainThread_withObject_waitUntilDone_(
                        "onFinishQrToSms:",
                        {"label": label, "detail": qr_detail},
                        False,
                    )
                except Exception:
                    self.qr_busy = False
                    self.qr_started_at = 0.0
                    self.qr_flash_text = label
                    self.qr_flash_until = time.time() + 2.2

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
        if self.qr_busy and self.qr_started_at > 0 and (now - self.qr_started_at) > (self.qr_rpc_timeout + 10.0):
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
