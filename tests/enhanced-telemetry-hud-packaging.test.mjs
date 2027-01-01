import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

const HUD_PATH = path.join(REPO_ROOT, 'fingerprint', 'desktop', 'browser-hud.py');
const CLOUD_INDEX_PATH = path.join(REPO_ROOT, 'ops', 'cloud-server', 'public', 'index.html');
const PUBLISH_SCRIPT_PATH = path.join(REPO_ROOT, 'ops', 'scripts', 'publish-app-release.mjs');
const SYNC_SCRIPT_PATH = path.join(REPO_ROOT, 'ops', 'scripts', 'sync-studio-app.mjs');
const CHECK_DIST_SCRIPT_PATH = path.join(REPO_ROOT, 'ops', 'scripts', 'check-distribution.mjs');

const NEW_TELEMETRY_CATEGORIES = [
    'vpn-effective',
    'vpn-runtime-crash',
    'profile-session',
    'net-anomaly',
    'browser-net-error',
    'browser-popup',
    'page-diagnostic-snapshot'
];

test('browser-hud.py defines one-click diagnostic button, RPC call, and pure helpers', () => {
    const hudSrc = fs.readFileSync(HUD_PATH, 'utf8');

    assert.match(hudSrc, /DEFAULT_DIAGNOSTIC_RPC_TIMEOUT\s*=\s*15\.0/);
    assert.match(hudSrc, /DIAGNOSTIC_TIMEOUT_ENV\s*=\s*"CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT"/);
    assert.match(hudSrc, /def resolve_diagnostic_rpc_timeout\(/);
    assert.match(hudSrc, /def diagnostic_result_label\(/);
    assert.match(hudSrc, /"🩺 抓现场"/);
    assert.match(hudSrc, /"⏳ 抓拍中"/);
    assert.match(hudSrc, /"onCaptureDiagnostic:"/);
    assert.match(hudSrc, /def onCaptureDiagnostic_\(/);
    assert.match(hudSrc, /def onFinishDiagnostic_\(/);
    assert.match(hudSrc, /"capture_page_diagnostic"/);
    assert.match(hudSrc, /"source":\s*"hud"/);
    assert.match(hudSrc, /show_diagnostic_btn/);
    assert.match(hudSrc, /urllib\.request\.ProxyHandler\(\{\}\)/);
});

test('browser-hud.py pure diagnostic helpers pass Python unit assertions and syntax check', (t) => {
    const probe = `
import json, os, sys

hud_path = sys.argv[1]
src = open(hud_path, encoding="utf-8").read()
start = src.index("DEFAULT_QR_RPC_TIMEOUT")
end = src.index("class DraggableHudView")
ns = {"json": json, "os": os, "sys": sys}
exec(src[start:end], ns)

resolve_timeout = ns["resolve_diagnostic_rpc_timeout"]
result_label = ns["diagnostic_result_label"]

# Timeout resolution tests
prev_env = os.environ.pop("CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT", None)
try:
    assert resolve_timeout({}) == 15.0, "default timeout should be 15.0"
    assert resolve_timeout(None) == 15.0, "None payload should fall back to 15.0"
    assert resolve_timeout({"diagnostic_rpc_timeout": 22}) == 22.0
    assert resolve_timeout({"diagnostic_rpc_timeout": "9.5"}) == 9.5
    assert resolve_timeout({"diagnostic_rpc_timeout": 0}) == 15.0
    assert resolve_timeout({"diagnostic_rpc_timeout": -5}) == 15.0
    assert resolve_timeout({"diagnostic_rpc_timeout": 601}) == 15.0
    assert resolve_timeout({"diagnostic_rpc_timeout": "not-a-number"}) == 15.0
    assert resolve_timeout({"diagnostic_rpc_timeout": float("nan")}) == 15.0

    os.environ["CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT"] = "28"
    assert resolve_timeout({}) == 28.0
    assert resolve_timeout({"diagnostic_rpc_timeout": 12}) == 12.0
    os.environ["CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT"] = "9999"
    assert resolve_timeout({}) == 15.0
finally:
    if prev_env is None:
        os.environ.pop("CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT", None)
    else:
        os.environ["CAMOUFOX_DIAGNOSTIC_RPC_TIMEOUT"] = prev_env

# Error label mapping tests
assert result_label(None) == "⚠ 上报失败"
assert result_label("bad") == "⚠ 上报失败"
assert result_label([]) == "⚠ 上报失败"
assert result_label({}) == "⚠ 上报失败"
assert result_label({"ok": False, "code": "window_not_open"}) == "⚠ 窗口未开"
assert result_label({"ok": False, "code": "direct_launch_unsupported"}) == "⚠ 降级不支持"
assert result_label({"ok": False, "code": "no_web_page"}) == "⚠ 无网页"
assert result_label({"ok": True, "result": {"ok": False, "code": "no_web_page"}}) == "⚠ 无网页"
assert result_label({"ok": False, "code": "diagnostic_timeout"}) == "⚠ 抓拍超时"
assert result_label({"ok": False, "code": "unexpected_code"}) == "⚠ 上报失败"
assert result_label({"ok": False}) == "⚠ 上报失败"

# Unflushed (telemetry disabled / offline / queued) must never claim ✓ 已上报 (flat & nested)
assert result_label({"ok": True, "flushed": False}) == "⚠ 未上报"
assert result_label({"ok": True, "flushed": False, "summary": {"occludedCount": 0, "hasChallenge": False, "netErrorCount": 0}}) == "⚠ 未上报"
assert result_label({"ok": True, "flushed": False, "summary": {"occludedCount": 2, "hasChallenge": True, "netErrorCount": 1}}) == "⚠ 未上报"
assert result_label({"ok": True, "flushed": None}) == "⚠ 未上报"
assert result_label({"ok": True, "result": {"ok": True, "flushed": False}}) == "⚠ 未上报"
assert result_label({"ok": True, "result": {"ok": True, "flushed": False, "summary": {"occludedCount": 0, "hasChallenge": False, "netErrorCount": 0}}}) == "⚠ 未上报"
assert result_label({"ok": True, "result": {"ok": True, "flushed": False, "summary": {"occludedCount": 1, "hasChallenge": True, "netErrorCount": 2}}}) == "⚠ 未上报"
assert result_label({"ok": True, "result": {"ok": True, "flushed": 0, "summary": {"occludedCount": 0, "hasChallenge": False}}}) == "⚠ 未上报"

# Success label mapping tests (both flat and nested RPC result envelope, with flushed=True and omitted)
assert result_label({"ok": True, "flushed": True, "summary": {"occludedCount": 2, "hasChallenge": True, "netErrorCount": 1}}) == "✓ 发现遮挡"
assert result_label({"ok": True, "summary": {"occludedCount": 2, "hasChallenge": True, "netErrorCount": 1}}) == "✓ 发现遮挡"
assert result_label({"ok": True, "result": {"ok": True, "flushed": True, "summary": {"occludedCount": 1, "hasChallenge": False, "netErrorCount": 0}}}) == "✓ 发现遮挡"
assert result_label({"ok": True, "result": {"ok": True, "flushed": True, "summary": {"occludedCount": 0, "hasChallenge": True, "netErrorCount": 2}}}) == "✓ 发现验证"
assert result_label({"ok": True, "flushed": True, "summary": {"occludedCount": 0, "hasChallenge": False, "netErrorCount": 3}}) == "✓ 已上报"
assert result_label({"ok": True, "summary": {"occludedCount": 0, "hasChallenge": False, "netErrorCount": 3}}) == "✓ 已上报"
assert result_label({"ok": True, "result": {"ok": True, "flushed": True, "summary": {"occludedCount": 0, "hasChallenge": False, "netErrorCount": 0}}}) == "✓ 已上报"
assert result_label({"ok": True}) == "✓ 已上报"

print("OK")
`;

    const res = spawnSync('python3', ['-c', probe, HUD_PATH], { encoding: 'utf8' });
    if (res.error && res.error.code === 'ENOENT') {
        t.skip('python3 is not available in this environment');
        return;
    }
    assert.equal(res.status, 0, `Python unit assertions failed:\nstdout: ${res.stdout}\nstderr: ${res.stderr}`);
    assert.equal(res.stdout.trim(), 'OK');

    const compileRes = spawnSync('python3', ['-m', 'py_compile', HUD_PATH], { encoding: 'utf8' });
    assert.equal(compileRes.status, 0, `py_compile failed: ${compileRes.stderr}`);
});

test('HUD follows the owning browser across displays and preserves manual placement on the same screen', () => {
    const probe = `
import sys
from types import SimpleNamespace as Obj

def rect(x, y, w, h):
    return Obj(origin=Obj(x=x, y=y), size=Obj(width=w, height=h))

def screen(frame):
    return Obj(frame=lambda: frame, visibleFrame=lambda: frame)

def window(x, y, w, h, pid=7, layer=0):
    return dict(kCGWindowOwnerPID=pid, kCGWindowLayer=layer,
                kCGWindowBounds=dict(X=x, Y=y, Width=w, Height=h))

# Cocoa screen coordinates vs. the WindowServer's top-left coordinates.
main = rect(0, 0, 1728, 1117)
upper = rect(1728, 654, 1600, 1800)
left = rect(-1440, 0, 1440, 900)
frames = [main, upper, left]
screens = list(map(screen, frames))
browser = window(125, 127, 1400, 812)
external = window(1830, -1250, 1300, 900)
windows = [window(1800, -1230, 800, 600, pid=9), window(1900, -1150, 420, 60, layer=3), browser]
api = {"CGWindowListCopyWindowInfo": lambda options, wid: windows}
ns = dict(AppKit=Obj(NSView=object, NSScreen=Obj(screens=lambda: screens),
                      NSEvent=Obj(mouseLocation=lambda: (1900, 1500))),
          Foundation=Obj(NSObject=object, NSMakePoint=lambda x, y: (x, y),
                         NSPointInRect=lambda point, frame: frame == upper),
          objc=Obj(python_method=lambda fn: fn), _window_api=api)
src = open(sys.argv[1], encoding="utf-8").read()
exec(src[src.index("def browser_screen_index("):src.index("def main():")], ns)
pick = ns["browser_screen_index"]
assert pick(7, windows, frames) == 0
assert pick(7, [external, browser], frames) == 1
assert pick(7, [window(-1300, 250, 1250, 740)], frames) == 2
assert pick(7, [window(1490, 80, 710, 300)], frames) == 1
assert pick(7, [window(0, 0, 0, 0)], frames) is None

hud = ns["HudController"]()
hud.target_pid = 7
hud.panel_screen = None
moves = []
hud.panel = Obj(frame=lambda: rect(0, 0, 698, 38), setFrameOrigin_=moves.append)
hud._place_on_browser_screen()
assert moves == [(1002, 1061)], moves
hud._place_on_browser_screen()
assert len(moves) == 1, "same screen must not undo drag"
windows[:] = [external]
hud._place_on_browser_screen()
assert moves[-1] == (2602, 2398), moves
api.clear()
hud._place_on_browser_screen()
assert len(moves) == 2, "temporarily unavailable browser bounds should retain position"
screens[:] = [screen(main)]
hud._place_on_browser_screen()
assert moves[-1] == (1002, 1061), "disconnecting the external screen should recover the HUD"
screens.append(screen(upper))
hud.panel_screen = None
hud._place_on_browser_screen()
assert moves[-1] == (2602, 2398), "fallback uses pointer display when no window API is available"
`;
    const result = spawnSync('python3', ['-c', probe, HUD_PATH], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
});

test('HUD translates all web tabs with one RPC and no tab chooser', () => {
    const probe = `
import sys, time, json, io
from types import SimpleNamespace as Obj
src = open(sys.argv[1], encoding="utf-8").read()
ns = dict(AppKit=Obj(NSView=object), Foundation=Obj(NSObject=object), json=json,
          objc=Obj(python_method=lambda fn: fn), time=time,
          threading=Obj(Thread=lambda target, daemon: Obj(start=target)))
exec(src[src.index("def translate_result_label("):src.index("def main():")], ns)
hud = ns["HudController"]()
requests, tips = [], []
hud.translate_btn = Obj(setToolTip_=tips.append)
hud._refresh_translate_btn = lambda: None
hud.translate_busy = False
hud.rpc_port, hud.profile_id, hud.translate_rpc_timeout = 1234, "fixture", 120
hud._build_rpc_request = lambda *args: args
def respond(req, timeout):
    assert timeout == 120 and hud.translate_busy
    requests.append(req)
    hud.onTranslateZh_(None)  # ignore another click while busy
    result = {"mode": "translated", "pageCount": 3, "translatedCount": 8}
    return io.BytesIO(json.dumps({"ok": True, "result": result}).encode())
hud._loopback_opener = Obj(open=respond)
hud.performSelectorOnMainThread_withObject_waitUntilDone_ = lambda name, data, wait: hud.onFinishTranslate_(data)
hud.onTranslateZh_(None)
assert requests == [(1234, "translate_profile_page", {"profileId": "fixture", "targetLang": "zh-CN"})]
assert not hud.translate_busy and hud.translate_flash_text == "✓ 已译3页"
assert tips == ["已翻译 3 页，共 8 处"], tips
assert not hasattr(hud, "onChooseTranslateTab_")
`;
    const result = spawnSync('python3', ['-c', probe, HUD_PATH], { encoding: 'utf8' });
    assert.equal(result.status, 0, result.stderr);
});

test('ops/cloud-server/public/index.html includes all new telemetry categories, badges, and valid JS', () => {
    const html = fs.readFileSync(CLOUD_INDEX_PATH, 'utf8');

    const selectMatch = html.match(/<select id="telFilterCategory"[^>]*>([\s\S]*?)<\/select>/);
    assert.ok(selectMatch, '#telFilterCategory dropdown must exist');
    const selectInner = selectMatch[1];

    for (const cat of NEW_TELEMETRY_CATEGORIES) {
        assert.ok(
            selectInner.includes(`value="${cat}"`),
            `#telFilterCategory must include static option for ${cat}`
        );
        assert.ok(
            html.includes(`'${cat}':`),
            `TELEMETRY_CATEGORY_META must include readable badge metadata for ${cat}`
        );
    }

    assert.match(html, /function telemetryCategoryPill\(/);
    assert.match(html, /function telemetryCategoryOptionLabel\(/);
    assert.match(html, /telemetryCategoryPill\(ev\.category\)/);
    assert.match(html, /esc\(meta\.label\)/);
    assert.match(html, /esc\(raw\)/);

    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    assert.ok(scriptMatch, 'inline script block must exist');
    assert.doesNotThrow(() => new vm.Script(scriptMatch[1]), 'inline script must be syntactically valid JS');
});

test('packaging, Studio sync, and distribution scripts require browser telemetry and popup modules', () => {
    const publishSrc = fs.readFileSync(PUBLISH_SCRIPT_PATH, 'utf8');
    const syncSrc = fs.readFileSync(SYNC_SCRIPT_PATH, 'utf8');
    const checkDistSrc = fs.readFileSync(CHECK_DIST_SCRIPT_PATH, 'utf8');

    assert.match(publishSrc, /requiredCoreModules\s*=\s*\[[^\]]*'browser-popup\.mjs'/);
    assert.ok(syncSrc.includes("'desktop/browser-popup.mjs'"));
    assert.ok(checkDistSrc.includes("'fingerprint/desktop/browser-popup.mjs'"));
    assert.ok(
        publishSrc.includes("path.join(desktopDir, 'browser-telemetry.mjs')"),
        'publish-app-release.mjs must stage browser-telemetry.mjs'
    );
    assert.match(
        publishSrc,
        /requiredCoreModules\s*=\s*\[[^\]]*'browser-telemetry\.mjs'/,
        'publish-app-release.mjs requiredCoreModules must enforce browser-telemetry.mjs'
    );
    assert.ok(
        syncSrc.includes("'desktop/browser-telemetry.mjs'"),
        'sync-studio-app.mjs must include desktop/browser-telemetry.mjs'
    );
    assert.ok(
        checkDistSrc.includes("'fingerprint/desktop/browser-telemetry.mjs'"),
        'check-distribution.mjs must include fingerprint/desktop/browser-telemetry.mjs'
    );
});
