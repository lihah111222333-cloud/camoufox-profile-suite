// SPDX-License-Identifier: AGPL-3.0-or-later
// Camoufox Studio — Native macOS Tauri v2 Desktop Shell
// Spawns the bundled local loopback Node.js HTTP bridge on an ephemeral port,
// verifies authenticated /api/health, opens the native window, and cleans up gracefully on exit.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tauri::Manager;

#[cfg(target_os = "macos")]
mod firefox_menu;
#[cfg(target_os = "macos")]
mod firefox_workspaces;

mod product_policy {
    include!(concat!(env!("OUT_DIR"), "/product_policy.rs"));
}

struct BridgeProcess {
    child: Arc<Mutex<Option<Child>>>,
    shutting_down: Arc<AtomicBool>,
    ready: Arc<AtomicBool>,
}

fn generate_health_nonce() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u128(nanos);
    hasher.write_u32(std::process::id());
    let hi = hasher.finish();
    let mut hasher2 = RandomState::new().build_hasher();
    hasher2.write_u64(hi ^ 0x9e3779b97f4a7c15);
    let lo = hasher2.finish();
    format!("{hi:016x}{lo:016x}")
}

fn is_client_edition_effective() -> bool {
    if product_policy::IS_OPERATOR_CLIENT {
        return true;
    }
    matches!(
        std::env::var("CAMOUFOX_EDITION")
            .ok()
            .map(|v| v.trim().to_ascii_lowercase())
            .as_deref(),
        Some("client")
    )
}

fn pick_free_port(is_client: bool) -> Result<u16, String> {
    // Prefer a distinct deterministic loopback port range per product/edition so
    // platform-studio (17420..=17435) and operator-client (17440..=17455) each
    // preserve their own WKWebView origin/localStorage without colliding side-by-side.
    let range = if is_client == product_policy::IS_OPERATOR_CLIENT {
        product_policy::PORT_RANGE_START..=product_policy::PORT_RANGE_END
    } else if is_client {
        17440..=17455u16
    } else {
        17420..=17435u16
    };
    for port in range {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)) {
            drop(listener);
            return Ok(port);
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Failed to bind ephemeral loopback port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("Failed to read local port: {e}"))?
        .port();
    drop(listener);
    Ok(port)
}

#[cfg(windows)]
fn hide_console_window(cmd: &mut Command) {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    cmd.creation_flags(CREATE_NO_WINDOW);
}

#[cfg(not(windows))]
fn hide_console_window(_cmd: &mut Command) {}

fn normalize_resolved_path(root: PathBuf) -> PathBuf {
    let resolved = std::fs::canonicalize(&root).unwrap_or(root);
    #[cfg(windows)]
    {
        let raw = resolved.to_string_lossy();
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    resolved
}

fn check_node_version(bin: &Path, require_zstd: bool) -> bool {
    if !bin.is_file() {
        return false;
    }
    // `node --version` prints e.g. "v22.15.0\n" from C++ without booting a V8 isolate (~2ms vs ~45ms for `-e`)
    let mut cmd = Command::new(bin);
    cmd.arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    hide_console_window(&mut cmd);
    let output = match cmd.output() {
        Ok(o) if o.status.success() => o,
        _ => return false,
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let ver = text.trim().trim_start_matches('v');
    let mut parts = ver.split('.');
    let maj: u32 = match parts.next().and_then(|s| s.parse().ok()) {
        Some(n) => n,
        None => return false,
    };
    let min: u32 = parts
        .next()
        .and_then(|s| s.split('-').next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if require_zstd {
        maj > 22 || (maj == 22 && min >= 15)
    } else {
        maj >= 20
    }
}

fn resolve_node_binary(suite_root: Option<&Path>) -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(env_node) = std::env::var("CAMOUFOX_STUDIO_NODE") {
        if !env_node.trim().is_empty() {
            candidates.push(PathBuf::from(env_node.trim()));
        }
    }
    // Prefer bundled Node.js runtime inside the package so it works
    // out-of-the-box without requiring a preinstalled Node.js.
    if let Some(root) = suite_root {
        #[cfg(windows)]
        {
            candidates.push(root.join("runtime").join("node").join("node.exe"));
            candidates.push(root.join("runtime").join("node").join("bin").join("node.exe"));
        }
        #[cfg(not(windows))]
        {
            candidates.push(root.join("runtime").join("node").join("bin").join("node"));
        }
    }

    #[cfg(windows)]
    {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            candidates.push(PathBuf::from(&pf).join("nodejs").join("node.exe"));
        }
        if let Ok(pf86) = std::env::var("ProgramFiles(x86)") {
            candidates.push(PathBuf::from(&pf86).join("nodejs").join("node.exe"));
        }
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            let la = PathBuf::from(&local_app);
            candidates.push(la.join("Programs").join("nodejs").join("node.exe"));
            candidates.push(la.join("fnm_multishells").join("node.exe"));
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let up = PathBuf::from(&profile);
            candidates.push(up.join(".volta").join("bin").join("node.exe"));
            candidates.push(up.join("scoop").join("shims").join("node.exe"));
        }
        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                candidates.push(dir.join("node.exe"));
            }
        }
    }

    #[cfg(not(windows))]
    {
        candidates.push(PathBuf::from("/opt/homebrew/bin/node"));
        candidates.push(PathBuf::from("/usr/local/bin/node"));
        candidates.push(PathBuf::from("/opt/local/bin/node"));

        if let Ok(home) = std::env::var("HOME") {
            let home_pb = PathBuf::from(&home);
            candidates.push(home_pb.join(".local/bin/node"));
            candidates.push(home_pb.join("Library/Application Support/fnm/aliases/default/bin/node"));
            candidates.push(home_pb.join(".local/share/fnm/aliases/default/bin/node"));
            if let Ok(entries) = std::fs::read_dir(home_pb.join(".nvm/versions/node")) {
                let mut nvm_bins: Vec<PathBuf> = entries
                    .flatten()
                    .map(|e| e.path().join("bin/node"))
                    .filter(|p| p.is_file())
                    .collect();
                nvm_bins.sort();
                nvm_bins.reverse();
                candidates.extend(nvm_bins);
            }
            candidates.push(home_pb.join(".volta/bin/node"));
            candidates.push(home_pb.join(".local/share/mise/shims/node"));
            candidates.push(home_pb.join(".asdf/shims/node"));
        }
        candidates.push(PathBuf::from("/usr/bin/node"));

        if let Ok(path_var) = std::env::var("PATH") {
            for dir in std::env::split_paths(&path_var) {
                candidates.push(dir.join("node"));
            }
        }
    }

    // Build-host path last so distributed .app bundles always prefer user's installed Node first
    if let Some(build_node) = option_env!("BUILD_NODE_BIN") {
        candidates.push(PathBuf::from(build_node));
    }

    let mut seen = std::collections::HashSet::new();
    let unique_cands: Vec<PathBuf> = candidates
        .into_iter()
        .filter(|c| seen.insert(c.clone()))
        .collect();

    for cand in &unique_cands {
        if check_node_version(cand, true) {
            return Some(cand.clone());
        }
    }
    for cand in &unique_cands {
        if check_node_version(cand, false) {
            return Some(cand.clone());
        }
    }
    None
}

fn resolve_suite_root(app: &tauri::App, product_name: &str) -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    let product_suite_rel = PathBuf::from("suites").join(product_policy::PRODUCT_ID);
    let resources_product_suite_rel = PathBuf::from("resources")
        .join("suites")
        .join(product_policy::PRODUCT_ID);

    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join(&resources_product_suite_rel));
        candidates.push(res_dir.join(&product_suite_rel));
        candidates.push(res_dir.join("resources").join("suite"));
        candidates.push(res_dir.join("suite"));
    }

    // Fallback via std::env::current_exe() (both raw and canonicalized) so launching from
    // symlinked paths (e.g. /tmp -> /private/tmp, symlinked install folders, or macOS App
    // Translocation) still locates Contents/Resources reliably even when Tauri's
    // `resource_dir()` rejects symlinked ancestors on macOS.
    if let Ok(exe_path) = std::env::current_exe() {
        let mut exe_variants = vec![exe_path.clone()];
        if let Ok(canon_exe) = std::fs::canonicalize(&exe_path) {
            if canon_exe != exe_path {
                exe_variants.push(canon_exe);
            }
        }
        for exe in exe_variants {
            if let Some(exe_dir) = exe.parent() {
                let macos_res = exe_dir.join("..").join("Resources");
                candidates.push(macos_res.join(&resources_product_suite_rel));
                candidates.push(macos_res.join(&product_suite_rel));
                candidates.push(macos_res.join("resources").join("suite"));
                candidates.push(macos_res.join("suite"));
                candidates.push(exe_dir.join(&resources_product_suite_rel));
                candidates.push(exe_dir.join(&product_suite_rel));
                candidates.push(exe_dir.join("resources").join("suite"));
                candidates.push(exe_dir.join("suite"));
            }
        }
    }

    #[cfg(debug_assertions)]
    {
        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(cwd.clone());
            if let Some(parent) = cwd.parent() {
                candidates.push(parent.to_path_buf());
                if let Some(grand) = parent.parent() {
                    candidates.push(grand.to_path_buf());
                }
            }
        }
        candidates.push(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("..").join(".."));
    }

    let mut seen = std::collections::HashSet::new();
    for root in candidates {
        if !seen.insert(root.clone()) {
            continue;
        }
        let has_entry = if product_policy::IS_OPERATOR_CLIENT {
            root.join("desktop").join("client-entry.mjs").is_file()
                || root.join("desktop").join("server.mjs").is_file()
        } else {
            root.join("desktop").join("server.mjs").is_file()
        };
        if has_entry {
            return Ok(normalize_resolved_path(root));
        }
    }

    Err(format!("Could not locate {product_name} runtime (desktop bridge entry)."))
}

fn terminate_child_gracefully(mut child: Child) {
    if let Ok(Some(_)) = child.try_wait() {
        return;
    }
    #[cfg(unix)]
    {
        let pid = child.id();
        let _ = Command::new("/bin/kill")
            .args(["-s", "TERM", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let deadline = Instant::now() + Duration::from_millis(6000);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(40));
        }
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn wait_for_health(
    port: u16,
    expected_nonce: &str,
    bridge_slot: &Arc<Mutex<Option<Child>>>,
    shutting_down: &Arc<AtomicBool>,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    let addr = format!("127.0.0.1:{port}");
    let request = format!(
        "GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    let mut last_probe_detail = String::from("no TCP listener yet");

    while Instant::now() < deadline {
        if shutting_down.load(Ordering::Acquire) {
            return Err("Application shutting down.".to_string());
        }
        if let Ok(mut guard) = bridge_slot.lock() {
            if let Some(child) = guard.as_mut() {
                if let Ok(Some(status)) = child.try_wait() {
                    return Err(format!("Local Node.js bridge exited early with {status}."));
                }
            } else {
                return Err("Local Node.js bridge terminated.".to_string());
            }
        }
        match TcpStream::connect(&addr) {
            Ok(mut stream) => {
                // Allow up to 2s per health read so an initial cold-start event loop tick
                // never times out prematurely at 300ms.
                let _ = stream.set_read_timeout(Some(Duration::from_millis(2000)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));
                if stream.write_all(request.as_bytes()).is_ok() {
                    let mut buf = Vec::with_capacity(2048);
                    match stream.take(8192).read_to_end(&mut buf) {
                        Ok(_) if !buf.is_empty() => {
                            let resp = String::from_utf8_lossy(&buf);
                            if (resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200"))
                                && resp.contains("camoufox-studio-ui")
                                && resp.contains(expected_nonce)
                            {
                                return Ok(());
                            }
                            let first_line = resp.lines().next().unwrap_or("empty response");
                            last_probe_detail = format!("unexpected health response: {first_line}");
                        }
                        Ok(_) => {
                            last_probe_detail = "empty response from /api/health".to_string();
                        }
                        Err(e) => {
                            last_probe_detail = format!("health read error: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                last_probe_detail = format!("connect failed: {e}");
            }
        }
        std::thread::sleep(Duration::from_millis(40));
    }

    Err(format!(
        "Timed out waiting for local HTTP bridge on {addr} ({last_probe_detail})."
    ))
}

fn default_user_state_base() -> Option<PathBuf> {
    if let Ok(xdg) = std::env::var("XDG_STATE_HOME") {
        if !xdg.trim().is_empty() {
            return Some(PathBuf::from(xdg.trim()));
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
            if !local_app.trim().is_empty() {
                return Some(PathBuf::from(local_app.trim()));
            }
        }
        if let Ok(profile) = std::env::var("USERPROFILE") {
            if !profile.trim().is_empty() {
                return Some(PathBuf::from(profile.trim()).join(".local").join("state"));
            }
        }
    }
    std::env::var("HOME")
        .ok()
        .filter(|h| !h.trim().is_empty())
        .map(|h| PathBuf::from(h).join(".local").join("state"))
}

fn spawn_bridge_stderr_log(is_client: bool) -> (Stdio, Option<PathBuf>) {
    let base = if is_client {
        let fallback_dir_name = if product_policy::IS_OPERATOR_CLIENT {
            product_policy::STATE_DIR_NAME
        } else {
            "camoufox-cloud-client"
        };
        std::env::var("CAMOUFOX_CLOUD_CLIENT_STATE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| default_user_state_base().map(|b| b.join(fallback_dir_name)))
    } else {
        std::env::var("GMAIL_CREATOR_STATE_DIR")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(PathBuf::from)
            .or_else(|| default_user_state_base().map(|b| b.join(product_policy::STATE_DIR_NAME)))
    };
    if let Some(state_dir) = base {
        let log_dir = state_dir.join("logs");
        if std::fs::create_dir_all(&log_dir).is_ok() {
            let log_path = log_dir.join("tauri-bridge-stderr.log");
            if let Ok(file) = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&log_path)
            {
                return (Stdio::from(file), Some(log_path));
            }
        }
    }
    (Stdio::inherit(), None)
}

fn read_recent_bridge_stderr(log_path: Option<&Path>) -> Option<String> {
    let path = log_path?;
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let lines: Vec<&str> = trimmed.lines().collect();
    let tail_start = lines.len().saturating_sub(15);
    Some(lines[tail_start..].join("\n"))
}

fn spawn_bridge(
    node_bin: &Path,
    suite_root: &Path,
    port: u16,
    nonce: &str,
    is_client: bool,
    bundle_identifier: &str,
) -> Result<(Child, Option<PathBuf>), String> {
    let client_entry = suite_root.join("desktop").join("client-entry.mjs");
    let script = if product_policy::IS_OPERATOR_CLIENT && client_entry.is_file() {
        client_entry
    } else {
        suite_root.join("desktop").join("server.mjs")
    };
    let (stderr_io, log_path) = spawn_bridge_stderr_log(is_client);
    let mut cmd = Command::new(node_bin);
    cmd.env_remove("CAMOUFOX_FIREFOX_MENU");
    cmd.env_remove("CAMOUFOX_FIREFOX_WORKSPACES");
    #[cfg(target_os = "macos")]
    if product_policy::ALLOW_FIREFOX_MENU && firefox_menu::WORKSPACES.load(Ordering::Acquire) {
        cmd.env("CAMOUFOX_FIREFOX_WORKSPACES", "1");
    }
    #[cfg(target_os = "macos")]
    if product_policy::ALLOW_FIREFOX_MENU && firefox_menu::INSTALLED.load(Ordering::Acquire) {
        cmd.env("CAMOUFOX_FIREFOX_MENU", "1");
    }
    let effective_edition = if is_client {
        "client"
    } else {
        product_policy::DEFAULT_EDITION
    };
    cmd.arg(&script)
        .current_dir(suite_root)
        .env("CAMOUFOX_UI_HOST", "127.0.0.1")
        .env("CAMOUFOX_UI_PORT", port.to_string())
        .env("CAMOUFOX_UI_DESKTOP", "1")
        .env("CAMOUFOX_UI_PARENT_PID", std::process::id().to_string())
        .env("CAMOUFOX_UI_HEALTH_NONCE", nonce)
        .env("CAMOUFOX_SUPERVISED_RESTART", "1")
        .env("CAMOUFOX_BUNDLE_IDENTIFIER", bundle_identifier)
        .env("CAMOUFOX_PRODUCT", product_policy::PRODUCT_ID)
        .env("CAMOUFOX_EDITION", effective_edition)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr_io);
    // In release builds running from a packaged app bundle, disable the 2s synchronous
    // source-file auto-restart watcher (P2 #28).
    #[cfg(not(debug_assertions))]
    {
        cmd.env("CAMOUFOX_DISABLE_AUTO_RESTART", "1");
    }
    hide_console_window(&mut cmd);
    let child = cmd
        .spawn()
        .map_err(|e| format!("Failed to start Node.js bridge ({}): {e}", node_bin.display()))?;
    Ok((child, log_path))
}

fn percent_encode_uri_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn html_escape(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

fn show_fatal_startup_html(handle: &tauri::AppHandle, product_name: &str, message: &str) {
    if let Some(win) = handle.get_webview_window("main") {
        let escaped_title = html_escape(product_name);
        let escaped = html_escape(message);
        let doc = format!(
            "<!doctype html><meta charset=\"utf-8\"><body style=\"font-family:-apple-system,sans-serif;background:#111827;color:#f9fafb;padding:32px\"><h2 style=\"color:#f87171\">{escaped_title} Startup Error</h2><pre style=\"white-space:pre-wrap;background:#1f2937;padding:16px;border-radius:8px\">{escaped}</pre></body>"
        );
        let data_url = format!("data:text/html;charset=utf-8,{}", percent_encode_uri_component(&doc));
        if let Ok(url) = data_url.parse::<tauri::Url>() {
            let _ = win.navigate(url);
        }
        std::thread::sleep(Duration::from_millis(80));
        let _ = win.show();
        let _ = win.set_focus();
    }
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            let is_ready = app
                .try_state::<BridgeProcess>()
                .map(|s| s.ready.load(Ordering::Acquire))
                .unwrap_or(false);
            if is_ready {
                if let Some(w) = app.get_webview_window("main") {
                    let _ = w.unminimize();
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }
        }))
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(
                    tauri_plugin_window_state::StateFlags::SIZE
                        | tauri_plugin_window_state::StateFlags::POSITION
                        | tauri_plugin_window_state::StateFlags::MAXIMIZED,
                )
                .build(),
        )
        .setup(|app| {
            let bridge_slot: Arc<Mutex<Option<Child>>> = Arc::new(Mutex::new(None));
            let shutting_down = Arc::new(AtomicBool::new(false));
            let ready = Arc::new(AtomicBool::new(false));

            app.manage(BridgeProcess {
                child: Arc::clone(&bridge_slot),
                shutting_down: Arc::clone(&shutting_down),
                ready: Arc::clone(&ready),
            });

            let handle = app.handle().clone();
            let bundle_identifier = app.config().identifier.clone();
            let is_client = is_client_edition_effective();
            let product_name = app
                .config()
                .product_name
                .clone()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    if product_policy::IS_OPERATOR_CLIENT {
                        "Camoufox Operator".to_string()
                    } else if is_client {
                        "Camoufox Cloud".to_string()
                    } else {
                        "Camoufox Studio".to_string()
                    }
                });
            let suite_root_res = resolve_suite_root(app, &product_name);
            #[cfg(target_os = "macos")]
            // Independent legacy Firefox workspaces are opt-in and compiled out on operator-client.
            if product_policy::ALLOW_FIREFOX_MENU
                && std::env::var("CAMOUFOX_ENABLE_FIREFOX_MENU").as_deref() == Ok("1")
                && std::env::var("CAMOUFOX_CLOUD_MODE").as_deref() != Ok("1")
                && std::env::var("CAMOUFOX_DISABLE_DIRECT_EGRESS").as_deref() != Ok("1")
                && suite_root_res.as_ref().is_ok_and(|root| root.join("desktop/browsing-labels.mjs").is_file())
            {
                if let Err(err) = firefox_menu::install(app) {
                    eprintln!("Firefox menu unavailable: {err}");
                }
            }

            // Show native window immediately with a sleek dark boot splash so cold launches feel instantaneous
            if let Some(win) = app.get_webview_window("main") {
                let splash_subtitle = if is_client {
                    "Starting cloud workspace bridge…"
                } else {
                    "Starting local anti-detect agent…"
                };
                let splash_title = html_escape(&product_name);
                let splash = format!(
                    "<!doctype html><meta charset=\"utf-8\"><style>html,body{{margin:0;height:100%;background:#0c0d10;color:#e5e7eb;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;user-select:none}}.box{{display:flex;flex-direction:column;align-items:center;gap:14px}}.spin{{width:28px;height:28px;border:2.5px solid rgba(13,148,136,.25);border-top-color:#14b8a6;border-radius:50%;animation:s .7s linear infinite}}@keyframes s{{to{{transform:rotate(360deg)}}}}.t{{font-size:14px;font-weight:600;letter-spacing:.02em;color:#f3f4f6}}.s{{font-size:12px;color:#6b7280}}</style><div class=\"box\"><div class=\"spin\"></div><div class=\"t\">{splash_title}</div><div class=\"s\">{splash_subtitle}</div></div>"
                );
                let splash_url = format!("data:text/html;charset=utf-8,{}", percent_encode_uri_component(&splash));
                if let Ok(url) = splash_url.parse::<tauri::Url>() {
                    let _ = win.navigate(url);
                }
                let _ = win.show();
                let _ = win.set_focus();
            }

            std::thread::spawn(move || {
                let suite_root = match suite_root_res {
                    Ok(r) => r,
                    Err(e) => {
                        show_fatal_startup_html(&handle, &product_name, &e);
                        ready.store(true, Ordering::Release);
                        return;
                    }
                };
                let node_bin = match resolve_node_binary(Some(&suite_root)) {
                    Some(b) => b,
                    None => {
                        show_fatal_startup_html(
                            &handle,
                            &product_name,
                            "Node.js (>=20) was not found on this machine.",
                        );
                        ready.store(true, Ordering::Release);
                        return;
                    }
                };
                // Retry up to 2 times with a generous cold-start timeout (90s first try for
                // post-install macOS XProtect scans of bundled Node + native dylibs, 45s retry).
                let mut boot_port: Option<u16> = None;
                let mut boot_nonce = String::new();
                let mut last_err = String::new();
                let attempt_timeouts = [Duration::from_secs(90), Duration::from_secs(45)];

                for (attempt_idx, attempt_timeout) in attempt_timeouts.iter().enumerate() {
                    if shutting_down.load(Ordering::Acquire) {
                        return;
                    }
                    let port = match pick_free_port(is_client) {
                        Ok(p) => p,
                        Err(e) => {
                            last_err = e;
                            break;
                        }
                    };
                    let nonce = generate_health_nonce();
                    let (child, stderr_log) = match spawn_bridge(
                        &node_bin,
                        &suite_root,
                        port,
                        &nonce,
                        is_client,
                        &bundle_identifier,
                    ) {
                        Ok(pair) => pair,
                        Err(e) => {
                            last_err = e;
                            break;
                        }
                    };

                    // Store immediately so RunEvent::Exit can gracefully terminate even during cold startup
                    if let Ok(mut guard) = bridge_slot.lock() {
                        if shutting_down.load(Ordering::Acquire) {
                            drop(guard);
                            terminate_child_gracefully(child);
                            return;
                        }
                        *guard = Some(child);
                    }

                    match wait_for_health(
                        port,
                        &nonce,
                        &bridge_slot,
                        &shutting_down,
                        *attempt_timeout,
                    ) {
                        Ok(()) => {
                            boot_port = Some(port);
                            boot_nonce = nonce;
                            break;
                        }
                        Err(err) => {
                            if let Ok(mut guard) = bridge_slot.lock() {
                                if let Some(c) = guard.take() {
                                    terminate_child_gracefully(c);
                                }
                            }
                            if shutting_down.load(Ordering::Acquire) {
                                return;
                            }
                            let stderr_tail = read_recent_bridge_stderr(stderr_log.as_deref());
                            last_err = match stderr_tail {
                                Some(tail) => format!("{err}\n\nBridge stderr:\n{tail}"),
                                None => err,
                            };
                            if attempt_idx + 1 < attempt_timeouts.len() {
                                std::thread::sleep(Duration::from_millis(300));
                            }
                        }
                    }
                }

                let (port, nonce) = match boot_port {
                    Some(p) => (p, boot_nonce),
                    None => {
                        if !shutting_down.load(Ordering::Acquire) {
                            let reporter = suite_root.join("desktop/boot-crash-reporter.mjs");
                            if reporter.is_file() {
                                let _ = Command::new(&node_bin)
                                    .arg(&reporter)
                                    .env("CAMOUFOX_BOOT_CRASH_MSG", &last_err)
                                    .env(
                                        "CAMOUFOX_BOOT_EDITION",
                                        if is_client { "client" } else { "admin" },
                                    )
                                    .stdin(Stdio::null())
                                    .stdout(Stdio::null())
                                    .stderr(Stdio::null())
                                    .spawn();
                            }
                            show_fatal_startup_html(&handle, &product_name, &last_err);
                            ready.store(true, Ordering::Release);
                        }
                        return;
                    }
                };

                if shutting_down.load(Ordering::Acquire) {
                    return;
                }

                if let Some(win) = handle.get_webview_window("main") {
                    if let Ok(url) = format!("http://127.0.0.1:{port}/").parse::<tauri::Url>() {
                        let _ = win.navigate(url);
                    }
                    ready.store(true, Ordering::Release);
                    let _ = win.show();
                    let _ = win.set_focus();
                } else {
                    ready.store(true, Ordering::Release);
                }

                // Supervise backend hot-restarts (exit code 75) on the exact same port
                const RESTART_EXIT_CODE: i32 = 75;
                while !shutting_down.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(400));
                    if shutting_down.load(Ordering::Acquire) {
                        break;
                    }
                    let exit_code = {
                        let mut guard = match bridge_slot.lock() {
                            Ok(g) => g,
                            Err(_) => break,
                        };
                        match guard.as_mut() {
                            Some(child) => match child.try_wait() {
                                Ok(Some(status)) => {
                                    let _ = guard.take();
                                    status.code()
                                }
                                Ok(None) => None,
                                Err(_) => None,
                            },
                            None => break,
                        }
                    };
                    if exit_code == Some(RESTART_EXIT_CODE) && !shutting_down.load(Ordering::Acquire) {
                        match spawn_bridge(
                            &node_bin,
                            &suite_root,
                            port,
                            &nonce,
                            is_client,
                            &bundle_identifier,
                        ) {
                            Ok((next_child, _)) => {
                                if let Ok(mut guard) = bridge_slot.lock() {
                                    if shutting_down.load(Ordering::Acquire) {
                                        drop(guard);
                                        terminate_child_gracefully(next_child);
                                        break;
                                    }
                                    *guard = Some(next_child);
                                }
                                let _ = wait_for_health(
                                    port,
                                    &nonce,
                                    &bridge_slot,
                                    &shutting_down,
                                    Duration::from_secs(30),
                                );
                            }
                            Err(_) => break,
                        }
                    } else if exit_code.is_some() {
                        break;
                    }
                }
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Camoufox Studio")
        .run(|app, event| {
            if let tauri::RunEvent::Exit = event {
                if let Some(state) = app.try_state::<BridgeProcess>() {
                    state.shutting_down.store(true, Ordering::Release);
                    if let Ok(mut guard) = state.child.lock() {
                        if let Some(child) = guard.take() {
                            drop(guard);
                            terminate_child_gracefully(child);
                        }
                    }
                }
            }
        });
}
