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

fn pick_free_port() -> Result<u16, String> {
    // Prefer a deterministic loopback port range so WKWebView reuses the exact same
    // origin (http://127.0.0.1:<port>) across restarts and preserves localStorage
    // (language, theme, sort, dismissed banners) instead of wiping it every launch.
    for port in 17420..=17435u16 {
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

fn check_node_version(bin: &Path, require_zstd: bool) -> bool {
    if !bin.is_file() {
        return false;
    }
    // `node --version` prints e.g. "v22.15.0\n" from C++ without booting a V8 isolate (~2ms vs ~45ms for `-e`)
    let output = match Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
    {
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
    // Prefer bundled Node.js runtime inside the .app bundle so the package works
    // out-of-the-box on any macOS machine without requiring a preinstalled Node.js.
    if let Some(root) = suite_root {
        candidates.push(root.join("runtime").join("node").join("bin").join("node"));
    }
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

fn resolve_suite_root(app: &tauri::App) -> Result<PathBuf, String> {
    let mut candidates: Vec<PathBuf> = Vec::new();

    if let Ok(res_dir) = app.path().resource_dir() {
        candidates.push(res_dir.join("resources").join("suite"));
        candidates.push(res_dir.join("suite"));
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

    for root in candidates {
        if root.join("desktop").join("server.mjs").is_file() {
            return std::fs::canonicalize(&root).or(Ok(root));
        }
    }

    Err("Could not locate Camoufox Studio runtime (desktop/server.mjs).".to_string())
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
        if let Ok(mut stream) = TcpStream::connect(&addr) {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));
            if stream.write_all(request.as_bytes()).is_ok() {
                let mut buf = Vec::with_capacity(2048);
                if stream.take(4096).read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                    let resp = String::from_utf8_lossy(&buf);
                    if (resp.starts_with("HTTP/1.1 200") || resp.starts_with("HTTP/1.0 200"))
                        && resp.contains("camoufox-studio-ui")
                        && resp.contains(expected_nonce)
                    {
                        return Ok(());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(12));
    }

    Err(format!("Timed out waiting for local HTTP bridge on {addr}."))
}

fn spawn_bridge(node_bin: &Path, suite_root: &Path, port: u16, nonce: &str) -> Result<Child, String> {
    let script = suite_root.join("desktop").join("server.mjs");
    let mut cmd = Command::new(node_bin);
    cmd.arg(&script)
        .current_dir(suite_root)
        .env("CAMOUFOX_UI_HOST", "127.0.0.1")
        .env("CAMOUFOX_UI_PORT", port.to_string())
        .env("CAMOUFOX_UI_DESKTOP", "1")
        .env("CAMOUFOX_UI_PARENT_PID", std::process::id().to_string())
        .env("CAMOUFOX_UI_HEALTH_NONCE", nonce)
        .env("CAMOUFOX_SUPERVISED_RESTART", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    // In release builds running from a packaged .app bundle, disable the 2s synchronous
    // source-file auto-restart watcher (P2 #28).
    #[cfg(not(debug_assertions))]
    {
        cmd.env("CAMOUFOX_DISABLE_AUTO_RESTART", "1");
    }
    cmd.spawn()
        .map_err(|e| format!("Failed to start Node.js bridge ({}): {e}", node_bin.display()))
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

fn show_fatal_startup_html(handle: &tauri::AppHandle, message: &str) {
    if let Some(win) = handle.get_webview_window("main") {
        let escaped = message
            .replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;");
        let doc = format!(
            "<!doctype html><meta charset=\"utf-8\"><body style=\"font-family:-apple-system,sans-serif;background:#111827;color:#f9fafb;padding:32px\"><h2 style=\"color:#f87171\">Camoufox Studio Startup Error</h2><pre style=\"white-space:pre-wrap;background:#1f2937;padding:16px;border-radius:8px\">{escaped}</pre></body>"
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
            let suite_root_res = resolve_suite_root(app);

            // Show native window immediately with a sleek dark boot splash so cold launches feel instantaneous
            if let Some(win) = app.get_webview_window("main") {
                let splash = "<!doctype html><meta charset=\"utf-8\"><style>html,body{margin:0;height:100%;background:#0c0d10;color:#e5e7eb;font-family:-apple-system,BlinkMacSystemFont,sans-serif;display:flex;align-items:center;justify-content:center;user-select:none}.box{display:flex;flex-direction:column;align-items:center;gap:14px}.spin{width:28px;height:28px;border:2.5px solid rgba(13,148,136,.25);border-top-color:#14b8a6;border-radius:50%;animation:s .7s linear infinite}@keyframes s{to{transform:rotate(360deg)}}.t{font-size:14px;font-weight:600;letter-spacing:.02em;color:#f3f4f6}.s{font-size:12px;color:#6b7280}</style><div class=\"box\"><div class=\"spin\"></div><div class=\"t\">Camoufox Studio</div><div class=\"s\">Starting local anti-detect agent…</div></div>";
                let splash_url = format!("data:text/html;charset=utf-8,{}", percent_encode_uri_component(splash));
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
                        show_fatal_startup_html(&handle, &e);
                        ready.store(true, Ordering::Release);
                        return;
                    }
                };
                let node_bin = match resolve_node_binary(Some(&suite_root)) {
                    Some(b) => b,
                    None => {
                        show_fatal_startup_html(&handle, "Node.js (>=20) was not found on this machine.");
                        ready.store(true, Ordering::Release);
                        return;
                    }
                };
                let port = match pick_free_port() {
                    Ok(p) => p,
                    Err(e) => {
                        show_fatal_startup_html(&handle, &e);
                        ready.store(true, Ordering::Release);
                        return;
                    }
                };
                let nonce = generate_health_nonce();

                let child = match spawn_bridge(&node_bin, &suite_root, port, &nonce) {
                    Ok(c) => c,
                    Err(e) => {
                        show_fatal_startup_html(&handle, &e);
                        ready.store(true, Ordering::Release);
                        return;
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

                // Allow up to 45s on first launch after install while macOS XProtect scans bundled Node addons
                if let Err(err) = wait_for_health(
                    port,
                    &nonce,
                    &bridge_slot,
                    &shutting_down,
                    Duration::from_secs(45),
                ) {
                    if let Ok(mut guard) = bridge_slot.lock() {
                        if let Some(c) = guard.take() {
                            terminate_child_gracefully(c);
                        }
                    }
                    if !shutting_down.load(Ordering::Acquire) {
                        show_fatal_startup_html(&handle, &err);
                        ready.store(true, Ordering::Release);
                    }
                    return;
                }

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
                        match spawn_bridge(&node_bin, &suite_root, port, &nonce) {
                            Ok(next_child) => {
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
                                    Duration::from_secs(20),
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
