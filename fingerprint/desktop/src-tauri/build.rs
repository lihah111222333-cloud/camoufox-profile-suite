// SPDX-License-Identifier: AGPL-3.0-or-later
mod build_frontend;
mod build_policy;

use std::path::PathBuf;
use std::process::Command;

fn detect_build_node() -> Option<String> {
    if let Ok(out) = Command::new("which").arg("node").output() {
        if out.status.success() {
            let raw = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !raw.is_empty() {
                let p = PathBuf::from(&raw);
                if let Ok(canon) = std::fs::canonicalize(&p) {
                    return Some(canon.to_string_lossy().to_string());
                }
                return Some(raw);
            }
        }
    }
    None
}

fn link_xfrpc_ios_if_present(node_bin: &str) {
    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let desktop_dir = match manifest_dir.parent() {
        Some(p) => p.to_path_buf(),
        None => return,
    };
    let link_script = desktop_dir.join("scripts").join("link-xfrpc-netd.mjs");
    if !link_script.is_file() {
        return;
    }

    println!("cargo:rerun-if-env-changed=XFRPC_IOS_DIR");
    println!("cargo:rerun-if-changed={}", link_script.display());

    if let Ok(status) = Command::new(node_bin)
        .arg(&link_script)
        .arg("--quiet")
        .status()
    {
        if !status.success() {
            println!("cargo:warning=xfrpc-ios auto-link script exited with {}", status);
        }
    }

    let manifest_path = desktop_dir.join("vendor").join("netd").join("xfrpc-link.json");
    if manifest_path.is_file() {
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        if let Ok(raw) = std::fs::read_to_string(&manifest_path) {
            if let Some(pos) = raw.find("\"commit\"") {
                if let Some(rest) = raw[pos..].split(':').nth(1) {
                    let trimmed = rest.trim().trim_start_matches('"');
                    if let Some(end) = trimmed.find('"') {
                        println!("cargo:rustc-env=XFRPC_IOS_LINKED_COMMIT={}", &trimmed[..end]);
                    }
                }
            }
        }
    }
}

fn main() {
    build_policy::emit_and_verify();
    build_frontend::verify_if_present();

    let profile = std::env::var("PROFILE").unwrap_or_default();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let has_sidecar_netd = std::env::var_os("CARGO_FEATURE_SIDECAR_NETD").is_some();
    if let Some(node_bin) = detect_build_node() {
        // Never leak build-host absolute Node path into release binaries (P2 #29).
        if profile == "debug" {
            println!("cargo:rustc-env=BUILD_NODE_BIN={}", node_bin);
        }
        if target_os != "windows" && has_sidecar_netd {
            link_xfrpc_ios_if_present(&node_bin);
        }
    }
    tauri_build::build();
}
