// SPDX-License-Identifier: AGPL-3.0-or-later
// Compile-time frontend bundle audit for restricted desktop builds (pure Rust std).
// When compiling `product-operator-client` and `dist-profiles/operator-client` is present,
// enforces zero symlinks, zero `.map` sourcemaps, zero `/@vite/client` dev entries, and zero
// administrator/farm markers in built assets.

use std::fs;
use std::path::{Path, PathBuf};

const OPERATOR_FORBIDDEN_MARKERS: &[&str] = &[
    "/@vite/client",
    "/api/admin/",
    "AdminGateLogin",
    "SuiteLabView",
    "ApiCliView",
    "farm/core",
    "dev.camoufox.studio",
];

fn scan_dir(root: &Path, dir: &Path) {
    let entries = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("[build-frontend] Failed to read {}: {e}", dir.display()));
    for entry in entries {
        let entry = entry
            .unwrap_or_else(|e| panic!("[build-frontend] Directory entry error in {}: {e}", dir.display()));
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .unwrap_or_else(|e| panic!("[build-frontend] Failed to stat {}: {e}", path.display()));
        let rel = path.strip_prefix(root).unwrap_or(&path);

        if meta.file_type().is_symlink() {
            panic!(
                "[build-frontend] Forbidden symlink in operator-client frontend bundle: {}",
                rel.display()
            );
        }

        if meta.is_dir() {
            scan_dir(root, &path);
            continue;
        }

        if !meta.is_file() {
            continue;
        }

        if path.extension().and_then(|s| s.to_str()).is_some_and(|ext| ext.eq_ignore_ascii_case("map")) {
            panic!(
                "[build-frontend] Forbidden sourcemap (.map) in operator-client frontend bundle: {}",
                rel.display()
            );
        }

        let bytes = fs::read(&path)
            .unwrap_or_else(|e| panic!("[build-frontend] Failed to read {}: {e}", path.display()));
        let content = String::from_utf8_lossy(&bytes);
        for marker in OPERATOR_FORBIDDEN_MARKERS {
            if content.contains(marker) {
                panic!(
                    "[build-frontend] Forbidden marker {marker:?} found in operator-client asset {}",
                    rel.display()
                );
            }
        }
    }
}

pub fn verify_if_present() {
    if std::env::var_os("CARGO_FEATURE_PRODUCT_OPERATOR_CLIENT").is_none() {
        return;
    }

    let manifest_dir = match std::env::var("CARGO_MANIFEST_DIR") {
        Ok(d) => PathBuf::from(d),
        Err(_) => return,
    };
    let desktop_dir = match manifest_dir.parent() {
        Some(p) => p,
        None => return,
    };
    let dist_dir = desktop_dir.join("dist-profiles").join("operator-client");
    println!("cargo:rerun-if-changed={}", dist_dir.display());
    if !dist_dir.is_dir() {
        return;
    }
    scan_dir(&dist_dir, &dist_dir);
}
