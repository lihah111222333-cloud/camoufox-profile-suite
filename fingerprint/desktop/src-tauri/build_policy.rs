// SPDX-License-Identifier: AGPL-3.0-or-later
// Compile-time product policy interlock (pure Rust std, zero extra Cargo dependencies).
// Enforces mutually exclusive `product-*` Cargo features, verifies consistency between
// `products/<id>/product.manifest.json`, `tauri.conf.json`, `tauri.overlay.json`, and
// optional `TAURI_CONFIG`, and emits `$OUT_DIR/product_policy.rs`.

use std::fs;
use std::path::{Path, PathBuf};

#[allow(dead_code)]
#[derive(Debug, Clone)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(String),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            JsonVal::Obj(entries) => entries.iter().rev().find(|(k, _)| k.as_str() == key).map(|(_, v)| v),
            _ => None,
        }
    }

    fn get_path(&self, path: &[&str]) -> Option<&JsonVal> {
        let mut cur = self;
        for seg in path {
            cur = cur.get(seg)?;
        }
        Some(cur)
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            JsonVal::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[allow(dead_code)]
    fn is_null(&self) -> bool {
        matches!(self, JsonVal::Null)
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n') {
            self.pos += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => self.parse_string().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true", JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false", JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null", JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(ch) => Err(format!("Unexpected byte 0x{ch:02x} at offset {}", self.pos)),
            None => Err("Unexpected end of JSON".to_string()),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(format!("Invalid literal at offset {}", self.pos))
        }
    }

    fn parse_number(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E')
        {
            self.pos += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|e| e.to_string())?
            .to_string();
        Ok(JsonVal::Num(text))
    }

    fn parse_string(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("Expected '\"' at offset {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    if self.pos >= self.bytes.len() {
                        return Err("Unterminated string escape".to_string());
                    }
                    let esc = self.bytes[self.pos];
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.bytes.len() {
                                return Err("Incomplete \\u escape".to_string());
                            }
                            let hex = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
                                .map_err(|e| e.to_string())?;
                            self.pos += 4;
                            let code = u16::from_str_radix(hex, 16)
                                .map_err(|_| format!("Invalid \\u escape: {hex}"))?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                if self.pos + 6 <= self.bytes.len()
                                    && self.bytes[self.pos] == b'\\'
                                    && self.bytes[self.pos + 1] == b'u'
                                {
                                    let low_hex = std::str::from_utf8(&self.bytes[self.pos + 2..self.pos + 6])
                                        .map_err(|e| e.to_string())?;
                                    let low = u16::from_str_radix(low_hex, 16)
                                        .map_err(|_| format!("Invalid low surrogate \\u escape: {low_hex}"))?;
                                    if (0xDC00..=0xDFFF).contains(&low) {
                                        self.pos += 6;
                                        let combined = 0x10000u32
                                            + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                        if let Some(ch) = char::from_u32(combined) {
                                            out.push(ch);
                                        }
                                    } else {
                                        return Err(format!("Expected UTF-16 low surrogate after \\u{hex}, got \\u{low_hex}"));
                                    }
                                } else {
                                    return Err(format!("Lone UTF-16 high surrogate \\u{hex}"));
                                }
                            } else if (0xDC00..=0xDFFF).contains(&code) {
                                return Err(format!("Lone UTF-16 low surrogate \\u{hex}"));
                            } else if let Some(ch) = char::from_u32(code as u32) {
                                out.push(ch);
                            }
                        }
                        other => out.push(other as char),
                    }
                }
                _ => {
                    // Preserve multi-byte UTF-8 sequences cleanly
                    let start = self.pos - 1;
                    let width = if b < 0x80 {
                        1
                    } else if (b & 0xE0) == 0xC0 {
                        2
                    } else if (b & 0xF0) == 0xE0 {
                        3
                    } else {
                        4
                    };
                    let end = (start + width).min(self.bytes.len());
                    self.pos = end;
                    let slice = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|e| e.to_string())?;
                    out.push_str(slice);
                }
            }
        }
        Err("Unterminated JSON string".to_string())
    }

    fn parse_array(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err(format!("Expected ',' or ']' at offset {}", self.pos)),
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("Expected ':' at offset {}", self.pos));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(entries));
                }
                _ => return Err(format!("Expected ',' or '}}' at offset {}", self.pos)),
            }
        }
    }
}

fn parse_json(raw: &str) -> Result<JsonVal, String> {
    let mut parser = JsonParser::new(raw);
    let val = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(format!("Trailing characters in JSON at offset {}", parser.pos));
    }
    Ok(val)
}

fn merge_json(base: JsonVal, patch: JsonVal) -> JsonVal {
    match patch {
        JsonVal::Obj(patch_entries) => {
            let mut result = match base {
                JsonVal::Obj(base_entries) => base_entries,
                _ => Vec::new(),
            };
            for (k, v) in patch_entries {
                if matches!(v, JsonVal::Null) {
                    result.retain(|(ek, _)| ek.as_str() != k.as_str());
                    continue;
                }
                if let Some(idx) = result.iter().position(|(ek, _)| ek.as_str() == k.as_str()) {
                    let existing = std::mem::replace(&mut result[idx].1, JsonVal::Null);
                    result[idx].1 = merge_json(existing, v);
                } else {
                    result.push((k, v));
                }
            }
            JsonVal::Obj(result)
        }
        other => other,
    }
}

fn read_json_file(path: &Path) -> Result<JsonVal, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Failed to read {}: {e}", path.display()))?;
    parse_json(&raw).map_err(|e| format!("Failed to parse {}: {e}", path.display()))
}

fn find_repo_root(manifest_dir: &Path) -> Option<PathBuf> {
    let mut cur = manifest_dir.to_path_buf();
    for _ in 0..6 {
        if cur.join("products").join("registry.json").is_file() {
            return Some(cur);
        }
        if !cur.pop() {
            break;
        }
    }
    None
}

fn verify_effective_config(
    product_id: &str,
    label: &str,
    effective: &JsonVal,
    expected_identifier: &str,
    expected_product_name: &str,
    expected_frontend_dist: &str,
    allow_legacy_studio_dist: bool,
    require_non_null_csp: bool,
) {
    let actual_id = effective
        .get("identifier")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    if actual_id != expected_identifier {
        panic!(
            "[build-policy] {label} identifier mismatch for product \"{product_id}\": expected \"{expected_identifier}\", got \"{actual_id}\""
        );
    }

    let actual_name = effective
        .get("productName")
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    if actual_name != expected_product_name {
        panic!(
            "[build-policy] {label} productName mismatch for product \"{product_id}\": expected \"{expected_product_name}\", got \"{actual_name}\""
        );
    }

    let actual_dist = effective
        .get_path(&["build", "frontendDist"])
        .and_then(JsonVal::as_str)
        .unwrap_or("");
    let dist_ok = actual_dist == expected_frontend_dist
        || (allow_legacy_studio_dist && product_id == "platform-studio" && actual_dist == "../dist");
    if !dist_ok {
        panic!(
            "[build-policy] {label} frontendDist mismatch for product \"{product_id}\": expected \"{expected_frontend_dist}\", got \"{actual_dist}\""
        );
    }

    if require_non_null_csp {
        let csp = effective
            .get_path(&["app", "security", "csp"])
            .and_then(JsonVal::as_str)
            .map(str::trim)
            .unwrap_or("");
        if csp.is_empty() {
            panic!(
                "[build-policy] {label} for restricted product \"{product_id}\" must define a non-empty app.security.csp"
            );
        }
    }
}

pub fn emit_and_verify() {
    println!("cargo:rerun-if-env-changed=TAURI_CONFIG");
    println!("cargo:rerun-if-env-changed=CAMOUFOX_PRODUCT");

    let has_platform_studio = std::env::var_os("CARGO_FEATURE_PRODUCT_PLATFORM_STUDIO").is_some();
    let has_operator_client = std::env::var_os("CARGO_FEATURE_PRODUCT_OPERATOR_CLIENT").is_some();

    let mut enabled_products: Vec<&'static str> = Vec::new();
    if has_platform_studio {
        enabled_products.push("product-platform-studio");
    }
    if has_operator_client {
        enabled_products.push("product-operator-client");
    }

    if enabled_products.len() != 1 {
        panic!(
            "[build-policy] Exactly one product-* feature must be enabled (found {}: {:?}). \
             Use default features for platform-studio, or `--no-default-features --features core-shell,product-operator-client,...` for operator-client.",
            enabled_products.len(),
            enabled_products
        );
    }

    if std::env::var_os("CARGO_FEATURE_CORE_SHELL").is_none() {
        panic!("[build-policy] Feature `core-shell` must be enabled.");
    }

    let is_operator_client = has_operator_client;
    let product_id = if is_operator_client {
        "operator-client"
    } else {
        "platform-studio"
    };

    let manifest_dir = PathBuf::from(
        std::env::var("CARGO_MANIFEST_DIR").expect("[build-policy] CARGO_MANIFEST_DIR missing"),
    );
    let base_tauri_conf_path = manifest_dir.join("tauri.conf.json");
    println!("cargo:rerun-if-changed={}", base_tauri_conf_path.display());

    let base_tauri_conf = read_json_file(&base_tauri_conf_path)
        .unwrap_or_else(|e| panic!("[build-policy] {e}"));

    let raw_tauri_cfg = std::env::var("TAURI_CONFIG").ok().unwrap_or_default();
    let trimmed_tauri_cfg = raw_tauri_cfg.trim();
    if is_operator_client && trimmed_tauri_cfg.is_empty() {
        panic!(
            "[build-policy] product-operator-client requires TAURI_CONFIG overlay \
             (e.g. TAURI_CONFIG=\"$(cat products/operator-client/tauri.overlay.json)\" or \
             `tauri build --config products/operator-client/tauri.overlay.json`) so base \
             tauri.conf.json (dev.camoufox.studio / ../dist) can never be compiled into a \
             restricted operator binary."
        );
    }

    if let Some(repo_root) = find_repo_root(&manifest_dir) {
        let product_dir = repo_root.join("products").join(product_id);
        let manifest_path = product_dir.join("product.manifest.json");
        let overlay_path = product_dir.join("tauri.overlay.json");
        let win_overlay_path = product_dir.join("tauri.windows.overlay.json");
        println!("cargo:rerun-if-changed={}", manifest_path.display());
        println!("cargo:rerun-if-changed={}", overlay_path.display());
        println!("cargo:rerun-if-changed={}", win_overlay_path.display());

        let manifest = read_json_file(&manifest_path)
            .unwrap_or_else(|e| panic!("[build-policy] {e}"));

        let manifest_id = manifest.get("id").and_then(JsonVal::as_str).unwrap_or("");
        if manifest_id != product_id {
            panic!(
                "[build-policy] Manifest id mismatch in {}: expected \"{product_id}\", got \"{manifest_id}\"",
                manifest_path.display()
            );
        }

        let expected_identifier = manifest
            .get_path(&["desktop", "identifier"])
            .and_then(JsonVal::as_str)
            .unwrap_or_else(|| panic!("[build-policy] Missing desktop.identifier in {}", manifest_path.display()));
        let expected_product_name = manifest
            .get_path(&["desktop", "productName"])
            .and_then(JsonVal::as_str)
            .unwrap_or_else(|| panic!("[build-policy] Missing desktop.productName in {}", manifest_path.display()));
        let expected_out_dir = manifest
            .get_path(&["frontend", "outDir"])
            .and_then(JsonVal::as_str)
            .unwrap_or_else(|| panic!("[build-policy] Missing frontend.outDir in {}", manifest_path.display()));
        let expected_frontend_dist = format!("../{}", expected_out_dir.trim_start_matches('/'));

        // Always validate the product's checked-in tauri.overlay.json & tauri.windows.overlay.json when present
        if overlay_path.is_file() {
            let overlay_val = read_json_file(&overlay_path)
                .unwrap_or_else(|e| panic!("[build-policy] {e}"));
            let merged_overlay = merge_json(base_tauri_conf.clone(), overlay_val);
            verify_effective_config(
                product_id,
                "tauri.overlay.json",
                &merged_overlay,
                expected_identifier,
                expected_product_name,
                &expected_frontend_dist,
                true,
                is_operator_client,
            );
        }
        if win_overlay_path.is_file() {
            let win_overlay_val = read_json_file(&win_overlay_path)
                .unwrap_or_else(|e| panic!("[build-policy] {e}"));
            let merged_win_overlay = merge_json(base_tauri_conf.clone(), win_overlay_val);
            verify_effective_config(
                product_id,
                "tauri.windows.overlay.json",
                &merged_win_overlay,
                expected_identifier,
                expected_product_name,
                &expected_frontend_dist,
                true,
                is_operator_client,
            );
        }

        // Fail-closed TAURI_CONFIG verification (mandatory for product-operator-client; optional for default platform-studio)
        if !trimmed_tauri_cfg.is_empty() {
            let overlay_val = if trimmed_tauri_cfg.starts_with('{') {
                parse_json(trimmed_tauri_cfg)
                    .unwrap_or_else(|e| panic!("[build-policy] Invalid TAURI_CONFIG JSON: {e}"))
            } else {
                let cfg_path = PathBuf::from(trimmed_tauri_cfg);
                let resolved = if cfg_path.is_absolute() {
                    cfg_path
                } else {
                    let from_manifest = manifest_dir.join(&cfg_path);
                    if from_manifest.is_file() {
                        from_manifest
                    } else {
                        let from_repo = repo_root.join(&cfg_path);
                        if from_repo.is_file() {
                            from_repo
                        } else {
                            from_manifest
                        }
                    }
                };
                println!("cargo:rerun-if-changed={}", resolved.display());
                read_json_file(&resolved)
                    .unwrap_or_else(|e| panic!("[build-policy] {e}"))
            };
            let effective = merge_json(base_tauri_conf.clone(), overlay_val);
            verify_effective_config(
                product_id,
                "TAURI_CONFIG",
                &effective,
                expected_identifier,
                expected_product_name,
                &expected_frontend_dist,
                true,
                is_operator_client,
            );
        } else {
            // Default `cargo check` without TAURI_CONFIG for platform-studio checks base tauri.conf.json
            verify_effective_config(
                product_id,
                "tauri.conf.json",
                &base_tauri_conf,
                expected_identifier,
                expected_product_name,
                &expected_frontend_dist,
                true,
                false,
            );
        }
    }

    let (port_start, port_end, state_dir_name, default_edition) = if is_operator_client {
        (17440u16, 17455u16, "camoufox-operator-client", "client")
    } else {
        (17420u16, 17435u16, "gmail-account-creator", "admin")
    };

    let has_sidecar_netd = std::env::var_os("CARGO_FEATURE_SIDECAR_NETD").is_some();
    let has_sidecar_camoufox = std::env::var_os("CARGO_FEATURE_SIDECAR_CAMOUFOX").is_some();
    let has_updater_ota = std::env::var_os("CARGO_FEATURE_UPDATER_OTA").is_some();
    let allow_firefox_menu = !is_operator_client && std::env::var_os("CARGO_FEATURE_FIREFOX_MENU").is_some();

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("[build-policy] OUT_DIR missing"));
    let policy_file = out_dir.join("product_policy.rs");
    let generated = format!(
        "// Auto-generated by build_policy.rs. Do not edit manually.\n\
         #[allow(dead_code)]\n\
         pub const PRODUCT_ID: &str = {product_id:?};\n\
         #[allow(dead_code)]\n\
         pub const PORT_RANGE_START: u16 = {port_start};\n\
         #[allow(dead_code)]\n\
         pub const PORT_RANGE_END: u16 = {port_end};\n\
         #[allow(dead_code)]\n\
         pub const STATE_DIR_NAME: &str = {state_dir_name:?};\n\
         #[allow(dead_code)]\n\
         pub const IS_OPERATOR_CLIENT: bool = {is_operator_client};\n\
         #[allow(dead_code)]\n\
         pub const DEFAULT_EDITION: &str = {default_edition:?};\n\
         #[allow(dead_code)]\n\
         pub const ALLOW_FIREFOX_MENU: bool = {allow_firefox_menu};\n\
         #[allow(dead_code)]\n\
         pub const HAS_SIDECAR_NETD: bool = {has_sidecar_netd};\n\
         #[allow(dead_code)]\n\
         pub const HAS_SIDECAR_CAMOUFOX: bool = {has_sidecar_camoufox};\n\
         #[allow(dead_code)]\n\
         pub const HAS_UPDATER_OTA: bool = {has_updater_ota};\n"
    );

    fs::write(&policy_file, generated)
        .unwrap_or_else(|e| panic!("[build-policy] Failed to write {}: {e}", policy_file.display()));
}
