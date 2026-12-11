#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BUNDLE_ID="com.camoufoxstudio.capture"
INSTALL_ROOT="${CAMCAPTURE_INSTALL_ROOT:-$HOME/Library/Application Support/Camoufox/capture}"
APP_DIR="$INSTALL_ROOT/CamCapture.app"
BIN_PATH="$APP_DIR/Contents/MacOS/CamCapture"
PLIST_PATH="$APP_DIR/Contents/Info.plist"
STAMP_PATH="$INSTALL_ROOT/.camcapture.sha256"

mkdir -p "$INSTALL_ROOT"

STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/camcapture-build.XXXXXX")"
trap 'rm -rf "$STAGE_DIR"' EXIT
STAGE_BIN="$STAGE_DIR/CamCapture"

echo "[build] Compiling CamCapture Swift binary..."
swiftc -O \
  "$SCRIPT_DIR/main.swift" \
  -o "$STAGE_BIN" \
  -framework AppKit \
  -framework AVFoundation \
  -framework CoreImage \
  -framework CoreMedia \
  -framework CoreVideo \
  -framework Foundation

# Compute combined sha256 of unsigned binary + Info.plist + entitlements.plist
BIN_SHA="$(shasum -a 256 "$STAGE_BIN" | awk '{print $1}')"
PLIST_SHA="$(shasum -a 256 "$SCRIPT_DIR/Info.plist" | awk '{print $1}')"
ENT_SHA="$(shasum -a 256 "$SCRIPT_DIR/entitlements.plist" | awk '{print $1}')"
COMBINED_SHA="$(printf '%s %s %s\n' "$BIN_SHA" "$PLIST_SHA" "$ENT_SHA" | shasum -a 256 | awk '{print $1}')"

PREV_SHA=""
if [[ -f "$STAMP_PATH" ]]; then
  PREV_SHA="$(cat "$STAMP_PATH" 2>/dev/null || true)"
fi

if [[ "$COMBINED_SHA" == "$PREV_SHA" ]] && [[ -x "$BIN_PATH" ]] && [[ -f "$PLIST_PATH" ]] && codesign --verify "$APP_DIR" >/dev/null 2>&1; then
  echo "[build] sha256 unchanged (bin=$BIN_SHA) -> skip resign (TCC authorization preserved)"
  codesign -dv --verbose=4 "$APP_DIR" 2>&1 | grep -E "^(Identifier|Signature|CDHash)=" || true
  exit 0
fi

mkdir -p "$APP_DIR/Contents/MacOS" "$APP_DIR/Contents/Resources"
cp "$STAGE_BIN" "$BIN_PATH"
chmod 755 "$BIN_PATH"
cp "$SCRIPT_DIR/Info.plist" "$PLIST_PATH"

echo "[build] Signing executable and bundle (identifier=$BUNDLE_ID)..."
codesign --force --sign - \
  --identifier "$BUNDLE_ID" \
  --entitlements "$SCRIPT_DIR/entitlements.plist" \
  "$BIN_PATH"
codesign --force --sign - \
  --identifier "$BUNDLE_ID" \
  --entitlements "$SCRIPT_DIR/entitlements.plist" \
  "$APP_DIR"

printf '%s\n' "$COMBINED_SHA" > "$STAMP_PATH"

codesign --verify --verbose=2 "$APP_DIR"
codesign -dv --verbose=4 "$APP_DIR" 2>&1 | grep -E "^(Identifier|Signature|CDHash)=" || true
echo "[build] Installed: $APP_DIR (bin_sha256=$BIN_SHA)"
