#!/bin/sh
# Signed repro. An unsigned binary cannot persist a Secure Enclave key
# (OSStatus -34018). This wraps the spike in a Developer ID app with the
# same keychain access group the desktop dev build uses.
set -eu
cd "$(dirname "$0")"
ROOT="/Users/dukejones/work/IdentiKey/identikey-desktop"
SIGN="${APPLE_SIGNING_IDENTITY:-Developer ID Application: Identikey Inc (3GZ9RHNYZM)}"
APP="/tmp/hardware-secret-agree.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS"
swiftc -O -o "$APP/Contents/MacOS/spike" Spike.swift
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>io.identikey.desktop</string>
  <key>CFBundleExecutable</key><string>spike</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleName</key><string>hardware-secret-agree</string>
</dict></plist>
EOF
cp "$ROOT/src-tauri/PapyrusProvisioning.provisionprofile" "$APP/Contents/embedded.provisionprofile"
codesign --force --sign "$SIGN" \
  --identifier io.identikey.desktop \
  --options runtime \
  --entitlements "$ROOT/src-tauri/entitlements.plist" \
  --timestamp=none \
  "$APP"
codesign --verify --strict "$APP"
"$APP/Contents/MacOS/spike"
