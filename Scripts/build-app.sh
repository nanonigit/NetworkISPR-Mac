#!/bin/bash
set -euo pipefail
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$project_dir"
swift build --product NetworkISPR
swift build --product NetworkISPRHelper
swift build --product NetworkISPRMCP
binary_dir="$(swift build --show-bin-path)"
app_dir="$project_dir/build/NetworkISPR Mac.app"
mkdir -p "$app_dir/Contents/MacOS" "$app_dir/Contents/Resources"
mkdir -p "$app_dir/Contents/Library/LaunchServices" "$app_dir/Contents/Library/LaunchDaemons"
cp "$binary_dir/NetworkISPRHelper" "$app_dir/Contents/Library/LaunchServices/NetworkISPRHelper"
cp Resources/com.nanonigit.NetworkISPRMac.Helper.plist "$app_dir/Contents/Library/LaunchDaemons/"
/usr/bin/codesign --force --sign - --identifier com.nanonigit.NetworkISPRMac.Helper "$app_dir/Contents/Library/LaunchServices/NetworkISPRHelper"
/usr/bin/codesign --verify --strict "$app_dir/Contents/Library/LaunchServices/NetworkISPRHelper"
cp "$binary_dir/NetworkISPR" "$app_dir/Contents/MacOS/NetworkISPR"
cp "$binary_dir/NetworkISPRMCP" "$app_dir/Contents/MacOS/NetworkISPRMCP"
cp Resources/Info.plist "$app_dir/Contents/Info.plist"
bash Scripts/build-icon.sh "$app_dir/Contents/Resources/AppIcon.icns"
cp -R "$binary_dir/NetworkISPR_NetworkISPRCore.bundle" "$app_dir/Contents/Resources/"
for locale in en ja; do
    mkdir -p "$app_dir/Contents/Resources/$locale.lproj"
    cp "Sources/Core/Resources/$locale.lproj/Localizable.strings" "$app_dir/Contents/Resources/$locale.lproj/Localizable.strings"
done
# Development-only ad hoc signature; this is not a Developer ID release or notarization.
/usr/bin/codesign --force --sign - "$app_dir"
/usr/bin/codesign --verify --strict "$app_dir"
/usr/bin/plutil -lint "$app_dir/Contents/Info.plist"
/usr/bin/plutil -lint "$app_dir/Contents/Library/LaunchDaemons/com.nanonigit.NetworkISPRMac.Helper.plist"
/usr/bin/touch "$app_dir"
printf '%s\n' "$app_dir"
