#!/bin/bash
set -euo pipefail
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$project_dir"
swift build --product NetworkISPR
binary_dir="$(swift build --show-bin-path)"
app_dir="$project_dir/build/NetworkISPR Mac.app"
mkdir -p "$app_dir/Contents/MacOS" "$app_dir/Contents/Resources"
cp "$binary_dir/NetworkISPR" "$app_dir/Contents/MacOS/NetworkISPR"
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
printf '%s\n' "$app_dir"
