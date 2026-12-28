#!/bin/bash
set -euo pipefail
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$project_dir"
sign_options=()
case "${1:-}" in
    "") build=(swift build); app_dir="$project_dir/build/Apps.noindex/NetworkISPR Mac.app" ;;
    --verification)
        build=(swift build --scratch-path "$project_dir/.build/verification" -Xswiftc -DNETWORKISPR_VERIFICATION)
        app_dir="$project_dir/build/Apps.noindex/Verification/NetworkISPR Verification.app" ;;
    --personal)
        build=(swift build -c debug)
        app_dir="$project_dir/build/Apps.noindex/Personal/NetworkISPR Mac.app" ;;
    --personal-protected)
        build=(swift build -Xswiftc -DNETWORKISPR_PROTECTED_POLICY -Xswiftc -DNETWORKISPR_PERSONAL_PINNED)
        app_dir="$project_dir/build/Apps.noindex/PersonalProtected/NetworkISPR Mac.app"
        sign_options=(--options runtime) ;;
    --protected-policy)
        build=(swift build -Xswiftc -DNETWORKISPR_PROTECTED_POLICY)
        app_dir="$project_dir/build/Apps.noindex/B8-protected/NetworkISPR Mac.app" ;;
    *) echo "Usage: $0 [--verification | --personal | --personal-protected | --protected-policy]" >&2; exit 64 ;;
esac
for product in NetworkISPR NetworkISPRHelper NetworkISPRMCP; do
    "${build[@]}" --product "$product"
done
binary_dir="$("${build[@]}" --show-bin-path)"
mcp_app_dir="$app_dir/Contents/Helpers/NetworkISPRMCP.app"
mkdir -p "$app_dir/Contents/MacOS" "$app_dir/Contents/Resources"
mkdir -p "$mcp_app_dir/Contents/MacOS"
mkdir -p "$app_dir/Contents/Library/LaunchServices" "$app_dir/Contents/Library/LaunchDaemons"
cp "$binary_dir/NetworkISPRHelper" "$app_dir/Contents/Library/LaunchServices/NetworkISPRHelper"
cp Resources/com.nanonigit.NetworkISPRMac.Helper.plist "$app_dir/Contents/Library/LaunchDaemons/"
/usr/bin/codesign --force --sign - ${sign_options[@]+"${sign_options[@]}"} --identifier com.nanonigit.NetworkISPRMac.Helper "$app_dir/Contents/Library/LaunchServices/NetworkISPRHelper"
/usr/bin/codesign --verify --strict "$app_dir/Contents/Library/LaunchServices/NetworkISPRHelper"
cp "$binary_dir/NetworkISPR" "$app_dir/Contents/MacOS/NetworkISPR"
cp "$binary_dir/NetworkISPRMCP" "$mcp_app_dir/Contents/MacOS/NetworkISPRMCP"
cp Resources/NetworkISPRMCP-Info.plist "$mcp_app_dir/Contents/Info.plist"
ln -sfn ../Helpers/NetworkISPRMCP.app/Contents/MacOS/NetworkISPRMCP "$app_dir/Contents/MacOS/NetworkISPRMCP"
cp Resources/Info.plist "$app_dir/Contents/Info.plist"
if [[ "${1:-}" == --verification ]]; then
    /usr/bin/plutil -replace CFBundleIdentifier -string com.nanonigit.NetworkISPRMac.Verification "$app_dir/Contents/Info.plist"
    /usr/bin/plutil -replace CFBundleIdentifier -string com.nanonigit.NetworkISPRMac.Verification.MCP "$mcp_app_dir/Contents/Info.plist"
    /usr/bin/plutil -replace CFBundleDisplayName -string "NetworkISPR Verification" "$app_dir/Contents/Info.plist"
    /usr/bin/plutil -replace CFBundleName -string "NetworkISPR Verification" "$app_dir/Contents/Info.plist"
    rm -f "$app_dir/Contents/Library/LaunchDaemons/com.nanonigit.NetworkISPRMac.Helper.plist"
fi
if [[ "${1:-}" == --verification || "${1:-}" == --personal || "${1:-}" == --personal-protected ]]; then
    for bundle in "$app_dir" "$mcp_app_dir"; do
        /usr/bin/plutil -insert NetworkISPRPersonal -bool YES "$bundle/Contents/Info.plist"
    done
fi
if [[ "${1:-}" == --personal-protected ]]; then
    /usr/bin/plutil -insert NetworkISPRLivePolicyCheck -bool YES "$app_dir/Contents/Info.plist"
fi
guides="$app_dir/Contents/Resources/Guides"
mkdir -p "$guides"
cp Docs/USER_GUIDE.md Docs/USER_GUIDE.en.md Docs/HELPER_TRUST.md "$guides/"
bash Scripts/build-icon.sh "$app_dir/Contents/Resources/AppIcon.icns"
cp -R "$binary_dir/NetworkISPR_NetworkISPRCore.bundle" "$app_dir/Contents/Resources/"
for locale in en ja; do
    mkdir -p "$app_dir/Contents/Resources/$locale.lproj"
    cp "Sources/Core/Resources/$locale.lproj/Localizable.strings" "$app_dir/Contents/Resources/$locale.lproj/Localizable.strings"
done
# Development-only ad hoc signature; this is not a Developer ID release or notarization.
/usr/bin/codesign --force --sign - ${sign_options[@]+"${sign_options[@]}"} "$mcp_app_dir"
/usr/bin/codesign --verify --strict "$mcp_app_dir"
/usr/bin/codesign --force --sign - ${sign_options[@]+"${sign_options[@]}"} "$app_dir"
/usr/bin/codesign --verify --deep --strict "$app_dir"
/usr/bin/plutil -lint "$app_dir/Contents/Info.plist"
/usr/bin/plutil -lint "$mcp_app_dir/Contents/Info.plist"
if [[ "${1:-}" != --verification ]]; then
    /usr/bin/plutil -lint "$app_dir/Contents/Library/LaunchDaemons/com.nanonigit.NetworkISPRMac.Helper.plist"
else
    "$app_dir/Contents/MacOS/NetworkISPR" --verify-storage
    "$mcp_app_dir/Contents/MacOS/NetworkISPRMCP" --verify-storage
fi
if [[ "${1:-}" == --personal-protected ]]; then
    cdhash() {
        local value
        value=$(/usr/bin/codesign -dvvvv "$1" 2>&1 | sed -n 's/^CDHash=//p')
        [[ "$value" =~ ^[a-f0-9]{40}$ ]] || return 1
        printf '%s' "$value"
    }
    app_hash=$(cdhash "$app_dir")
    mcp_hash=$(cdhash "$mcp_app_dir")
    helper_hash=$(cdhash "$app_dir/Contents/Library/LaunchServices/NetworkISPRHelper")
    printf '{"app":"%s","mcp":"%s","helper":"%s"}\n' "$app_hash" "$mcp_hash" "$helper_hash" >"$project_dir/build/Apps.noindex/PersonalProtected/pins.json"
fi
/usr/bin/touch "$app_dir"
printf '%s\n' "$app_dir"
