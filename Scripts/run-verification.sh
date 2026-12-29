#!/bin/bash
# Launch only the dedicated app. HOME does not isolate a production preferences domain.
set -euo pipefail
cd "$(dirname "$0")/.."
base="$PWD/build"
app="$base/Apps.noindex/Verification/NetworkISPR Verification.app"
home="${1:?Expected a dedicated absolute home under build}"
[[ "$home" == "$base/"* && "$(cd "$home" && pwd -P)" == "$home" ]]
[[ "$(cd "$app" && pwd -P)" == "$app" ]]
bash Scripts/acceptance-preflight.sh "$app" "$home"
export HOME="$home" CFFIXED_USER_HOME="$home"
verify() {
    local result
    result=$("$1" --verify-storage)
    [[ "$result" == "com.nanonigit.NetworkISPRMac.Verification$2 $home/Library/Application Support/NetworkISPR Verification com.nanonigit.NetworkISPRMac.Verification."* ]]
}
verify "$app/Contents/Helpers/NetworkISPRMCP.app/Contents/MacOS/NetworkISPRMCP" .MCP
verify "$app/Contents/MacOS/NetworkISPR" ""
exec "$app/Contents/MacOS/NetworkISPR"
