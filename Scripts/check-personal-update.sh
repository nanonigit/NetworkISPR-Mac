#!/bin/bash
# Read-only check. Never execute a candidate or change the registered service.
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
cd "$(dirname "$0")/.."
installed='/Library/Application Support/NetworkISPR-Protected/NetworkISPR Mac.app'
pins=/private/var/db/com.nanonigit.NetworkISPRMac.pins.json
live=false
if [[ ${1:-} == --verify-live ]]; then live=true; shift; fi
candidate=${1:-"$PWD/build/PersonalProtected"}
app_id=com.nanonigit.NetworkISPRMac
plist=Contents/Library/LaunchDaemons/$app_id.Helper.plist
fail() { echo "$1" >&2; exit 78; }
[[ $# -le 1 && $candidate = /* ]] || fail 'Use an absolute build directory.'
[[ ! -L "$pins" && -f "$pins" && $(stat -f '%u:%Lp:%l' "$pins") = 0:644:1 ]] ||
    fail 'Installed signature pins are missing or unsafe.'
verify_bundle() {
    local app=$1 manifest=$2 role target expected hash
    codesign --verify --deep --strict "$app" || fail 'Invalid bundle signature.'
    for role in app mcp helper; do
        case "$role" in
            app) target="$app"; expected=$app_id ;;
            mcp) target="$app/Contents/Helpers/NetworkISPRMCP.app"; expected=$app_id.MCP ;;
            helper) target="$app/Contents/Library/LaunchServices/NetworkISPRHelper"; expected=$app_id.Helper ;;
        esac
        hash=$(plutil -extract "$role" raw "$manifest") || fail "Missing pin for $role."
        [[ $hash =~ ^[a-f0-9]{40}$ ]] || fail "Invalid pin for $role."
        codesign --verify --strict -R "=identifier \"$expected\" and cdhash H\"$hash\"" "$target" ||
            fail "Signature mismatch for $role."
    done
}
verify_bundle "$installed" "$pins"
verify_bundle "$candidate/NetworkISPR Mac.app" "$candidate/pins.json"
cmp -s "$installed/$plist" "$candidate/NetworkISPR Mac.app/$plist" ||
    fail 'Service configuration changed. Review registration before replacement.'
for role in helper app mcp; do
    current=$(plutil -extract "$role" raw "$pins")
    next=$(plutil -extract "$role" raw "$candidate/pins.json")
    [[ $current = "$next" ]] ||
        fail "Changed $role signature. Do not replace files under the existing registration. Plan a coordinated registration and approval."
done
if [[ $live != true ]]; then
    echo 'Preflight only. Run --verify-live after registration to confirm the update.'
    exit 0
fi
service="system/$app_id.Helper"
recovery='Update unverified. Keep the backup. Check Login Items and the registered job before retrying. Do not import policy.'
launchctl print "$service" >/dev/null 2>&1 || fail "Missing launchd job. $recovery"
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
mcp="$installed/Contents/Helpers/NetworkISPRMCP.app/Contents/MacOS/NetworkISPRMCP"
CFFIXED_USER_HOME="$home" "$mcp" --mcp-audit-retention >/dev/null || fail "MCP policy XPC failed. $recovery"
[[ $(plutil -extract NetworkISPRLivePolicyCheck raw "$installed/Contents/Info.plist" 2>/dev/null) == true ]] ||
    fail "Legacy app requires manual app-side XPC verification. $recovery"
CFFIXED_USER_HOME="$home" "$installed/Contents/MacOS/NetworkISPR" --policy-verify-live ||
    fail "App policy XPC failed. $recovery"
job=$(launchctl print "$service") || fail "$recovery"
grep -Eq '^[[:space:]]*pid = [1-9][0-9]*$' <<<"$job" || fail "Helper is not running. $recovery"
echo 'Verified signed update, running helper, app and MCP policy XPC.'
