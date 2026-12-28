#!/bin/bash
# Read only. Never launch an app, query Keychain, or contact a Mach service.
set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
[[ $# == 2 || $# == 4 ]] || { echo 'Expected app, verification home and optionally both backup and pins' >&2; exit 64; }
app=${1:?Specify an absolute verification bundle path}
home=${2:?Specify an isolated verification home}
[[ $app = /* && $home = /* && $home != "$HOME" && -d "$home" ]] || exit 64
info="$app/Contents/Info.plist"
field() { plutil -extract "$1" raw "$info" 2>/dev/null || echo unknown; }
id=$(field CFBundleIdentifier)
echo "bundle=$id version=$(field CFBundleShortVersionString) build=$(field CFBundleVersion)"
[[ $id = com.nanonigit.NetworkISPRMac.Verification ]] || { echo 'Not a verification build'; exit 78; }
mcp="$app/Contents/Helpers/NetworkISPRMCP.app"
[[ -x "$app/Contents/MacOS/NetworkISPR" && -x "$mcp/Contents/MacOS/NetworkISPRMCP" &&
   $(plutil -extract CFBundleIdentifier raw "$mcp/Contents/Info.plist") == "$id.MCP" ]] || exit 78
codesign --verify --deep --strict "$app"
codesign --verify --strict "$mcp"
echo "mcp=$id.MCP"
echo 'signature=verified build=verification'
root="$home/Library/Application Support/NetworkISPR Verification"
[[ -d "$root" && ! -L "$root" && $(cd "$root" && pwd -P) = "$root" ]] || exit 78
for file in "$root"/flows.sqlite{,-wal,-shm} "$root/Recovery" "$root/Recovery/usb-ipv4.json"; do
    [[ ! -L "$file" ]] || { echo 'Unexpected storage link'; exit 78; }
done
if [[ -e "$root/Recovery/usb-ipv4.json" ]]; then
    echo 'usbRecord=present review-in-wizard'
else echo 'usbRecord=not-observed'; fi
if [[ -f "$root/flows.sqlite" && -r "$root/flows.sqlite" && ! -L "$root/flows.sqlite" ]]; then
    echo 'DB=file-readable SQL-open=unknown'
else
    echo 'DB=unknown'
fi
echo 'Runtime storage and key namespace require separate --verify-storage checks'
df -k "$root" | awk 'END {print "availableKiB=" $4}'
for program in sqlite3 mitmdump node openssl; do
    if command -v "$program" >/dev/null || [[ -x "$HOME/.local/bin/$program" || -x "/opt/homebrew/bin/$program" ]]; then
        echo "$program=present"
    else echo "$program=unknown"; fi
done
if job=$(launchctl print system/com.nanonigit.NetworkISPRMac.Helper 2>/dev/null); then
    echo 'helperJob=loaded'
    echo "$job" | awk '/^[[:space:]]*state = / {print $0; exit}'
else echo 'helperJob=unknown'; fi
echo 'XPC=unknown registrationApproval=unknown'
if ports=$(networksetup -listallhardwareports 2>/dev/null); then
    usb=$(printf '%s\n' "$ports" | awk '/Hardware Port: iPhone USB/{found=1;next} found && /Device: /{print $2;exit}')
    if [[ $usb =~ ^[[:alnum:]]+$ ]] && ifconfig "$usb" | grep -q 'status: active'; then
        echo 'iPhoneUSB=active-candidate'
    else echo 'iPhoneUSB=no-active-candidate'; fi
else echo 'iPhoneUSB=unknown'; fi
if ifconfig -l | grep -Eq '(^| )bridge[0-9]'; then echo 'bridge=present'; else echo 'bridge=unknown'; fi
echo 'Sharing=unknown DHCP=unknown NAT=unknown DNS=unknown'
if [[ $# == 4 ]]; then
    bash "$(dirname "$0")/check-personal-update.sh" --verify-backup "$3" "$4"
else echo 'backup=unknown'; fi
