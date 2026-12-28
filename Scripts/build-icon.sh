#!/bin/bash
set -euo pipefail
project_dir="$(cd "$(dirname "$0")/.." && pwd)"
master="$project_dir/Resources/Branding/NetworkISPR-Icon.png"
expected=8fc537cce0d459598ce5a3675046099679743344abf09b90d4d8839b9fab1d09
if [[ "$(shasum -a 256 "$master" | cut -d" " -f1)" != "$expected" ]]; then
    echo "Unexpected NetworkISPR icon source. Check the approved PNG before packaging." >&2
    exit 1
fi
destination="${1:-$project_dir/build/AppIcon.icns}"
icon_work_dir="$(mktemp -d "${TMPDIR:-/tmp}/networkispr-icon.XXXXXX")"
trap 'rm -rf "$icon_work_dir"' EXIT
iconset="$icon_work_dir/AppIcon.iconset"
mkdir -p "$iconset" "$(dirname "$destination")"
for size in 16 32 128 256 512; do
    /usr/bin/sips -z "$size" "$size" "$master" --out "$iconset/icon_${size}x${size}.png" >/dev/null
    retina=$((size * 2))
    /usr/bin/sips -z "$retina" "$retina" "$master" --out "$iconset/icon_${size}x${size}@2x.png" >/dev/null
done
/usr/bin/iconutil --convert icns --output "$destination" "$iconset"
