#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ -n "${CFFIXED_USER_HOME+x}${NETWORKISPR_FLOW_DB+x}${NETWORKISPR_FLOW_KEYCHAIN_GROUP+x}${NETWORKISPR_MCP_AUDIT_LOG+x}" ]]; then
    echo "Remove storage overrides before running the isolated suite." >&2
    exit 78
fi
normal="$HOME/Library/Application Support/NetworkISPR Mac"
fingerprint() {
    if [[ ! -e "$normal" ]]; then echo absent; return; fi
    (cd "$normal" && find . -type f -exec shasum -a 256 {} + | LC_ALL=C sort | shasum -a 256)
}
before=$(fingerprint)
verify_after() {
    local after
    after=$(fingerprint) || exit 1
    if [[ "$before" != "$after" ]]; then
        echo "Personal data changed during testing. Inspect before continuing." >&2
        exit 1
    fi
    echo "Personal data fingerprint unchanged."
}
trap verify_after EXIT
swift test --filter VerificationStorageTests
if [[ "$before" != "$(fingerprint)" ]]; then exit 1; fi
if [[ "$#" -gt 0 ]]; then swift test "$@"; fi
