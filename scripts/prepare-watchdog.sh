#!/bin/sh
# Run on a PC with GNU patch and sha256sum. The firmware source stays local.
set -eu
[ "$#" -eq 2 ] || { echo "Usage: $0 ORIGINAL OUTPUT" >&2; exit 2; }
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ORIGINAL=$1
OUTPUT=$2
ORIGINAL_HASH=b39c0b3f6c1cf459f58d45ebd58344d8629c03e07323a38dfa1fb8c2bb4e703f
PATCHED_HASH=1946786dc05e11a724212c6e95f6388d1c40a37f2aad1b6e687ee452dccf047d
hash() { sha256sum "$1" | awk '{print $1}'; }
[ -f "$ORIGINAL" ] && [ "$(hash "$ORIGINAL")" = "$ORIGINAL_HASH" ] || {
    echo "Unsupported original script; no changes made. Compare the firmware source first." >&2
    exit 1
}
[ ! -e "$OUTPUT" ] || { echo "Output already exists; refusing to overwrite." >&2; exit 1; }
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT HUP INT TERM
cp "$ORIGINAL" "$tmp"
patch --batch --forward "$tmp" < "$ROOT/patches/0002-watchdog-wan-recovery.patch"
[ "$(hash "$tmp")" = "$PATCHED_HASH" ]
sh -n "$tmp"
cp "$tmp" "$OUTPUT"
echo "Prepared $OUTPUT (verified SHA-256)."
