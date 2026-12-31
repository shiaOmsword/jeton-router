#!/bin/sh
# Run on a PC with GNU patch and sha256sum. The firmware source stays local.
set -eu
[ "$#" -eq 2 ] || { echo "Usage: $0 ORIGINAL OUTPUT" >&2; exit 2; }
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
ORIGINAL=$1
OUTPUT=$2
ORIGINAL_HASH=06eadcdf069f6c97547e95e062f37c212db8205ade327d9a9d9a3e56143ca879
PATCHED_HASH=562befadda20cf8f9e66cc43a4c01971dd7193ec802dec4aa795dd4f17f7af0a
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
