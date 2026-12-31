#!/bin/sh
# Run manually as root on the router from a LAN-connected terminal.
set -eu
TARGET=/usr/bin/wg_endpoint_guard
BACKUP=/root/wg_endpoint_guard.jetfix.orig
SERVICE=/etc/init.d/wg_endpoint_guard
ORIGINAL_HASH=06eadcdf069f6c97547e95e062f37c212db8205ade327d9a9d9a3e56143ca879
PATCHED_HASH=562befadda20cf8f9e66cc43a4c01971dd7193ec802dec4aa795dd4f17f7af0a
hash() { sha256sum "$1" | awk '{print $1}'; }
die() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Run as root."
[ -x "$TARGET" ] && [ -x "$SERVICE" ] || die "Expected script/service not found."
[ "$#" -eq 1 ] || die "Usage: $0 PATCHED_FILE | --rollback"
current=$(hash "$TARGET")
case "$1" in
    --rollback)
        [ "$current" = "$PATCHED_HASH" ] || die "Installed file does not match this patch. Nothing changed."
        [ -f "$BACKUP" ] && [ "$(hash "$BACKUP")" = "$ORIGINAL_HASH" ] || die "Verified original backup missing."
        source_file=$BACKUP
        expected=$ORIGINAL_HASH
        ;;
    *)
        [ "$current" = "$ORIGINAL_HASH" ] || die "Unsupported original or already patched. Nothing changed."
        [ -f "$1" ] && [ "$(hash "$1")" = "$PATCHED_HASH" ] || die "Patched file does not match expected SHA-256."
        if [ -e "$BACKUP" ]; then
            [ "$(hash "$BACKUP")" = "$ORIGINAL_HASH" ] || die "Backup differs; refusing to overwrite."
        else
            cp -p "$TARGET" "$BACKUP"
        fi
        source_file=$1
        expected=$PATCHED_HASH
        ;;
esac
tmp="$TARGET.jetfix.$$"
trap 'rm -f "$tmp"' EXIT HUP INT TERM
cp -p "$TARGET" "$tmp"
cat "$source_file" > "$tmp"
[ "$(hash "$tmp")" = "$expected" ] || die "Temporary file failed verification."
sh -n "$tmp"
mv -f "$tmp" "$TARGET"
if ! "$SERVICE" restart; then
    echo "Service restart failed. Restoring verified original script." >&2
    cp -p "$BACKUP" "$tmp"
    mv -f "$tmp" "$TARGET"
    "$SERVICE" restart || true
    exit 1
fi
echo "Script installed and restart requested. Check ps, logread and WG handshakes."
echo "Original: $BACKUP"
