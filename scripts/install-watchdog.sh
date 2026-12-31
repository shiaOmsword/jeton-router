#!/bin/sh
# Run manually as root on the router from a LAN-connected terminal.
set -eu
TARGET=/usr/bin/wg_endpoint_guard
BACKUP=/root/wg_endpoint_guard.jetfix.orig
SERVICE=/etc/init.d/wg_endpoint_guard
ORIGINAL_HASH=b39c0b3f6c1cf459f58d45ebd58344d8629c03e07323a38dfa1fb8c2bb4e703f
PATCHED_HASH=1946786dc05e11a724212c6e95f6388d1c40a37f2aad1b6e687ee452dccf047d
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
