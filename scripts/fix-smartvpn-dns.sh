#!/bin/sh
# Apply/rollback the previously verified 3-line DNS fix on the router.
set -eu
TARGET=/usr/bin/vpn_route_urlwhitelist.sh
BACKUP=/root/vpn_route_urlwhitelist.sh.bak
SERVICE=/etc/init.d/vpn_url_whitelist
die() { echo "$*" >&2; exit 1; }
[ "$(id -u)" = 0 ] || die "Run as root."
[ -x "$TARGET" ] && [ -x "$SERVICE" ] || die "Expected script/service missing."
[ "$#" -eq 1 ] || die "Usage: $0 --apply | --rollback"
count_dns() { grep -c '^OVERSEAS_DNS_[123]=' "$1" || true; }
is_original() {
    [ "$(count_dns "$1")" = 3 ] &&
    grep -qx 'OVERSEAS_DNS_1="100.64.0.1"' "$1" &&
    grep -qx 'OVERSEAS_DNS_2="1.1.1.1"' "$1" &&
    grep -qx 'OVERSEAS_DNS_3="8.8.8.8"' "$1"
}
is_patched() {
    [ "$(count_dns "$1")" = 3 ] &&
    grep -qx 'OVERSEAS_DNS_1="1.1.1.1"' "$1" &&
    grep -qx 'OVERSEAS_DNS_2="8.8.8.8"' "$1" &&
    grep -qx 'OVERSEAS_DNS_3=""' "$1"
}
patch_dns() {
    sed \
        -e 's/^OVERSEAS_DNS_1=.*/OVERSEAS_DNS_1="1.1.1.1"/' \
        -e 's/^OVERSEAS_DNS_2=.*/OVERSEAS_DNS_2="8.8.8.8"/' \
        -e 's/^OVERSEAS_DNS_3=.*/OVERSEAS_DNS_3=""/' "$1"
}
tmp=$(mktemp "$TARGET.jetfix.XXXXXX")
before=$(mktemp "$TARGET.before.XXXXXX") || { rm -f "$tmp"; exit 1; }
trap 'rm -f "$tmp" "$before"' EXIT HUP INT TERM
cp -p "$TARGET" "$before"
cp -p "$TARGET" "$tmp"
case "$1" in
    --apply)
        if is_patched "$TARGET"; then
            echo "DNS values already patched; no changes made."
            exit 0
        fi
        is_original "$TARGET" || die "Unexpected original DNS values; no changes made."
        if [ -e "$BACKUP" ]; then
            cmp -s "$BACKUP" "$TARGET" || die "Existing backup differs; no changes made."
        else
            cp -p "$TARGET" "$BACKUP"
        fi
        patch_dns "$TARGET" > "$tmp"
        is_patched "$tmp" || die "Patched DNS values did not verify."
        ;;
    --rollback)
        is_original "$TARGET" && { echo "DNS values already original; no changes made."; exit 0; }
        is_patched "$TARGET" || die "Unexpected current DNS values; no changes made."
        [ -f "$BACKUP" ] && is_original "$BACKUP" || die "Verified original backup missing."
        patch_dns "$BACKUP" > "$tmp"
        cmp -s "$tmp" "$TARGET" || die "Other script changes detected; refusing blind rollback."
        cat "$BACKUP" > "$tmp"
        ;;
    *) die "Unknown action: $1" ;;
esac
sh -n "$tmp"
# Avoid overwriting changes made while preparing the replacement.
cmp -s "$before" "$TARGET" || die "Script changed during preparation; no changes made."
mv -f "$tmp" "$TARGET"
if ! "$SERVICE" restart; then
    echo "Service restart failed; restoring previous script." >&2
    mv -f "$before" "$TARGET"
    "$SERVICE" restart || true
    exit 1
fi
echo "DNS script updated; restart requested. Verify dnsmasq and ipset."
