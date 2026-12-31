#!/bin/sh
# Exercise the installer against an isolated fake router filesystem.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT HUP INT TERM
sed \
    -e "s|^TARGET=.*|TARGET=$T/target|" \
    -e "s|^BACKUP=.*|BACKUP=$T/backup|" \
    -e "s|^SERVICE=.*|SERVICE=$T/service|" \
    -e 's/$(id -u)/0/' \
    "$ROOT/scripts/fix-smartvpn-dns.sh" > "$T/installer"
cat > "$T/original" <<'ORIG'
#!/bin/sh
OVERSEAS_DNS_1="100.64.0.1"
OVERSEAS_DNS_2="1.1.1.1"
OVERSEAS_DNS_3="8.8.8.8"
echo 'fixture'
ORIG
cat > "$T/service" <<SERVICE
#!/bin/sh
[ ! -e "$T/fail" ]
SERVICE
chmod +x "$T/service" "$T/original"
fresh() {
    rm -f "$T/backup" "$T/fail"
    cp -p "$T/original" "$T/target"
}
apply() { sh "$T/installer" --apply; }
rollback() { sh "$T/installer" --rollback; }
fresh
apply
cmp "$T/backup" "$T/original"
grep -qx 'OVERSEAS_DNS_3=""' "$T/target"
cp "$T/target" "$T/patched"
apply
cmp "$T/target" "$T/patched"
rollback
cmp "$T/target" "$T/original"
rollback
echo "PASS: apply, idempotence, rollback"

fresh
printf '%s\n' 'incorrect backup' > "$T/backup"
if apply; then echo 'FAIL: corrupt backup accepted' >&2; exit 1; fi
cmp "$T/target" "$T/original"
echo 'PASS: mismatched backup rejected'

fresh
apply
echo '# other modification' >> "$T/target"
cp "$T/target" "$T/modified"
if rollback; then echo 'FAIL: unrelated edits overwritten' >&2; exit 1; fi
cmp "$T/target" "$T/modified"
echo 'PASS: rollback refuses to overwrite unrelated changes'

fresh
touch "$T/fail"
if apply; then echo 'FAIL: failed service restart reported as success' >&2; exit 1; fi
cmp "$T/target" "$T/original"
echo 'PASS: service failure restores original'
