#!/bin/sh
# Tests the modified recovery state machine with fake router commands.
# Pass the verified, locally prepared script. No actual network commands run.
set -eu
[ "$#" -eq 1 ] || { echo "Usage: $0 PATCHED_FILE" >&2; exit 2; }
PATCHED=$1
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT HUP INT TERM
awk '/^vpn_still_enabled\(\)/ { capture=1 } /^iface_status\(\)/ { capture=0 } capture' "$PATCHED" |
    sed 's@/sbin/ifdown@ifdown@g; s@/sbin/ifup@ifup@g' > "$T/functions"
. "$T/functions"
TAG=test
RECOVERY_VPN=wg0
RECOVERY_WAN=wan_1
RESTART_COOLDOWN=60
MAX_RESTART_ATTEMPTS=5
RESTART_SUPPRESS=1800
# Mocks: the WAN state is stored in a file so command substitutions can read it.
uci() {
    case "$3" in
        network.wan_1) echo interface ;;
        network.wan_1.proto) echo dhcp ;;
        network.wan_1.disabled) echo "$WAN_DISABLED" ;;
        network.wg0.proto) echo wireguard ;;
        network.wg0.disabled) cat "$T/vpn_disabled" ;;
        *) return 1 ;;
    esac
}
ifdown() {
    echo "down $1" >> "$T/events"
    if [ "$1" = wan_1 ]; then echo false > "$T/wan_up"; fi
}
ifup() {
    echo "up $1" >> "$T/events"
    if [ "$1" = wan_1 ]; then
        if [ "$WAN_TIMEOUT" = 0 ]; then echo true > "$T/wan_up"; fi
        if [ "$DISABLE_DURING_WAIT" = 1 ]; then echo 1 > "$T/vpn_disabled"; fi
    fi
}
ifstatus() {
    cat "$T/wan_up"
    if [ "$(cat "$T/wan_up")" = true ]; then echo 192.0.2.2; else echo ""; fi
}
jsonfilter() {
    case "$2" in
        '@.up') sed -n '1p' ;;
        *) sed -n '2p' ;;
    esac
}
logger() { printf '%s\n' "$*" >> "$T/log"; }
sleep() { :; }
fresh() {
    LOCK_DIR="$T/state"
    rm -rf "$LOCK_DIR"
    mkdir "$LOCK_DIR"
    : > "$T/events"
    : > "$T/log"
    echo true > "$T/wan_up"
    echo 0 > "$T/vpn_disabled"
    WAN_DISABLED=0
    WAN_TIMEOUT=0
    DISABLE_DURING_WAIT=0
    RECOVERY_WAN=wan_1
    NOW_MONO=100
}
attempt() {
    # Script uses nonzero returns to indicate cooldown/suppression.
    restart_iface_once wg0 test || :
    NOW_MONO=$((NOW_MONO + 60))
}
assert_events() {
    actual=$(cat "$T/events")
    if [ "$actual" != "$1" ]; then
        printf 'FAIL\nExpected:\n%s\nActual:\n%s\n' "$1" "$actual" >&2
        exit 1
    fi
}
fresh
attempt
assert_events 'down wg0
up wg0'
attempt
assert_events 'down wg0
up wg0
down wg0
down wan_1
up wan_1
up wg0'
attempt
attempt
attempt
attempt
[ "$(grep -c '^down wan_1$' "$T/events")" = 1 ]
[ "$(grep -c '^down wg0$' "$T/events")" = 5 ]
echo "PASS: soft, one WAN escalation, later soft attempts, suppression"
fresh
RECOVERY_WAN=off
attempt
attempt
assert_events 'down wg0
up wg0
down wg0
up wg0'
echo "PASS: escalation disabled"
fresh
WAN_DISABLED=1
attempt
attempt
assert_events 'down wg0
up wg0
down wg0
up wg0'
echo "PASS: disabled WAN untouched"
fresh
WAN_TIMEOUT=1
attempt
attempt
assert_events 'down wg0
up wg0
down wg0
down wan_1
up wan_1'
grep -q 'not ready after 30s' "$T/log"
echo "PASS: WAN timeout does not immediately raise VPN"
fresh
DISABLE_DURING_WAIT=1
attempt
attempt
assert_events 'down wg0
up wg0
down wg0
down wan_1
up wan_1'
grep -q 'disabled or deleted during recovery' "$T/log"
echo "PASS: manual VPN disable during escalation respected"
