#!/bin/sh
# 0003: opt-in workaround for a fixed, already configured WAN on Jeton.
set -eu
KEY=auto_wan.auto_wan.enable
BACKUP=/root/auto_wan.jetfix.orig
SERVICE=/etc/init.d/auto_wan
LOCK=/tmp/jeton-auto-wan.lock

die() { echo "$*" >&2; exit 1; }
get_enable() { uci -q get "$KEY"; }
running() { pidof auto_wan >/dev/null 2>&1; }
wan_ready() {
    local status
    status="$(ifstatus wan_1)" || return 1
    [ "$(printf '%s' "$status" | jsonfilter -e '@.up')" = true ] &&
    [ "$(printf '%s' "$status" | jsonfilter -e '@.proto')" = dhcp ] &&
    [ "$(printf '%s' "$status" | jsonfilter -e '@.l3_device')" = wan1_4096 ] &&
    [ -n "$(printf '%s' "$status" | jsonfilter -e '@["ipv4-address"][0].address')" ]
}
write_enable() {
    uci set "$KEY=$1" || return 1
    if ! uci commit auto_wan; then
        uci -q revert "$KEY" || true
        return 1
    fi
    [ "$(get_enable)" = "$1" ]
}
wait_daemon() {
    local i=0
    while [ "$i" -lt 5 ]; do
        if [ "$1" = stopped ]; then
            running || return 0
        else
            running && return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}
restore() {
    write_enable 1 || return 1
    running || "$SERVICE" start || return 1
    wait_daemon running
}
stop_daemon() {
    if running; then
        "$SERVICE" stop || return 1
    fi
    wait_daemon stopped
}
show_status() {
    echo "auto_wan.enable: $(get_enable || echo unknown)"
    echo "auto_wan.detect_en: $(uci -q get auto_wan.auto_wan.detect_en || echo unknown)"
    echo "wan_backup.enable: $(uci -q get wan_backup.wan_backup.enable || echo unknown)"
    if running; then echo 'auto_wan process: running'; else echo 'auto_wan process: stopped'; fi
    if wan_ready; then echo 'Expected WAN: ready'; else echo 'Expected WAN: not ready or unsupported'; fi
    if [ -f "$BACKUP" ]; then echo "Saved original: $BACKUP"; else echo 'Saved original: none'; fi
}

[ "$(id -u)" = 0 ] || die "Run as root."
[ -x "$SERVICE" ] || die "Expected auto_wan service missing."
for command in uci ifstatus jsonfilter pidof; do
    command -v "$command" >/dev/null 2>&1 || die "Required command missing: $command"
done
[ "$#" -eq 1 ] || die "Usage: $0 --status | --apply | --rollback"
case "$1" in
    --status) show_status; exit 0 ;;
    --apply|--rollback) ;;
    *) die "Unknown action: $1" ;;
esac
mkdir "$LOCK" || die "Another auto_wan fix operation may be in progress."
trap 'rmdir "$LOCK" 2>/dev/null || true' EXIT
trap 'exit 1' HUP INT TERM
current="$(get_enable)" || die "Expected UCI option missing."
case "$current" in 0|1) ;; *) die "Unsupported auto_wan.enable value." ;; esac
for config in auto_wan wan_backup; do
    pending="$(uci -q changes "$config")" || die "Cannot read pending changes for $config."
    [ -z "$pending" ] || die "Uncommitted $config changes; resolve them first."
done
if [ -e "$BACKUP" ]; then
    [ -f "$BACKUP" ] && [ "$(cat "$BACKUP")" = 1 ] || die "Invalid saved original; refusing to overwrite it."
fi

case "$1" in
    --apply)
        [ "$(uci -q get wan_backup.wan_backup.enable)" = 0 ] ||
            die "WAN backup enabled or unknown; nothing changed."
        [ "$(uci -q get auto_wan.auto_wan.detect_en)" = 0 ] ||
            die "Automatic WAN detection enabled or unknown; nothing changed."
        wan_ready || die "Expected active IPv4 DHCP WAN (wan_1 / wan1_4096) not found; nothing changed."
        if [ "$current" = 0 ] && [ ! -f "$BACKUP" ]; then
            running && die "Auto WAN already disabled in UCI but still running; investigate first."
            echo "Auto WAN already disabled externally; nothing changed, no rollback ownership."
            exit 0
        fi
        if [ "$current" = 1 ]; then
            if [ ! -e "$BACKUP" ]; then
                (umask 077; set -C; printf '%s\n' "$current" > "$BACKUP") ||
                    die "Could not save original UCI value."
            fi
            if ! write_enable 0; then
                restore || die "UCI update failed; automatic restore failed. Backup: $BACKUP"
                die "UCI update failed; original setting restored."
            fi
        fi
        if ! stop_daemon || ! wan_ready; then
            restore || die "Auto WAN stop/WAN check failed; automatic restore failed. Backup: $BACKUP"
            die "Auto WAN stop/WAN check failed; original setting restored."
        fi
        echo "Auto WAN disabled and stopped. Expected WAN still ready."
        echo "Original value saved: $BACKUP"
        ;;
    --rollback)
        if [ ! -f "$BACKUP" ]; then
            [ "$current" = 1 ] && { echo "Auto WAN enabled; no managed change to roll back."; exit 0; }
            die "No saved original; refusing to enable an externally disabled service."
        fi
        restore || die "Rollback incomplete; backup retained: $BACKUP"
        rm -f "$BACKUP"
        echo "Original Auto WAN setting restored and daemon running."
        ;;
esac
