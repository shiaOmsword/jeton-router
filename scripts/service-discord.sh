#!/bin/sh
# IPv4 extension for the observed Jeton SmartVPN layout.
set -eu
CHAIN=JETON_DISCORD
SET=jeton_discord_voice
STAGE=jeton_discord_$$
LOCK=/tmp/jeton-domains.lock
CF=104.16.0.0/12
PERSIST_DIR=/etc/jeton-discord
INIT=/etc/init.d/jeton-discord
RC_COMMON=/etc/rc.common
OWNER=jeton-discord-v1
die() { printf '%s\n' "$*" >&2; exit 1; }
ipt() { iptables -w -t mangle "$@"; }
hook() { ipt "$1" VPN_DIVERT -j "$CHAIN"; }
voice_rule() {
    ipt "$1" "$CHAIN" -i br-lan -p udp -m udp --dport 50000:50100 \
        -m set --match-set "$SET" dst -j MARK --set-xmark 0x0/0x3000
}
cf_rule() {
    ipt "$1" "$CHAIN" -i br-lan -d "$CF" -p udp -m udp --dport 19294:19344 \
        -j MARK --set-xmark 0x0/0x3000
}
exists_chain() { ipt -S "$CHAIN" >/dev/null 2>&1; }
exists_set() { ipset list "$SET" >/dev/null 2>&1; }
chain_ok() {
    [ "$(ipt -S "$CHAIN" | grep -c "^-A $CHAIN " || true)" = 2 ] &&
        voice_rule -C && cf_rule -C
}
preflight_error() { printf 'SmartVPN preflight: %s\n' "$*" >&2; return 1; }
prerouting_ok() {
    # Jeton's custom DOMAIN extension prints its target on a separate line.
    # Accept only the observed ACCEPT continuation, not arbitrary extra rules.
    awk '
        function finish() {
            if (rule == "") return
            n++
            if (n == 1) {
                if (rule != "-A PREROUTING -j VPN_DIVERT") bad=1
            } else if (rule !~ / -j ACCEPT$/) bad=1
            rule=""
        }
        /^-P PREROUTING ACCEPT$/ {
            if (policy++ || n || rule != "") bad=1
            next
        }
        /^-A PREROUTING / { finish(); rule=$0; next }
        /^[[:space:]]+-j ACCEPT[[:space:]]*$/ {
            if (rule !~ /^-A PREROUTING -m DOMAIN / ||
                rule ~ / -[jg] / || rule ~ / --(jump|goto) /) bad=1
            else rule=rule " -j ACCEPT"
            next
        }
        { bad=1 }
        END { finish(); exit(bad || policy != 1 || n < 1) }
    '
}
vendor_ok() {
    rules=$(ipt -S VPN_DIVERT) || { preflight_error 'Cannot read VPN_DIVERT'; return 1; }
    actual=$(printf '%s\n' "$rules" | grep '^-A ' || true)
    expected='-A VPN_DIVERT -m set ! --match-set vpn_urldomain dst -j MARK --set-xmark 0x3000/0x3000'
    [ "$actual" = "$expected" ] || [ "$actual" = "$expected
-A VPN_DIVERT -j $CHAIN" ] || { preflight_error 'Unexpected VPN_DIVERT rules'; return 1; }
    pre=$(ipt -S PREROUTING) || { preflight_error 'Cannot read PREROUTING'; return 1; }
    printf '%s\n' "$pre" | prerouting_ok || { preflight_error 'Unexpected PREROUTING rules or order'; return 1; }
    ipset list vpn_urldomain >/dev/null || { preflight_error 'Missing vpn_urldomain'; return 1; }
    ip -4 rule show | grep -Eq 'fwmark 0x3000/0x1000 lookup 101|fwmark 0x1000/0x1000 lookup 101' ||
        { preflight_error 'Expected WAN policy rule missing'; return 1; }
    ip -4 route get 34.0.94.249 mark 0 | grep -Eq '(^| )dev wg0( |$)' ||
        { preflight_error 'Unmarked route does not use wg0'; return 1; }
    ip -4 route get 34.0.94.249 mark 0x3000 | grep -Eq '(^| )dev wan1_4096( |$)' ||
        { preflight_error 'Marked route does not use wan1_4096'; return 1; }
    # A second backend may overwrite marks after this one. Do not guess.
    case "$(iptables -V)" in
        *nf_tables*)
            command -v iptables-legacy-save >/dev/null 2>&1 ||
                { preflight_error 'Cannot inspect legacy mangle backend'; return 1; }
            legacy=$(iptables-legacy-save -t mangle) ||
                { preflight_error 'Cannot read legacy mangle backend'; return 1; }
            if printf '%s\n' "$legacy" | grep -q '^-A PREROUTING '; then
                preflight_error 'Legacy mangle PREROUTING also has rules; inspect iptables-legacy-save -t mangle'
                return 1
            fi ;;
    esac
}
members() {
    saved=$(ipset save "$SET") || return 1
    # Only the plain CIDRs owned by this profile are supported.
    entries=$(printf '%s\n' "$saved" | awk -v name="$SET" '
        $1=="create" && $2==name && $3=="hash:net" { created++; next }
        $1=="add" && $2==name && NF==3 && $3 ~ /^[0-9.]+(\/[0-9]+)?$/ {
            ip=$3
            if (ip !~ /\//) ip=ip "/32"
            if (ip ~ /\/0$/) bad=1
            print ip; next
        }
        { bad=1 }
        END { exit(bad || created!=1) }
    ') || return 1
    printf '%s\n' "$entries" | sort -u
}
owned_dir() {
    [ -d "$PERSIST_DIR" ] && [ ! -L "$PERSIST_DIR" ] &&
        [ -f "$PERSIST_DIR/owner" ] && [ "$(cat "$PERSIST_DIR/owner")" = "$OWNER" ]
}
owned_init() {
    [ -f "$INIT" ] && [ ! -L "$INIT" ] && grep -qx '# jeton-discord-v1' "$INIT"
}
persistence_exists() { [ -e "$PERSIST_DIR" ] || [ -L "$PERSIST_DIR" ] || [ -e "$INIT" ] || [ -L "$INIT" ]; }
persistence_status() {
    if ! persistence_exists; then
        echo 'Persistence: off'
    elif owned_dir && owned_init && "$INIT" enabled >/dev/null 2>&1; then
        echo 'Persistence: configured (boot enabled)'
    else
        echo 'Persistence: incomplete or disabled; inspect before retrying'
    fi
}
remove_persistence() {
    if ! persistence_exists; then return 0; fi
    owned_dir && owned_init || die 'Unrecognized persistence files; nothing removed.'
    # Validate ownership before deleting anything, including unexpected local files.
    for file in "$PERSIST_DIR"/* "$PERSIST_DIR"/.[!.]* "$PERSIST_DIR"/..?*; do
        [ -e "$file" ] || [ -L "$file" ] || continue
        case "$file" in
            "$PERSIST_DIR/owner"|"$PERSIST_DIR/cidrs"|"$PERSIST_DIR/adapter.sh"|"$PERSIST_DIR/guard.sh") ;;
            *) die 'Persistence directory has unexpected files; inspect manually.' ;;
        esac
    done
    "$INIT" stop || die 'Could not stop Discord recovery; runtime unchanged.'
    "$INIT" disable || die 'Could not disable Discord recovery; runtime unchanged.'
    rm -f "$PERSIST_DIR/cidrs" "$PERSIST_DIR/adapter.sh" "$PERSIST_DIR/guard.sh" "$PERSIST_DIR/owner"
    rmdir "$PERSIST_DIR" || die 'Persistence directory has unexpected files; inspect manually.'
    rm -f "$INIT"
}
save_persistent_members() {
    if ! persistence_exists; then return 0; fi
    owned_dir && owned_init || die 'Unrecognized persistence files; update aborted.'
    cidrs_tmp=$(mktemp "$PERSIST_DIR/.cidrs.XXXXXX")
    printf '%s\n' $VOICE_CIDRS | sort -u > "$cidrs_tmp"
    mv -f "$cidrs_tmp" "$PERSIST_DIR/cidrs"
    cidrs_tmp=
}
install_persistence() {
    vendor_ok && exists_set && chain_ok && hook -C ||
        die 'Enable and test the runtime Discord profile first.'
    current=$(members) || die 'Cannot read live Discord CIDRs.'
    [ -n "$current" ] || die 'Live Discord set is empty.'
    [ -f "$RC_COMMON" ] || die 'OpenWrt rc.common is unavailable.'
    [ -n "${JETON_ADAPTER:-}" ] || die 'Missing runtime adapter payload.'
    if persistence_exists; then
        owned_dir && owned_init || die 'Unrecognized persistence files; nothing changed.'
        "$INIT" enabled >/dev/null 2>&1 ||
            die 'Recovery exists but is not enabled; use unpersist then persist.'
        echo 'Persistence already enabled; use unpersist then persist to replace the recovery script.'
        return 0
    fi
    # Stage all files on the same filesystem; no vendor config is edited.
    umask 077
    persist_tmp=$(mktemp -d "${PERSIST_DIR}.XXXXXX")
    init_tmp=$(mktemp "${INIT}.XXXXXX")
    printf '%s\n' "$OWNER" > "$persist_tmp/owner"
    printf '%s\n' "$current" > "$persist_tmp/cidrs"
    printf '%s\n' "$JETON_ADAPTER" > "$persist_tmp/adapter.sh"
    sh -n "$persist_tmp/adapter.sh"
    cat > "$persist_tmp/guard.sh" <<'GUARD'
#!/bin/sh
DIR=/etc/jeton-discord
last=
while [ -f "$DIR/owner" ]; do
    if sh "$DIR/adapter.sh" ensure >/dev/null 2>&1; then
        state=ready
    else
        state=waiting
    fi
    if [ "$state" != "$last" ]; then
        logger -t jeton-discord "Recovery: $state" || true
        last=$state
    fi
    sleep 30
done
GUARD
    cat > "$init_tmp" <<'INIT_SCRIPT'
#!/bin/sh /etc/rc.common
# jeton-discord-v1
START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /bin/sh /etc/jeton-discord/guard.sh
    procd_set_param respawn 3600 5 0
    procd_close_instance
}
INIT_SCRIPT
    chmod 0755 "$init_tmp"
    sh -n "$persist_tmp/guard.sh"
    sh -n "$init_tmp"
    mv "$persist_tmp" "$PERSIST_DIR"
    persist_tmp=
    persist_created=1
    mv "$init_tmp" "$INIT"
    init_tmp=
    init_created=1
    "$INIT" enable
    "$INIT" start
    "$INIT" enabled >/dev/null 2>&1 || die 'Could not verify boot enablement.'
    echo 'Persistence: configured (boot enabled); recovery checks every 30 seconds.'
}
status() {
    persistence_status
    if hook -C >/dev/null 2>&1; then
        if exists_chain && chain_ok && exists_set && vendor_ok; then
            echo 'Discord voice: active'
        else
            echo 'Discord voice: degraded; inspect before retrying.'
            return 1
        fi
        ipt -L "$CHAIN" -n -v -x || return 1
        ipset list "$SET" | grep -E '^(Name:|Number of entries:)'
    elif exists_chain || exists_set; then
        echo 'Discord voice: inactive (detached resources; enable to repair or disable to clean up)'
    else
        echo 'Discord voice: disabled'
    fi
}
[ "$#" = 1 ] || die 'Expected one service action.'
for tool in iptables ipset ip; do command -v "$tool" >/dev/null || die "Missing $tool."; done
ipt -S PREROUTING >/dev/null || die 'Cannot read the mangle table.'
case "$1" in status) status; echo JETON_SERVICE_OK; exit 0 ;; enable|update|disable|persist|unpersist|ensure) ;; *) die 'Unknown action.' ;; esac
mkdir "$LOCK" || die 'Another Jeton CLI mutation is in progress.'
new_chain=0
new_set=0
new_hook=0
swapped=0
staged=0
persist_tmp=
init_tmp=
cidrs_tmp=
persist_created=0
init_created=0
cleanup() {
    rc=$?
    trap - EXIT HUP INT TERM
    if [ "$rc" != 0 ]; then
        if [ "$init_created" = 1 ]; then
            if "$INIT" stop >/dev/null 2>&1 && "$INIT" disable >/dev/null 2>&1; then
                rm -f "$INIT"
            else
                echo 'Could not fully roll back recovery service; inspect its persistence state.' >&2
                persist_created=0
            fi
        fi
        if [ "$persist_created" = 1 ]; then
            rm -f "$PERSIST_DIR/cidrs" "$PERSIST_DIR/adapter.sh" "$PERSIST_DIR/guard.sh" "$PERSIST_DIR/owner"
            rmdir "$PERSIST_DIR" || true
        fi
        [ "$new_hook" = 0 ] || hook -D || echo 'Could not remove new hook; inspect service status.' >&2
        if [ "$new_chain" = 1 ]; then
            ipt -F "$CHAIN" && ipt -X "$CHAIN" || echo 'Could not remove new chain.' >&2
        fi
        if [ "$swapped" = 1 ]; then
            if ! ipset swap "$STAGE" "$SET"; then
                echo "Rollback failed; original set retained as $STAGE." >&2
                staged=0
            fi
        fi
        [ "$new_set" = 0 ] || ipset destroy "$SET" || echo 'Could not remove new set.' >&2
    fi
    [ -z "$persist_tmp" ] || rm -rf "$persist_tmp"
    [ -z "$init_tmp" ] || rm -f "$init_tmp"
    [ -z "$cidrs_tmp" ] || rm -f "$cidrs_tmp"
    [ "$staged" = 0 ] || ipset destroy "$STAGE" || echo "Could not remove staging set $STAGE." >&2
    rmdir "$LOCK" || true
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ "$1" = persist ]; then
    install_persistence
    echo JETON_SERVICE_OK
    exit 0
fi
if [ "$1" = unpersist ]; then
    remove_persistence
    persistence_status
    echo JETON_SERVICE_OK
    exit 0
fi
if [ "$1" = disable ]; then
    remove_persistence
    # Remove only our exact jump and verified chain; even if VPN is down.
    if exists_chain; then
        chain_ok || die "Unexpected contents of $CHAIN; nothing removed."
        while hook -C >/dev/null 2>&1; do hook -D; done
        ipt -F "$CHAIN"
        ipt -X "$CHAIN"
    fi
    if exists_set; then ipset destroy "$SET"; fi
    status
    echo JETON_SERVICE_OK
    exit 0
fi
vendor_ok || die 'Unsupported or inactive SmartVPN routing; nothing changed.'
if exists_chain; then chain_ok || die "Unexpected contents of $CHAIN; nothing changed."; fi
# The CLI supplies validated IPv4 CIDRs; ipset validates them again.
if [ "$1" = ensure ]; then
    # Healthy recovery is read-only. Do not reset counters or rebuild ipsets.
    owned_dir && owned_init || die 'Recovery is not installed.'
    # Read again under the same lock as CLI updates: never restore a stale list.
    VOICE_CIDRS=$(cat "$PERSIST_DIR/cidrs")
    [ -n "$VOICE_CIDRS" ] || die 'Empty saved voice subnet list.'
    if hook -C >/dev/null 2>&1 && exists_set && chain_ok; then
        current=$(members) || die 'Cannot read live Discord CIDRs.'
        desired=$(printf '%s\n' $VOICE_CIDRS | sort -u)
        if [ "$current" = "$desired" ]; then
            echo JETON_SERVICE_OK
            exit 0
        fi
    fi
fi
[ -n "${VOICE_CIDRS:-}" ] || die 'Empty voice subnet list.'
ipset create "$STAGE" hash:net family inet
staged=1
for cidr in $VOICE_CIDRS; do
    case "$cidr" in */0|*[!0-9./]*) die 'Invalid IPv4 CIDR.' ;; esac
    ipset add "$STAGE" "$cidr"
done
if ! exists_set; then
    ipset create "$SET" hash:net family inet
    new_set=1
fi
ipset swap "$STAGE" "$SET"
swapped=1
if ! exists_chain; then
    ipt -N "$CHAIN"
    new_chain=1
    voice_rule -A
    cf_rule -A
fi
if ! hook -C >/dev/null 2>&1; then
    hook -A
    new_hook=1
fi
status || die 'Service verification failed.'
if [ "$1" != ensure ]; then save_persistent_members; fi
echo JETON_SERVICE_OK
