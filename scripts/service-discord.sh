#!/bin/sh
# Runtime-only IPv4 extension for the observed Jeton SmartVPN layout.
set -eu
CHAIN=JETON_DISCORD
SET=jeton_discord_voice
STAGE=jeton_discord_$$
LOCK=/tmp/jeton-domains.lock
CF=104.16.0.0/12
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
status() {
    if hook -C >/dev/null 2>&1; then
        if exists_chain && chain_ok && exists_set && vendor_ok; then
            echo 'Discord voice: active (runtime only)'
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
case "$1" in status) status; echo JETON_SERVICE_OK; exit 0 ;; enable|update|disable) ;; *) die 'Unknown action.' ;; esac
mkdir "$LOCK" || die 'Another Jeton CLI mutation is in progress.'
new_chain=0
new_set=0
new_hook=0
swapped=0
staged=0
cleanup() {
    rc=$?
    trap - EXIT HUP INT TERM
    if [ "$rc" != 0 ]; then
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
    [ "$staged" = 0 ] || ipset destroy "$STAGE" || echo "Could not remove staging set $STAGE." >&2
    rmdir "$LOCK" || true
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
if [ "$1" = disable ]; then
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
echo JETON_SERVICE_OK
