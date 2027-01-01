#!/bin/sh
# Router-side SmartVPN adapter. No installation or firmware edits required.
set -eu
CONFIG=vpn_url_whitelist
SECTION="$CONFIG.@url_whitelist[0]"
FLAG="$CONFIG.@vpn_url_whitelist[0].enable"
CONFIG_FILE=/etc/config/$CONFIG
VENDOR=/usr/bin/vpn_route_urlwhitelist.sh
DNSCONF=/etc/dnsmasq.conf
SET=vpn_urldomain
LOCK=/tmp/jeton-domains.lock
die() { printf '%s\n' "$*" >&2; exit 1; }

[ "$#" -eq 3 ] || die "Expected action, domain and category."
action=$1
domain=$2
category=$3
case "$action" in list|check|add|remove) ;; *) die "Unknown action." ;; esac
case "$category" in game|video_music|social|communication|tools|other) ;; *) die "Unknown category." ;; esac
if [ "$action" != list ]; then
    # Never accept shell/UCI syntax or an unqualified DNS name.
    printf '%s\n' "$domain" | awk '
        NR != 1 { bad=1 }
        NR == 1 {
            d=$0; selector=(d ~ /^(\*\.|\.)/)
            sub(/^(\*\.|\.)/,"",d)
            n=split(d,a,".")
            if (length(d)>253 || (n<1 || (!selector && n<2)) || a[n] ~ /^[0-9]+$/) bad=1
            for (i=1;i<=n;i++)
                if (length(a[i])>63 || a[i] !~ /^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) bad=1
        }
        END { exit bad ? 1 : 0 }
    ' || die "Invalid domain."
    case "$domain" in \*.*|.*) [ "$action" != add ] || die "Suffix/wildcard selectors are not supported for addition." ;; esac
fi

work=$(mktemp -d /tmp/jeton-domain.XXXXXX)
locked=0
backup=
phase=none
cleanup() {
    rc=$?
    trap - EXIT HUP INT TERM
    if [ "$rc" -ne 0 ] && [ -n "$backup" ]; then
        rollback || {
            printf 'Rollback not confirmed; backup retained: %s/original\n' "$backup" >&2
            backup=
        }
    fi
    [ -z "$backup" ] || rm -rf "$backup"
    rm -rf "$work"
    [ "$locked" = 0 ] || rmdir "$LOCK" 2>/dev/null || true
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

pending_clean() {
    pending=$(uci -q changes "$CONFIG") || return 1
    [ -z "$pending" ]
}

# Use export, not "uci get" (which flattens list items into a single string).
# Only the six list options used by the observed Jeton firmware are accepted.
# Empty placeholders and comment entries are preserved by UCI but omitted here.
read_entries() {
    uci -q export "$CONFIG" > "$work/export" || return 1
    awk '
        BEGIN { q=sprintf("%c",39) }
        function invalid(reason) {
            bad=1
            printf "UCI export line %d, category %s: %s\n", NR, k, reason > "/dev/stderr"
        }
        $1=="config" {
            type=$2; gsub(q,"",type)
            if (type=="url_whitelist") sections++
            next
        }
        type=="url_whitelist" && ($1=="list" || $1=="option") {
            k=$2; gsub(q,"",k)
            if (k !~ /^(game|video_music|social|communication|tools|other)$/) next
            if ($1!="list") { invalid("expected list field, got option"); next }
            v=$0
            sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/,"",v)
            sub(/[[:space:]]+$/,"",v)
            if (substr(v,1,1)!=q || substr(v,length(v),1)!=q) { invalid("expected quoted value"); next }
            v=substr(v,2,length(v)-2)
            if (v=="" || v ~ /^#/ || v ~ /^\/\//) next
            if (v !~ /^(\*\.|\.)?[A-Za-z0-9.-]+\.?$/) { invalid("unsupported selector characters"); next }
            d=tolower(v); selector=(d ~ /^(\*\.|\.)/)
            sub(/^(\*\.|\.)/,"",d); sub(/\.$/,"",d)
            n=split(d,a,".")
            if (length(d)>253 || (n<1 || (!selector && n<2)) || a[n]~/^[0-9]+$/) { invalid("invalid DNS selector"); next }
            for (i=1;i<=n;i++)
                if (length(a[i])>63 || a[i]!~/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/) { invalid("invalid DNS label"); break }
            print k "\t" v
        }
        END {
            if (sections!=1) printf "Expected exactly one url_whitelist section, found %d\n", sections > "/dev/stderr"
            if (sections!=1 || bad) exit 1
        }
    ' "$work/export" > "$work/entries" || return 1
}
read_state() {
    enabled=$(uci -q get "$FLAG") || { echo "Missing whitelist enable flag." >&2; return 1; }
    case "$enabled" in 0|1) ;; *) echo "Unsupported whitelist enable flag." >&2; return 1 ;; esac
    read_entries
}
emit_state() {
    printf 'enabled\t%s\n' "$enabled"
    awk '{print "entry\t" $0}' "$work/entries"
}
find_matches() {
    awk -F '\t' -v target="$domain" '
        { d=tolower($2); sub(/\.$/,"",d); if (d==target) print }
    ' "$work/entries" | sort -u > "$work/matches"
}

# Firmware enable rebuilds policy rules and flushes the dynamic IP set.
# Its return status alone is not reliable (vendor code ignores DNS restart errors).
verify_runtime() {
    [ -f "$DNSCONF" ] || return 1
    grep -Fxq '# BEGIN vpn_route_urlwhitelist' "$DNSCONF" || return 1
    grep -Fxq '# END vpn_route_urlwhitelist' "$DNSCONF" || return 1
    awk -F '\t' -v set="$SET" '{print "ipset=/" $2 "/" set}' "$work/entries" | sort -u > "$work/expected"
    awk -v set="$SET" '$0 ~ ("^ipset=/.*[/]" set "$") {print}' "$DNSCONF" | sort -u > "$work/actual"
    cmp -s "$work/expected" "$work/actual" || return 1
    pidof dnsmasq >/dev/null 2>&1 || return 1
    ipset list "$SET" >/dev/null 2>&1 || return 1
    iptables -t mangle -C VPN_DIVERT -m set ! --match-set "$SET" dst -j MARK --set-mark 0x3000/0x1000 >/dev/null 2>&1 || return 1
    iptables -t mangle -C PREROUTING -j VPN_DIVERT >/dev/null 2>&1 || return 1
    ip -4 rule show | grep -q '^196:.*fwmark 0x3000/0x1000.*lookup 101' || return 1
}
apply_runtime() {
    "$VENDOR" enable >&2 || return 1
    read_state || return 1
    [ "$enabled" = 1 ] && verify_runtime
}
rollback() {
    case "$phase" in
        none) return 0 ;;
        staged)
            # If a failing commit did change the persistent file, do not overwrite
            # unknown state; retain the backup for manual inspection.
            cmp -s "$backup/original" "$CONFIG_FILE" || return 1
            uci -q revert "$CONFIG" || return 1
            ;;
        committed)
            cmp -s "$backup/committed" "$CONFIG_FILE" && pending_clean || return 1
            restore_tmp=$(mktemp /etc/config/.jeton-domains.XXXXXX) || return 1
            if ! cp -p "$backup/original" "$restore_tmp" || ! mv -f "$restore_tmp" "$CONFIG_FILE"; then
                rm -f "$restore_tmp"
                return 1
            fi
            apply_runtime || return 1
            ;;
    esac
    printf 'Original whitelist restored.\n' >&2
}

probe() {
    # Querying the router DNS also gives dnsmasq a chance to populate ipset.
    case "$domain" in \*.*|.*) return 0 ;; esac
    if command -v nslookup >/dev/null 2>&1 &&
        nslookup "$domain" 127.0.0.1 > "$work/dns" 2>/dev/null; then
        awk '
            /^Name:[[:space:]]/ { answer=1 }
            answer && /^Address([[:space:]][0-9]+)?:[[:space:]]/ {
                a=$2; if ($1=="Address") a=$3
                if (a ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) print a
            }
        ' "$work/dns" | sort -u > "$work/ips"
    else
        : > "$work/ips"
    fi
    if [ ! -s "$work/ips" ]; then printf 'dns\tno-ipv4\n'; return 0; fi
    printf 'dns\tok\n'
    set_exists=0
    if ipset list "$SET" >/dev/null 2>&1; then set_exists=1; fi
    while IFS= read -r address; do
        membership=unknown
        if [ "$set_exists" = 1 ]; then
            if ipset test "$SET" "$address" >/dev/null 2>&1; then
                membership=yes
            else
                membership=no
            fi
        fi
        printf 'ip\t%s\t%s\n' "$address" "$membership"
    done < "$work/ips"
}

case "$action" in
    list|check)
        pending_clean || die "Uncommitted whitelist changes; retry after committing/reverting them."
        read_state || die "Unsupported whitelist schema."
        pending_clean || die "Whitelist changed during read; retry."
        emit_state
        [ "$action" = list ] || probe
        ;;
    add|remove)
        [ -x "$VENDOR" ] && [ -f "$CONFIG_FILE" ] || die "Expected Jeton firmware script/config missing."
        mkdir "$LOCK" || die "Another CLI mutation may be in progress."
        locked=1
        pending_clean || die "Uncommitted whitelist changes; nothing changed."
        read_state || die "Unsupported whitelist schema; nothing changed."
        [ "$enabled" = 1 ] || die "Domain whitelist disabled; enable it in SmartVPN first."
        find_matches
        if [ "$action" = add ] && [ -s "$work/matches" ]; then
            result=already-listed
        elif [ "$action" = remove ] && [ ! -s "$work/matches" ]; then
            result=not-listed
        else
            # Confirm we have the exact expected active firmware state before making edits.
            verify_runtime || die "Current rules do not match the saved whitelist; fix SmartVPN before editing."
            backup=$(mktemp -d /root/.jeton-domains.XXXXXX)
            cp -p "$CONFIG_FILE" "$backup/original"
            pending_clean && cmp -s "$backup/original" "$CONFIG_FILE" || die "Whitelist changed; retry."
            phase=staged
            if [ "$action" = add ]; then
                uci add_list "$SECTION.$category=$domain" || die "UCI add failed."
                result=added
            else
                # Do not delete parent rules, neighboring entries, or any static IPs.
                while IFS="$(printf '\t')" read -r key value; do
                    uci del_list "$SECTION.$key=$value" || die "UCI removal failed."
                done < "$work/matches"
                # Preserve the vendor's empty-list placeholder when removing the last item.
                cut -f1 "$work/matches" | sort -u > "$work/categories"
                while IFS= read -r key; do
                    if ! uci -q get "$SECTION.$key" >/dev/null 2>&1; then
                        uci add_list "$SECTION.$key=" || die "UCI empty-list restore failed."
                    fi
                done < "$work/categories"
                result=removed
            fi
            read_state || die "Staged whitelist did not validate."
            find_matches
            if [ "$action" = add ]; then
                [ -s "$work/matches" ] || die "Staged addition missing."
            else
                [ ! -s "$work/matches" ] || die "Staged removal incomplete."
            fi
            cmp -s "$backup/original" "$CONFIG_FILE" || die "Persistent whitelist changed during edit."
            uci commit "$CONFIG" || die "UCI commit failed."
            cp -p "$CONFIG_FILE" "$backup/committed" || die "Cannot snapshot committed whitelist."
            phase=committed
            pending_clean || die "New pending changes detected."
            apply_runtime || die "Whitelist runtime verification failed."
            find_matches
            if [ "$action" = add ]; then
                [ -s "$work/matches" ] || die "Committed addition missing."
            else
                [ ! -s "$work/matches" ] || die "Committed removal incomplete."
            fi
            phase=none
        fi
        printf 'result\t%s\n' "$result"
        emit_state
        # A miss here is diagnostic, not a reason to roll back valid saved settings.
        probe
        ;;
esac
printf 'JETON_DOMAIN_OK\n'
