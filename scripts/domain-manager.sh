#!/bin/sh
# Router-side SmartVPN adapter. No installation or firmware edits required.
set -eu
CONFIG=vpn_url_whitelist
SECTION="$CONFIG.@url_whitelist[0]"
FLAG="$CONFIG.@vpn_url_whitelist[0].enable"
IP_FLAG="$CONFIG.@vpn_url_whitelist[0].ip_enable"
IP_KEY="$CONFIG.@ip_whitelist[0].whitelist_ip"
CONFIG_FILE=/etc/config/$CONFIG
VENDOR=/usr/bin/vpn_route_urlwhitelist.sh
DNSCONF=/etc/dnsmasq.conf
SET=vpn_urldomain
LOCK=/tmp/jeton-domains.lock
die() { printf '%s\n' "$*" >&2; exit 1; }

[ "$#" -eq 3 ] || die "Expected action, domain and category."
action=$1
mode=domain
case "$action" in ip-*) mode=ip; action=${action#ip-} ;; esac
domain=$2
category=$3
case "$action" in list|check|add|remove) ;; *) die "Unknown action." ;; esac
case "$category" in game|video_music|social|communication|tools|other) ;; *) die "Unknown category." ;; esac
if [ "$mode" = domain ] && [ "$action" != list ]; then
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

# Common IPv4/CIDR parser for existing UCI values, input, and ipset output.
# BusyBox awk uses doubles; all 32-bit IPv4 integers are exact.
if [ "$mode" = ip ]; then
    cat > "$work/ip-parser.awk" <<'AWK'
function ipnum(s, a,n,i,r) {
    n=split(s,a,".")
    if (n!=4) return -1
    r=0
    for (i=1;i<=n;i++) {
        if (a[i]!~/^[0-9]+$/ || length(a[i])>3 || a[i]+0>255) return -1
        r=r*256+a[i]
    }
    return r
}
function ipstr(n) {
    return sprintf("%d.%d.%d.%d",int(n/16777216),int(n/65536)%256,int(n/256)%256,n%256)
}
function canonical(s, a,n,p,q,block) {
    if (s ~ /^[0-9.]+-[0-9.]+$/) {
        split(s,a,"-"); p=ipnum(a[1]); q=ipnum(a[2])
        if (p<0 || q<p) return ""
        return ipstr(p) "-" ipstr(q)
    }
    n=split(s,a,"/")
    if (n>2 || (n==2 && (a[2]!~/^[0-9]+$/ || length(a[2])>2 || a[2]+0>32))) return ""
    p=ipnum(a[1]); if (p<0) return ""
    q=(n==2 ? a[2]+0 : 32)
    block=2^(32-q)
    return ipstr(int(p/block)*block) "/" q
}
function invalid(reason) {
    bad=1
    printf "UCI IP export line %d: %s\n", NR, reason > "/dev/stderr"
}
BEGIN { quote=sprintf("%c",39) }
mode=="validate" {
    if (NR!=1 || canonical($0)!=$0 || $0=="") bad=1
    next
}
mode=="uci" {
    if ($1=="config") {
        type=$2; gsub(quote,"",type)
        if (type=="ip_whitelist") sections++
        next
    }
    if (type!="ip_whitelist" || ($1!="list" && $1!="option")) next
    key=$2; gsub(quote,"",key)
    if (key!="whitelist_ip") next
    if ($1!="list") { invalid("expected list field, got option"); next }
    v=$0
    sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+[^[:space:]]+[[:space:]]+/,"",v)
    sub(/[[:space:]]+$/,"",v)
    if (substr(v,1,1)!=quote || substr(v,length(v),1)!=quote) { invalid("expected quoted value"); next }
    v=substr(v,2,length(v)-2)
    if (v=="" || v~/^#/ || v~/^\/\//) next
    c=canonical(v)
    if (c=="") { invalid("invalid IPv4/CIDR/range"); next }
    print c "\t" v
    next
}
mode=="set" && $1=="add" && $2==set {
    c=canonical($3)
    if (c!="") print c
    next
}
mode=="expected" {
    split($0,cols,"\t"); c=cols[1]
    if (c !~ /-/) { print c; next }
    split(c,endpoints,"-"); first=ipnum(endpoints[1]); last=ipnum(endpoints[2])
    # ipset expands ranges into aligned CIDR elements.
    while (first<=last) {
        size=1; prefix=32
        while (prefix>0 && first%(size*2)==0 && first+size*2-1<=last) {
            size*=2; prefix--
        }
        print ipstr(first) "/" prefix
        first+=size
    }
}
END {
    if (mode=="uci" && sections!=1) {
        printf "Expected exactly one ip_whitelist section, found %d\n",sections > "/dev/stderr"
        bad=1
    }
    if (mode=="validate" && NR!=1) bad=1
    if (bad) exit 1
}
AWK
    if [ "$action" != list ]; then
        printf '%s\n' "$domain" | awk -v mode=validate -f "$work/ip-parser.awk" || die "Invalid IPv4/CIDR selector."
        if [ "$action" = add ]; then
            case "$domain" in */0|*-*) die "Add a single IPv4 or CIDR /1 through /32." ;; esac
        fi
    fi
fi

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
    read_entries || return 1
    if [ "$mode" = ip ]; then
        ip_enabled=$(uci -q get "$IP_FLAG") || { echo "Missing IP whitelist enable flag." >&2; return 1; }
        case "$ip_enabled" in 0|1) ;; *) echo "Unsupported IP whitelist enable flag." >&2; return 1 ;; esac
        awk -v mode=uci -f "$work/ip-parser.awk" "$work/export" > "$work/ip_entries" || return 1
    fi
}
mode_enabled() {
    if [ "$mode" = ip ]; then [ "$ip_enabled" = 1 ]; else [ "$enabled" = 1 ]; fi
}
emit_state() {
    if [ "$mode" = ip ]; then
        printf 'enabled\t%s\n' "$ip_enabled"
        cut -f1 "$work/ip_entries" | sort -u | awk '{print "static\t" $0}'
    else
        printf 'enabled\t%s\n' "$enabled"
        awk '{print "entry\t" $0}' "$work/entries"
    fi
}
find_matches() {
    if [ "$mode" = ip ]; then
        awk -F '\t' -v target="$domain" '$1==target' "$work/ip_entries" | sort -u > "$work/matches"
    else
        awk -F '\t' -v target="$domain" '
            { d=tolower($2); sub(/\.$/,"",d); if (d==target) print }
        ' "$work/entries" | sort -u > "$work/matches"
    fi
}


# Firmware enable rebuilds policy rules and flushes the dynamic IP set.
# Its return status alone is not reliable (vendor code ignores DNS restart errors).
verify_dns_rules() {
    [ -f "$DNSCONF" ] || return 1
    grep -Fxq '# BEGIN vpn_route_urlwhitelist' "$DNSCONF" || return 1
    grep -Fxq '# END vpn_route_urlwhitelist' "$DNSCONF" || return 1
    awk -F '\t' -v set="$SET" '{print "ipset=/" $2 "/" set}' "$work/entries" | sort -u > "$work/expected"
    awk -v set="$SET" '$0 ~ ("^ipset=/.*[/]" set "$") {print}' "$DNSCONF" | sort -u > "$work/actual"
    cmp -s "$work/expected" "$work/actual" || return 1
    pidof dnsmasq >/dev/null 2>&1 || return 1
}
verify_runtime() {
    if [ "$enabled" = 1 ]; then verify_dns_rules || return 1; fi
    ipset list "$SET" >/dev/null 2>&1 || return 1
    iptables -t mangle -C VPN_DIVERT -m set ! --match-set "$SET" dst -j MARK --set-mark 0x3000/0x1000 >/dev/null 2>&1 || return 1
    iptables -t mangle -C PREROUTING -j VPN_DIVERT >/dev/null 2>&1 || return 1
    ip -4 rule show | grep -q '^196:.*fwmark 0x3000/0x1000.*lookup 101' || return 1
}
apply_runtime() {
    "$VENDOR" enable >&2 || return 1
    read_state || return 1
    mode_enabled && verify_runtime || return 1
    if [ "$mode" = ip ]; then verify_static || return 1; fi
}
read_runtime_set() {
    ipset save "$SET" > "$work/set-save" || return 1
    awk -v mode=set -v set="$SET" -f "$work/ip-parser.awk" "$work/set-save" | sort -u > "$work/set-entries"
}
verify_static() {
    # Compare exact kernel elements, not just one address from each CIDR.
    read_runtime_set || return 1
    awk -v mode=expected -f "$work/ip-parser.awk" "$work/ip_entries" | sort -u > "$work/static-expected"
    awk 'FILENAME==ARGV[1] {have[$0]=1; next} !($0 in have)' "$work/set-entries" "$work/static-expected" > "$work/static-missing" || return 1
    [ ! -s "$work/static-missing" ] || {
        printf 'Static ipset verification: %s expected elements missing.\n' "$(wc -l < "$work/static-missing")" >&2
        return 1
    }
}
apply_ip_add() {
    # UCI already committed: update only the new kernel element, no set flush,
    # no dnsmasq/WAN/WG restart, and do not touch existing domain-derived IPs.
    ipset add "$SET" "$domain" -exist >&2 || return 1
    read_runtime_set || return 1
    grep -Fxq "$domain" "$work/set-entries" || return 1
    read_state && mode_enabled && verify_runtime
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

probe_ip() {
    membership=unknown
    case "$domain" in
        */32)
            if ipset list "$SET" >/dev/null 2>&1; then
                if ipset test "$SET" "${domain%/32}" >/dev/null 2>&1; then membership=yes; else membership=no; fi
            fi
            printf 'runtime\tmembership\t%s\n' "$membership"
            ;;
        */*)
            if read_runtime_set; then
                if grep -Fxq "$domain" "$work/set-entries"; then membership=yes; else membership=no; fi
            fi
            printf 'runtime\texact-element\t%s\n' "$membership"
            ;;
        *) printf 'runtime\texact-element\tunknown\n' ;;
    esac
}
probe() {
    if [ "$mode" = ip ]; then probe_ip; return; fi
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
        mode_enabled || die "Selected whitelist disabled; enable it in SmartVPN first."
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
                if [ "$mode" = ip ]; then
                    uci add_list "$IP_KEY=$domain" || die "UCI IP add failed."
                else
                    uci add_list "$SECTION.$category=$domain" || die "UCI add failed."
                fi
                result=added
            elif [ "$mode" = ip ]; then
                while IFS="$(printf '\t')" read -r canonical value; do
                    uci del_list "$IP_KEY=$value" || die "UCI IP removal failed."
                done < "$work/matches"
                if ! uci -q get "$IP_KEY" >/dev/null 2>&1; then
                    uci add_list "$IP_KEY=" || die "UCI IP empty-list restore failed."
                fi
                result=removed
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
            if [ "$mode" = ip ] && [ "$action" = add ]; then
                apply_ip_add || die "Incremental IP update failed."
            else
                apply_runtime || die "Whitelist runtime verification failed."
            fi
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
