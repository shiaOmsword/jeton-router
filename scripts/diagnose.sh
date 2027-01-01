#!/bin/sh
# Read-only diagnostic snapshot. Contains network identifiers; sanitize before publishing.
date
uptime
echo '=== VPN ==='
wg show wg0
ifstatus wg0
echo '=== WAN ==='
ifstatus wan_1
echo '=== AUTO WAN ==='
uci -q show auto_wan
uci -q get wan_backup.wan_backup.enable
pidof auto_wan || echo 'auto_wan process: stopped'
echo '=== ROUTES ==='
ip -4 rule show
for table in main 101 220; do
    echo "table $table"
    ip -4 route show table "$table"
done
endpoint="$(wg show wg0 endpoints 2>/dev/null | awk '$2 ~ /^[0-9.]+:[0-9]+$/ {sub(/:[0-9]+$/, "", $2); print $2; exit}')"
if [ -n "$endpoint" ]; then
    echo "Route to endpoint: $endpoint"
    ip -4 route get "$endpoint"
fi
echo '=== NEIGHBORS ==='
ip neigh show dev wan1_4096
echo '=== DNS ==='
nslookup example.com 127.0.0.1
if [ "$#" -gt 0 ]; then
    nslookup "$1" 127.0.0.1
    for dns in $(ifstatus wan_1 | jsonfilter -e '@["dns-server"][*]' 2>/dev/null); do
        nslookup "$1" "$dns"
    done
fi
echo '=== FIREWALL ==='
iptables -t mangle -nvL OUTPUT
iptables -t mangle -nvL VPN_DIVERT
ipset list vpn_urldomain | head -15
echo '=== MEMORY ==='
free -m
echo '=== RECENT LOG ==='
logread | grep -E 'wg_endpoint_guard|wireguard_wan_recover|vpn_urldomain|auto_wan|netifd:.*(wan_1|wg0)|dnsmasq.*(error|warn)' | tail -100
