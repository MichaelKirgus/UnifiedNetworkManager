#!/bin/sh
# UNM generic-ssh parser fixture — iptables rules applied in an isolated container netns,
# then captured via `iptables-save` (all tables). Cases mirror fixture.nft.
set -e
iptables -N UNMFIX_CUSTOM 2>/dev/null || true
iptables -A UNMFIX_CUSTOM -j ACCEPT
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -m comment --comment "UNM-FW:ssh" -j ACCEPT
iptables -A INPUT -s 192.168.1.0/24 -p tcp -m multiport --dports 80,443 -j ACCEPT
iptables -A INPUT -p udp --dport 51820 -j ACCEPT
iptables -A INPUT -s 10.0.0.5 -j DROP -m comment --comment "UNM-FW:blocked-host"
iptables -A INPUT -p tcp -s 10.0.0.0/24 --dport 3306 -m comment --comment "UNM-FW:mysql-reject" -j REJECT --reject-with tcp-reset
iptables -A INPUT -s 172.16.0.0/16 -p tcp --dport 8000:9000 -j ACCEPT
iptables -A INPUT -p tcp --dport 9999 -m comment --comment "UNM-FW:spaced comment here" -j ACCEPT
iptables -A FORWARD -j ACCEPT
iptables -A OUTPUT -j ACCEPT
iptables -t nat -A PREROUTING -p tcp --dport 8080 -j DNAT --to-destination 192.168.1.10:80 -m comment --comment "UNM-FW:web-forward"
iptables -t nat -A POSTROUTING -s 192.168.1.0/24 -j MASQUERADE -m comment --comment "UNM-FW:lan-masq"
iptables -t nat -A POSTROUTING -s 10.10.0.0/24 -j SNAT --to-source 203.0.113.5
iptables -t nat -N UNMNAT_CUSTOM