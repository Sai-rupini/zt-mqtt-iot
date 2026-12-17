#!/bin/sh
# Each device sits alone in its own /24 segment. Its ONLY way out is the gateway container (x.x.x.254),
# where the nftables firewall lives. So: default route -> gateway.
set -e
IP=$(ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1)
GW=$(echo "$IP" | awk -F. '{print $1"."$2"."$3".254"}')
ip route replace default via "$GW"
exec "$@"
