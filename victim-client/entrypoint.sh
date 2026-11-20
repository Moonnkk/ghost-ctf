#! /bin/ash
# GHOST victim: give eth1 a static address on the attack segment, then start
# leaking the flag over the covert IP-ID channel. The flag is bind-mounted to
# /flag.txt (see the topology / README).

set -e

ip addr add 192.168.0.2/24 dev eth1 2>/dev/null || true
ip link set eth1 up

# let the segment settle before beaconing
sleep 3

exec python3 /ghost_tx.py
