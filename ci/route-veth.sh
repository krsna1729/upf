#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# BESS's Router as a router on real interfaces, against Linux as the oracle:
#
#     host a --- ra [ router ] rb --- host b    198.51.100.0/24, 2001:db8:2::/64
#   192.0.2.0/24          rc \------- host c    203.0.113.0/24, 2001:db8:3::/64, MTU 1400
#   2001:db8:1::/64
#
# Three hosts and the router, each a network namespace, joined by veths. The
# router's interfaces, MACs, addresses and routes stay as they are while two
# forwarders take turns: first the kernel (ip_forward=1), then BESS (the kernel
# stops forwarding but still answers ARP, Neighbor Discovery and ping for the
# router's addresses; `routebridge` mirrors its routes). Host a sends the same
# frames in both arms, and what the hosts receive is compared
# (ci/route-veth.py):
#
#   - longest prefix match over four nested prefixes, TTL and header checksum,
#     Ethernet addresses, sizes, options, extension headers: each forwarded
#     frame has the bytes Linux sends, once, on the host the route names;
#   - what the Router does unlike Linux is listed case by case and held to
#     that: it sends no ICMP errors, drops later fragments, and does not check
#     the header checksum, loopback and multicast sources, or the MTU (the
#     af_packet port below it loses the oversize frame, uncounted);
#   - routes replaced, withdrawn and restored under traffic: no packet is lost
#     or repeated, and every flow moves exactly as the routes did, in both arms;
#   - a route moved to a gateway never resolved before loses nothing either:
#     Linux queues, and the bridge moves the route once BESS resolved it;
#   - the router's own addresses answer ping once in both arms.
#
# It measures no speed: a veth's rate says nothing about the datapath's.
# It needs a user network namespace (unshare -Urn), not root.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${ROUTE_VETH_NETNS:-}" != 1 ]; then
  exec unshare -Urn env ROUTE_VETH_NETNS=1 "$0" "$@"
fi
. "$ROOT/ci/veth-hosts.sh"

# A second gateway address on host c, for a route to move to.
nsenter -t "${HOST_PIDS[2]}" -n sh -c "ip addr add 203.0.113.3/24 dev hc && ip addr add 2001:db8:3::3/64 dev hc nodad"
ip route add 10.9.0.0/16 via 198.51.100.2
ip route add 10.9.1.0/24 via 203.0.113.2
ip route add 10.9.1.128/25 via 198.51.100.2
ip route add 10.9.1.129/32 via 203.0.113.2
# Gateway b stays in use while the routes above move, so BESS keeps it resolved.
ip route add 10.9.2.0/24 via 198.51.100.2
ip -6 route add 2001:db8:9:2::/64 via 2001:db8:2::2
ip -6 route add 2001:db8:9::/48 via 2001:db8:2::2
ip -6 route add 2001:db8:9:1::/64 via 2001:db8:3::2
ip -6 route add 2001:db8:9:1:8000::/65 via 2001:db8:2::2
ip -6 route add 2001:db8:9:1:8000::1/128 via 2001:db8:3::2

arm() { # arm <name>: the same packets, whoever forwards
  echo "=== $1"
  python3 ci/route-veth.py wait "$HOSTS" 15
  python3 ci/route-veth.py matrix "$HOSTS" "$WORK/$1.json"
  python3 ci/route-veth.py changes "$HOSTS"
  python3 ci/route-veth.py gateway "$HOSTS"
  ping_router "$1"
}

kernel_forwards 1
arm linux

bess_start
arm bess

echo "=== comparison"
python3 ci/route-veth.py compare "$WORK/linux.json" "$WORK/bess.json"
bess_stop
echo "route-veth: ok"
