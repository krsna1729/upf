#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# BESS forwards what BGP decides: FRR runs on the router and on hosts b and c
# of ci/veth-hosts.sh, which announce the prefixes ci/route-veth.sh sets by
# hand. FRR selects and writes the kernel's table; `routebridge` mirrors it.
# As there, the kernel forwards first and BESS second, over the same events,
# and the packets are compared (ci/route-frr.py):
#
#   - the frames of ci/route-veth.sh's cases, byte for byte;
#   - a better path announced and withdrawn, a more specific prefix withdrawn
#     and announced, a peer that crashes and returns: every flow moves as BGP
#     decided, and no packet is lost or repeated;
#   - FRR on the router crashes and restarts, keeping its routes (zebra -K)
#     until BGP is back and zebra has dropped what BGP did not confirm: no flow
#     moves, no packet is lost;
#   - two equal paths: Linux balances. The bridge withholds the prefix, so from
#     BESS its packets take the covering route, which only host c announces.
#
# It needs unprivileged user namespaces, and docker or podman once, to fetch
# FRR (ci/frr.sh).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${ROUTE_FRR_NETNS:-}" != 1 ]; then
  "$ROOT/ci/frr.sh" fetch >/dev/null
  exec unshare -Urnm env ROUTE_FRR_NETNS=1 "$0" "$@"
fi
. "$ROOT/ci/veth-hosts.sh"
lane_cleanup() {
  local i
  for i in r b c; do [ ! -d "$WORK/$i" ] || ci/frr.sh end "$WORK/$i"; done
}

# peer <host> <AS> <router IPv4> <router IPv6> <IPv4 networks> <IPv6 networks>;
# a network is <prefix>[=<times its AS is prepended>]
peer() {
  local h=$1 as=$2 v n all
  mkdir -p "$WORK/$h/etc"
  {
    echo "debug bgp neighbor-events"
    echo "route-map P0 permit 10"
    printf 'route-map P%s permit 10\n set as-path prepend %s\nexit\n' 1 "$as" 2 "$as $as"
    echo "router bgp $as
 bgp router-id 10.0.0.$((as - 65000))
 no bgp ebgp-requires-policy
 no bgp network import-check
 no bgp default ipv4-unicast
 timers bgp 1 3
 neighbor $3 remote-as 65001
 neighbor $4 remote-as 65001
 neighbor $3 advertisement-interval 0
 neighbor $4 advertisement-interval 0
 neighbor $3 timers connect 1
 neighbor $4 timers connect 1"
    for v in 4 6; do
      echo " address-family ipv$v unicast"
      if [ $v = 4 ]; then echo "  neighbor $3 activate"; all=$5; else echo "  neighbor $4 activate"; all=$6; fi
      for n in $all; do echo "  network ${n%=*} route-map P$([[ $n = *=* ]] && echo "${n#*=}" || echo 0)"; done
      echo " exit-address-family"
    done
  } >"$WORK/$h/etc/frr.conf"
}
peer b 65002 198.51.100.1 2001:db8:2::1 "10.9.0.0/16=1 10.9.1.128/25 10.9.3.0/24" \
  "2001:db8:9::/48=1 2001:db8:9:1:8000::/65 2001:db8:9:3::/64"
peer c 65003 203.0.113.1 2001:db8:3::1 "10.9.0.0/16=2 10.9.1.0/24 10.9.1.129/32 10.9.2.0/23 10.9.3.0/24" \
  "2001:db8:9::/48=2 2001:db8:9:1::/64 2001:db8:9:1:8000::1/128 2001:db8:9:2::/63 2001:db8:9:3::/64"
mkdir -p "$WORK/r/etc"
{
  echo "debug bgp neighbor-events
router bgp 65001
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 bgp bestpath as-path multipath-relax
 timers bgp 1 3"
  for n in 198.51.100.2=65002 2001:db8:2::2=65002 203.0.113.2=65003 2001:db8:3::2=65003; do
    echo " neighbor ${n%=*} remote-as ${n#*=}
 neighbor ${n%=*} advertisement-interval 0
 neighbor ${n%=*} passive" # the hosts connect, every second: no collisions
  done
  echo " address-family ipv4 unicast
  neighbor 198.51.100.2 activate
  neighbor 203.0.113.2 activate
  maximum-paths 2
 exit-address-family
 address-family ipv6 unicast
  neighbor 2001:db8:2::2 activate
  neighbor 2001:db8:3::2 activate
  maximum-paths 2
 exit-address-family"
} >"$WORK/r/etc/frr.conf"

ci/frr.sh new "$WORK/r" $$
ci/frr.sh new "$WORK/b" "${HOST_PIDS[1]}"
ci/frr.sh new "$WORK/c" "${HOST_PIDS[2]}"
ci/frr.sh start "$WORK/r" mgmtd zebra bgpd
# zebra tells a peer its link-local address, which it then announces too.
ci/frr.sh start "$WORK/b" zebra bgpd
ci/frr.sh start "$WORK/c" zebra bgpd

arm() { # arm <name>: the same packets and BGP events, whoever forwards
  echo "=== $1"
  python3 ci/route-veth.py wait "$HOSTS" 30
  python3 ci/route-veth.py matrix "$HOSTS" "$WORK/$1.json"
  python3 ci/route-frr.py events "$HOSTS" "$WORK"
  python3 ci/route-frr.py restart "$HOSTS" "$WORK"
  python3 ci/route-frr.py equal "$HOSTS" "$1"
  ping_router "$1"
}

kernel_forwards 1
arm linux
bess_start
arm bess

echo "=== comparison"
python3 ci/route-veth.py compare "$WORK/linux.json" "$WORK/bess.json"
bess_stop
echo "route-frr: ok"
