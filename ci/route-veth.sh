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
#   - a route moved to a gateway never resolved before: Linux queues, BESS drops
#     until its first solicitation is answered; the loss is counted and bounded;
#   - the router's own addresses answer ping once in both arms.
#
# It measures no speed: a veth's rate says nothing about the datapath's.
# It needs a user network namespace (unshare -Urn), not root.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${ROUTE_VETH_NETNS:-}" != 1 ]; then
  exec unshare -Urn env ROUTE_VETH_NETNS=1 "$0" "$@"
fi
ip link set lo up
. "$ROOT/ci/bess-env.sh"
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
WORK=$(mktemp -d "$TMPDIR/upf-route-veth-XXXXXX")
export GLOG_log_dir=$WORK
PLUG=${PLUG:-$ROOT/datapath/build}
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}
BRIDGE_PID=""
HOST_PIDS=()
cleanup() {
  local rc=$?
  [ -z "$BRIDGE_PID" ] || { kill "$BRIDGE_PID" 2>/dev/null || true; wait "$BRIDGE_PID" 2>/dev/null || true; }
  bessd_stop
  [ "${#HOST_PIDS[@]}" = 0 ] || kill "${HOST_PIDS[@]}" 2>/dev/null || true
  [ "$rc" = 0 ] || echo "route-veth: failed ($rc); logs in $WORK" >&2
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
fail() { echo "route-veth: $*" >&2; exit 1; }

cd "$ROOT"
"$GO" build -o "$WORK/routebridge" github.com/krsna1729/bess/sdk/go/cmd/routebridge

# host <h> <router IPv4> <host IPv4> <router IPv6> <host IPv6> <mtu>
host() {
  local h=$1 pid
  unshare -n sleep infinity &
  pid=$!
  HOST_PIDS+=("$pid")
  for _ in $(seq 1 100); do
    [ "$(readlink "/proc/$pid/ns/net")" != "$(readlink /proc/self/ns/net)" ] && break
    sleep 0.02
  done
  ip link add "r$h" address "02:00:00:00:0$h:01" mtu "$6" type veth \
    peer name "h$h" address "02:00:00:00:0$h:02" mtu "$6" netns "$pid"
  # Reverse-path checks are the kernel's policy, not forwarding.
  echo 0 >"/proc/sys/net/ipv4/conf/r$h/rp_filter"
  ip addr add "$2/24" dev "r$h"
  ip addr add "$4/64" dev "r$h" nodad
  # A link-local address is ready at once, on both ends.
  echo 0 >"/proc/sys/net/ipv6/conf/r$h/accept_dad"
  ip link set "r$h" up
  nsenter -t "$pid" -n sh -c "echo 0 >/proc/sys/net/ipv6/conf/h$h/accept_dad && ip addr add $3/24 dev h$h && ip addr add $5/64 dev h$h nodad && ip link set h$h up"
}
host a 192.0.2.1 192.0.2.2 2001:db8:1::1 2001:db8:1::2 1500
host b 198.51.100.1 198.51.100.2 2001:db8:2::1 2001:db8:2::2 1500
host c 203.0.113.1 203.0.113.2 2001:db8:3::1 2001:db8:3::2 1400
# A second gateway address on host c, for a route to move to.
nsenter -t "${HOST_PIDS[2]}" -n sh -c "ip addr add 203.0.113.3/24 dev hc && ip addr add 2001:db8:3::3/64 dev hc nodad"
HOSTS=$(IFS=,; echo "${HOST_PIDS[*]}")
echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter
# Every ICMP error the oracle owes is sent.
echo 0 >/proc/sys/net/ipv4/icmp_ratelimit
echo 0 >/proc/sys/net/ipv6/icmp/ratelimit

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

kernel_forwards() { # kernel_forwards <0|1>
  echo "$1" >/proc/sys/net/ipv4/ip_forward
  echo "$1" >/proc/sys/net/ipv6/conf/all/forwarding
}
arm() { # arm <name> <ms a new gateway may lose>: the same packets, whoever forwards
  local addr out
  echo "=== $1"
  python3 ci/route-veth.py wait "$HOSTS" 15
  python3 ci/route-veth.py matrix "$HOSTS" "$WORK/$1.json"
  python3 ci/route-veth.py changes "$HOSTS"
  python3 ci/route-veth.py gateway "$HOSTS" "$2"
  for addr in 192.0.2.1 2001:db8:1::1; do
    out=$(nsenter -t "${HOST_PIDS[0]}" -n ping -c 3 -i 0.2 -W 2 "$addr") || fail "$1: $addr does not answer ping: $out"
    grep -q ' 3 received' <<<"$out" && ! grep -q 'DUP\|duplicates' <<<"$out" || fail "$1: ping $addr: $out"
  done
  echo "ok: $1: the router's own addresses answer ping, once"
}

kernel_forwards 1
arm linux 0

kernel_forwards 0
# With no route for a packet, IPv6 answers even while it does not forward. The
# answer would be the kernel's, not BESS's: drop it behind the main table.
ip -6 route add blackhole default table 100
ip -6 rule add pref 40000 table 100
python3 ci/route-veth.py silent "$HOSTS"
echo "ok: with the kernel's forwarding off nothing crosses the router"
bessd_start "$WORK/bessd.log" "$WORK/bessd.pid" || exit 1
bessd_wait 60 0.5 || fail "the daemon did not come up"
python3 ci/route-veth.py graph "$WORK/graph.yaml"
bessd_apply "$WORK/graph.yaml"
"$WORK/routebridge" -bess "$SERVER" -router rt -first-id 1 -last-id 32 \
  -iface ra=1 -iface rb=2 -iface rc=3 -resync 1s >"$WORK/bridge.log" 2>&1 &
BRIDGE_PID=$!
arm bess 500
kill -0 "$BRIDGE_PID" 2>/dev/null || fail "the bridge exited: $(tail -5 "$WORK/bridge.log")"

echo "=== comparison"
python3 ci/route-veth.py compare "$WORK/linux.json" "$WORK/bess.json"
kill -TERM "$BRIDGE_PID"
rc=0
wait "$BRIDGE_PID" || rc=$?
BRIDGE_PID=""
[ "$rc" = 0 ] || fail "the bridge exited $rc on SIGTERM"
check_clean_shutdown "$BESSD_PID"
BESSD_PID=""
kill "${HOST_PIDS[@]}"
HOST_PIDS=()
echo "route-veth: ok"
rm -rf "$WORK"
