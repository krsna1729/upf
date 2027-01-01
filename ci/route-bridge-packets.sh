#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# upfd -route-bridge on the graphs an appliance is deployed with
# (deploy/appliance.yaml, deploy/session-major.yaml), under user traffic. Only
# their ports are replaced: N3 and N6 are veths here. Two PFCP sessions, one
# with an IPv4 and one with an IPv6 gNB, each get a packet a millisecond while
# Linux's routes change, and ci/route-bridge-packets.py, which plays every
# gateway, sees which one each packet was sent to:
#
#   - with no Linux route, the graph's own default gateway;
#   - a route that appears, moves to another gateway and is withdrawn: no packet
#     is lost or repeated, though each gateway answers ARP or ND late;
#   - a gateway that never answers: the old one is used for about 2 s longer, then
#     packets are dropped until the route names one that answers;
#   - the same for the inner router and uplink packets, with the graph set to
#     route by destination.
#
# ci/route-bridge.sh checks what is written to the router, on all targets. It
# needs a user network namespace (unshare -Urn), not root.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${ROUTE_BRIDGE_NETNS:-}" != 1 ]; then
  exec unshare -Urn env ROUTE_BRIDGE_NETNS=1 "$0" "$@"
fi
ip link set lo up
. "$ROOT/ci/bess-env.sh"
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
WORK=$(mktemp -d "$TMPDIR/upf-rp-XXXXXX")
# As ci/route-bridge.sh: DPDK's sockets go here, not to one path in /tmp.
export GLOG_log_dir=$WORK RUNTIME_DIRECTORY=$WORK
telemetry=$WORK/dpdk/rte/dpdk_telemetry.v2 # sun_path holds 107 bytes
[ "$(LC_ALL=C; echo "${#telemetry}")" -le 107 ] ||
  { echo "route-bridge-packets: socket path $telemetry is too long; set a shorter TMPDIR" >&2; exit 1; }
PLUG=${PLUG:-$ROOT/datapath/build}
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}
UPFD_PID="" N4BENCH_PID="" HOST_PID=""
stop() { # stop <pid>
  [ -n "$1" ] || return 0
  kill -TERM "$1" 2>/dev/null || true
  for _ in $(seq 1 50); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}
cleanup() {
  local rc=$?
  stop "$N4BENCH_PID"
  stop "$UPFD_PID"
  bessd_stop
  [ -z "$HOST_PID" ] || kill -KILL "$HOST_PID" 2>/dev/null || true
  if [ "$rc" != 0 ]; then
    echo "route-bridge-packets: ${RUN:-}: failed ($rc); logs in $WORK" >&2
    tail -n 15 "$WORK"/upfd.log "$WORK"/n4bench.log >&2 2>/dev/null || true
  fi
}
trap cleanup EXIT

cd "$ROOT"
"$GO" build -o "$WORK/upfd" ./cmd/upfd
"$GO" build -o "$WORK/n4bench" ./cmd/n4bench

# The gateways' side of both links. The router's side carries the graph's MACs
# and addresses: Linux needs the addresses to accept a gateway.
unshare -n sleep infinity &
HOST_PID=$!
for _ in $(seq 1 100); do
  [ "$(readlink "/proc/$HOST_PID/ns/net")" = "$(readlink /proc/self/ns/net)" ] || break
  sleep 0.02
done
link() { # link <name> <MAC> <address>...
  local name=$1 mac=$2 a
  shift 2
  ip link add "r$name" address "$mac" type veth peer name "h$name" netns "$HOST_PID"
  for a in "$@"; do ip addr add "$a" dev "r$name" $([[ $a != *:* ]] || echo nodad); done
  ip link set "r$name" up
  nsenter -t "$HOST_PID" -n ip link set "h$name" up
}
link n3 02:00:00:00:03:01 192.0.2.1/24 2001:db8:1::1/64
link n6 02:00:00:00:06:01 192.0.2.2/24

# One bridge on the graph as shipped, then one for each router in one upfd.
for RUN in "appliance transport" "appliance inner transport" "session-major transport" "session-major inner transport"; do
  read -r graph sides <<<"$RUN"
  bessd_start "$WORK/bessd.log" "$WORK/bessd.pid" || exit 1
  bessd_wait 60 0.5 || { tail -20 "$WORK/bessd.log" >&2; exit 1; }
  python3 ci/route-bridge-packets.py render "deploy/$graph.yaml" "${sides%% *}" "$WORK/em" "$WORK/graph.yaml"
  bessd_apply "$WORK/graph.yaml"
  bridges=(-route-bridge "module=upf,router=transport,ids=1024-1100,domain=1,iface=rn3:1")
  [ "$sides" = transport ] || bridges+=(-route-bridge "module=upf,router=inner,ids=1024-1100,domain=0,iface=rn6:1")
  "$WORK/upfd" -n4 "127.0.0.1:$N4_PORT" -node-id 127.0.0.1 -bess "$SERVER" -gtpu-path-monitor off \
    -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1,ipv6=2001:db8:1::1" \
    "${bridges[@]}" >"$WORK/upfd.log" 2>&1 &
  UPFD_PID=$!
  for _ in $(seq 1 100); do grep -q 'n4 listening' "$WORK/upfd.log" && break; sleep 0.1; done
  "$WORK/n4bench" -upf "127.0.0.1:$N4_PORT" -mode establish -sessions 2 -workers 1 -fteid 0x1000 \
    -ue-pool 10.45.0.0/16 -gnb 10.20.30.2,2001:db8:20::2 -n3 192.0.2.1 -hold 1h >"$WORK/n4bench.log" 2>&1 &
  N4BENCH_PID=$!
  for _ in $(seq 1 100); do grep -q '^holding the association' "$WORK/n4bench.log" && break; sleep 0.1; done
  grep -q '^holding the association' "$WORK/n4bench.log" || { echo "no sessions" >&2; exit 1; }
  echo "=== $RUN"
  for side in $sides; do python3 ci/route-bridge-packets.py run "$side" "$HOST_PID"; done
  stop "$N4BENCH_PID"
  N4BENCH_PID=""
  stop "$UPFD_PID"
  UPFD_PID=""
  check_clean_shutdown "$BESSD_PID"
  BESSD_PID=""
done
echo "route-bridge-packets: ok: both appliances, transport, and inner with transport"
rm -rf "$WORK"
