#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# The Linux handoff (docs/linux-handoff.md): what reaches the UPF's own N3, N9 and N6
# addresses and is not GTP-U goes to a Linux interface, on the shipped graphs
# (deploy/upf.yaml, deploy/appliance.yaml, deploy/session-major.yaml), and what
# Linux sends leaves by the UPF's port. A Linux host is the router on each link.
# ci/linux-handoff.py adds the handoff to the graph and checks:
#
#   - IPv4 and IPv6 ping both ways, and to Linux's own link-local address;
#   - a TCP connection to port 179 (BGP) each way, and a megabyte over it;
#   - a BFD packet (UDP 3784) each way, its TTL still 255 (RFC 5881 5);
#   - multicast reaches each interface of its wire, once;
#   - GTP-U, its fragments and other hosts' packets never reach Linux;
#   - nor does a frame on a VLAN no interface has;
#   - BGP packets from off the link do not take the room of the peer's;
#   - a punt gate that user traffic leaves by is refused;
#   - a flood at the UPF's address reaches Linux at the graph's rate, and no
#     user packet beside it is lost, repeated or changed, nor a BFD packet lost.
#
# It needs a user network namespace (unshare -Urn), not root.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${LINUX_HANDOFF_NETNS:-}" != 1 ]; then
  exec unshare -Urn env LINUX_HANDOFF_NETNS=1 "$0" "$@"
fi
ip link set lo up
. "$ROOT/ci/bess-env.sh"
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
WORK=$(mktemp -d "$TMPDIR/upf-lx-XXXXXX")
# As ci/route-bridge.sh: DPDK's sockets go here, not to one path in /tmp.
export GLOG_log_dir=$WORK RUNTIME_DIRECTORY=$WORK
telemetry=$WORK/dpdk/rte/dpdk_telemetry.v2 # sun_path holds 107 bytes
[ "$(LC_ALL=C; echo "${#telemetry}")" -le 107 ] ||
  { echo "linux-handoff: socket path $telemetry is too long; set a shorter TMPDIR" >&2; exit 1; }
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
    echo "linux-handoff: ${graph:-}: failed ($rc); logs in $WORK" >&2
    tail -n 15 "$WORK"/upfd.log "$WORK"/n4bench.log >&2 2>/dev/null || true
  fi
}
trap cleanup EXIT
counters() { # where a packet was lost: each link, port, pool and module of its path
  local ctl=("$STAGE/bin/bessctl" -s "$SERVER") d
  for d in n3 n6; do
    nsenter -t "$HOST_PID" -n ip -s link show "host-$d"
    ip -s link show "port-$d"
  done
  "${ctl[@]}" ports || true
  "${ctl[@]}" pools || true
  [ "$graph" = upf ] || "${ctl[@]}" action upf get_drops -o yaml | grep -B1 count || true
  echo "softnet_stat (processed dropped time_squeeze):"
  cut -d' ' -f1-3 /proc/net/softnet_stat
}

cd "$ROOT"
"$GO" build -o "$WORK/upfd" ./cmd/upfd
"$GO" build -o "$WORK/n4bench" ./cmd/n4bench

unshare -n sleep infinity &
HOST_PID=$!
for _ in $(seq 1 100); do
  [ "$(readlink "/proc/$HOST_PID/ns/net")" = "$(readlink /proc/self/ns/net)" ] || break
  sleep 0.02
done
# The wires: port-* is the UPF's NIC, host-* the router's.
for wire in n3 n6; do
  ip link add "port-$wire" type veth peer name "host-$wire" netns "$HOST_PID"
  ip link set "port-$wire" up
  nsenter -t "$HOST_PID" -n ip link set "host-$wire" up
done
peer() { nsenter -t "$HOST_PID" -n ip addr add "$2" dev "host-$1" $([[ $2 != *:* ]] || echo nodad); }
for a in 192.0.2.2/24 2001:db8:1::2/64 203.0.113.2/24 2001:db8:9::2/64; do peer n3 "$a"; done
for a in 198.51.100.2/24 2001:db8:6::2/64; do peer n6 "$a"; done
# The UPF's interfaces as Linux has them: TAPs bessd made for the graph UPF, and
# for an appliance veths whose other ends, bess-*, are the handoff's ports.
linux() { # linux <name> <MAC> <address>...
  local name=$1 mac=$2 a
  shift 2
  if [ "$graph" != upf ]; then
    ip link add "upf-$name" address "$mac" type veth peer name "bess-$name"
    ip link set "bess-$name" up
  fi
  for a in "$@"; do ip addr add "$a" dev "upf-$name" $([[ $a != *:* ]] || echo nodad); done
  ip link set "upf-$name" up
}
interfaces() {
  linux n3 02:00:00:00:03:01 192.0.2.1/24 2001:db8:1::1/64
  linux n9 02:00:00:00:09:01 203.0.113.1/24 2001:db8:9::1/64
  linux n6 02:00:00:00:06:01 198.51.100.1/24 2001:db8:6::1/64
  python3 ci/linux-handoff.py checksums "$HOST_PID"
}

# A TAP loses its carrier with its wire's link, keeps its addresses, and works again after.
carrier() { # carrier <LOWER_UP or NO-CARRIER> <name>...
  local want=$1 name
  shift
  for name in "$@"; do
    for _ in $(seq 1 40); do
      ! ip link show dev "upf-$name" | grep -qw -- "$want" || continue 2
      sleep 0.05
    done
    echo "upf-$name is not $want: $(ip link show dev "upf-$name")" >&2
    exit 1
  done
}
link_state() {
  local before
  before=$(ip -o addr show dev upf-n3)
  carrier LOWER_UP n3 n9 n6
  ip link set port-n3 down
  carrier NO-CARRIER n3 n9
  carrier LOWER_UP n6
  [ "$(ip -o addr show dev upf-n3)" = "$before" ] || { echo "upf-n3 lost an address with its link" >&2; exit 1; }
  ip link set port-n3 up
  carrier LOWER_UP n3 n9
  nsenter -t "$HOST_PID" -n ping -n -c3 -i0.2 -W2 192.0.2.1 >/dev/null || { echo "192.0.2.1 is not reached after its link came back" >&2; exit 1; }
  echo "ok: upf-n3 and upf-n9 lose their carrier with the wire's link, and upf-n6 keeps its own"
}

for graph in upf appliance session-major; do
  [ "$graph" = upf ] || ip link show upf-n3 >/dev/null 2>&1 || interfaces
  bessd_start "$WORK/bessd.log" "$WORK/bessd.pid" || exit 1
  bessd_wait 60 0.5 || { tail -20 "$WORK/bessd.log" >&2; exit 1; }
  python3 ci/linux-handoff.py render "deploy/$graph.yaml" "$WORK/em" "$WORK/graph.yaml"
  bads=(interface class)
  [ "$graph" != upf ] || bads=()
  for bad in "${bads[@]}"; do # a punt gate that user traffic leaves by
    python3 ci/linux-handoff.py render "deploy/$graph.yaml" "$WORK/em" "$WORK/bad.yaml" "$bad"
    if "$STAGE/bin/bessctl" -s "$SERVER" apply "$WORK/bad.yaml" >"$WORK/bad.log" 2>&1 ||
        ! grep -q 'is also an output_gate of user traffic' "$WORK/bad.log"; then
      echo "a punt_gate shared with an $bad's output gate was not refused:" >&2
      cat "$WORK/bad.log" >&2
      exit 1
    fi
  done
  bessd_apply "$WORK/graph.yaml"
  [ "$graph" != upf ] || interfaces
  "$WORK/upfd" -n4 "127.0.0.1:$N4_PORT" -node-id 127.0.0.1 -bess "$SERVER" -gtpu-path-monitor off \
    -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1" \
    >"$WORK/upfd.log" 2>&1 &
  UPFD_PID=$!
  for _ in $(seq 1 100); do grep -q 'n4 listening' "$WORK/upfd.log" && break; sleep 0.1; done
  "$WORK/n4bench" -upf "127.0.0.1:$N4_PORT" -mode establish -sessions 1 -workers 1 -fteid 0x1000 \
    -ue-pool 10.45.0.0/16 -gnb 10.20.30.2 -n3 192.0.2.1 -hold 1h >"$WORK/n4bench.log" 2>&1 &
  N4BENCH_PID=$!
  for _ in $(seq 1 100); do grep -q '^holding the association' "$WORK/n4bench.log" && break; sleep 0.1; done
  grep -q '^holding the association' "$WORK/n4bench.log" || { echo "no session" >&2; exit 1; }
  echo "=== $graph"
  python3 ci/linux-handoff.py run "$HOST_PID" || { counters >&2; exit 1; }
  [ "$graph" != upf ] || link_state
  stop "$N4BENCH_PID"
  N4BENCH_PID=""
  stop "$UPFD_PID"
  UPFD_PID=""
  check_clean_shutdown "$BESSD_PID"
  BESSD_PID=""
done
echo "linux-handoff: ok: all three targets"
rm -rf "$WORK"
