#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Every traffic mode (docs/compliance.md, Modes 1 to 6 and N19) at once through
# the graph UPF and both appliances: the graphs they are deployed with,
# deploy/upf.yaml, deploy/appliance.yaml and deploy/session-major.yaml, with
# their ports replaced by veths, the appliances on every NIC layout; upfd, and an SMF (ci/modesmf) that holds every mode's
# sessions and runs Mode 6's handover. ci/all-modes.py plays every host
# behind the ports and checks each packet: it leaves once, by its own port,
# every byte of it as it must be, or not at all, then or later. Beside the modes:
# IPv6 tunnels on N3 and N9 and packets that fragment in them, a downlink steered
# between two accesses as one goes down, and every gateway changing its MAC address. At each step of Mode 6 every stream of every mode is sent.
#
# Layouts: one NIC shared by MAC or by VLAN, each pair of endpoints on one of two
# NICs, three NICs, and four with every endpoint on two. An appliance input
# serves N6 or N3/N9, so a NIC that has both gets a splitter in front.
#
# The graph UPF runs on the layout deploy/upf.yaml has; its others are other
# graphs, which ci/veth-layouts.sh generates. It needs a user network namespace (unshare -Urn), not root.
#
#   ci/all-modes.sh [layout...]
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${ALL_MODES_NETNS:-}" != 1 ]; then
  exec unshare -Urn env ALL_MODES_NETNS=1 "$0" "$@"
fi
ip link set lo up
. "$ROOT/ci/bess-env.sh"
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
WORK=$(mktemp -d "$TMPDIR/upf-am-XXXXXX")
# As ci/route-bridge.sh: DPDK's sockets go here, not to one path in /tmp.
export GLOG_log_dir=$WORK RUNTIME_DIRECTORY=$WORK
telemetry=$WORK/dpdk/rte/dpdk_telemetry.v2 # sun_path holds 107 bytes
[ "$(LC_ALL=C; echo "${#telemetry}")" -le 107 ] ||
  { echo "all-modes: socket path $telemetry is too long; set a shorter TMPDIR" >&2; exit 1; }
PLUG=${PLUG:-$ROOT/datapath/build}
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}
RUN="" UPFD_PID="" SMF_PID="" HOST_PID=""
stop() { # stop <pid>
  [ -n "$1" ] || return 0
  kill -TERM "$1" 2>/dev/null || true
  for _ in $(seq 1 50); do kill -0 "$1" 2>/dev/null || break; sleep 0.1; done
  kill -KILL "$1" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}
cleanup() {
  local rc=$?
  stop "$SMF_PID"
  stop "$UPFD_PID"
  bessd_stop
  [ -z "$HOST_PID" ] || kill -KILL "$HOST_PID" 2>/dev/null || true
  if [ "$rc" != 0 ]; then
    echo "all-modes: ${RUN:-}: failed ($rc); logs in $WORK" >&2
    tail -n 15 "$WORK"/upfd.log "$WORK"/modesmf.log >&2 2>/dev/null || true
  fi
}
trap cleanup EXIT

cd "$ROOT"
"$GO" build -o "$WORK/upfd" ./cmd/upfd
"$GO" build -o "$WORK/modesmf" ./ci/modesmf

# The hosts' side of every link.
unshare -n sleep infinity &
HOST_PID=$!
for _ in $(seq 1 100); do
  [ "$(readlink "/proc/$HOST_PID/ns/net")" = "$(readlink /proc/self/ns/net)" ] || break
  sleep 0.02
done
sysctl -qw net.ipv6.conf.default.disable_ipv6=1
nsenter -t "$HOST_PID" -n sysctl -qw net.ipv6.conf.default.disable_ipv6=1
connect() { # connect <ports> [<VLAN>...]
  local i v
  for i in 0 1 2 3; do
    ip link del "r$i" 2>/dev/null || true
    [ "$i" -lt "$1" ] || continue
    ip link add "r$i" type veth peer name "h$i" netns "$HOST_PID"
    ip link set "r$i" up promisc on
    nsenter -t "$HOST_PID" -n ip link set "h$i" up
    for v in "${@:2}"; do
      nsenter -t "$HOST_PID" -n ip link add link "h$i" name "h$i.$v" type vlan id "$v"
      nsenter -t "$HOST_PID" -n ip link set "h$i.$v" up
    done
  done
}

one() { # one <graph> <layout> <ports> [<VLAN>...]
  local graph=$1 layout=$2 health=upf/health
  [ "$graph" != upf ] || health=atsss/health
  RUN="$graph $layout"
  echo "=== $RUN"
  connect "${@:3}"
  rm -rf "$WORK/hs"
  mkdir "$WORK/hs"
  bessd_start "$WORK/bessd.log" "$WORK/bessd.pid" || exit 1
  bessd_wait 60 0.5 || { tail -20 "$WORK/bessd.log" >&2; exit 1; }
  python3 ci/all-modes.py render "deploy/$graph.yaml" "$layout" "$WORK/em" "$WORK/graph.yaml"
  bessd_apply "$WORK/graph.yaml"
  "$WORK/upfd" -n4 "127.0.0.1:$N4_PORT" -node-id 127.0.0.1 -bess "$SERVER" -gtpu-path-monitor off \
    -n6-next-hop 1 -n3-next-hop 2 -access-next-hop 2 \
    -instances "name=internet,domain=0,next-hop=1,tunnel-next-hop=3,pool=10.44.0.0/14;name=vn,domain=1,vn-next-hop=5,pool=10.44.0.0/14" \
    -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1,ipv6=2001:db8:1::1;endpoint=2,reference=n9,transport-domain=2,source=core,instance=internet,ipv4=192.0.2.3,ipv6=2001:db8:9::1" \
    >"$WORK/upfd.log" 2>&1 &
  UPFD_PID=$!
  for _ in $(seq 1 100); do grep -q 'n4 listening' "$WORK/upfd.log" && break; sleep 0.1; done
  grep -q 'n4 listening' "$WORK/upfd.log" || { echo "upfd did not start" >&2; exit 1; }
  "$WORK/modesmf" -upf "127.0.0.1:$N4_PORT" -handshake "$WORK/hs" -n3 192.0.2.1 -n9 192.0.2.3 \
    -gnb 10.20.30.1 -gnb2 10.20.30.2 -peer-upf 10.20.40.1 -peer-upf2 10.20.40.2 \
    -n3-v6 2001:db8:1::1 -n9-v6 2001:db8:9::1 -gnb-v6 2001:db8:20::1 -peer-upf-v6 2001:db8:40::1 \
    -bess "$SERVER" -health "$health" >"$WORK/modesmf.log" 2>&1 &
  SMF_PID=$!
  python3 ci/all-modes.py run "$layout" "$HOST_PID" "$WORK/hs"
  wait "$SMF_PID" || { echo "the SMF failed" >&2; exit 1; }
  SMF_PID=""
  stop "$UPFD_PID"
  UPFD_PID=""
  check_clean_shutdown "$BESSD_PID"
  BESSD_PID=""
}
mapfile -t LAYOUTS < <(python3 ci/all-modes.py links)
for layout in "$@"; do
  [[ " ${LAYOUTS[*]%% *} " == *" $layout "* ]] ||
    { echo "all-modes: no such layout: $layout" >&2; exit 2; }
done
for row in "${LAYOUTS[@]}"; do
  read -r layout links <<<"$row"
  [ $# = 0 ] || [[ " $* " == *" $layout "* ]] || continue
  graphs="appliance session-major"
  [ "$layout" != two-n3n9-n6 ] || graphs="upf $graphs"
  for graph in $graphs; do
    # shellcheck disable=SC2086 # a count and VLAN ids
    one "$graph" "$layout" $links
  done
done
[ -n "${RUN:-}" ] || { echo "all-modes: nothing ran" >&2; exit 1; }
echo "all-modes: ok: every mode at once"
rm -rf "$WORK"
