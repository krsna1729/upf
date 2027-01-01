#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# upfd -route-bridge on the UPF's transport routers: the graph UPF's
# rt_transport and both appliances' transport router. BESS tests the bridge
# itself, with packets (its tests/routing). Each run mirrors the main
# Linux table of a private network namespace into domain 1, then into 1 and 2
# with a bridge each, and checks, IPv4
# and IPv6:
#
#   - routes via gateways on two interfaces are installed with their bindings;
#   - a route keeps its old gateway while a new one does not answer, for about
#     2 s, and moves at once to one that does (ARP, the appliances only; BESS
#     tests its Router);
#   - a replaced gateway moves, a deleted route falls back to the graph's own
#     default, and a Linux default route never overwrites that default;
#   - a multipath route is a group of its weighted gateways, a changed set is
#     another group, and a set of one a plain route;
#   - a graph reapply, which resets the router's tables, is repaired by the
#     next resync;
#   - a restarted bridge adopts its ids and withdraws what Linux deleted while
#     it was down;
#   - two bridges on the one router, N3's domain and N9's, each take the routes
#     of their own interface and repair them after a reapply;
#   - nothing else in the graph changes (the session tables included);
#   - on the appliances, internal/routetarget's defaults are the capacities
#     the daemon states (TestLiveCapacitiesMatchTheDaemon);
#   - a bridge whose ids overlap the graph's own hop, that owns more groups than
#     the router has, or that maps a router
#     interface the router does not resolve on, is refused at start;
#   - every owned binding and group is named by a route (no orphans), on the interface
#     Linux uses.
#
# It needs a user network namespace (unshare -Urn), not root.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ "${ROUTE_BRIDGE_NETNS:-}" != 1 ]; then
  exec unshare -Urn env ROUTE_BRIDGE_NETNS=1 "$0" "$@"
fi
ip link set lo up
. "$ROOT/ci/bess-env.sh"
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
WORK=$(mktemp -d "$TMPDIR/upf-rb-XXXXXX")
export GLOG_log_dir=$WORK
# DPDK's runtime directory. Without it a bessd that is uid 0 only in its
# namespace puts its telemetry socket at one fixed path in /tmp, and a second
# bessd, or one after a crash, does not start.
export RUNTIME_DIRECTORY=$WORK
telemetry=$WORK/dpdk/rte/dpdk_telemetry.v2 # sun_path holds 107 bytes
[ "$(LC_ALL=C; echo "${#telemetry}")" -le 107 ] ||
  { echo "route-bridge: socket path $telemetry is too long; set a shorter TMPDIR" >&2; exit 1; }
PLUG=${PLUG:-$ROOT/datapath/build}
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}
BESSCTL=$STAGE/bin/bessctl
BRIDGE_PID="" ANSWER_PID=""
cleanup() {
  local rc=$?
  [ -z "$ANSWER_PID" ] || kill "$ANSWER_PID" 2>/dev/null || true
  if [ -n "$BRIDGE_PID" ]; then
    # A stopped child ignores SIGTERM until it is resumed.
    kill -CONT "$BRIDGE_PID" 2>/dev/null || true
    kill -TERM "$BRIDGE_PID" 2>/dev/null || true
    for _ in $(seq 1 50); do kill -0 "$BRIDGE_PID" 2>/dev/null || break; sleep 0.1; done
    kill -KILL "$BRIDGE_PID" 2>/dev/null || true
    wait "$BRIDGE_PID" 2>/dev/null || true
  fi
  bessd_stop
  [ "$rc" = 0 ] || echo "route-bridge: failed ($rc); logs in $WORK" >&2
}
trap cleanup EXIT
fail() {
  echo "route-bridge: ${TARGET:-}: $*" >&2
  [ -f "$WORK/bridge.log" ] && tail -20 "$WORK/bridge.log" >&2
  exit 1
}

cd "$ROOT"
"$GO" build -o "$WORK/upfd" ./cmd/upfd

ip link add d1 type dummy
ip link add d2 type dummy
for d in d1 d2; do ip link set "$d" up; done
ip addr add 192.0.2.1/24 dev d1
ip addr add 2001:db8:1::1/64 dev d1 nodad
ip addr add 192.0.2.3/24 dev d2
ip addr add 2001:db8:9::1/64 dev d2 nodad

OWN_FIRST=1024 OWN_LAST=1100
snapshot() { "$BESSCTL" -s "$SERVER" get -o json 2>/dev/null; }
routes() { snapshot | python3 ci/route-bridge.py routes "$TABLES" "$OWN_FIRST" "$OWN_LAST" "${1:-1}"; }
neighbors() { "$BESSCTL" -s "$SERVER" action "$MODULE" "$1" | python3 ci/route-bridge.py neighbors; }
rest() { snapshot | python3 ci/route-bridge.py rest "$TABLES" "$OWN_FIRST" "$OWN_LAST"; }
expect() { # expect <what> <routes> [<domain>]: the router's domain, 1 by default, within 5 s
  local got want
  want=$(tr -s ' ' '\n' <<<"$2" | sed '/^$/d' | LC_ALL=C sort | paste -sd' ')
  for _ in $(seq 1 50); do
    got=$(routes "${3:-1}")
    [ "$got" = "$want" ] && { echo "ok: $TARGET: $1"; return 0; }
    sleep 0.1
  done
  fail "$1: router holds '$got', want '$want'"
}
start_bridge() { # start_bridge <first-last> [<d2's router interface> [<groups>]]
  run_upfd "$(bridge 1 "$1"),iface=d1:1,iface=d2:${2:-2},groups=${3:-1-4}"
}
bridge() { # bridge <domain> <first-last>
  echo "module=$MODULE${SIDE:+,router=$SIDE},domain=$1,ids=$2,resync=1s"
}
run_upfd() { # run_upfd <bridge>...
  local b flags=()
  for b in "$@"; do flags+=(-route-bridge "$b"); done
  "$WORK/upfd" -n4 "127.0.0.1:$N4_PORT" -node-id 127.0.0.1 -bess "$SERVER" -gtpu-path-monitor off \
    -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1" \
    -metrics "127.0.0.1:$METRICS_PORT" \
    "${flags[@]}" \
    >"$WORK/bridge.log" 2>&1 &
  BRIDGE_PID=$!
}
refused() { # refused <what> <log text> <start_bridge args...>: exits nonzero at start
  local what=$1 text=$2 rc=0
  shift 2
  start_bridge "$@"
  for _ in $(seq 1 100); do kill -0 "$BRIDGE_PID" 2>/dev/null || break; sleep 0.1; done
  if kill -0 "$BRIDGE_PID" 2>/dev/null; then
    kill -9 "$BRIDGE_PID"
    wait "$BRIDGE_PID" || true
    BRIDGE_PID=""
    fail "$what: still running after 10 s"
  fi
  wait "$BRIDGE_PID" || rc=$?
  BRIDGE_PID=""
  [ "$rc" != 0 ] && grep -q "$text" "$WORK/bridge.log" || fail "$what: not refused (exit $rc)"
  echo "ok: $TARGET: $what is refused"
}
stop_bridge() {
  kill -TERM "$BRIDGE_PID"
  local rc=0
  wait "$BRIDGE_PID" || rc=$?
  BRIDGE_PID=""
  [ "$rc" = 0 ] || fail "the bridge exited $rc on SIGTERM"
}

metrics() {
  python3 -c 'import sys, urllib.request; print(urllib.request.urlopen(sys.argv[1]).read().decode())' \
    "http://127.0.0.1:$METRICS_PORT/metrics" | grep '^upf_route_bridge_' | tr '\n' ' '
}

DEFAULTS="0.0.0.0/0=static1 ::/0=static1"
METRICS_PORT=$(free_port)
for TARGET in graph appliance session-major; do
  case "$TARGET" in
    graph) FIXTURE=deploy/session-path.yaml MODULE=rt_transport SIDE= ;;
    appliance) FIXTURE=deploy/session-path-appliance.yaml MODULE=upf SIDE=transport ;;
    session-major) FIXTURE=deploy/session-path-session-major.yaml MODULE=upf SIDE=transport ;;
  esac
  bessd_start "$WORK/bessd-$TARGET.log" "$WORK/bessd.pid" || exit 1
  bessd_wait 60 0.5 || fail "the daemon did not come up"
  # Sockets are the base path plus ".<domain>"; sun_path holds 107 bytes.
  marker=$WORK/m-$BESS_PORT.sock
  [ "$(LC_ALL=C; echo "${#marker}")" -le 100 ] || fail "socket path $marker is too long; set a shorter TMPDIR"
  sed "s|/tmp/upf-end-marker.sock|$marker|" "$FIXTURE" >"$WORK/fixture.yaml"
  TABLES=$(python3 ci/route-bridge.py render "$TARGET" "$WORK/fixture.yaml" "$WORK/graph.yaml")
  bessd_apply "$WORK/graph.yaml"
  expect "the graph's dual-stack default" "$DEFAULTS"
  BEFORE=$(rest)
  if [ -n "$SIDE" ]; then
    # internal/routetarget's copy of the appliance's defaults, against the
    # capacities the running appliance states, for both of its routers.
    for side in transport inner; do
      UPF_BESS_TARGET=$SERVER UPF_ROUTE_TARGET=$MODULE,$side "$GO" test "${GO_TEST_EXEC[@]}" \
        ./internal/routetarget -run '^TestLiveCapacitiesMatchTheDaemon$' -count=1 >"$WORK/capacity.log" 2>&1 ||
        { cat "$WORK/capacity.log" >&2; fail "the $side router's capacities differ from the daemon's"; }
    done
    echo "ok: $TARGET: the adapter's capacities are the daemon's, inner and transport"
  fi
  # The applied graph with its worker placement and the resources the graph
  # lists, for the reapply below.
  "$BESSCTL" -s "$SERVER" get -o yaml >"$WORK/live.yaml" 2>/dev/null
  python3 ci/route-bridge.py manifest "$WORK/live.yaml" "$WORK/graph.yaml" "$WORK/applied.yaml"

  # The graph's static hop is id 1; the router resolves on interfaces 1 and 2.
  refused "a range over the graph's own hop" 'static next hop 1 is inside the owned range' 1-8
  refused "an interface the router does not resolve on" 'router interface 9' "$OWN_FIRST-$OWN_LAST" 9
  refused "more groups than the router has" 'invalid owned group range 1..5' "$OWN_FIRST-$OWN_LAST" 2 1-5

  ip route add 198.51.100.0/24 via 192.0.2.5 dev d1
  ip -6 route add 2001:db8:5::/48 via 2001:db8:1::5 dev d1
  ip route add 203.0.113.0/24 via 192.0.2.4 dev d2
  start_bridge "$OWN_FIRST-$OWN_LAST"
  expect "IPv4 and IPv6 routes on two interfaces" \
    "$DEFAULTS 198.51.100.0/24=192.0.2.5@1 2001:db8:5::/48=2001:db8:1::5@1 203.0.113.0/24=192.0.2.4@2"
  if [ -n "$SIDE" ]; then
    python3 ci/route-bridge.py answer "$marker.relay" 192.0.2.8 02:00:00:00:00:02 &
    ANSWER_PID=$!
    ip route replace 198.51.100.0/24 via 192.0.2.8 dev d1
    began=$(date +%s%N)
    until [[ " $(routes) " == *" 198.51.100.0/24=192.0.2.8@1 "* ]]; do
      [ $(($(date +%s%N) - began)) -lt 1900000000 ] || fail "a gateway that answers was waited for: $(neighbors get_transport_neighbors)"
    done
    took=$((($(date +%s%N) - began) / 1000000))
    # A read that began late would see the end of a 2 s wait.
    [ "$took" -lt 1900 ] || fail "a gateway that answers was used only after $took ms"
    echo "ok: $TARGET: a gateway that answers is used after $took ms, bessctl's reads included"
    # Nothing answers for the inner one: incomplete, or unreachable between attempts.
    inner=$(neighbors get_neighbors) transport=$(neighbors get_transport_neighbors)
    [[ " $inner" =~ \ 192\.0\.2\.77=(incomplete|unreachable) && $inner != *192.0.2.8=* ]] || fail "get_neighbors says '$inner'"
    [[ " $transport " == *" 192.0.2.8=resolved "* && $transport != *192.0.2.77=* ]] ||
      fail "get_transport_neighbors says '$transport'"
    echo "ok: $TARGET: each router reports its own neighbors"
    kill "$ANSWER_PID"
    wait "$ANSWER_PID" 2>/dev/null || true
    ANSWER_PID=""
  fi
  old=$(routes | tr ' ' '\n' | grep '^198.51.100.0/24=')
  ip route replace 198.51.100.0/24 via 192.0.2.6 dev d1
  began=$(date +%s%N)
  while [ $(($(date +%s%N) - began)) -lt 1200000000 ]; do
    [[ " $(routes) " == *" $old "* ]] || fail "a gateway that does not answer was not waited for: $(routes)"
  done
  echo "ok: $TARGET: a route keeps its gateway while the new one does not answer"
  ip -6 route replace 2001:db8:5::/48 via 2001:db8:1::6 dev d1
  expect "replaced gateways" \
    "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1 203.0.113.0/24=192.0.2.4@2"
  ip route add default via 192.0.2.2 dev d1
  ip -6 route add default via 2001:db8:1::2 dev d1
  ip route del 203.0.113.0/24
  expect "a deleted route falls back; Linux defaults collide, never replace" \
    "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1"
  ip route add 203.0.113.0/24 nexthop via 192.0.2.5 dev d1 weight 1 nexthop via 192.0.2.4 dev d2 weight 2
  ip -6 route add 2001:db8:6::/48 nexthop via 2001:db8:1::5 dev d1 nexthop via 2001:db8:9::7 dev d2
  expect "multipath routes are weighted groups" "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1 \
203.0.113.0/24=192.0.2.5@1+192.0.2.4@2+192.0.2.4@2 2001:db8:6::/48=2001:db8:1::5@1+2001:db8:9::7@2"
  ip route replace 203.0.113.0/24 nexthop via 192.0.2.6 dev d1 weight 1 nexthop via 192.0.2.4 dev d2 weight 2
  ip -6 route del 2001:db8:6::/48 via 2001:db8:1::5 dev d1
  MULTI=203.0.113.0/24=192.0.2.6@1+192.0.2.4@2+192.0.2.4@2
  expect "a changed set and a set of one" "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1 \
$MULTI 2001:db8:6::/48=2001:db8:9::7@2"
  ip -6 route del 2001:db8:6::/48
  # Reapplying the graph resets its router's tables to the graph's own
  # routes. The bridge is stopped meanwhile, so the reset is observed; the
  # topology is unchanged, so its next resync puts the mirror back.
  # Linux withdraws one of the reset routes meanwhile: the bridge's erase
  # of it is refused, and it rereads the router instead of retrying it.
  kill -STOP "$BRIDGE_PID"
  "$BESSCTL" -s "$SERVER" apply "$WORK/applied.yaml" >/dev/null
  expect "a graph reapply resets the router" "$DEFAULTS"
  ip route del 198.51.100.0/24
  kill -CONT "$BRIDGE_PID"
  expect "a graph reapply is repaired, without what Linux withdrew meanwhile" \
    "$DEFAULTS $MULTI 2001:db8:5::/48=2001:db8:1::6@1"
  ip route add 198.51.100.0/24 via 192.0.2.6 dev d1
  expect "the route returns" "$DEFAULTS $MULTI 198.51.100.0/24=192.0.2.6@1 2001:db8:5::/48=2001:db8:1::6@1"
  metrics=$(metrics)
  labels="{module=\"$MODULE\",router=\"$SIDE\",domain=\"1\"}"
  for want in "synced$labels 1" "collisions$labels 2" "routes$labels 3" "neighbors$labels 3" "groups$labels 1" \
    "starved$labels 0"; do
    [[ " $metrics" == *" upf_route_bridge_$want "* ]] || fail "metrics say '$metrics', want '$want'"
  done
  echo "ok: $TARGET: upfd's metrics report the mirror and its two collisions"
  stop_bridge
  ip route del 198.51.100.0/24
  ip -6 route add 2001:db8:7::/48 via 2001:db8:9::7 dev d2
  start_bridge "$OWN_FIRST-$OWN_LAST"
  expect "a restarted bridge withdraws what Linux deleted while it was down" \
    "$DEFAULTS $MULTI 2001:db8:5::/48=2001:db8:1::6@1 2001:db8:7::/48=2001:db8:9::7@2"
  stop_bridge
  # A bridge per interface, N3's domain and N9's, on the one router: each takes
  # the routes of its own interface, and neither touches the other's.
  ip route flush table main proto boot
  ip -6 route flush table main proto boot
  ip route add 198.51.100.0/24 via 192.0.2.6 dev d1
  ip route add 203.0.113.0/24 via 192.0.2.4 dev d2
  ip -6 route add 2001:db8:7::/48 via 2001:db8:9::7 dev d2
  ip route add 198.18.0.0/16 nexthop via 192.0.2.7 dev d2 nexthop via 192.0.2.8 dev d2
  NINE=$(routes 2)
  run_upfd "$(bridge 1 1024-1060),iface=d1:1,groups=1-2" "$(bridge 2 1061-1100),iface=d2:2,groups=3-4"
  expect "two bridges: N3's domain has the routes of its interface" "$DEFAULTS 198.51.100.0/24=192.0.2.6@1"
  expect "two bridges: N9's domain has the routes of its interface" "$NINE 203.0.113.0/24=192.0.2.4@2 \
2001:db8:7::/48=2001:db8:9::7@2 198.18.0.0/16=192.0.2.7@2+192.0.2.8@2" 2
  "$BESSCTL" -s "$SERVER" apply "$WORK/applied.yaml" >/dev/null
  expect "two bridges: a graph reapply is repaired in N3's domain" "$DEFAULTS 198.51.100.0/24=192.0.2.6@1"
  expect "two bridges: and in N9's" "$NINE 203.0.113.0/24=192.0.2.4@2 \
2001:db8:7::/48=2001:db8:9::7@2 198.18.0.0/16=192.0.2.7@2+192.0.2.8@2" 2
  ip route replace 203.0.113.0/24 via 192.0.2.5 dev d1
  expect "two bridges: a route moves from N9's interface to N3's" \
    "$DEFAULTS 198.51.100.0/24=192.0.2.6@1 203.0.113.0/24=192.0.2.5@1"
  expect "two bridges: and has left N9's domain" \
    "$NINE 2001:db8:7::/48=2001:db8:9::7@2 198.18.0.0/16=192.0.2.7@2+192.0.2.8@2" 2
  [[ " $(metrics)" == *"routes{module=\"$MODULE\",router=\"$SIDE\",domain=\"2\"} 2 "* ]] ||
    fail "metrics of two bridges: $(metrics)"
  ip route flush table main proto boot
  ip -6 route flush table main proto boot
  expect "two bridges: both withdraw" "$DEFAULTS"
  expect "two bridges: N9's too" "$NINE" 2
  stop_bridge
  AFTER=$(rest)
  [ "$BEFORE" = "$AFTER" ] || fail "the bridge changed resources besides its own routes, groups and bindings"
  echo "ok: $TARGET: nothing else in the graph changed"
  ip route flush table main proto boot
  ip -6 route flush table main proto boot
  check_clean_shutdown "$BESSD_PID"
  BESSD_PID=""
done
echo "route-bridge: ok: all three targets"
rm -rf "$WORK"
