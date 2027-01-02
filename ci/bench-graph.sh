#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# What the deployed graph carries on one worker core: the lab graph of
# deploy/session-path.yaml with one session programmed over N4 (as
# ci/n4-path.sh programs it), the two Sources offering packets, and the two
# directions' delivery counted over a window, with p50/p99/p99.9 latency per
# direction from a Timestamp at ingress and a Measure at egress.
#
# Two things differ from the lab graph, so that the rate is the chains' own:
# the Error Indication and End Marker sources are left out (they send one packet
# per scheduler round, which the printed columns do not count), and the session's
# MBR is above what a core carries, so the uplink is not dropped at its meter but
# runs on through the counter and the Router.
#
#   ci/bench-graph.sh                  # 3 rounds of 5 s
#   ROUNDS=5 SECONDS_RUN=10 ci/bench-graph.sh
#   LATENCY=0 ci/bench-graph.sh        # no Timestamp/Measure: instrumentation control
#
# This is a composition number, not a peak: the packets come from BESS's own
# Source modules, a burst of 32 per scheduler round, so it reports the graph's cost per
# packet on this host -- which is the figure the per-module costs in
# ci/bench-chain.sh compose into. For a NIC-bound number, the same graph on the
# bound ports with TRex is the measurement (docs/design.md's verification plan).
#
# Run it under the host's perf slot if other work matters; a lab run is fine for
# a shape, not for a claim.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/ci/bess-env.sh"
# Scratch under TMPDIR (default build/run), never /tmp (docs/engineering-guide.md).
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
export GLOG_log_dir=${GLOG_log_dir:-$TMPDIR/glog}
mkdir -p "$GLOG_log_dir"
PLUG=${PLUG:-$ROOT/datapath/build}
GRAPH=${GRAPH:-$ROOT/deploy/session-path.yaml}
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}

ROUNDS=${ROUNDS:-3}
SECONDS_RUN=${SECONDS_RUN:-5}
LATENCY=${LATENCY:-1}
case "$LATENCY" in
  0|1) ;;
  *) echo "bench-graph: LATENCY must be 0 or 1" >&2; exit 2 ;;
esac
FTEID=${FTEID:-0x11223344}
UE=${UE:-10.45.0.2}
GNB=${GNB:-10.20.30.2}
N3=${N3:-192.0.2.1}

BESSD=$STAGE/bin/bessd
BESSCTL=$STAGE/bin/bessctl

[ -x "$BESSD" ] || { echo "bench-graph: no bessd at $BESSD (set STAGE)" >&2; exit 1; }
[ -f "$PLUG/libupf_datapath.so" ] || {
  echo "bench-graph: build the plugin first: (cd datapath && ninja -C build)" >&2
  exit 1
}

WORK=$(mktemp -d "$TMPDIR/upf-bench-graph-XXXXXX")
LOG=$WORK/bessd.log
DAEMON_PID=""
UPFD_PID=""
cleanup() {
  [ -n "$UPFD_PID" ] && kill "$UPFD_PID" 2>/dev/null || true
  [ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null || true
  sleep 1
  [ -n "$UPFD_PID" ] && kill -9 "$UPFD_PID" 2>/dev/null || true
  [ -n "$DAEMON_PID" ] && kill -9 "$DAEMON_PID" 2>/dev/null || true
  # Where a failed run's files are: every failure path exits before the end of
  # the script, so the trap is the only place that can say it.
  if [ "${1:-0}" != 0 ] && [ -n "${WORK:-}" ]; then
    echo "== failed run kept: $WORK (the daemon's log and dumps)"
  fi
}
trap 'cleanup $?' EXIT

(cd "$ROOT" && $GO build -o "$WORK/upfd" ./cmd/upfd && $GO build -o "$WORK/n4bench" ./cmd/n4bench)

export LD_LIBRARY_PATH=$STAGE/lib:$DPDK_LIB${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}

echo "upf:    $ROOT ($(cd "$ROOT" && env git rev-parse --short HEAD))"
echo "graph:  $GRAPH"
echo "rounds: $ROUNDS x $SECONDS_RUN s, one worker core"
echo "uptime: $(uptime | sed 's/.*load average/load average/')"

"$BESSD" --mem_backing=normal -skip_root_check -p "$BESS_PORT" -i "$WORK/bessd.pid" \
  -modules="$PLUG" -f >"$LOG" 2>&1 &
DAEMON_PID=$!
for _ in $(seq 1 60); do "$BESSCTL" -s "127.0.0.1:$BESS_PORT" status >/dev/null 2>&1 && break; sleep 0.5; done
"$BESSCTL" -s "127.0.0.1:$BESS_PORT" status >/dev/null 2>&1 || {
  echo "bench-graph: the daemon did not come up; log follows" >&2; tail -20 "$LOG" >&2; exit 1; }
# The graph's marker port on a per-run path: BESS unlinks a path when it binds,
# so a fixed /tmp socket would be taken from any other daemon using it.
MARKER_SOCK=$TMPDIR/m-$BESS_PORT.sock # n4-path's short form: sun_path is 108 bytes
sed "s|/tmp/upf-end-marker.sock|$MARKER_SOCK|" "$GRAPH" >"$WORK/lab.yaml"
python3 - "$WORK/lab.yaml" "$WORK/graph.yaml" <<'PY'
import sys

import yaml

uncounted = {"src_err", "rewrite_err", "src_em", "rewrite_em"}
with open(sys.argv[1]) as f:
    graph = yaml.safe_load(f)
graph["modules"] = [m for m in graph["modules"] if m["name"] not in uncounted]
graph["connections"] = [
    c for c in graph["connections"] if not uncounted & {c["upstream"], c["downstream"]}
]
with open(sys.argv[2], "w") as f:
    yaml.safe_dump(graph, f, sort_keys=False)
PY
if [ "$LATENCY" = 1 ]; then
  python3 "$ROOT/ci/latency-graph.py" "$WORK/graph.yaml" "$WORK/latency.yaml"
  ACTIVE_GRAPH=$WORK/latency.yaml
else
  ACTIVE_GRAPH=$WORK/graph.yaml
fi
"$BESSCTL" -s "127.0.0.1:$BESS_PORT" apply "$ACTIVE_GRAPH" >/dev/null
"$BESSCTL" -s "127.0.0.1:$BESS_PORT" resume >/dev/null

# -urr-interval 0: the benchmark measures session messages, not the report tick.
"$WORK/upfd" -n4 "127.0.0.1:$N4_PORT" -node-id 127.0.0.1 -bess "127.0.0.1:$BESS_PORT" -gtpu-path-monitor off \
  -urr-interval 0 -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=$N3" -log-level warn >"$WORK/upfd.log" 2>&1 &
UPFD_PID=$!
for _ in $(seq 1 20); do
  "$BESSCTL" -s "127.0.0.1:$BESS_PORT" status >/dev/null 2>&1 && sleep 0.25 && break
done
"$WORK/n4bench" -upf "127.0.0.1:$N4_PORT" -mode establish -sessions 1 -workers 1 \
  -fteid "$FTEID" -ue-pool "$UE/32" -gnb "$GNB" -n3 "$N3" -mbr 100000000 -timeout 5s >"$WORK/n4bench.txt" 2>&1 || {
  echo "bench-graph: the establish was refused; logs are $WORK" >&2
  tail -20 "$WORK/n4bench.txt" "$WORK/upfd.log" >&2
  exit 1
}

# pack(): the daemon's output-gate packet count for one module's gate. The
# metric line is name and labels with no space between them
# (bess_gate_packets_total{module="rt",gate="0",direction="out"} 7907), and the
# labels come in map order, so match the pieces rather than a field.
pack() { # pack <module> <gate>
  "$BESSCTL" -s "127.0.0.1:$BESS_PORT" metrics 2>/dev/null | awk -v m="$1" -v g="$2" '
    index($0, "bess_gate_packets_total{") && index($0, "module=\"" m "\"") &&
      index($0, "gate=\"" g "\"") && index($0, "direction=\"out\"") { print $NF }'
}

# latency(): one direction's p50/p99/p99.9 from Measure's get_summary (ns),
# then the count of samples above the 10 ms histogram range.
latency() { # latency <module>
  "$BESSCTL" -s "127.0.0.1:$BESS_PORT" action "$1" get_summary \
    '{"latency_percentiles": [50, 99, 99.9]}' 2>/dev/null |
    python3 -c '
import json, sys
h = json.load(sys.stdin)["latency"]
if int(h.get("count", 0)) == 0:
    sys.exit("bench-graph: no latency samples were measured")
v = h.get("percentile_values_ns", h.get("percentileValuesNs", []))
if len(v) < 3:
    sys.exit(f"bench-graph: expected three latency percentiles, got {v}")
print(" ".join(str(int(x)) for x in v), int(h.get("above_range", 0)))
'
}
clear_latency() {
  for m in bench_measure_ul bench_measure_dl; do
    "$BESSCTL" -s "127.0.0.1:$BESS_PORT" action "$m" clear '{}' >/dev/null
  done
}

if [ "$LATENCY" = 1 ]; then
  printf '\n%5s %14s %11s %11s %10s %9s %9s %9s %9s %9s %9s %9s %9s\n' \
    round decapped_to_N6 metered_ul dl_to_N3 input_Mpps \
    ul_p50_ns ul_p99_ns ul_p999_ns dl_p50_ns dl_p99_ns dl_p999_ns \
    ul_above dl_above
else
  printf '\n%5s %14s %11s %11s %10s\n' \
    round decapped_to_N6 metered_ul dl_to_N3 input_Mpps
fi
for r in $(seq 1 "$ROUNDS"); do
  if [ "$LATENCY" = 1 ]; then
    clear_latency
  fi
  a0=$(pack dump_u 0); b0=$(pack rt 0); c0=$(pack dump_d 0)
  sleep "$SECONDS_RUN"
  a1=$(pack dump_u 0); b1=$(pack rt 0); c1=$(pack dump_d 0)
  if [ "$LATENCY" = 1 ]; then
    read -r u50 u99 u999 uabove < <(latency bench_measure_ul)
    read -r d50 d99 d999 dabove < <(latency bench_measure_dl)
    awk -v r="$r" -v a0="$a0" -v a1="$a1" -v b0="$b0" -v b1="$b1" -v c0="$c0" -v c1="$c1" \
      -v u50="$u50" -v u99="$u99" -v u999="$u999" -v uabove="$uabove" \
      -v d50="$d50" -v d99="$d99" -v d999="$d999" -v dabove="$dabove" \
      -v s="$SECONDS_RUN" 'BEGIN { printf "%5s %14.3f %11.3f %11.3f %10.3f %9d %9d %9d %9d %9d %9d %9d %9d\n", r, (a1-a0)/s/1e6, (b1-b0)/s/1e6, (c1-c0)/s/1e6, ((a1-a0)+(c1-c0))/s/1e6, u50, u99, u999, d50, d99, d999, uabove, dabove }'
  else
    awk -v r="$r" -v a0="$a0" -v a1="$a1" -v b0="$b0" -v b1="$b1" -v c0="$c0" -v c1="$c1" \
      -v s="$SECONDS_RUN" 'BEGIN { printf "%5s %14.3f %11.3f %11.3f %10.3f\n", r, (a1-a0)/s/1e6, (b1-b0)/s/1e6, (c1-c0)/s/1e6, ((a1-a0)+(c1-c0))/s/1e6 }'
  fi
done
echo
echo "columns: decapped_to_N6 = dump_u's output (the uplink after the decap, before the"
echo "         PDR); metered_ul = rt gate 0 (what reached N6 through the meter, whose"
echo "         MBR of 100 Gbit/s drops nothing at these rates); dl_to_N3 = dump_d's output (the downlink"
echo "         through the PDR, action, meter and encap, unmetered in this session);"
echo "         input_Mpps = both chains' input per second, Mpps."
if [ "$LATENCY" = 1 ]; then
  echo "         ul/dl p50/p99/p99.9 = latency in ns (100 ns resolution) of the"
  echo "         instrumented chain, from the Timestamp after each ingress tag to the"
  echo "         Measure before each direction's exit Dump; Mpps is of the graph with"
  echo "         those Timestamp/Measure modules. ul/dl_above = samples above the"
  echo "         10 ms histogram range; a percentile of 10000000 ns there is clipped."
  echo "         LATENCY=0 gives the control without them."
fi
# The run's own files, not a result: this bench prints numbers rather than
# samples, so a green run leaves nothing behind. A failed one keeps everything
# and the trap above says where.
rm -rf "$WORK" "$MARKER_SOCK"*
