#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Run the full session-path lane on two packet workers on every target, and
# the buffering live cases on both appliance layouts (the graph's buffering
# has its own fixture, ci/buffer-path.sh). ci/multiworker.py places the tasks:
# on the appliances both workers feed the appliance's shared tables; on the
# graph each worker sends an uplink stream, so the uplink chain's PacketRate
# and UrrCount charge one quota from both, and the relay tap reads on worker 1
# with one End Marker relay Queue per worker. Output Queues keep the
# single-worker Dump modules on one worker.
#
#   UPF_TARGET=graph ci/multiworker.sh
#   UPF_TARGET=appliance ci/multiworker.sh
#   UPF_TARGET=session-major ci/multiworker.sh

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${UPF_TARGET:-}" ]; then
  UPF_TARGET=graph "$0"
  UPF_TARGET=appliance "$0"
  UPF_TARGET=session-major "$0"
  exit 0
fi
TARGET=$UPF_TARGET
case "$TARGET" in
  graph) SOURCE=$ROOT/deploy/session-path.yaml ;;
  appliance) SOURCE=$ROOT/deploy/session-path-appliance.yaml ;;
  session-major) SOURCE=$ROOT/deploy/session-path-session-major.yaml ;;
  *) echo "UPF_TARGET must be graph, appliance or session-major" >&2; exit 2 ;;
esac

. "$ROOT/ci/bess-env.sh"
PLUG=${PLUG:-$ROOT/datapath/build}
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
export GLOG_log_dir=${GLOG_log_dir:-$TMPDIR/glog}
mkdir -p "$GLOG_log_dir"
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}
export PLUG STAGE DPDK_LIB TMPDIR GLOG_log_dir

RENDERED=$(mktemp "$TMPDIR/multiworker-$TARGET-XXXXXX.yaml")
LOG=$(mktemp "$TMPDIR/upf-multiworker-XXXXXX.log")
PIDFILE=$(mktemp "$TMPDIR/upf-multiworker-XXXXXX.pid")
cleanup() {
  local rc=$?
  if [ -n "${BESSD_PID:-}" ]; then
    bessd_stop
  fi
  rm -f "$RENDERED"
  if [ "$rc" -eq 0 ]; then
    rm -f "$LOG" "$PIDFILE"
  else
    echo "multiworker: kept log $LOG (rc=$rc)" >&2
  fi
}
trap cleanup EXIT
# The graph's relay tap first, so ci/multiworker.py places its tasks;
# ci/session-path.sh renders the socket's path prefix as for the others.
if [ "$TARGET" = graph ]; then
  cp "$SOURCE" "$RENDERED"
  python3 "$ROOT/ci/relay-tap-graph.py" "$RENDERED" /tmp/upf-end-marker.sock.relay
  SOURCE=$RENDERED
fi
python3 "$ROOT/ci/multiworker.py" "$SOURCE" "$RENDERED"

# First phase: the complete packet lane and its Dumps.
UPF_LANE=multiworker UPF_SCENARIO_ROUTING=1 UPF_TARGET=$TARGET GRAPH=$RENDERED "$ROOT/ci/session-path.sh"

if [ "$TARGET" = graph ]; then
  echo "multiworker: ok ($TARGET, two workers)"
  exit 0
fi

# Second phase: a fresh daemon, buffering live cases on the same two-worker
# layout. They run after the packet lane because they create sessions and the
# first packet-path test requires a daemon no session has touched.
bessd_start "$LOG" "$PIDFILE"
if ! bessd_wait 30 1; then
  echo "multiworker: the daemon did not come up; log follows" >&2
  tail -30 "$LOG" >&2
  exit 1
fi
bessd_apply "$RENDERED"
(
  cd "$ROOT"
  UPF_TARGET=$TARGET UPF_BESS_TARGET=$SERVER \
    $GO test "${GO_TEST_EXEC[@]}" ./internal/session/ \
    -run 'TestLiveSession(BuffersAndReleasesTheHeldPackets|HoldsNothingAfterTheBufferingDurationPasses)' -count=1 -v
)
check_clean_shutdown "$BESSD_PID"
BESSD_PID=
rm -f "$PIDFILE"
echo "multiworker: ok ($TARGET, two workers)"
