#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# The reporting path end to end: a stand-in SMF establishes a session with a URR
# over PFCP into upfd, upfd's reporting loop reads the graph's usage counters,
# and the Session Report Request it owes the SMF leaves the node -- with the
# SMF's acknowledgement arriving back at upfd, which is what its log then
# records. The quota the session asked for is spent by the lab graph's own
# traffic, so the report is a real one: the packets the frames carried, counted
# by the datapath module, carried over N4.
#
#   ci/session-report.sh
#   STAGE=/some/prefix ci/session-report.sh
#
# The plugin must be built first (see README.md); the script uses
# datapath/build/libupf_datapath.so unless PLUG says otherwise. The daemon is
# started with no hugepages (--mem_backing=normal) and never left running; run it under the
# host's daemon slot if one is in use.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/ci/bess-env.sh"
PLUG=${PLUG:-$ROOT/datapath/build}
TARGET=${UPF_TARGET:-graph}
case "$TARGET" in
  graph) DEFAULT_GRAPH=$ROOT/deploy/session-path.yaml ;;
  appliance) DEFAULT_GRAPH=$ROOT/deploy/session-path-appliance.yaml ;;
  session-major) DEFAULT_GRAPH=$ROOT/deploy/session-path-session-major.yaml ;;
  *) echo "UPF_TARGET must be graph, appliance or session-major" >&2; exit 2 ;;
esac
GRAPH=${GRAPH:-$DEFAULT_GRAPH}
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
export GLOG_log_dir=${GLOG_log_dir:-$TMPDIR/glog}
mkdir -p "$GLOG_log_dir"
GO=${GO:-$(MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} mise which go 2>/dev/null || echo go)}

TICK=${TICK:-1s}

WORK=$(mktemp -d "$TMPDIR/upf-session-report-XXXXXX")
LOG=$WORK/bessd.log
UPFD_LOG=$WORK/upfd.log
UPFD_PID=""
cleanup() {
  [ -n "$UPFD_PID" ] && kill "$UPFD_PID" 2>/dev/null || true
  bessd_stop
  [ ! -d "$WORK" ] || echo "session-report: logs in $WORK (bessd.log, upfd.log)"
}
trap cleanup EXIT

(cd "$ROOT" && $GO build -o "$WORK/upfd" ./cmd/upfd)

bessd_start "$LOG" "$WORK/bessd.pid" || exit 1
if ! bessd_wait 60 0.5; then
  echo "session-report: the daemon did not come up; log follows" >&2
  tail -30 "$LOG" >&2
  exit 1
fi
MARKER_SOCK=$TMPDIR/m-$BESS_PORT.sock
sed "s|/tmp/upf-end-marker.sock|$MARKER_SOCK|" "$GRAPH" >"$WORK/graph.yaml"
bessd_apply "$WORK/graph.yaml"

# The controller with its reporting loop on: the graph's chain names its
# defaults, and the tick is short enough that a test's quota is spent inside a
# couple of them.
"$WORK/upfd" -n4 "127.0.0.1:$N4_PORT" -node-id 127.0.0.1 -bess "127.0.0.1:$BESS_PORT" -gtpu-path-monitor off \
  -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1" -urr-interval "$TICK" -log-level info >"$UPFD_LOG" 2>&1 &
UPFD_PID=$!
for _ in $(seq 1 20); do
  grep -q "n4 listening" "$UPFD_LOG" && break
  sleep 0.5
done
kill -0 "$UPFD_PID" 2>/dev/null || {
  echo "session-report: upfd exited; log follows" >&2
  cat "$UPFD_LOG" >&2
  exit 1
}

# The SMF's half: it establishes the measured session, receives the report and
# answers it -- the answer is the acknowledgement the controller logs.
MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} UPF_N4_TARGET=127.0.0.1:$N4_PORT \
  $GO test "${GO_TEST_EXEC[@]}" "$ROOT/internal/n4/" -run 'TestLiveUsageReportReachesTheSMF' -count=1 -v || {
  echo "session-report: the reporting test failed; upfd's log follows" >&2
  cat "$UPFD_LOG" >&2
  exit 1
}

# The baseline probe: this controller's tick is an hour away, so no tick reads
# the counters before the session ends. The deletion must still report the
# usage counted since establishment (TS 29.244 5.2.2.3.1).
kill "$UPFD_PID"
wait "$UPFD_PID" 2>/dev/null || true
UPFD_PID=""
UPFD_BASELINE_LOG=$WORK/upfd-baseline.log
"$WORK/upfd" -n4 "127.0.0.1:$N4_PORT" -node-id 127.0.0.1 -bess "127.0.0.1:$BESS_PORT" -gtpu-path-monitor off \
  -fteid-address "endpoint=1,reference=n3,transport-domain=1,source=access,ipv4=192.0.2.1" -urr-interval 1h -log-level info >"$UPFD_BASELINE_LOG" 2>&1 &
UPFD_PID=$!
for _ in $(seq 1 20); do
  grep -q "n4 listening" "$UPFD_BASELINE_LOG" && break
  sleep 0.5
done
kill -0 "$UPFD_PID" 2>/dev/null || {
  echo "session-report: upfd exited; log follows" >&2
  cat "$UPFD_BASELINE_LOG" >&2
  exit 1
}
MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} UPF_N4_TARGET=127.0.0.1:$N4_PORT \
  $GO test "${GO_TEST_EXEC[@]}" "$ROOT/internal/n4/" -run 'TestLiveDeletionBeforeTheFirstTickReportsUsage' -count=1 -v || {
  echo "session-report: the baseline test failed; upfd's log follows" >&2
  cat "$UPFD_BASELINE_LOG" >&2
  exit 1
}

FAIL=0
check() { # check <description> <the line the log must carry>
  if grep -q "$2" "$UPFD_LOG"; then
    echo "ok: $1"
  else
    echo "FAIL: $1 (no '$2' in the controller's log)" >&2
    FAIL=1
  fi
}
check "the controller sent a usage report" "usage report acknowledged"
check "the report said the quota is spent" "quota spent: the session's traffic is stopped"
check "the session's report named the URR" "urr=7"

check_clean_shutdown "$BESSD_PID" || FAIL=1
if [ "$FAIL" = 0 ]; then
  echo "session-report: ok (the usage report left the node and the SMF acknowledged it)"
  # The run's own files: a failed run keeps them (the trap says where), a
  # green one leaves nothing behind. bessd binds the marker port at
  # "<base>.<domain>".
  rm -rf "$WORK" "$MARKER_SOCK".*
fi
exit "$FAIL"
