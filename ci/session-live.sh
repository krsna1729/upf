#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# Live test of the session layer: start the staged bessd with the plugin,
# apply the target's session fixture, and run the Go tests that program a whole
# session into the running daemon (establish, retransmit, modify, delete)
# through the Go SDK -- every transaction built from the daemon's own schema.
#
#   ci/session-live.sh                    # all three targets
#   UPF_TARGET=appliance ci/session-live.sh
#   STAGE=/some/prefix ci/session-live.sh # any installed bess-dev prefix
#
# The plugin must be built first (see README.md); the script uses
# datapath/build/libupf_datapath.so unless PLUG says otherwise. The daemon is
# started with no hugepages (--mem_backing=normal) and never left running; run it under the
# host's daemon slot if one is in use.

set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
if [ -z "${UPF_TARGET:-}" ]; then
  for target in graph appliance; do
    UPF_TARGET=$target "$0"
  done
  UPF_TARGET=session-major exec "$0"
fi
TARGET=$UPF_TARGET
case "$TARGET" in
  graph) DEFAULT_GRAPH=$ROOT/deploy/session-live.yaml ;;
  appliance) DEFAULT_GRAPH=$ROOT/deploy/session-path-appliance.yaml ;;
  session-major) DEFAULT_GRAPH=$ROOT/deploy/session-path-session-major.yaml ;;
  *) echo "UPF_TARGET must be graph, appliance or session-major" >&2; exit 2 ;;
esac
. "$ROOT/ci/bess-env.sh"
# Scratch under TMPDIR (default build/run), never /tmp (docs/engineering-guide.md).
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
export GLOG_log_dir=${GLOG_log_dir:-$TMPDIR/glog}
mkdir -p "$GLOG_log_dir"
PLUG=${PLUG:-$ROOT/datapath/build}
GRAPH=${GRAPH:-$DEFAULT_GRAPH}
export UPF_TARGET=$TARGET
GO=${GO:-mise exec -- go}

BESSCTL=$STAGE/bin/bessctl
LOG=$(mktemp "$TMPDIR/upf-live-XXXXXX.log")
PIDFILE=$(mktemp "$TMPDIR/upf-live-XXXXXX.pid")
RENDERED=$TMPDIR/upf-live-$BESS_PORT.yaml
MARKER_SOCK=$TMPDIR/end-marker-$BESS_PORT.sock

bessd_start "$LOG" "$PIDFILE" || exit 1
cleanup() {
  bessd_stop
  rm -f "$RENDERED" "$MARKER_SOCK" "$MARKER_SOCK".*
}
trap cleanup EXIT

if ! bessd_wait 30 1; then
  echo "live: the daemon did not come up; log follows" >&2
  cat "$LOG" >&2
  exit 1
fi

sed "s|/tmp/upf-end-marker.sock|$MARKER_SOCK|" "$GRAPH" >"$RENDERED"
"$BESSCTL" -s "$SERVER" validate "$RENDERED" >/dev/null
bessd_apply "$RENDERED"

# The test needs the Go toolchain CI pins; run it from the repository root so
# the module and its workspace resolve.
cd "$ROOT"
MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} UPF_BESS_TARGET=$SERVER \
  $GO test "${GO_TEST_EXEC[@]}" ./internal/session/ -run 'TestLiveSessionProgramsTheDaemon|TestLiveStartupSweepErasesStaleSessions|TestLiveSessionSharedRecords|TestLiveSessionSharesOneFTEIDPerCHOOSEID|TestLiveQERDirectionalMetersRemainDeletable' -count=1 -v -cover || {
  echo "session-live: failed; the daemon's log is $LOG" >&2
  exit 1
}

# The client's own tests: the schema is the contract, and they check it against
# the daemon that is up. Coverage is asked for here rather than in the unit run,
# because without a daemon these tests skip and the package reports nothing.
MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} UPF_BESS_TARGET=$SERVER \
  $GO test "${GO_TEST_EXEC[@]}" ./internal/bess/ -run 'TestLive' -count=1 -v -cover || {
  echo "session-live: the client's live tests failed; the daemon's log is $LOG" >&2
  exit 1
}

# And the live benchmarks, with the daemon that is already up: the compiler with
# a real transaction behind it, and the schema-driven message building. Their
# numbers are what the role of each fake-free part is judged by (docs/design.md,
# "Where that time goes").
MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} UPF_BESS_TARGET=$SERVER \
  $GO test "${GO_TEST_EXEC[@]}" ./internal/session/ ./internal/bess/ -run '^$' -bench 'BenchmarkLive' \
  -benchtime "${LIVE_BENCHTIME:-200x}" -benchmem || {
  echo "session-live: a live benchmark failed; the daemon's log is $LOG" >&2
  exit 1
}

# The daemon's peak against this lane's declaration (ci/test-memory.tsv).
bessd_mem_check "$BESSD_PID" || exit 1

# The run's own files, not a result: a failed run keeps them (the message above
# says where), a green one leaves nothing behind -- the other CI scripts do the
# same, and this one used to leave a log and a pidfile per run in /tmp.
rm -f "$LOG" "$PIDFILE"
