#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# The BESS client's transaction-stream cancellation regression: healthy
# callers keep completing while cancelled callers return, do not cancel their
# siblings, and leave every admission slot free afterwards. The test needs the
# idle ExactMatch stage fixture in ci/idle-stages.yaml, not a UPF graph.
#
#   ci/cancel-under-load.sh
#   STAGE=/some/prefix PLUG=/some/plugin ci/cancel-under-load.sh
#
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/.." && pwd)
. "$ROOT/ci/bess-env.sh"
# Scratch under TMPDIR (default build/run), never /tmp (docs/engineering-guide.md).
export TMPDIR=${TMPDIR:-$ROOT/build/run}
mkdir -p "$TMPDIR"
export GLOG_log_dir=${GLOG_log_dir:-$TMPDIR/glog}
mkdir -p "$GLOG_log_dir"
PLUG=${PLUG:-$ROOT/datapath/build}
GO=${GO:-mise exec -- go}

LOG=$(mktemp "$TMPDIR/upf-cancel-XXXXXX.log")
PIDFILE=$(mktemp "$TMPDIR/upf-bessd-XXXXXX.pid")

bessd_start "$LOG" "$PIDFILE" || exit 1
cleanup() { bessd_stop; }
trap cleanup EXIT

if ! bessd_wait 30 1; then
  echo "cancel-under-load: the daemon did not come up; log follows" >&2
  cat "$LOG" >&2
  exit 1
fi
if ! bessd_apply "$ROOT/ci/idle-stages.yaml"; then
  echo "cancel-under-load: the idle stage graph did not apply; log follows" >&2
  cat "$LOG" >&2
  exit 1
fi

cd "$ROOT"
MISE_GO_VERSION=${MISE_GO_VERSION:-1.27.2} UPF_BESS_TARGET=$SERVER UPF_REQUIRE_IDLE_STAGE=1 \
  $GO test "${GO_TEST_EXEC[@]}" ./internal/bess/ -run '^TestTransactionStreamCancellationUnderLoad$' \
  -count=1 -v -cover || {
  echo "cancel-under-load: failed; the daemon's log is $LOG" >&2
  exit 1
}

check_clean_shutdown "$BESSD_PID" || exit 1
rm -f "$LOG" "$PIDFILE"
