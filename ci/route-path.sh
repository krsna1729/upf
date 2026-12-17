#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
#
# The routed variant of ci/session-path.sh: the same session, the same bytes,
# with the inner Router in destination mode and the compiler writing no next
# hop. What it proves beyond the policy lane is that one egress can reach more
# than one destination: each target's two routes send the uplink's 8.8.8.8 to
# the data network's hop and the downlink's subscriber pool to the encap, both
# chosen by the packet's own address in its route domain.
#
# The lane is session-path's, run with its two overrides on every target. The
# graph's own comments (deploy/route-path.yaml) say what changed and why its
# UpdateTTL modules are absent; the appliance layouts route by destination
# internally (docs/datapath.md).
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for target in graph appliance; do
  # UPF_LANE: the memory row is this lane's (ci/test-memory.tsv), not session-path's.
  graph=$ROOT/deploy/route-path-$target.yaml
  if [ "$target" = graph ]; then graph=$ROOT/deploy/route-path.yaml; fi
  UPF_LANE=route-path UPF_TARGET=$target GRAPH=$graph ROUTE_MODE=destination \
    "$ROOT/ci/session-path.sh"
done
UPF_LANE=route-path UPF_TARGET=session-major GRAPH=$ROOT/deploy/route-path-session-major.yaml ROUTE_MODE=destination \
  exec "$ROOT/ci/session-path.sh"
