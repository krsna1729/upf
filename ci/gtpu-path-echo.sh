#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# ci/session-path.sh's GTP-U Echo arm: a routed path Echo round trip on the
# graph and both appliance targets.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for target in graph appliance; do
  UPF_LANE=gtpu-path-echo UPF_TARGET=$target UPF_GTPU_ECHO=1 "$ROOT/ci/session-path.sh"
done
UPF_LANE=gtpu-path-echo UPF_TARGET=session-major UPF_GTPU_ECHO=1 exec "$ROOT/ci/session-path.sh"
