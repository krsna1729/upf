#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# ci/session-path.sh's GTP-U Echo arm: a routed path Echo round trip on the
# graph target.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
UPF_LANE=gtpu-path-echo UPF_TARGET=graph UPF_GTPU_ECHO=1 exec "$ROOT/ci/session-path.sh"
