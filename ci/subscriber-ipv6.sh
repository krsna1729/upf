#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# ci/session-path.sh's dual-stack arm on every target: graph, appliance, then
# session-major. Each run starts and checks its own bessd under this lane's row.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for target in graph appliance; do
  UPF_LANE=subscriber-ipv6 UPF_TARGET=$target UPF_SUBSCRIBER_IPV6=1 "$ROOT/ci/session-path.sh"
done
UPF_LANE=subscriber-ipv6 UPF_TARGET=session-major UPF_SUBSCRIBER_IPV6=1 exec "$ROOT/ci/session-path.sh"
