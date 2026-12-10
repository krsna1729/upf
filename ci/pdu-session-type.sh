#!/bin/bash
# SPDX-License-Identifier: BSD-3-Clause
# ci/session-path.sh's PDU Session Container arm: the egress bytes of uplink
# N9, indirect-forwarding and downlink tunnels on every target.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/.." && pwd)
for target in graph appliance; do
  UPF_LANE=pdu-session-type UPF_TARGET=$target UPF_PDU_SESSION_TYPE=1 "$ROOT/ci/session-path.sh"
done
UPF_LANE=pdu-session-type UPF_TARGET=session-major UPF_PDU_SESSION_TYPE=1 exec "$ROOT/ci/session-path.sh"
