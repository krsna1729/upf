# SPDX-License-Identifier: BSD-3-Clause
"""TRex stateless profile: N3 GTP-U uplink flows with unique TEIDs.

Run with TRex's Python console, or pass this module to the TRex stateless
server. Every stream carries one TEID; `flows` streams spread TEIDs across
the N3 RSS engine. The default values are the qualification corpus.
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from packets import gtpu_ul  # noqa: E402

try:
    from trex_stl_lib.api import STLPktBuilder, STLStream, STLTXCont
except ImportError:  # allows importing this module without TRex installed
    STLPktBuilder = STLStream = STLTXCont = None


class QualifyProfile:
    def get_streams(self, direction: int = 0, teid_base: int = 0x10000000, flows: int = 16, pps: int = 1000, **kwargs):
        if STLStream is None:
            raise RuntimeError("trex_stl_lib is not installed")
        streams = []
        for i in range(int(flows)):
            pkt = gtpu_ul(int(teid_base) + i, "10.45.0.2", "198.51.100.2", flow_id=i)
            streams.append(
                STLStream(
                    packet=STLPktBuilder(pkt=pkt),
                    mode=STLTXCont(pps=int(pps)),
                )
            )
        return streams


def register():
    return QualifyProfile()
