# SPDX-License-Identifier: BSD-3-Clause
"""TRex stateless profile: N6 downlink flows to distinct UE destinations."""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
from packets import n6_dl  # noqa: E402

try:
    from trex_stl_lib.api import STLPktBuilder, STLStream, STLTXCont
except ImportError:
    STLPktBuilder = STLStream = STLTXCont = None


class QualifyProfile:
    def get_streams(self, direction: int = 0, flows: int = 16, pps: int = 1000, family: str = "v4", **kwargs):
        if STLStream is None:
            raise RuntimeError("trex_stl_lib is not installed")
        streams = []
        for i in range(int(flows)):
            if family == "v6":
                ue = f"2001:db8:{i + 1:x}::1"
            else:
                ue = f"10.45.{(i // 254) % 256}.{i % 254 + 1}"
            pkt = n6_dl(ue, "198.51.100.2", flow_id=i)
            streams.append(
                STLStream(
                    packet=STLPktBuilder(pkt=pkt),
                    mode=STLTXCont(pps=int(pps)),
                )
            )
        return streams


def register():
    return QualifyProfile()
