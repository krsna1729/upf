# SPDX-License-Identifier: BSD-3-Clause
"""Tap session-path.yaml's N3 egress for the PDU Session Container check.

The socket test sends N3 G-PDUs and reads back only the frames to its own
peer (10.20.30.77); every other frame still reaches dump_d. The tap stays out
of the manifest so ci/bench-graph.sh measures the graph without it.
"""
import sys
from pathlib import Path

import yaml

manifest = Path(sys.argv[1])
graph = yaml.safe_load(manifest.read_text())
graph["ports"].append({
    "name": "relay_tap", "driver": "UnixSocketPort",
    "arg": {"path": sys.argv[2], "confirm_connect": True},
})
graph["modules"].extend([
    {"name": "relay_in", "mclass": "PortInc", "arg": {"port": "relay_tap"}},
    {"name": "relay_out", "mclass": "PortOut", "arg": {"port": "relay_tap"}},
    {"name": "n3_peer", "mclass": "ExactMatch",
     "arg": {"fields": [{"offset": 30, "num_bytes": 4}], "default_gate": 0}},
])
for edge in graph["connections"]:
    if edge["upstream"] == "mt_transport" and edge["downstream"] == "dump_d":
        edge["downstream"] = "n3_peer"
graph["connections"].extend([
    {"upstream": "relay_in", "downstream": "set_n3_endpoint"},
    {"upstream": "n3_peer", "downstream": "dump_d"},
    {"upstream": "n3_peer", "downstream": "relay_out", "ogate": 1},
])
graph.setdefault("resources", {})["n3_peer/rules"] = [
    {"key": {"fields": [{"value_bin": "ChQeTQ=="}]}, "value": {"gate": 1}},  # 10.20.30.77
]
manifest.write_text(yaml.safe_dump(graph, sort_keys=False))
