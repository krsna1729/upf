# SPDX-License-Identifier: BSD-3-Clause
"""Render the N3 relay tap into a graph fixture (session-path.yaml, route-path.yaml).

The socket tests send N3 G-PDUs into relay_in and read back only the frames to
their own peer (10.20.30.77); every other frame still reaches what
mt_transport fed. decap0's gate 3, the End Markers it relays, goes through
em_relay (a Queue: deploy/upf.yaml says why) to rt_transport, so the relay
test reads the relays behind their G-PDUs. The tap stays out of the manifests
so ci/bench-graph.sh measures the graphs without it.

  relay-tap-graph.py MANIFEST SOCKET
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
    {"name": "em_relay", "mclass": "Queue"},
])
egress = [e for e in graph["connections"] if e["upstream"] == "mt_transport"]
if len(egress) != 1:
    sys.exit(f"relay-tap-graph: want one edge out of mt_transport, found {len(egress)}")
out = egress[0]
graph["connections"].extend([
    {k: v for k, v in out.items() if k != "ogate"} | {"upstream": "n3_peer"},
    {"upstream": "n3_peer", "downstream": "relay_out", "ogate": 1},
    {"upstream": "relay_in", "downstream": "set_n3_endpoint"},
    {"upstream": "decap0", "downstream": "em_relay", "ogate": 3},
    {"upstream": "em_relay", "downstream": "rt_transport"},
])
out["downstream"] = "n3_peer"
out.pop("igate", None)
graph.setdefault("resources", {})["n3_peer/rules"] = [
    {"key": {"fields": [{"value_bin": "ChQeTQ=="}]}, "value": {"gate": 1}},  # 10.20.30.77
]
manifest.write_text(yaml.safe_dump(graph, sort_keys=False))
