# SPDX-License-Identifier: BSD-3-Clause
"""Route control-plane injection through the same Router as N3 data."""
import sys
from pathlib import Path

import yaml

manifest = Path(sys.argv[1])
graph = yaml.safe_load(manifest.read_text())
modules = {module["name"]: module for module in graph["modules"]}
modules["echo_err"]["arg"]["track_echo_responses"] = True
# Reuse the relay socket as the remote GTP-U peer, without a kernel IP path.
graph["ports"].append({
    "name": "echo_peer", "driver": "UnixSocketPort",
    "arg": {"path": sys.argv[2], "confirm_connect": True},
})
graph["modules"].extend([
    {"name": "echo_in", "mclass": "PortInc", "arg": {"port": "echo_peer"}},
    {"name": "echo_out", "mclass": "PortOut", "arg": {"port": "echo_peer"}},
    {"name": "cp_domain", "mclass": "SetMetadata", "arg": {"attrs": [
        {"name": "transport_route_domain", "size": 4, "value_int": 1},
    ]}},
])
for edge in graph["connections"]:
    if edge["upstream"] == "cp_in":
        edge["downstream"] = "cp_domain"
    if edge["upstream"] == "dump_d":
        edge["downstream"] = "echo_out"
graph["connections"].extend([
    {"upstream": "cp_domain", "downstream": "rt_transport"},
    {"upstream": "echo_in", "downstream": "set_n3_endpoint"},
])
manifest.write_text(yaml.safe_dump(graph, sort_keys=False))
