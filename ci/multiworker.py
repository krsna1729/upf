#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Add a second packet worker and buffer-safe output queues to a lane graph.

The appliance fixtures place every task on worker 0 and feed the single-worker
Dump test modules directly downstream of the appliance.  A two-worker run
therefore adds worker 1, gives every task an explicit worker (BESS otherwise
assigns unpinned tasks round-robin by module name, so adding a module moves
the others), raises counters.worker_planes to 2, and puts a Queue on each
appliance output gate so the single-worker Dump modules stay on the queue
task's worker.
"""
import os
import sys
from pathlib import Path

import yaml


def main() -> int:
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    graph = yaml.safe_load(source.read_text())
    modules = {module["name"]: module for module in graph["modules"]}
    upf = modules["upf"]
    upf["arg"].setdefault("counters", {})["worker_planes"] = 2

    workers = graph.setdefault("workers", [])
    used_cores = {worker.get("core") for worker in workers}
    allowed = sorted(os.sched_getaffinity(0))
    second_core = next((cpu for cpu in allowed if cpu not in used_cores), None)
    if second_core is None:
        raise SystemExit("multiworker: no second CPU is available")
    workers.append({"wid": 1, "core": second_core})

    tasks = graph.setdefault("tasks", [])
    placed = {task["module"] for task in tasks}
    for module, wid in [
        ("cp_in", 0), ("relay_in", 1), ("upf", 1),
        ("src_up", 0), ("src_dn", 1), ("src_err", 1), ("src_em", 0),
        ("q_n6", 0), ("q_n3", 1),
    ]:
        if module not in placed:
            tasks.append({"module": module, "task": 0, "wid": wid})

    graph["modules"].extend([
        {"name": "q_n6", "mclass": "Queue", "arg": {"size": 1024}},
        {"name": "q_n3", "mclass": "Queue", "arg": {"size": 1024}},
    ])
    for edge in graph["connections"]:
        if edge.get("upstream") == "upf" and edge.get("ogate") == 0:
            edge["downstream"] = "q_n6"
        elif edge.get("upstream") == "upf" and edge.get("ogate") == 1:
            edge["downstream"] = "q_n3"
    graph["connections"].extend([
        {"upstream": "q_n6", "downstream": "dump_n6"},
        {"upstream": "q_n3", "downstream": "n3_peer"},
    ])
    target.write_text(yaml.safe_dump(graph, sort_keys=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
