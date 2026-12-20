#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Add a second packet worker and buffer-safe output queues to a lane graph.

The appliance fixtures place every task on worker 0 and feed the single-worker
Dump test modules directly downstream of the appliance.  A two-worker run
therefore replaces the fixture's worker with two, places every task (BESS
otherwise assigns unpinned tasks round-robin by module name, so adding a
module moves the others), raises counters.worker_planes to 2, and puts a Queue
on each appliance output gate so the single-worker Dump modules stay on the
queue task's worker.

The fixture's Sources are free-running, and a packet one worker processes can
leave on a gate whose Queue the other worker drains (an uplink packet that
misses its session is answered on N3), so an uncapped Source on either worker
overflows a Queue the other drains and drops the test's own frames with the
flood. Each Source therefore runs under its own rate_limit traffic class on
its worker: far above the rates the live tests expect to drop or turn yellow,
and far below what one worker drains. Queue backpressure is not an option:
SignalOverload is not safe from two producing workers (core/module.h).

Neither worker names a CPU. BESS's automatic placement never uses the control
CPU, whose gRPC threads would otherwise take time from the worker on it, and
gives the control CPU's SMT sibling only after every other core's first
thread, so the lane needs three CPUs.
"""
import os
import sys
from pathlib import Path

import yaml


# Per Source. The live tests' meters that must drop or turn yellow run at most
# a few thousand bytes a second; four Sources at this rate are a fraction of
# one worker's drain rate.
SOURCE_PACKETS_PER_SECOND = 50_000


def main() -> int:
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    graph = yaml.safe_load(source.read_text())
    modules = {module["name"]: module for module in graph["modules"]}
    upf = modules["upf"]
    upf["arg"].setdefault("counters", {})["worker_planes"] = 2

    if len(os.sched_getaffinity(0)) < 3:
        raise SystemExit("multiworker: needs three CPUs (two automatic workers and the control CPU)")
    graph["workers"] = [{"wid": 0}, {"wid": 1}]

    sources = {"src_up": 0, "src_dn": 1, "src_err": 1, "src_em": 0}
    graph["tasks"] = [
        {"module": module, "task": 0, "wid": wid}
        for module, wid in [
            ("cp_in", 0), ("relay_in", 1), ("upf", 1), ("q_n6", 0), ("q_n3", 1),
        ]
    ] + [
        {"module": module, "task": 0, "parent": f"rl_{module}"}
        for module in sources
    ]
    graph["traffic_classes"] = [
        {"name": f"rl_{module}", "policy": "rate_limit", "resource": "packet",
         "wid": wid, "limit": {"packet": str(SOURCE_PACKETS_PER_SECOND)}}
        for module, wid in sources.items()
    ]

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
