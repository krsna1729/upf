#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Add a second packet worker and buffer-safe output queues to a lane graph.

The fixtures place every task on worker 0 and feed the single-worker Dump
test modules directly. A two-worker run therefore replaces the fixture's
worker with two, places every task (BESS otherwise assigns unpinned tasks
round-robin by module name, so adding a module moves the others), and puts a
Queue in front of each Dump a packet from either worker can reach, so each
Dump stays on its queue task's worker. On the appliances, it raises
counters.worker_planes to 2 and queues each output gate. On the graph, a
second uplink Source on worker 1 (src_up2, the same G-PDUs as src_up on
worker 0) runs the uplink chain on both workers, so pr_ul and cnt_ul charge
one quota from two workers; dump_u leaves the uplink chain.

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
# a few thousand bytes a second; the fixture's four or five Sources at this
# rate are a fraction of one worker's drain rate.
SOURCE_PACKETS_PER_SECOND = 50_000


def place(graph: dict, tasks: dict[str, int], sources: dict[str, int]) -> None:
    """Two automatic workers; each task on its worker, each Source rate-limited."""
    if len(os.sched_getaffinity(0)) < 3:
        raise SystemExit("multiworker: needs three CPUs (two automatic workers and the control CPU)")
    graph["workers"] = [{"wid": 0}, {"wid": 1}]
    graph["tasks"] = [
        {"module": module, "task": 0, "wid": wid} for module, wid in tasks.items()
    ] + [
        {"module": module, "task": 0, "parent": f"rl_{module}"} for module in sources
    ]
    graph["traffic_classes"] = [
        {"name": f"rl_{module}", "policy": "rate_limit", "resource": "packet",
         "wid": wid, "limit": {"packet": str(SOURCE_PACKETS_PER_SECOND)}}
        for module, wid in sources.items()
    ]


def queue_into(graph: dict, downstream: str, queue: str) -> None:
    """Route every edge into `downstream` through a new Queue."""
    graph["modules"].append({"name": queue, "mclass": "Queue", "arg": {"size": 1024}})
    for edge in graph["connections"]:
        if edge["downstream"] == downstream:
            edge["downstream"] = queue
            edge.pop("igate", None)
    graph["connections"].append({"upstream": queue, "downstream": downstream})


def appliance(graph: dict, modules: dict) -> None:
    modules["upf"]["arg"].setdefault("counters", {})["worker_planes"] = 2
    place(graph,
          {"cp_in": 0, "relay_in": 1, "upf": 1, "q_n6": 0, "q_n3": 1},
          {"src_up": 0, "src_dn": 1, "src_err": 1, "src_em": 0})
    queue_into(graph, "dump_n6", "q_n6")
    queue_into(graph, "n3_peer", "q_n3")


def relay_per_worker(graph: dict) -> None:
    """One End Marker relay Queue per worker, its task on that worker.

    decap0's relays wait in em_relay for a later round so they leave behind
    the G-PDUs their burst carried (deploy/upf.yaml). A Queue another worker
    drains sends them while the relaying worker is still carrying those
    G-PDUs, ahead of them; behind a WorkerSplit each worker's relays wait for
    that worker's own next round.
    """
    graph["modules"] = [m for m in graph["modules"] if m["name"] != "em_relay"]
    graph["modules"] += [{"name": "em_split", "mclass": "WorkerSplit"}] + [
        {"name": f"em_relay_{wid}", "mclass": "Queue"} for wid in (0, 1)
    ]
    for edge in graph["connections"]:
        if edge["downstream"] == "em_relay":
            edge["downstream"] = "em_split"
    graph["connections"] = [e for e in graph["connections"] if e["upstream"] != "em_relay"]
    for wid in (0, 1):
        graph["connections"] += [
            {"upstream": "em_split", "downstream": f"em_relay_{wid}", "ogate": wid},
            {"upstream": f"em_relay_{wid}", "downstream": "rt_transport"},
        ]


def module_graph(graph: dict, modules: dict) -> None:
    """The graph target: one uplink stream from each worker.

    A second uplink Source on worker 1 sends the same G-PDUs as src_up on
    worker 0, so the uplink chain, its PacketRate and its UrrCount run on both
    workers and charge the same quotas. dump_u, a single-worker tap inside the
    uplink chain, is taken out (ci/session-path.sh checks the N6 exit instead);
    the Dumps at the chains' ends get a Queue each. The relay tap
    (ci/relay-tap-graph.py) reads on worker 1, and each worker relays End
    Markers through its own Queue (relay_per_worker).
    """
    modules["src_up2"] = dict(modules["src_up"], name="src_up2")
    modules["rewrite_up2"] = dict(modules["rewrite_up"], name="rewrite_up2")
    graph["modules"] += [modules["src_up2"], modules["rewrite_up2"]]
    graph["connections"] += [
        {"upstream": "src_up2", "downstream": "rewrite_up2"},
        {"upstream": "rewrite_up2", "downstream": "set_n3_endpoint"},
    ]
    graph["modules"] = [m for m in graph["modules"] if m["name"] != "dump_u"]
    for edge in graph["connections"]:
        if edge["downstream"] == "dump_u":
            edge["downstream"] = "pdr_ul"
    graph["connections"] = [e for e in graph["connections"] if e["upstream"] != "dump_u"]
    relay_per_worker(graph)
    place(graph,
          {"cp_in": 0, "q_n6": 0, "q_n3": 1, "relay_in": 1, "em_relay_0": 0, "em_relay_1": 1},
          {"src_up": 0, "src_up2": 1, "src_dn": 1, "src_err": 0, "src_em": 0})
    queue_into(graph, "dump_n6", "q_n6")
    queue_into(graph, "dump_d", "q_n3")


def main() -> int:
    source, target = Path(sys.argv[1]), Path(sys.argv[2])
    graph = yaml.safe_load(source.read_text())
    modules = {module["name"]: module for module in graph["modules"]}
    (appliance if "upf" in modules else module_graph)(graph, modules)
    target.write_text(yaml.safe_dump(graph, sort_keys=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
