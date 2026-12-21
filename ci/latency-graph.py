# SPDX-License-Identifier: BSD-3-Clause
"""Add ingress timestamps and egress latency histograms to both chains.

Each direction has its own metadata attribute. Both attributes are written
after the two ingress tags (`set_n3_endpoint` and `tag_n6`), so every upstream
path into either exit has a writer; separate attributes keep the two Measure
readers' scopes independent. Without a writer on every path, Measure is
best-effort and would get no offset, recording no samples.
"""
import sys
from pathlib import Path

import yaml

source, destination = Path(sys.argv[1]), Path(sys.argv[2])
graph = yaml.safe_load(source.read_text())


def splice(upstream, downstream, added):
    edges = [
        e
        for e in graph["connections"]
        if e["upstream"] == upstream and e["downstream"] == downstream
    ]
    if len(edges) != 1:
        raise SystemExit(
            f"latency-graph: expected one edge {upstream}->{downstream}, found {len(edges)}"
        )
    chain = [upstream, *added, downstream]
    for a, b in zip(chain[:-1], chain[1:]):
        if a == upstream:
            edges[0]["downstream"] = b
        else:
            graph["connections"].append({"upstream": a, "downstream": b})


for ingress, upstream, downstream in (
    ("up", "set_n3_endpoint", "decap0"),
    ("dn", "tag_n6", "vif_n6"),
):
    splice(
        upstream,
        downstream,
        [f"bench_ts_ul_{ingress}", f"bench_ts_dl_{ingress}"],
    )

for direction, upstream, downstream in (
    ("ul", "merge_n6", "dump_n6"),
    ("dl", "mt_transport", "dump_d"),
):
    splice(upstream, downstream, [f"bench_measure_{direction}"])

# Append after the graph's own modules: metadata offsets already assigned to
# its attributes stay put. Timestamps precede their Measure readers.
for direction in ("ul", "dl"):
    for ingress in ("up", "dn"):
        graph["modules"].append(
            {
                "name": f"bench_ts_{direction}_{ingress}",
                "mclass": "Timestamp",
                "arg": {"attr_name": f"bench_ts_{direction}"},
            }
        )
for direction in ("ul", "dl"):
    graph["modules"].append(
        {
            "name": f"bench_measure_{direction}",
            "mclass": "Measure",
            "arg": {
                "attr_name": f"bench_ts_{direction}",
                "latency_ns_resolution": 100,
                "latency_ns_max": 10000000,
            },
        }
    )

destination.write_text(yaml.safe_dump(graph, sort_keys=False))
