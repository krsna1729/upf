# SPDX-License-Identifier: BSD-3-Clause
"""Replace the session lane's packets with routed IPv6 subscriber traffic."""
import base64
import ipaddress
import struct
import sys
from pathlib import Path

import yaml


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(x[0] for x in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def inner(src, dst):
    src, dst = (ipaddress.IPv6Address(addr).packed for addr in (src, dst))
    payload = b"hello-ipv6"
    length = 8 + len(payload)
    udp = struct.pack("!4H", 5000, 53, length, 0)
    check = checksum(src + dst + struct.pack("!I3xB", length, 17) + udp + payload)
    return struct.pack("!IHBB", 6 << 28, length, 17, 64) + src + dst + udp[:6] + struct.pack("!H", check or 0xFFFF) + payload


def tunnel(frame, payload):
    ip = bytearray(frame[14:34])
    ip[2:4] = struct.pack("!H", 36 + len(payload))
    ip[10:12] = b"\0\0"
    ip[10:12] = struct.pack("!H", checksum(bytes(ip)))
    udp = frame[34:38] + struct.pack("!HH", 16 + len(payload), 0)
    gtp = frame[42:44] + struct.pack("!H", len(payload)) + frame[46:50]
    return frame[:14] + ip + udp + gtp + payload


manifest = Path(sys.argv[1])
graph = yaml.safe_load(manifest.read_text())
modules = {module["name"]: module for module in graph["modules"]}
for name, source, src, dst in (
    ("rewrite_up", "src_up", "2001:db8:45::2", "2001:db8:53::1"),
    ("rewrite_dn", "src_dn", "2001:db8:53::1", "2001:db8:45::2"),
):
    args = modules[name]["arg"]
    frame = base64.b64decode(args["templates"][0])
    payload = inner(src, dst)
    frame = tunnel(frame, payload) if source == "src_up" else frame[:12] + b"\x86\xdd" + payload
    args["templates"] = [base64.b64encode(frame).decode("ascii")]
    modules[source]["arg"]["pkt_size"] = len(frame)

if sys.argv[2] == "graph":
    production = yaml.safe_load(Path(sys.argv[3]).read_text())
    fields = {m["name"]: m["arg"]["fields"] for m in production["modules"] if m["name"] in ("pdr_ul", "pdr_dl")}
    for name, key in fields.items():
        modules[name]["arg"]["fields"] = key
        parser = name + "_parse"
        graph["modules"].append({"name": parser, "mclass": "UpfPdrParse"})
        for edge in graph["connections"]:
            if edge["downstream"] == name:
                edge["downstream"] = parser
        graph["connections"].append({"upstream": parser, "downstream": name})

manifest.write_text(yaml.safe_dump(graph, sort_keys=False))
