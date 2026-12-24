# SPDX-License-Identifier: BSD-3-Clause
"""GTP-U uplink and N6 downlink Ethernet frames for TRex qualification profiles.

The packet bytes are deterministic and use only the standard library, so the
same corpus can be generated on a workstation without TRex installed.
"""

from __future__ import annotations

import ipaddress
import struct

_DST_MAC = bytes.fromhex("020000000002")
_SRC_MAC = bytes.fromhex("020000000001")


def checksum(data: bytes) -> int:
    total = 0
    for i in range(0, len(data) - 1, 2):
        total += (data[i] << 8) | data[i + 1]
    if len(data) % 2:
        total += data[-1] << 8
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 1) -> bytes:
    s, d = ipaddress.IPv4Address(src).packed, ipaddress.IPv4Address(dst).packed
    total = 20 + len(payload)
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ident, 0x4000, 64, proto, 0, s, d))
    struct.pack_into("!H", header, 10, checksum(header))
    return bytes(header) + payload


def _ipv6(src: str, dst: str, next_header: int, payload: bytes) -> bytes:
    s, d = ipaddress.IPv6Address(src).packed, ipaddress.IPv6Address(dst).packed
    header = bytearray(struct.pack("!IHBB", 0x60000000, len(payload), next_header, 64) + s + d)
    return bytes(header) + payload


def _udp(src: str, dst: str, sport: int, dport: int, payload: bytes, ipv6: bool = False) -> bytes:
    header = bytearray(struct.pack("!HHHH", sport, dport, 8 + len(payload), 0))
    datagram = bytes(header) + payload
    if ipv6:
        pseudo = (
            ipaddress.IPv6Address(src).packed
            + ipaddress.IPv6Address(dst).packed
            + struct.pack("!I3xB", len(datagram), 17)
        )
        csum = checksum(pseudo + datagram)
        if csum == 0:
            csum = 0xFFFF
        struct.pack_into("!H", header, 6, csum)
        datagram = bytes(header) + payload
    return datagram


def _eth(ether_type: int, payload: bytes) -> bytes:
    return _DST_MAC + _SRC_MAC + struct.pack("!H", ether_type) + payload


def gtpu_ul(teid: int, ue: str, dst: str, sport: int = 2152, dport: int = 2152, flow_id: int = 0) -> bytes:
    """An N3 G-PDU carrying an IPv4 UE UDP packet."""
    inner_payload = f"hardware-day-{flow_id}".encode()
    inner_udp = _udp(ue, dst, 10000 + (flow_id % 50000), 53, inner_payload)
    inner = _ipv4(ue, dst, 17, inner_udp, ident=2)
    gtpu = struct.pack("!BBHI", 0x30, 0xFF, len(inner), teid) + inner
    outer = _udp("192.0.2.1", "192.0.2.2", sport, dport, gtpu)
    return _eth(0x0800, _ipv4("192.0.2.1", "192.0.2.2", 17, outer))


def n6_dl(ue: str, dst: str, flow_id: int = 0, sport: int = 40000, dport: int = 5201) -> bytes:
    """A downlink N6 Ethernet/IP/UDP packet addressed to a UE."""
    payload = f"hardware-day-{flow_id}".encode()
    if ":" in ue:
        udp = _udp("2001:db8::100", ue, sport, dport, payload, ipv6=True)
        return _eth(0x86DD, _ipv6("2001:db8::100", ue, 17, udp))
    udp = _udp("198.51.100.10", ue, sport, dport, payload)
    return _eth(0x0800, _ipv4("198.51.100.10", ue, 17, udp))
