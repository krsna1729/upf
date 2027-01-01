# Target parity

Rendered by `ci/parity.py --render` from `ci/parity.json`; CI checks it. Each cell names
the test that proves the behavior on that target and the most frequent CI run that
executes it. All of it runs on virtual links; no row is a result on a physical NIC.

## Traffic modes

| | Graph UPF | Appliance | Session-major |
|---|---|---|---|
| Mode 1, a PSA on N3 and N6, both ways | `ci/all-modes.sh` (pull request)<br>`ci/session-path.sh` (pull request) | `ci/all-modes.sh` (pull request)<br>`ci/session-path.sh` (pull request) | `ci/all-modes.sh` (pull request)<br>`ci/session-path.sh` (pull request) |
| Mode 2, an uplink classifier's branches to N6 and N9, and both returns | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Mode 3, a PSA behind N9, both ways | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Mode 4, N9 to N9 transit, both ways | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Mode 5, 5G VN local switching, and N19 both ways | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Mode 6, indirect forwarding in a handover, each step and the release | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Modes 1 to 6 and N19 at once | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Every Source and Destination Interface value, and the refused ones | `ci/iface-path.sh` (pull request) | not tested | not tested |

- Every Source and Destination Interface value, and the refused ones: The values are judged by the compiler all targets share; the modes above send packets for those an SMF uses.

## NIC layouts, every mode at once on each

| | Graph UPF | Appliance | Session-major |
|---|---|---|---|
| One NIC, N3, N9 and N6 told apart by MAC | `ci/veth-layouts.sh` (nightly) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| One NIC, told apart by VLAN | `ci/veth-layouts.sh` (nightly) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Two NICs, N3 and N9 on one (as shipped) | `ci/all-modes.sh` (pull request)<br>`ci/veth-layouts.sh` (nightly) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Two NICs, the other two pairings | `ci/veth-layouts.sh` (nightly) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Three NICs | `ci/veth-layouts.sh` (nightly) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Four NICs, endpoints arriving on two | `ci/veth-layouts.sh` (nightly) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |

## Sessions

| | Graph UPF | Appliance | Session-major |
|---|---|---|---|
| PFCP establishment to packets, restart and replay | `ci/n4-path.sh` (pull request) | `ci/n4-path.sh` (pull request) | `ci/n4-path.sh` (pull request) |
| IPv6 and dual-stack subscribers | `ci/subscriber-ipv6.sh` (pull request) | `ci/subscriber-ipv6.sh` (pull request) | `ci/subscriber-ipv6.sh` (pull request) |
| Several network instances | `ci/session-instances.sh` (nightly) | `ci/session-instances.sh` (nightly) | `ci/session-instances.sh` (nightly) |
| Rate limits (MBR, GBR, two QERs, packet rate) | `ci/session-path.sh` (pull request) | `ci/session-path.sh` (pull request) | `ci/session-path.sh` (pull request) |
| Usage reports and quota | `ci/session-report.sh` (pull request)<br>`ci/session-path.sh` (pull request) | `ci/session-report.sh` (pull request)<br>`ci/session-path.sh` (pull request) | `ci/session-report.sh` (pull request)<br>`ci/session-path.sh` (pull request) |
| Downlink buffering and its report | `ci/buffer-path.sh` (nightly) | `ci/buffer-path.sh` (nightly) | `ci/buffer-path.sh` (nightly) |
| End Markers sent, and relayed behind their G-PDUs | `ci/session-path.sh` (pull request)<br>`ci/all-modes.sh` (pull request) | `ci/session-path.sh` (pull request)<br>`ci/all-modes.sh` (pull request) | `ci/session-path.sh` (pull request)<br>`ci/all-modes.sh` (pull request) |
| PDU Session Container, with its QFI, on N3, N9 and forwarding tunnels | `ci/pdu-session-type.sh` (pull request) | `ci/pdu-session-type.sh` (pull request) | `ci/pdu-session-type.sh` (pull request) |
| Sessions established, modified and deleted; stale ones swept at start | `ci/session-live.sh` (nightly) | `ci/session-live.sh` (nightly) | `ci/session-live.sh` (nightly) |
| Error Indications and End Markers reported to the SMF | `ci/session-path.sh` (pull request) | `ci/session-path.sh` (pull request) | `ci/session-path.sh` (pull request) |
| ATSSS: a MAR's access tunnel | `ci/pdu-session-type.sh` (pull request) | `ci/pdu-session-type.sh` (pull request) | `ci/pdu-session-type.sh` (pull request) |
| Two workers | `ci/multiworker.sh` (pull request) | `ci/multiworker.sh` (pull request) | `ci/multiworker.sh` (pull request) |
| ATSSS failover when an access goes down, and its return | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| A Branching Point's IPv6 multi-homing | **gap** | **gap** | **gap** |

- A Branching Point's IPv6 multi-homing: No target has a test for it. Its rules are Mode 2's with an IPv6 source prefix in the filter.

## Transport

| | Graph UPF | Appliance | Session-major |
|---|---|---|---|
| ARP requests answered once, broadcast reaching every endpoint of a NIC | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| GTP-U path Echo | `ci/gtpu-path-echo.sh` (pull request) | `ci/gtpu-path-echo.sh` (pull request) | `ci/gtpu-path-echo.sh` (pull request) |
| IPv6 tunnels on N3 and N9, both ways, gateways found by Neighbor Discovery | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Packets larger than the MTU fragmented into, and reassembled from, IPv6 tunnels | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| The inner router by destination, and the TTL | `ci/route-path.sh` (pull request) | `ci/route-path.sh` (pull request) | `ci/route-path.sh` (pull request) |
| A gateway that does not answer: packets to it dropped | `ci/veth-transport.sh` (weekly) | `ci/route-bridge-packets.sh` (pull request) | `ci/route-bridge-packets.sh` (pull request) |
| A gateway changes its MAC address | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) | `ci/all-modes.sh` (pull request) |
| Ping, BGP and BFD to the UPF's own addresses handed to Linux | **gap** | `ci/linux-handoff.sh` (pull request) | `ci/linux-handoff.sh` (pull request) |
| Linux routes mirrored by -route-bridge | `ci/route-bridge.sh` (pull request) | `ci/route-bridge.sh` (pull request) | `ci/route-bridge.sh` (pull request) |
| No packet lost while those routes change | **gap** | `ci/route-bridge-packets.sh` (pull request) | `ci/route-bridge-packets.sh` (pull request) |

- Ping, BGP and BFD to the UPF's own addresses handed to Linux: The graph has no handoff: it drops these packets.
- No packet lost while those routes change: The graph's route writes are checked, not its packets during them.
