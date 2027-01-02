# Linux handoff

The UPF answers ARP, Neighbor Discovery and GTP-U Echo for its N3, N9 and
N6 addresses, and by default drops everything else sent to them. With the
handoff, those packets reach a Linux interface instead, so a routing daemon or
`ping` works on the UPF's own addresses: BGP, BFD, OSPF, ICMP. Both appliances
have it inside; the graph UPF has it as a module of BESS, [`HostPunt`](#on-the-graph-upf).

```mermaid
flowchart LR
  NIC[N3 NIC] --> UPF[UPF]
  UPF -->|sessions| OUT[N6 NIC]
  UPF -->|"own address, not GTP-U"| Q[queues, rate limits]
  Q --> L[upf-n3 in Linux]
  L -->|what Linux sends| NIC2[N3 NIC]
```

On an appliance, set `punt_gate` on an interface to an output gate that no interface and no
`OUTPUT` class uses; the module refuses others. Without it, nothing is handed
over. What goes there:

| Frame | Handed to Linux |
|---|---|
| to the interface's IPv4 or IPv6 address, or an IPv6 link-local one, and its MAC | yes, unless it is GTP-U |
| on N3 and N9, a fragment of UDP, or of any IPv6 packet | no: it may be GTP-U. A 1,700-byte IPv6 ping to them is not answered; on N6, and in IPv4, it is |
| an IP multicast or broadcast frame, unless it is GTP-U | a copy to each interface with that input and VLAN |
| an ARP or Neighbor Discovery reply from a neighbor | a copy; the UPF's resolver takes the original |
| a broadcast ARP reply or gratuitous ARP request (a neighbor announces a new MAC) | a copy |
| any other ARP request, or a Neighbor Solicitation | no: the UPF answers those for its own addresses |
| a packet that matches a PDR, or a tunnel | no |
| anything else | no: dropped and counted as before |

`get_drops` counts handed frames as `punted`, and a copy that could not be made as
`punt_copy_failed`. No packet of a session runs any of this: the check is on a
frame that is not valid GTP-U (N3, N9), has missed the PDR lookup (N6), or is ARP,
ND or multicast.

## Set it up

Give Linux one interface per UPF interface, with the **same MAC and addresses**.
A veth pair works: `upf-n3` is Linux's end, `bess-n3` is BESS's.

```sh
ip link add upf-n3 address 02:00:00:00:03:01 type veth peer name bess-n3
ethtool -K upf-n3 tx off        # a packet socket gets no checksum offload
ip addr add 192.0.2.1/24 dev upf-n3
ip link set bess-n3 up && ip link set upf-n3 up
```

Each interface needs a subnet of its own, as on any Linux router; the shipped
graphs put all three in 192.0.2.0/24, so change that first. An N6 address is in two
places: the interface, and `upf/entries`, which answers ARP. In the graph, add to
the N3 interface `punt_gate: 10`, and:

```yaml
ports:
  - {name: lx_n3, driver: PMDPort, num_rx_queues: 1, arg: {vdev: 'net_af_packet10,iface=bess-n3,qpairs=1'}}
modules:
  - name: lx_n3_class
    mclass: BPF
    arg:
      default_gate: 0
      filters:
        - priority: 1
          gate: 1
          filter: >-
            arp or (icmp6 and ip6[7] = 255)
            or (udp dst port 3784 and (ip[8] = 255 or ip6[7] = 255))
            or (tcp port 179 and (src net 192.0.2.0/24 or src net 2001:db8:1::/64))
  - {name: lx_n3_other, mclass: Queue, arg: {size: 512}}
  - {name: lx_n3_routing, mclass: Queue, arg: {size: 512}}
  - {name: lx_n3_out, mclass: PortOut, arg: {port: lx_n3}}
  - {name: lx_n3_in, mclass: PortInc, arg: {port: lx_n3}}
connections:
  - {upstream: upf, ogate: 10, downstream: lx_n3_class}
  - {upstream: lx_n3_class, ogate: 0, downstream: lx_n3_other}
  - {upstream: lx_n3_class, ogate: 1, downstream: lx_n3_routing}
  - {upstream: lx_n3_other, downstream: lx_n3_out}
  - {upstream: lx_n3_routing, downstream: lx_n3_out}
  - {upstream: lx_n3_in, downstream: n3_out}
traffic_classes:
  - {name: routing, policy: rate_limit, resource: packet, wid: 0, limit: {packet: 2000}}
  - {name: routing_rr, parent: routing, policy: round_robin, wid: -1}
  - {name: other, policy: rate_limit, resource: packet, wid: 0, limit: {packet: 2000}}
  - {name: other_rr, parent: other, policy: round_robin, wid: -1}
tasks:
  - {module: lx_n3_routing, parent: routing_rr}
  - {module: lx_n3_other, parent: other_rr}
```

The same for N9 and N6, their queues under the same classes. N9's Linux port
goes to `n3_out` too when they share a NIC.

- **Keep the two queues.** Anyone who can reach the UPF's address can fill the
  ordinary one. In the test, with one queue for both, 7 of 600 BFD packets got
  through a flood; with two, all did. The filter takes BFD and ND only with TTL 255,
  which no router passes on. For BGP it trusts the source address, which can be
  forged: drop packets from outside with a source on the link at the edge. For an
  iBGP or multihop peer, add its address.
- **Keep the rate limits.** Each packet to Linux costs the worker time it would
  spend on user traffic.
- **Firewall the interface in Linux** (nftables), and leave forwarding off on it
  (`net.ipv4.conf.upf-n3.forwarding=0`): the services on that host are now
  reachable on these addresses.

[The route bridge](route-bridge.md) needs a Linux interface per UPF interface as
well. This is that interface: `iface=upf-n3:1`.

## On the graph UPF

BESS's `HostPunt` module takes what the graph would drop. It picks the interface by
MAC and address, and the first rule that matches decides: a drop, or a packet rate
for that interface. So the rules do what the classifier, the queues and the rate
limits do on an appliance, and the notes above on BGP's source address hold here too. BESS makes the Linux interface itself, a TAP; give it its
addresses once `bessd` runs:

```sh
ip addr add 192.0.2.1/24 dev upf-n3 && ip link set upf-n3 up
```

```yaml
ports:
  - {name: lx_n3, driver: PMDPort, num_rx_queues: 1, arg: {vdev: 'net_tap10,iface=upf-n3,mac=02:00:00:00:03:01', link_from: n3}}
modules:
  - name: punt_n3
    mclass: HostPunt
    arg:
      interfaces:    # both on the N3 wire, so both on input 0
        - {mac_addr: '02:00:00:00:03:01', addresses: [192.0.2.1, '2001:db8:1::1'], gate: 0}
        - {mac_addr: '02:00:00:00:09:01', addresses: [203.0.113.1, '2001:db8:9::1'], gate: 1}
      rules:
        - {name: gtpu, protocol: 17, dst_port: 2152, drop: true}
        - {name: udp_fragments, protocol: 17, fragment: true, drop: true}
        - {name: ipv6_fragments, ethertype: 0x86dd, fragment: true, drop: true}
        - {name: arp, ethertype: 0x0806, packets_per_second: 500}
        - {name: nd, protocol: 58, hop_limit: 255, packets_per_second: 500}
        - {name: bfd, protocol: 17, dst_port: 3784, hop_limit: 255, packets_per_second: 1000}
        - {name: bgp_in, protocol: 6, dst_port: 179, source: 192.0.2.0/24, packets_per_second: 2000}
        - {name: bgp_out, protocol: 6, src_port: 179, source: 192.0.2.0/24, packets_per_second: 2000}
        # ... the same two for each other subnet on the wire: 2001:db8:1::/64, and N9's
        - {name: rest, packets_per_second: 1000, burst: 512}
  - {name: lx_n3_out, mclass: PortOut, arg: {port: lx_n3}}
  - {name: lx_n3_in, mclass: PortInc, arg: {port: lx_n3}}
connections:
  - {upstream: punt_n3, ogate: 0, downstream: lx_n3_out}
  - {upstream: lx_n3_in, downstream: n3_out}
```

`link_from` names the NIC's port: when its link goes down, so does `upf-n3`'s, and a
routing daemon knows within about 100 ms of the NIC's driver reporting it. Addresses and routes stay. N9 gets a port the same way,
also with `link_from: n3`. N6 gets a `HostPunt` of its own, `punt_n6`, without the
first three rules: no GTP-U arrives there. **Keep those three on N3 and N9**, and
first: without them malformed and broadcast GTP-U, and fragments that may hide it,
go to Linux. **Keep `source` on the BGP rules**: all senders share a rule's rate, and
without it a flood at port 179 from anywhere takes the peer's.

Then connect what `deploy/upf.yaml` drops:

| From | To | What it is |
|---|---|---|
| `decap0` gate 4 | `punt_n3` | what is not GTP-U |
| `pdr_dl` gate 1, with `default_gate: 1` | `punt_n6` | what no PDR matches |
| `vif_n3n9` gate 0, `l2_sort` gate 1, instead of `sink_other` | `punt_n3`, `punt_n6` | multicast and broadcast |
| `n3_nd_type`, `n6_nd_type` gate 0, instead of `sink_other` | `punt_n3`, `punt_n6` | solicitations no responder answered |
| `rt_transport`, `rt` gate 10, with `copy_neighbor_reply_gate: 10` | `punt_n3`, `punt_n6` | a copy of ARP and ND replies |
| `rt`, with `punt_neighbor_gate: 10` too | `punt_n6` | ARP requests on N6 that announce a neighbor |

`ci/linux-handoff.py` (`graph_upf`) makes these changes. Left out, the graph drops
as before. `n3_arp_sender_sort/rules` hold the UPF's own IPv4 addresses, and
`arp_n6/entries` N6's: change them with the interfaces. `bessctl metrics` has what
each rule handed over, limited and dropped.

## Announce the UE pool with FRR

With the handoff on N6, FRR in Linux can tell the router there where the UEs are. With
the addresses of `ci/linux-handoff.py`, and the router's AS 65002:

```
bfd
 profile fast
  transmit-interval 100
  receive-interval 100
router bgp 65001
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor 198.51.100.2 remote-as 65002
 neighbor 198.51.100.2 bfd profile fast
 address-family ipv4 unicast
  network 10.45.0.0/16
```

- `no bgp network import-check`: Linux has no route to the pool, BESS has the sessions.
- `no bgp ebgp-requires-policy` accepts and announces everything. In production keep
  the policy, and announce the pool alone.
- This only announces. In the shipped graphs the N6 router has one fixed gateway, so
  uplink traffic keeps going there whatever FRR learns or BFD sees. On an appliance,
  `route_by_destination` and [the route bridge](route-bridge.md#on-an-appliance) make
  the UPF follow FRR's routes; `deploy/upf.yaml`'s `rt` is not set up for it.
- When this UPF's link fails, the router there sends to it until BFD sees it: what
  comes in about three intervals, 300 ms here, is lost.
- FRR replaces a neighbor's BFD session when its BGP comes up (seen with 10.7.1). Until
  the new session is up, a dead neighbor is not noticed.
- FRR does not know whether `upfd` runs or the N3 side works: it announces the pool
  while its own session is up.

BESS runs FRR this way on a plain BESS router (`live_routing_host_frr`). It has not
been run on the UPF.

## A receive queue for these packets

The rates above protect Linux, but a NIC whose receive queue is full drops BFD with the
rest. A BESS port can ask the NIC to put ARP, ICMPv6, BFD and BGP on a receive queue of
their own (`steer`, [BESS's
routing.md](https://github.com/krsna1729/bess/blob/develop/docs/routing.md)). What the
NIC cannot do is logged, and those packets arrive as before. `deploy/upf.yaml` does not
use it, it has not been run with the UPF, and no physical NIC has been tried.

- **On N6, steer ARP and UDP 3784 only.** A rule names no address, so one for ICMPv6 or
  TCP 179 also takes subscribers' packets: they can then crowd out BFD, and reach another
  worker than the rest of their session. On N3 and N9 user traffic is inside GTP-U.
- An `rss_reta`, as in `deploy/upf-steer.yaml`, must leave the last queue out.

## Limits

- On an appliance the link state of the NIC does not reach `upf-n3`, a veth: it stays
  up when the NIC goes down. On the graph UPF `link_from` passes it on. Neither sees a
  failure beyond the next switch. Use BFD.
- A UE's packet to the N6 address leaves by N6, and arrives if the router there
  sends it back. Firewall it with the rest.
- On the graph UPF, a tunnelled or 5G VN packet that no downlink PDR matches keeps
  the MAC it came to, so `punt_n6` drops it. This is from reading the code.
- Not tested: a routing daemon (the test opens TCP to port 179 and sends BFD
  packets itself), a VLAN interface (on the graph, broadcast and multicast on a VLAN do not
  arrive: `HostPunt` drops tagged frames),
  more than one worker, a physical NIC, an empty packet pool, and a 5G VN packet
  for the N6 address (it is dropped, by reading the code).

## Tests

`ci/linux-handoff.sh` runs the three shipped graphs with a Linux host as the router on
each link: everything above, and a flood beside user traffic.
`datapath/upf_appliance_frame_test.cc` checks which packets are the interface's own.
