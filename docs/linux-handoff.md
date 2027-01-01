# Linux handoff

An appliance answers ARP, Neighbor Discovery and GTP-U Echo for its N3, N9 and
N6 addresses, and by default drops everything else sent to them. With the
handoff, those packets reach a Linux interface instead, so a routing daemon or
`ping` works on the UPF's own addresses: BGP, BFD, OSPF, ICMP. Both appliances
have it; the graph UPF does not.

```mermaid
flowchart LR
  NIC[N3 NIC] --> UPF[appliance]
  UPF -->|sessions| OUT[N6 NIC]
  UPF -->|"punt_gate: own address, not GTP-U"| Q[queues, rate limits]
  Q --> L[upf-n3 in Linux]
  L -->|what Linux sends| NIC2[N3 NIC]
```

Set `punt_gate` on an interface to an output gate that no interface and no
`OUTPUT` class uses; the module refuses others. Without it, nothing is handed
over. What goes there:

| Frame | Handed to Linux |
|---|---|
| to the interface's IPv4 or IPv6 address, or an IPv6 link-local one, and its MAC | yes, unless it is GTP-U |
| on N3 and N9, a fragment of UDP, or of any IPv6 packet | no: it may be GTP-U. A 1,700-byte IPv6 ping to them is not answered; on N6, and in IPv4, it is |
| an IP multicast or broadcast frame, unless it is GTP-U | a copy to each interface with that input and VLAN |
| an ARP or Neighbor Discovery reply from a neighbor | a copy; the UPF's resolver takes the original |
| a broadcast ARP reply or gratuitous ARP request (a neighbor announces a new MAC) | a copy |
| any other ARP request, or a Neighbor Solicitation for the interface's address | no: the UPF answers |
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

## Limits

- The link state of the NIC does not reach `upf-n3`: it stays up when the NIC
  goes down. Use BFD.
- A UE's packet to the N6 address leaves by N6, and arrives if the router there
  sends it back. Firewall it with the rest.
- Not tested: a routing daemon (the test opens TCP to port 179 and sends BFD
  packets itself), a VLAN interface (the frame is handed over without its tag),
  more than one worker, a physical NIC, an empty packet pool, and a 5G VN packet
  for the N6 address (it is dropped, by reading the code).

## Tests

`ci/linux-handoff.sh` runs both shipped graphs with a Linux host as the router on
each link: everything above, and a flood beside user traffic.
`datapath/upf_appliance_frame_test.cc` checks which packets are the interface's own.
