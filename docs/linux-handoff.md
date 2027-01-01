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

Set `punt_gate` on an interface to an output gate of its own. What goes there:

| Frame | Handed to Linux |
|---|---|
| to the interface's IPv4 or IPv6 address, or an IPv6 link-local one, and its MAC | yes, unless it is GTP-U |
| UDP fragments on N3 and N9 | no: a later fragment does not say whether it is GTP-U |
| an IP multicast or broadcast frame | a copy to each interface with that input and VLAN |
| an ARP or Neighbor Discovery reply | a copy; the UPF's resolver takes the original |
| an ARP request or a Neighbor Solicitation for the interface's address | no: the UPF answers |
| a packet that matches a PDR, or a tunnel | no |
| anything else | no: dropped and counted as before |

`get_drops` counts handed frames as `punted`. The check runs only on a frame that
has already missed the F-TEID or PDR lookup, or is ARP, ND or multicast.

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
graphs put all three in 192.0.2.0/24, so change that first. In the graph, add to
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
  through a flood; with two, all did. The filter takes only what a neighbor can
  send: TTL 255, or a source on the link. For an iBGP or multihop peer, add its
  address.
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
  more than one worker, and a physical NIC.

## Tests

`ci/linux-handoff.sh` runs both shipped graphs with a Linux host as the router on
each link: everything above, and a flood beside user traffic.
`datapath/upf_appliance_frame_test.cc` checks which packets are the interface's own.
