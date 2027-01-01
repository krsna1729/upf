#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ci/all-modes.sh's graph, peers and packets.

  all-modes.py links                                 the layouts' devices, one layout a line
  all-modes.py render <graph> <layout> <marker> <out>
  all-modes.py run <layout> <pid> <handshake>        <pid> is in the peers' namespace
"""

import base64
import os
import select
import socket
import struct
import sys
import time

import yaml

ETH_P_ALL, SOL_PACKET, PACKET_STATISTICS = 3, 263, 6  # not named by the socket module
MARK = b'\xf0MD\xf0'
# The endpoints on each port. VLAN is the one case that tells them apart by tag:
# there they share one MAC.
LAYOUTS = {
    'one-mac': [['n3', 'n9', 'n6']],
    'one-vlan': [['n3', 'n9', 'n6']],
    'two-n3n9-n6': [['n3', 'n9'], ['n6']],
    'two-n3n6-n9': [['n3', 'n6'], ['n9']],
    'two-n6n9-n3': [['n6', 'n9'], ['n3']],
    'three': [['n3'], ['n9'], ['n6']],
    'four-fanin': [['n3'], ['n3', 'n9'], ['n6'], ['n9', 'n6']],
}
SHIPPED = 'two-n3n9-n6'  # the NICs of every graph in deploy/
VLAN = {'n3': 101, 'n9': 109, 'n6': 106}
ENDPOINTS = ('n3', 'n9', 'n6')
IGATE = {'n3': 0, 'n9': 1, 'n6': 4}   # the shipped graphs have N9 on N3's gate, 0
OGATE = {'n3': 1, 'n9': 2, 'n6': 0}
SHARED_MAC = '02:00:00:00:aa:01'
MACS = {'n3': '02:00:00:00:03:01', 'n9': '02:00:00:00:09:01', 'n6': '02:00:00:00:06:01'}
LOCAL = {'n3': '192.0.2.1', 'n9': '192.0.2.3', 'n6': '198.51.100.2'}
GATEWAY = {'n3': '192.0.2.2', 'n9': '192.0.2.4', 'n6': '198.51.100.1'}
GATEWAY_MAC = {'n3': '02:00:00:00:03:fe', 'n9': '02:00:00:00:09:fe', 'n6': '02:00:00:00:06:fe'}
LOCAL6 = {'n3': '2001:db8:1::1', 'n9': '2001:db8:9::1'}
GATEWAY6 = {'n3': '2001:db8:1::2', 'n9': '2001:db8:9::2'}
AGING = {'neighbor_reachable_lifetime_ms': 1000, 'neighbor_unreachable_retry_ms': 500}  # not the 30 s default
MTU = 1500  # the graphs' outer_mtu
GNB6, UPF6 = '2001:db8:20::1', '2001:db8:40::1'
GNB, GNB2, UPF, UPF2 = '10.20.30.1', '10.20.30.2', '10.20.40.1', '10.20.40.2'
DN, BRANCH, REMOTE = '203.0.113.9', '10.46.0.2', '10.45.9.2'


def render(graph, layout, marker, out):
    with open(graph) as f:
        g = yaml.safe_load(f)
    for p in g['ports']:
        if p['driver'] != 'PMDPort':
            p['arg']['path'] = p['arg']['path'].replace('/tmp/upf-end-marker.sock', marker)
    modules = {m['name']: m.get('arg') for m in g['modules']}
    if 'upf' in modules:
        appliance(g, layout)
    else:
        graph_upf(g, modules, layout)
    with open(out, 'w') as f:
        yaml.safe_dump(g, f, sort_keys=False)


def graph_upf(g, modules, layout):
    """deploy/upf.yaml as it is, its two ports veths and N6 in a prefix of its own.
    Its other layouts are other graphs: ci/veth-layouts.sh."""
    if layout != SHIPPED:
        sys.exit(f'deploy/upf.yaml has the NICs of {SHIPPED}, not {layout}')
    for i, name in enumerate(('n3', 'n6')):
        (port,) = [p for p in g['ports'] if p['name'] == name]
        port['arg'] = {'vdev': f'net_af_packet{i},iface=r{i},qpairs=1'}
    modules['vif_n6']['interfaces'][0]['ip_addr'] = LOCAL['n6']
    modules['rt'].update(AGING)
    modules['rt_transport'].update(AGING)
    modules['rt']['interfaces'][0]['addresses'][0] = LOCAL['n6'] + '/24'
    g['resources']['rt/neighbors'][0]['value']['ipv4'] = GATEWAY['n6']
    g['resources']['arp_n6/entries'] = [{'key': {'ip': LOCAL['n6']}, 'value': {'mac_addr': MACS['n6']}}]


def appliance(g, layout):
    ports = LAYOUTS[layout]
    (upf,) = [m for m in g['modules'] if m['name'] == 'upf']
    arg = upf['arg']
    for router in ('router', 'transport_router'):
        arg.setdefault(router, {}).update(AGING)
    # N6 has a prefix of its own: on a shared link the shipped graphs' N6 address
    # would be N3's gateway's too.
    for iface in arg['interfaces']:
        name = 'n6' if iface.get('n6') else {1: 'n3', 2: 'n9'}[iface['id']]
        if name == 'n6':
            iface['ip_addr'], iface['addresses'][0] = LOCAL['n6'], LOCAL['n6'] + '/24'
        if layout == 'one-vlan':
            iface['mac_addr'], iface['ingress_gate'] = SHARED_MAC, IGATE[name]
    g['resources']['upf/neighbors'][0]['value']['ipv4'] = GATEWAY['n6']
    g['resources']['upf/entries'] = [
        {'key': {'ip': LOCAL['n6']}, 'value': {'mac_addr': SHARED_MAC if layout == 'one-vlan' else MACS['n6']}}]

    keep = [p for p in g['ports'] if p['driver'] != 'PMDPort']
    g['ports'] = keep + [{'name': f'p{i}', 'driver': 'PMDPort', 'num_rx_queues': 1,
                          'arg': {'vdev': f'net_af_packet{i},iface=r{i},qpairs=1'}} for i in range(len(ports))]
    drop = {'n3_in', 'n6_in', 'n3_out', 'n6_out'}
    modules = [m for m in g['modules'] if m['name'] not in drop]
    wires = [c for c in g['connections'] if not drop & {c['upstream'], c['downstream']}]

    def module(name, mclass, **a):
        modules.append({'name': name, 'mclass': mclass, 'arg': a})

    def wire(up, down, ogate=0, igate=0):
        wires.append({'upstream': up, 'downstream': down, 'ogate': ogate, 'igate': igate})

    sends = set()
    for i, names in enumerate(ports):
        module(f'in{i}', 'PortInc', port=f'p{i}')
        module(f'out{i}', 'PortOut', port=f'p{i}')
        if layout == 'one-vlan':
            # VLANSplit takes the tag off and leaves by the VLAN's gate; the
            # appliance adds none, so each output has a VLANPush.
            module(f'vlans{i}', 'VLANSplit')
            wire(f'in{i}', f'vlans{i}')
            for n in names:
                wire(f'vlans{i}', 'upf', VLAN[n], IGATE[n])
        elif 'n6' in names and len(names) > 1:
            # An appliance input is N6's or N3/N9's, not both: N6's MAC goes to
            # its input, the rest to the other, and broadcast and multicast (ARP
            # requests, Neighbor Solicitations) to both.
            module(f'split{i}', 'WildcardMatch', fields=[{'offset': 0, 'num_bytes': 6}], default_gate=0)
            module(f'group{i}', 'Replicate', gates=[0, 1])
            g['resources'][f'split{i}/rules'] = [
                {'key': {'values': [{'value_bin': mac(MACS['n6'])}], 'masks': [{'value_bin': b'\xff' * 6}]},
                 'value': {'gate': 1, 'priority': 1}},
                {'key': {'values': [{'value_bin': b'\1' + bytes(5)}], 'masks': [{'value_bin': b'\1' + bytes(5)}]},
                 'value': {'gate': 2, 'priority': 2}}]
            wire(f'in{i}', f'split{i}')
            wire(f'split{i}', 'upf', 0, 0)
            wire(f'split{i}', 'upf', 1, IGATE['n6'])
            wire(f'split{i}', f'group{i}', 2)
            wire(f'group{i}', 'upf', 0, 0)
            wire(f'group{i}', 'upf', 1, IGATE['n6'])
        else:
            wire(f'in{i}', 'upf', 0, IGATE['n6'] if names == ['n6'] else 0)
        for n in names:  # an interface has one output: its first port
            if n in sends:
                continue
            sends.add(n)
            if layout == 'one-vlan':
                module(f'push_{n}', 'VLANPush', tci=VLAN[n])
                wire('upf', f'push_{n}', OGATE[n])
                wire(f'push_{n}', f'out{i}')
            else:
                wire('upf', f'out{i}', OGATE[n])
    g['modules'], g['connections'] = modules, wires


def devices(layout):
    """Each port's devices: itself, or one per VLAN."""
    return [[f'h{i}.{VLAN[n]}' for n in names] if layout == 'one-vlan' else [f'h{i}']
            for i, names in enumerate(LAYOUTS[layout])]


def mac(text):
    return bytes.fromhex(text.replace(':', ''))


def csum(data):
    data += b'\0' * (len(data) % 2)
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def udp(src, dst, sport, dport, payload, ttl=64, flags=0):
    """An IPv4 UDP packet; no UDP checksum."""
    body = struct.pack('!4H', sport, dport, 8 + len(payload), 0) + payload
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(body), 0, flags, ttl, 17, 0) + \
        socket.inet_aton(src) + socket.inet_aton(dst)
    return head[:10] + struct.pack('!H', csum(head)) + head[12:] + body


def outer(src, dst, sport, payload, ttl, flags=0):
    """A GTP-U message in UDP, in the addresses' family; over IPv6 the checksum is
    not optional (RFC 8200 8.1)."""
    if ':' not in src:
        return udp(src, dst, sport, 2152, payload, ttl, flags)
    ends = socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst)
    head = struct.pack('!3H', sport, 2152, 8 + len(payload))
    total = csum(ends + struct.pack('!II', 8 + len(payload), 17) + head + b'\0\0' + payload) or 0xffff
    return struct.pack('!IHBB', 6 << 28, 8 + len(payload), 17, ttl) + ends + head + struct.pack('!H', total) + payload


def fragments(l3, ident):
    """An IPv6 packet in two (RFC 8200 4.5)."""
    body, cut = l3[40:], 1448
    return [l3[:4] + struct.pack('!HB', 8 + len(part), 44) + l3[7:40] +
            struct.pack('!BBHI', 17, 0, at | more, ident) + part
            for part, at, more in ((body[:cut], 0, 1), (body[cut:], cut, 0))]


class Flow:
    """One stream: what arrives on `at`, and what must leave, `out`: None, the N6
    gateway ('n6',), or a tunnel (endpoint, peer, TEID). 5G VN traffic passes
    the inner router twice: into the group and out of it."""

    def __init__(self, name, at, teid, src, dst, sport, dport, out, hops=1, v6=False, pad=0):
        self.name, self.at, self.teid, self.inner = name, at, teid, (src, dst, sport, dport)
        self.out, self.ttl, self.v6, self.pad = out, 64 - hops, v6, pad  # v6: it arrives in an IPv6 tunnel

    def packet(self, n, ttl=64):
        return udp(*self.inner, MARK + struct.pack('!I', n) * (1 + self.pad // 4), ttl)


def flows(chosen, switched, released, standby=False):
    """Every mode's streams (ci/scenario), as the Mode 6 procedure stands."""
    ue = '10.45.0.%d'
    up = lambda name, at, teid, n, out, dst=DN: Flow(name, at, teid, ue % n, dst, 40000, 53, out)
    down = lambda name, at, teid, n, out, src=DN: Flow(name, at, teid, src, ue % n, 53, 53, out)
    f = [
        Flow('unknown TEID', 'n3', 0xdeadbeef, ue % 2, DN, 40000, 53, None),
        up('mode1 uplink', 'n3', 0x11223344, 2, ('n6',)),
        down('mode1 downlink', 'n6', None, 2, ('n3', GNB, 0x55667781)),
        up('mode2 uplink to the local PSA', 'n3', 0x1122334b, 8, ('n6',)),
        up('mode2 uplink branch over N9', 'n3', 0x1122334b, 8, ('n9', UPF, 0x55667788), BRANCH),
        down('mode2 downlink from the local PSA', 'n6', None, 8, ('n3', GNB2, 0x55667788)),
        down('mode2 downlink from the remote PSA', 'n9', 0x1122334c, 8, ('n3', GNB2, 0x55667788), BRANCH),
        up('mode3 uplink', 'n9', 0x11223344, 9, ('n6',)),
        down('mode3 downlink', 'n6', None, 9, ('n9', UPF2, 0x5566778a)),
        up('mode4 uplink', 'n9', 0x1122334e, 11, ('n9', UPF, 0x5566778c)),
        down('mode4 downlink', 'n9', 0x1122334f, 11, ('n9', UPF2, 0x5566778d)),
        Flow('mode5 local switching', 'n3', 0x11223347, ue % 5, ue % 6, 5000, 5000, ('n3', GNB, 0x55667789), 2),
        Flow('mode5 N19 in', 'n9', 0x11223350, REMOTE, ue % 6, 5000, 5000, ('n3', GNB, 0x55667789), 2),
        Flow('mode5 N19 out', 'n3', 0x11223347, ue % 5, REMOTE, 5000, 5000, ('n9', UPF, 0x5566778e), 2),
        up('mode6 source uplink', 'n3', 0x1122334d, 10, None if released else ('n9', UPF, 0x5566778f)),
        down('mode6 source downlink', 'n9', 0x11223351, 10, None if released else ('n3', GNB, 0x5566778b)),
        up('mode6 target uplink', 'n3', 0x11223352, 13, ('n9', UPF, 0x55667790)),
        down('mode6 target downlink', 'n9', 0x11223353, 13, ('n3', GNB2, 0x55667791) if switched else None),
    ]
    f += transport(0)
    f += [up('ATSSS uplink', 'n3', 0x11223357, 16, ('n6',)),
          down('ATSSS downlink', 'n6', None, 16, ('n3', GNB2, 0x55667796) if standby else ('n3', GNB, 0x55667795))]
    if chosen:
        f += [down('mode6 source forwarding', 'n3', chosen['s10fwd'], 10,
                   None if released else ('n3', GNB2, 0x55aa55aa)),
              down('mode6 target forwarding', 'n3', chosen['s13fwd'], 13,
                   None if released else ('n3', GNB2, 0x55aa55ab))]
    return f


def transport(pad):
    """The IPv6 tunnels' streams, each packet `pad` bytes longer."""
    return [
        Flow('IPv6 N3 uplink', 'n3', 0x11223354, '10.45.0.14', DN, 40000, 53, ('n6',), v6=True, pad=pad),
        Flow('IPv6 N3 downlink', 'n6', None, DN, '10.45.0.14', 53, 53, ('n3', GNB6, 0x55667792), pad=pad),
        Flow('IPv6 N9 transit uplink', 'n9', 0x11223355, '10.45.0.15', DN, 40000, 53, ('n9', UPF6, 0x55667793),
             v6=True, pad=pad),
        Flow('IPv6 N9 transit downlink', 'n9', 0x11223356, DN, '10.45.0.15', 53, 53, ('n9', UPF6, 0x55667794),
             v6=True, pad=pad)]


class Peers:
    """Every host behind every port."""

    def __init__(self, layout, pid):
        self.layout = layout
        self.macs = dict.fromkeys(ENDPOINTS, SHARED_MAC) if layout == 'one-vlan' else MACS
        own, there = os.open('/proc/self/ns/net', os.O_RDONLY), os.open(f'/proc/{pid}/ns/net', os.O_RDONLY)
        os.setns(there, os.CLONE_NEWNET)
        self.at, self.socks = {}, {}  # endpoint -> its sockets, in port order; socket -> endpoints on it
        for names, devs in zip(LAYOUTS[layout], devices(layout)):
            for d, dev in enumerate(devs):
                s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
                s.bind((dev, 0))
                s.setblocking(False)
                self.socks[s] = [names[d]] if len(devs) > 1 else names
                for n in self.socks[s]:
                    self.at.setdefault(n, []).append(s)
        os.setns(own, os.CLONE_NEWNET)
        self.n, self.got, self.control, self.arp = 0, {}, [], []
        self.markers = [0, 0]  # End Markers that left, and that should have
        self.sent = []  # (flow, number, the gateways' MACs then) of every judged packet
        self.probes = []  # (flow, number) sent while the gateways' MACs changed
        self.gateway_macs, self.partial, self.fragmented = GATEWAY_MAC, {}, 0

    def send(self, endpoint, l3, port=0):
        self.at[endpoint][port % len(self.at[endpoint])].send(
            mac(self.macs[endpoint]) + mac(self.gateway_macs[endpoint]) +
            (b'\x86\xdd' if l3[0] >> 4 == 6 else b'\x08\0') + l3)

    def gtp(self, endpoint, kind, teid, payload, port=0, v6=False):
        src = {'n3': GNB6 if v6 else GNB, 'n9': UPF6 if v6 else UPF}[endpoint]
        l3 = outer(src, (LOCAL6 if v6 else LOCAL)[endpoint], 2152,
                   struct.pack('!BBHI', 0x30, kind, len(payload), teid) + payload, 64)
        # Either fragment may come first.
        for part in [l3] if len(l3) <= MTU else fragments(l3, self.n)[::1 if self.n % 2 else -1]:
            self.send(endpoint, part, port)

    def packet(self, f, port):
        """Sends one packet of f and returns its number."""
        self.n += 1
        inner = f.packet(self.n)
        if f.teid is None:
            self.send(f.at, inner, port)
        else:
            self.gtp(f.at, 0xff, f.teid, inner, port, f.v6)
        return self.n

    def ask(self, endpoint, port):
        """A broadcast ARP request from a host on the endpoint's link."""
        self.at[endpoint][port].send(
            b'\xff' * 6 + mac(GATEWAY_MAC[endpoint]) + b'\x08\x06\0\x01\x08\0\x06\x04\0\x01' +
            mac(GATEWAY_MAC[endpoint]) + socket.inet_aton(GATEWAY[endpoint]) + bytes(6) +
            socket.inet_aton(LOCAL[endpoint]))

    def receive(self, seconds):
        end = time.monotonic() + seconds
        while (left := end - time.monotonic()) > 0:
            for s in select.select(list(self.socks), [], [], left)[0]:
                while True:
                    try:
                        frame, addr = s.recvfrom(4096)
                    except BlockingIOError:
                        break
                    if addr[2] != socket.PACKET_OUTGOING:
                        self.take(s, frame)

    def until(self, done):
        """Receives until done(), however long a busy machine keeps the daemon from
        running; what never comes is the caller's to judge."""
        end = time.monotonic() + 5
        while not done() and time.monotonic() < end:
            self.receive(0.002)

    def take(self, s, frame):
        if frame[12:14] == b'\x86\xdd' and frame[20] == 44:
            frame = self.reassemble(s, frame)
            if frame is None:
                return
        if frame[12:14] == b'\x86\xdd' and frame[20] == 58 and frame[54] == 135:
            self.neighbor(s, frame)
        elif frame[12:14] == b'\x08\x06':
            if frame[20:22] == b'\0\x02':
                self.arp.append((s, frame[6:12], socket.inet_ntoa(frame[28:32])))
                return
            for n in self.socks[s]:
                m = mac(self.gateway_macs[n])
                if frame[38:42] == socket.inet_aton(GATEWAY[n]) and frame[6:12] == mac(self.macs[n]) and \
                        frame[:6] in (m, b'\xff' * 6):  # a probe to the MAC it had is not for it
                    s.send(frame[6:12] + m + b'\x08\x06\0\x01\x08\0\x06\x04\0\x02' + m + frame[38:42] + frame[22:32])
        elif (at := frame.find(MARK)) >= 0:
            self.got.setdefault(struct.unpack('!I', frame[at + 4:at + 8])[0], []).append((s, frame))
            self.control.append(('gpdu', s, frame))
        elif len(frame) >= 50 and frame[36:38] == b'\x08\x68' and frame[43] == 254 or \
                len(frame) >= 70 and frame[12:14] == b'\x86\xdd' and frame[56:58] == b'\x08\x68' and frame[63] == 254:
            self.markers[0] += 1
            self.control.append(('end marker', s, frame))

    def neighbor(self, s, frame):
        """Answers a Neighbor Solicitation for a gateway (RFC 4861 4.4)."""
        for n in self.socks[s]:
            m = mac(self.gateway_macs[n])
            if n in GATEWAY6 and frame[62:78] == socket.inet_pton(socket.AF_INET6, GATEWAY6[n]) and \
                    frame[6:12] == mac(self.macs[n]) and (frame[:6] == m or frame[:2] == b'\x33\x33'):
                ends, body = frame[62:78] + frame[22:38], b'\x60\0\0\0' + frame[62:78] + b'\x02\x01' + m
                sum_ = csum(ends + struct.pack('!II', 32, 58) + b'\x88\0\0\0' + body)
                s.send(frame[6:12] + m + b'\x86\xdd' + struct.pack('!IHBB', 6 << 28, 32, 58, 255) + ends +
                       b'\x88\0' + struct.pack('!H', sum_) + body)

    def reassemble(self, s, frame):
        """The whole packet once its last fragment is here. Each must fit the MTU,
        leave by the same port and carry the same headers, and leave once."""
        if len(frame) - 14 > MTU:
            sys.exit(f'FAIL: a fragment of {len(frame) - 14} bytes left')
        length, at = struct.unpack('!H', frame[18:20])[0], struct.unpack('!H', frame[56:58])[0]
        key, headers = frame[22:54] + frame[58:62], (s, frame[:18] + frame[20:56])
        first, parts = self.partial.setdefault(key, (headers, {}))
        if headers != first or at & ~7 in parts or len(frame) != 54 + length or at & 6:
            sys.exit(f'FAIL: a fragment by {s.getsockname()[0]} unlike its others, repeated or padded: {frame.hex()}')
        parts[at & ~7] = (frame[62:], at & 1)
        whole, more = b'', 1
        while more:
            if len(whole) not in parts:
                return None
            part, more = parts[len(whole)]
            whole += part
        self.fragmented = self.fragmented + 1
        del self.partial[key]
        return frame[:18] + struct.pack('!HB', len(whole), frame[54]) + frame[21:54] + whole

    def fault(self, s, frame, out, kind, payload, macs=GATEWAY_MAC):
        """What is wrong with a frame that must leave by `out`, as GTP-U message
        `kind` around `payload`, or as `payload` itself on N6; '' when nothing is.
        Every byte counts but the outer UDP source port, a hash of the flow."""
        endpoint = out[0]
        v6 = ':' in out[1] if len(out) > 1 else False
        want = mac(macs[endpoint]) + mac(self.macs[endpoint]) + (b'\x86\xdd' if v6 else b'\x08\0')
        if endpoint == 'n6':
            want += payload
        else:
            at = 54 if v6 else 34  # the UDP header
            want += outer((LOCAL6 if v6 else LOCAL)[endpoint], out[1], struct.unpack('!H', frame[at:at + 2])[0],
                          struct.pack('!BBHI', 0x30, kind, len(payload), out[2]) + payload, 63, 0x4000)  # Don't Fragment
        want = want.ljust(60, b'\0') if len(frame) == 60 else want
        bad = [] if s is self.at[endpoint][0] else [f'left by {s.getsockname()[0]}']
        if frame != want:
            bad.append(f'{frame.hex()}, want {want.hex()}')
        return '; '.join(bad)

    def judge(self, f, n, macs):
        """What is wrong with what packet n of f became; '' when nothing is."""
        got = self.got.get(n, [])
        if len(got) != (f.out is not None):
            return f'left {len(got)} times'
        return self.fault(*got[0], f.out, 0xff, f.packet(n, f.ttl), macs) if got else ''

    def check(self, name):
        """Every packet so far, those of earlier phases too: a packet that was
        held or copied may leave at any later step."""
        if self.markers[0] != self.markers[1]:
            sys.exit(f'FAIL: {name}: {self.markers[0]} End Markers left, want {self.markers[1]}')
        if self.partial:
            sys.exit(f'FAIL: {name}: {len(self.partial)} packets left in part, or a fragment twice')
        faults = {}
        for f, n in self.probes:  # may be lost; never doubled, nor wrong for both the old MAC and the new
            if n in self.got and (fault := self.judge(f, n, GATEWAY_MAC)) and \
                    self.judge(f, n, self.gateway_macs):
                faults.setdefault(f.name, []).append(fault)
        for f, n, macs in self.sent:
            if fault := self.judge(f, n, macs):
                faults.setdefault(f.name, []).append(fault)
        for stream, bad in faults.items():
            print(f'FAIL: {name}: {stream}: {len(bad)} packets: {bad[0]}')
        if faults:
            sys.exit(1)

    def phase(self, name, streams, rounds=50):
        """Every stream at once, a packet of each in turn, on every port it may
        arrive on."""
        before = len(self.sent)
        awaited = []

        def waiting():
            awaited[:] = [n for n in awaited if n not in self.got]
            return len(awaited)
        for _ in range(rounds):
            for f in streams:
                for port in range(len(self.at[f.at])):
                    self.sent.append((f, self.packet(f, port), self.gateway_macs))
                    if f.out:
                        awaited.append(self.n)
            # No more in flight than a port's ring holds (512 packets).
            self.until(lambda: waiting() < 128)
        self.until(lambda: not waiting())
        self.receive(0.3)  # and nothing more
        self.check(name)
        kept = sum(f.out is not None for f in streams)
        print(f'ok: {name}: {kept} streams at once, {len(self.sent) - before} packets: each left once, by its own '
              f'exit; {len(streams) - kept} streams left nothing', flush=True)

    def end_markers(self, chosen, streams):
        """TS 23.502 4.9.1.3.3 step 10b: each marker leaves once, through its
        tunnel, from every port it may arrive on."""
        cases = [('n9', 0x11223351, ('n3', GNB, 0x5566778b)), ('n3', chosen['s10fwd'], ('n3', GNB2, 0x55aa55aa)),
                 ('n3', chosen['s13fwd'], ('n3', GNB2, 0x55aa55ab)), ('n9', 0x1122334f, ('n9', UPF2, 0x5566778d)),
                 ('n9', 0x11223356, ('n9', UPF6, 0x55667794)),
                 ('n3', 0x11223344, None)]  # S1's tunnel ends at N6
        for at, teid, out in cases:
            for port in range(len(self.at[at])):
                self.control = []
                self.gtp(at, 254, teid, b'', port, out is not None and ':' in out[1])
                self.markers[1] += out is not None
                self.until(lambda: self.control)
                self.receive(0.1)
                left = [(s, frame) for k, s, frame in self.control if k == 'end marker']
                if len(left) != (out is not None) or (left and self.fault(*left[0], out, 254, b'')):
                    sys.exit(f'FAIL: the End Marker on {at} port {port} TEID {teid:#x} left {len(left)} times: '
                             f'{[frame.hex() for _, frame in left]}')
        # 16 G-PDUs and the marker, back to back: the marker leaves last.
        (relayed,) = [f for f in streams if f.name == 'mode4 downlink']
        for port in range(len(self.at['n9'])):
            self.control = []
            self.sent += [(relayed, self.packet(relayed, port), self.gateway_macs) for _ in range(16)]
            self.gtp('n9', 254, relayed.teid, b'', port)
            self.markers[1] += 1
            self.until(lambda: len(self.control) >= 17)
            self.receive(0.1)
            order = [k for k, _, _ in self.control]
            if order != ['gpdu'] * 16 + ['end marker'] or \
                    self.fault(*self.control[-1][1:], relayed.out, 254, b''):
                sys.exit(f'FAIL: 16 G-PDUs and an End Marker left as {order}')
        self.check('G-PDUs ahead of an End Marker')
        print('ok: End Markers: each relayed once through its tunnel, none past N6, and last behind 16 G-PDUs', flush=True)

    def change_macs(self, streams):
        """Every gateway gets another MAC and says nothing: the UPF must ask."""
        self.gateway_macs = {n: m[:-2] + 'aa' for n, m in GATEWAY_MAC.items()}
        began = time.monotonic()
        probes = [f for f in streams if f.out]
        while time.monotonic() - began < 15:
            sent = [(f, self.packet(f, 0)) for f in probes]
            self.probes += sent
            self.receive(0.1)
            if not any(self.judge(f, n, self.gateway_macs) for f, n in sent):
                print(f'ok: every gateway changed its MAC: each found again within {time.monotonic() - began:.1f} s')
                return
        sys.exit(f"FAIL: 15 s after the gateways' MACs changed: "
                 f'{[(f.name, self.judge(f, n, self.gateway_macs)) for f, n in sent][:2]}')

    def arp_requests(self):
        for n in ENDPOINTS:
            for port in range(len(self.at[n])):
                self.arp = []
                self.ask(n, port)
                self.until(lambda: self.arp)
                self.receive(0.05)
                if self.arp != [(self.at[n][0], mac(self.macs[n]), LOCAL[n])]:
                    sys.exit(f'FAIL: a broadcast ARP request for {n} on its port {port} was answered {self.arp}')
        print('ok: a broadcast ARP request for each interface is answered once, by it', flush=True)


def run(layout, pid, handshake):
    def reached(name):
        end = time.monotonic() + 30
        while not os.path.exists(f'{handshake}/{name}.done'):
            if time.monotonic() > end:
                sys.exit(f'FAIL: the SMF never reached "{name}"')
            p.receive(0.05)

    def go(name):
        open(f'{handshake}/{name}.go', 'w').close()

    p = Peers(layout, pid)
    reached('established')
    first = [f for f in flows(None, False, False) if f.name in ('mode1 uplink', 'mode1 downlink', 'mode3 downlink', 'IPv6 N3 downlink',
                                                            'IPv6 N9 transit uplink')]
    for _ in range(50):  # until every interface's gateway is resolved
        seen = [p.packet(f, 0) for f in first]
        p.receive(0.1)
        if all(n in p.got for n in seen):
            break
    p.arp_requests()
    p.phase('every session established', flows(None, False, False))
    go('established')
    reached('forward')
    chosen = {n: int(open(f'{handshake}/teid-{n}').read()) for n in ('s10fwd', 's13fwd')}
    p.phase('mode6 forwarding (steps 11b, 11d, 3b)', flows(chosen, False, False))
    go('forward')
    reached('switched')
    switched = flows(chosen, True, False)
    p.phase('mode6 target switched (8a)', switched)
    p.end_markers(chosen, switched)
    go('switched')
    reached('released')
    p.phase('mode6 released (13a, 15a)', flows(chosen, True, True))
    go('released')
    reached('access-down')
    p.phase('the 3GPP access down', flows(chosen, True, True, standby=True))
    go('access-down')
    reached('access-up')
    last = flows(chosen, True, True)
    p.phase('the 3GPP access back', last)
    go('access-up')
    # 1480 bytes inside, more than fits an IPv6 tunnel: two fragments out of each,
    # and the three tunnels' own arrive as two.
    p.fragmented = 0
    p.phase('packets that fragment in an IPv6 tunnel', transport(1444), rounds=20)
    want = 20 * sum(len(p.at[f.at]) for f in transport(0) if len(f.out) == 3)
    if p.fragmented != want:
        sys.exit(f'FAIL: {p.fragmented} packets left in fragments, want {want}')
    p.change_macs(last)
    p.phase("after the gateways' MACs changed", last)
    p.receive(1)
    p.check('a second after the last phase')
    for s in p.socks:
        if struct.unpack('II', s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))[1]:
            sys.exit('FAIL: the capture lost frames')


def links():
    for layout, ports in LAYOUTS.items():
        print(layout, len(ports), *(VLAN[n] for n in ENDPOINTS if layout == 'one-vlan'))


if __name__ == '__main__':
    yaml.SafeDumper.add_representer(  # bytes as base64 text, as bessctl reads them
        bytes, lambda d, b: d.represent_str(base64.b64encode(b).decode()))
    {'render': render, 'run': run, 'links': links}[sys.argv[1]](*sys.argv[2:])
