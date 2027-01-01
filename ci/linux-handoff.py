#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ci/linux-handoff.sh's graph, Linux stacks and packets.

  linux-handoff.py render <graph> <marker prefix> <out> [interface|class: share N9's gate with one]
  linux-handoff.py checksums <pid>   <pid> is in the router's namespace
  linux-handoff.py run <pid>
"""

import fcntl
import ipaddress
import os
import select
import socket
import struct
import subprocess
import sys
import threading
import time

import yaml

ETH_P_ALL = 3
RATE, QUEUE = 2000, 512  # the handoff's packets/s and what may wait
MARK = b'\xf0LX\xf0'
UE, DN = '10.45.0.0', '203.0.114.9'  # n4bench's one session
# name -> the wire, its MAC, the UPF's addresses and the router's
LINKS = {
    'n3': ('n3', '02:00:00:00:03:01', ('192.0.2.1', '2001:db8:1::1'), ('192.0.2.2', '2001:db8:1::2')),
    'n9': ('n3', '02:00:00:00:09:01', ('203.0.113.1', '2001:db8:9::1'), ('203.0.113.2', '2001:db8:9::2')),
    'n6': ('n6', '02:00:00:00:06:01', ('198.51.100.1', '2001:db8:6::1'), ('198.51.100.2', '2001:db8:6::2')),
}
GATES = {'n3': 10, 'n9': 11, 'n6': 12}


def render(graph, marker, out, bad=None):
    """The shipped graph on veths, a subnet per interface, with the handoff."""
    with open(graph) as f:
        text = f.read()
    # The shipped N3, N6 and N9 share one subnet, which Linux could not route. The
    # third is N9's address in deploy/upf.yaml's n3_arp_sender_sort.
    for old, new in (('192.0.2.3', '203.0.113.1'), ('192.0.2.4', '203.0.113.2'), ('wAACAw==', 'ywBxAQ==')):
        text = text.replace(old, new)
    g = yaml.safe_load(text)
    for p in g['ports']:
        if p['driver'] == 'PMDPort':
            p['arg'] = {'vdev': 'net_af_packet%d,iface=port-%s,qpairs=1' % (p['arg']['port_id'], p['name'])}
        else:
            p['arg']['path'] = p['arg']['path'].replace('/tmp/upf-end-marker.sock', marker)
    args = {m['name']: m.setdefault('arg', {}) for m in g['modules']}
    (appliance if 'upf' in args else graph_upf)(g, args, bad)
    with open(out, 'w') as f:
        yaml.safe_dump(g, f, sort_keys=False)


def to_linux(g, name, gate):
    """An appliance's handoff port `name`."""
    v4, v6 = LINKS[name][2]
    g['ports'].append({'name': 'lx_' + name, 'driver': 'PMDPort', 'num_rx_queues': 1,
                       'arg': {'vdev': f'net_af_packet{gate},iface=bess-{name},qpairs=1'}})
    # What only a neighbor can send, in a queue of its own.
    routing = ('arp or (icmp6 and ip6[7] = 255) or (udp dst port 3784 and (ip[8] = 255 or ip6[7] = 255)) or '
               f'(tcp port 179 and (src net {ipaddress.ip_interface(v4 + "/24").network} or '
               f'src net {ipaddress.ip_interface(v6 + "/64").network}))')
    g['modules'] += [{'name': f'lx_{name}_class', 'mclass': 'BPF',
                      'arg': {'filters': [{'priority': 1, 'filter': routing, 'gate': 1}], 'default_gate': 0}},
                     {'name': f'lx_{name}_other', 'mclass': 'Queue', 'arg': {'size': QUEUE}},
                     {'name': f'lx_{name}_routing', 'mclass': 'Queue', 'arg': {'size': QUEUE}},
                     {'name': f'lx_{name}_out', 'mclass': 'PortOut', 'arg': {'port': 'lx_' + name}},
                     {'name': f'lx_{name}_in', 'mclass': 'PortInc', 'arg': {'port': 'lx_' + name}}]
    g['connections'] += [{'upstream': 'upf', 'ogate': gate, 'downstream': f'lx_{name}_class'},
                         {'upstream': f'lx_{name}_class', 'downstream': f'lx_{name}_other'},
                         {'upstream': f'lx_{name}_class', 'ogate': 1, 'downstream': f'lx_{name}_routing'},
                         {'upstream': f'lx_{name}_other', 'downstream': f'lx_{name}_out'},
                         {'upstream': f'lx_{name}_routing', 'downstream': f'lx_{name}_out'},
                         {'upstream': f'lx_{name}_in', 'downstream': LINKS[name][0] + '_out'}]
    g['tasks'] += [{'module': f'lx_{name}_{c}', 'parent': c + '_rr'} for c in ('routing', 'other')]


def appliance(g, args, bad):
    upf = args['upf']
    g['traffic_classes'], g['tasks'] = [], []
    for c in ('routing', 'other'):
        g['traffic_classes'] += [
            {'name': c, 'policy': 'rate_limit', 'resource': 'packet', 'wid': 0, 'limit': {'packet': str(RATE)}},
            {'name': c + '_rr', 'parent': c, 'policy': 'round_robin', 'wid': -1}]
    for iface in upf['interfaces']:
        if iface.get('n6'):
            iface.update(ip_addr='198.51.100.1', addresses=['198.51.100.1/24', '2001:db8:6::1/64'])
        name = 'n6' if iface.get('n6') else {1: 'n3', 2: 'n9'}[iface['id']]
        iface['punt_gate'] = GATES[name]
        to_linux(g, name, GATES[name])
    g['resources']['upf/neighbors'] = [{'key': {'id': 1}, 'value': {'interface_id': 1, 'ipv4': '198.51.100.2'}}]
    g['resources']['upf/entries'] = [{'key': {'ip': '198.51.100.1'}, 'value': {'mac_addr': LINKS['n6'][1]}}]
    if bad == 'interface':
        g['connections'] = [c for c in g['connections'] if c.get('ogate') != 2]
        (n9,) = [i for i in upf['interfaces'] if i['id'] == 2]
        n9['output_gate'] = n9['punt_gate']
    elif bad == 'class':
        upf['next_hop_classes'][0]['output_gate'] = 11


def graph_upf(g, args, bad):
    """deploy/upf.yaml, with BESS's HostPunt on each wire where the graph drops."""
    args['vif_n6']['interfaces'][0]['ip_addr'] = '198.51.100.1'
    args['rt']['interfaces'][0]['addresses'][0] = '198.51.100.1/24'
    g['resources']['rt/neighbors'] = [{'key': {'id': 1}, 'value': {'interface_id': 1, 'ipv4': '198.51.100.2'}}]
    g['resources']['arp_n6/entries'] = [{'key': {'ip': '198.51.100.1'}, 'value': {'mac_addr': LINKS['n6'][1]}}]
    gtpu = [{'name': 'gtpu', 'protocol': 17, 'dst_port': 2152, 'drop': True},  # and what may hide it
            {'name': 'udp_fragments', 'protocol': 17, 'fragment': True, 'drop': True},
            {'name': 'ipv6_fragments', 'ethertype': 0x86dd, 'fragment': True, 'drop': True}]
    rules = [{'name': 'arp', 'ethertype': 0x0806, 'packets_per_second': 500},
             {'name': 'nd', 'protocol': 58, 'hop_limit': 255, 'packets_per_second': 500},
             {'name': 'bfd', 'protocol': 17, 'dst_port': 3784, 'hop_limit': 255, 'packets_per_second': 1000},
             {'name': 'rest', 'packets_per_second': RATE // 2, 'burst': QUEUE}]

    def bgp(names):  # from the link's own subnets, or a flood from anywhere takes the peer's room
        nets = [str(ipaddress.ip_interface(f'{a}/{64 if ":" in a else 24}').network) for n in names for a in LINKS[n][2]]
        return [{'name': f'bgp_{way}_{i}', 'protocol': 6, port: 179, 'source': net, 'packets_per_second': 2000}
                for i, net in enumerate(nets) for way, port in (('in', 'dst_port'), ('out', 'src_port'))]
    for wire, names in (('n3', ('n3', 'n9')), ('n6', ('n6',))):
        punt = 'punt_' + wire
        g['modules'].append({'name': punt, 'mclass': 'HostPunt', 'arg': {
            'interfaces': [{'mac_addr': LINKS[n][1], 'addresses': list(LINKS[n][2]), 'gate': k}
                           for k, n in enumerate(names)],
            'rules': (gtpu if wire == 'n3' else []) + bgp(names) + rules}})
        for k, n in enumerate(names):
            g['ports'].append({'name': 'lx_' + n, 'driver': 'PMDPort', 'num_rx_queues': 1,
                               'arg': {'vdev': f'net_tap{GATES[n]},iface=upf-{n},mac={LINKS[n][1]}',
                                       'link_from': wire}})
            g['modules'] += [{'name': f'lx_{n}_out', 'mclass': 'PortOut', 'arg': {'port': 'lx_' + n}},
                             {'name': f'lx_{n}_in', 'mclass': 'PortInc', 'arg': {'port': 'lx_' + n}}]
            g['connections'] += [{'upstream': punt, 'ogate': k, 'downstream': f'lx_{n}_out'},
                                 {'upstream': f'lx_{n}_in', 'downstream': wire + '_out'}]
    # Every frame that missed: its MAC, GTP-U or the PDRs; and what no responder answered.
    for module, wire in (('vif_n3n9', 'n3'), ('n3_nd_type', 'n3'), ('vif_n6', 'n6'), ('n6_nd_type', 'n6')):
        (c,) = [c for c in g['connections'] if c['upstream'] == module and not c.get('ogate')]
        c['downstream'] = 'punt_' + wire
    args['pdr_dl']['default_gate'] = 1
    # A Router takes the replies its resolver needs: Linux gets a copy.
    # Only N6's gets requests: N3's are sorted out before it.
    args['rt_transport']['copy_neighbor_reply_gate'] = 10
    args['rt'].update(copy_neighbor_reply_gate=10, punt_neighbor_gate=10)
    g['connections'] += [{'upstream': 'decap0', 'ogate': 4, 'downstream': 'punt_n3'},
                         {'upstream': 'pdr_dl', 'ogate': 1, 'downstream': 'punt_n6'},
                         {'upstream': 'rt', 'ogate': 10, 'downstream': 'punt_n6'},
                         {'upstream': 'rt_transport', 'ogate': 10, 'downstream': 'punt_n3'}]


class Inside:
    """A network namespace, for what is opened or started in the block."""

    def __init__(self, pid):
        self.fd = os.open(f'/proc/{pid}/ns/net', os.O_RDONLY)
        self.own = os.open('/proc/thread-self/ns/net', os.O_RDONLY)

    def __enter__(self):
        os.setns(self.fd, os.CLONE_NEWNET)

    def __exit__(self, *_):
        os.setns(self.own, os.CLONE_NEWNET)


def checksums():
    """Every veth sends whole checksums and segments (`ethtool -K <dev> tx off`): a
    packet socket, as the PMD's, gets what a NIC would have been left to finish."""
    import array
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        for _, name in socket.if_nameindex():
            if name.split('-')[0] in ('port', 'host', 'upf', 'bess'):
                value = array.array('B', struct.pack('II', 0x17, 0))  # ETHTOOL_STXCSUM
                fcntl.ioctl(s, 0x8946, struct.pack('16sP16x', name.encode(), value.buffer_info()[0]))


def mac(text):
    return bytes.fromhex(text.replace(':', ''))


def csum(data):
    data += b'\0' * (len(data) % 2)
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def ip4(src, dst, proto, body, frag=0, ttl=64):
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(body), 7, frag, ttl, proto, 0) + \
        socket.inet_aton(src) + socket.inet_aton(dst)
    return head[:10] + struct.pack('!H', csum(head)) + head[12:] + body


def udp(src, dst, sport, dport, payload, frag=0, ttl=64):
    return ip4(src, dst, 17, struct.pack('!4H', sport, dport, 8 + len(payload), 0) + payload, frag, ttl)


def ip6(src, dst, proto, body, hops=1):
    return struct.pack('!IHBB', 6 << 28, len(body), proto, hops) + socket.inet_pton(socket.AF_INET6, src) + \
        socket.inet_pton(socket.AF_INET6, dst) + body


def gtp(kind, teid, payload):
    return struct.pack('!BBHI', 0x30, kind, len(payload), teid) + payload


def fail(text):
    sys.exit('FAIL: ' + text)


def within(seconds, test):
    end = time.monotonic() + seconds
    while not test():
        if time.monotonic() > end:
            return False
        time.sleep(0.02)
    return True


def tap(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
    s.bind((dev, 0))
    s.setblocking(False)
    return s


def drain(s):
    """What arrived on a tap, not what this host sent."""
    got = []
    while True:
        try:
            frame, addr = s.recvfrom(65536)
        except BlockingIOError:
            return got
        if addr[2] != socket.PACKET_OUTGOING:
            got.append(frame)


def family(addr):
    return socket.AF_INET6 if ':' in addr else socket.AF_INET


def ping(name, where, args):
    if not within(15, lambda: subprocess.run([*where, 'ping', '-n', '-c1', '-W1', *args],
                                             capture_output=True).returncode == 0):
        fail(f'{name}: no answer to ping {" ".join(args)}')


def tcp(name, server_ns, server, client_ns, client):
    """A connection from `client` to `server`, port 179, and 1 MiB each way."""
    data = os.urandom(1 << 20)
    with server_ns:
        listener = socket.create_server((server, 179), family=family(server))
    echoed = []

    def serve():
        conn, _ = listener.accept()
        conn.settimeout(20)
        got = b''
        while len(got) < len(data):
            got += conn.recv(65536) or fail(f'{name}: closed early')
        echoed.append(got == data)
        conn.sendall(got)
        conn.close()
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    with client_ns:
        c = socket.create_connection((server, 179), 20, (client, 0))
    c.sendall(data)
    got = b''
    while len(got) < len(data):
        part = c.recv(65536)
        if not part:
            break
        got += part
    c.close()
    thread.join(20)
    listener.close()
    if got != data or echoed != [True]:
        fail(f'{name}: TCP 179 from {client} to {server}: {len(got)} of {len(data)} bytes came back right')


def bfd(name, to_ns, to, from_ns, source):
    """One BFD control packet, as it is received: its TTL says it crossed no router."""
    v6 = ':' in to
    level, ttl, recv = (socket.IPPROTO_IPV6, 16, 51) if v6 else (socket.IPPROTO_IP, 2, 12)  # *_UNICAST_HOPS/TTL, RECV*
    with to_ns:
        r = socket.socket(family(to), socket.SOCK_DGRAM)
        r.bind((to, 3784))
    r.setsockopt(level, recv, 1)
    r.settimeout(5)
    with from_ns:
        s = socket.socket(family(to), socket.SOCK_DGRAM)
        s.bind((source, 49152))
    s.setsockopt(level, ttl, 255)
    control = bytes.fromhex('20400318000000010000000000 0f4240000f424000000000'.replace(' ', ''))
    s.sendto(control, (to, 3784))
    got, extra, _, addr = r.recvmsg(100, 100)
    if got != control or addr[0] != source or struct.unpack('i', extra[0][2])[0] != 255:
        fail(f'{name}: BFD from {source}: {got.hex()} {extra} {addr}')
    r.close()
    s.close()


def run(pid):
    here, there = Inside(os.getpid()), Inside(pid)
    enter = ['nsenter', '-t', str(pid), '-n']
    for name, (wire, m, own, peer) in LINKS.items():
        for a, b in zip(own, peer):
            ping(name, enter, [a])
            ping(name, [], ['-I', a, b])
            tcp(name, here, a, there, b)
            tcp(name, there, b, here, a)
            bfd(name, here, a, there, b)
            bfd(name, there, b, here, a)
        b = mac(m)
        local = 'fe80::%x:%xff:fe%02x:%x' % ((b[0] ^ 2) << 8 | b[1], b[2] << 8, b[3], b[4] << 8 | b[5])
        ping(name, enter, [f'{local}%host-{wire}'])
        # Asked again by unicast, as a host does before it forgets a neighbor.
        neigh = [*enter, 'ip', '-6', 'neigh']
        subprocess.run([*neigh, 'replace', local, 'lladdr', m, 'dev', 'host-' + wire, 'nud', 'probe'], check=True)
        if not within(10, lambda: b'REACHABLE' in subprocess.run([*neigh, 'show', local], capture_output=True).stdout):
            fail(f'{name}: no answer to a unicast Neighbor Solicitation for {local}')
        print(f'ok: {name}: ping, TCP 179 and BFD both ways, IPv4 and IPv6, and ping to its link-local address', flush=True)

    taps = {n: tap('upf-' + n) for n in LINKS}
    with there:
        wires = {w: tap('host-' + w) for w in ('n3', 'n6')}
    router = mac('02:00:00:00:33:01')

    def send(wire, to, l3):
        kind = {0: b'\x08\x06', 4: b'\x08\0', 6: b'\x86\xdd'}[l3[0] >> 4]
        wires[wire].send(to + router + kind + l3)

    def tagged(wire, to, l3):
        """On VLAN 100, which no interface has, and behind a priority tag (VLAN 0)."""
        for outer in (b'', b'\x81\0\0\0'):
            wires[wire].send(to + router + outer + b'\x81\0\0\x64' + {0: b'\x08\x06', 4: b'\x08\0'}[l3[0] >> 4] + l3)

    def arp(opcode, to, target):
        return b'\0\x01\x08\0\x06\x04' + struct.pack('!H', opcode) + router + \
            socket.inet_aton('198.51.100.66') + to + socket.inet_aton(target) + MARK

    def reached(seconds=0.5):
        """Which interfaces marked packets reached, and how often."""
        time.sleep(seconds)
        return {n: k for n, t in taps.items() if (k := sum(MARK in f for f in drain(t)))}

    reached(0)
    send('n3', bytes.fromhex('01005e000005'), ip4('192.0.2.2', '224.0.0.5', 89, MARK, ttl=1))  # OSPF's hello
    if (got := reached()) != {'n3': 1, 'n9': 1}:
        fail(f'a multicast packet on the N3/N9 wire reached {got}')
    send('n3', bytes.fromhex('333300000005'), ip6('fe80::2', 'ff02::5', 89, MARK))
    if (got := reached()) != {'n3': 1, 'n9': 1}:
        fail(f'an IPv6 multicast packet on the N3/N9 wire reached {got}')
    send('n6', bytes.fromhex('01005e000005'), ip4('198.51.100.2', '224.0.0.5', 89, MARK, ttl=1))
    if (got := reached()) != {'n6': 1}:
        fail(f'a multicast packet on the N6 wire reached {got}')
    print('ok: a multicast packet reaches each interface of its wire, once', flush=True)

    n3, n6 = mac(LINKS['n3'][1]), mac(LINKS['n6'][1])
    user = udp(UE, DN, 53, 4000, MARK)
    for what, wire, to, l3 in (
            ('a G-PDU of no session', 'n3', n3, udp('10.20.30.2', '192.0.2.1', 2152, 2152, gtp(0xff, 0xdead, user))),
            ('a GTP-U Echo Request', 'n3', n3, udp('192.0.2.2', '192.0.2.1', 2152, 2152, gtp(1, 0, MARK))),
            ('bad GTP-U', 'n3', n3, udp('10.20.30.2', '192.0.2.1', 2152, 2152, MARK)),
            ('the first fragment of a UDP packet', 'n3', n3,
             udp('10.20.30.2', '192.0.2.1', 2152, 3784, MARK + bytes(4), 0x2000)),
            ('a later fragment of a UDP packet', 'n3', n3, ip4('10.20.30.2', '192.0.2.1', 17, MARK + bytes(12), 2)),
            ('a broadcast G-PDU of a live session', 'n3', b'\xff' * 6,
             udp('10.20.30.2', '192.0.2.1', 2152, 2152, gtp(0xff, 0x1000, udp(UE, '198.51.100.99', 1, 1, MARK)))),
            ('a later IPv6 fragment whose protocol is hidden', 'n3', n3,
             ip6('2001:db8:1::2', '2001:db8:1::1', 0, bytes([44, 0, 1, 4, 0, 0, 0, 0, 60, 0, 0, 8]) + bytes(4) + MARK + bytes(4))),
            ('a small UDP packet in two IPv6 fragments', 'n3', n3, [
                ip6('2001:db8:1::2', '2001:db8:1::1', 44, struct.pack('!BBHI', 17, 0, at | more, 77) + part)
                for at, more, part in ((0, 1, struct.pack('!4H', 1, 3784, 24, 0) + MARK + bytes(4)), (16, 0, MARK + bytes(4)))]),
            ('a routed Neighbor Advertisement', 'n6', n6,
             ip6('2001:db8:77::1', '2001:db8:45::1', 58, b'\x88\0\0\0' + bytes(20) + MARK, 60)),
            ("another station's ARP reply", 'n6', mac('02:00:00:00:77:77'),
             arp(2, mac('02:00:00:00:77:77'), '198.51.100.67')),
            ('an ARP request on N3', 'n3', b'\xff' * 6, arp(1, bytes(6), '198.51.100.67')),
            ('an ARP request on N6', 'n6', b'\xff' * 6, arp(1, bytes(6), '198.51.100.67')),
            ("another host's packet on N3", 'n3', n3, udp('10.20.30.2', '192.0.2.77', 1, 3784, MARK)),
            ('a packet for no UE', 'n6', n6, udp(DN, '10.45.200.200', 1, 3784, MARK)),
            ("another station's frame", 'n6', mac('02:00:00:00:77:77'), udp(DN, '198.51.100.1', 1, 3784, MARK))):
        for _ in range(3):
            for part in l3 if isinstance(l3, list) else [l3]:
                send(wire, to, part)
        if got := reached(0.2):
            fail(f'{what} reached Linux: {got}')
    for what, wire, to, l3 in (
            ('a packet for the N3 address', 'n3', n3, udp('192.0.2.2', '192.0.2.1', 9, 9, MARK)),
            ('a packet for the N6 address', 'n6', n6, udp('198.51.100.2', '198.51.100.1', 9, 9, MARK)),
            ('a multicast packet', 'n3', bytes.fromhex('01005e000005'), ip4('192.0.2.2', '224.0.0.5', 89, MARK, ttl=1)),
            ('an ARP reply', 'n6', n6, arp(2, n6, '198.51.100.67'))):
        tagged(wire, to, l3)
        if got := reached(0.2):
            fail(f'{what} on another VLAN reached Linux: {got}')
    send('n6', n6, udp(DN, '198.51.100.1', 1, 2152, MARK))  # N6 serves no GTP-U
    if (got := reached()) != {'n6': 1}:
        fail(f'a packet for the N6 address reached {got}')
    everyone = b'\xff' * 6
    for what, wire, to, l3, want in (
            ('a broadcast ARP reply', 'n3', everyone, arp(2, everyone, '198.51.100.67'), {'n3': 1, 'n9': 1}),
            ('an ARP reply', 'n3', n3, arp(2, n3, '198.51.100.67'), {'n3': 1}),
            ('a gratuitous ARP request', 'n3', everyone, arp(1, bytes(6), '198.51.100.66'), {'n3': 1, 'n9': 1}),
            ('a gratuitous ARP request', 'n6', everyone, arp(1, bytes(6), '198.51.100.66'), {'n6': 1})):
        send(wire, to, l3)
        if (got := reached()) != want:
            fail(f'{what} on {wire} reached {got}')
    # One for an address the UPF answers for: the copy is made before the answer is written over it.
    claim = arp(1, bytes(6), '198.51.100.1').replace(socket.inet_aton('198.51.100.66'), socket.inet_aton('198.51.100.1'))
    send('n6', everyone, claim)
    time.sleep(0.5)
    if (got := [f for f in drain(taps['n6']) if MARK in f]) != [everyone + router + b'\x08\x06' + claim]:
        fail(f'a gratuitous ARP request for the N6 address reached Linux as {[f.hex() for f in got]}')
    enter_ping = [*enter, 'ping', '-n', '-c1', '-W1', '-s', '1700']
    for a, answered in (('192.0.2.1', True), ('198.51.100.1', True), ('2001:db8:6::1', True), ('2001:db8:1::1', False)):
        if (subprocess.run([*enter_ping, a], capture_output=True).returncode == 0) != answered:
            fail(f'a ping of 1,700 bytes to {a} was {"not " if answered else ""}answered')
    for t in taps.values():
        drain(t)
    print('ok: no GTP-U, fragment of UDP on N3, or packet for another address reaches Linux', flush=True)

    # BGP packets from elsewhere, which a router passed on, take no room of the peer's.
    def bgp(src, mark, hops):
        return ip4(src, '192.0.2.1', 6, struct.pack('!HHIIBBHHH', 50000, 179, 1, 1, 5 << 4, 16, 1024, 0, 0) + mark, ttl=hops)
    began = time.monotonic()
    for _ in range(60):
        for _ in range(100):
            send('n3', n3, bgp('10.66.0.9', MARK, 60))
        send('n3', n3, bgp('192.0.2.2', MARK + b'p', 64))
        time.sleep(0.005)
    time.sleep(1)
    got = [MARK + b'p' in f for f in drain(taps['n3']) if MARK in f]
    most = 60 + RATE * (time.monotonic() - began) * 1.1 + 2 * QUEUE
    if sum(got) != 60 or len(got) > most:
        fail(f'{sum(got)} of 60 BGP packets of the peer and {len(got) - sum(got)} of 6000 from elsewhere reached Linux; at most {most:.0f} may in all')
    print(f'ok: a flood at TCP 179 from off the link takes none of the peer\'s packets; {len(got) - 60} of its 6000 '
          f'arrived (at most {most - 60:.0f} may)', flush=True)
    flood(send, taps, wires, n3, n6)


def flood(send, taps, wires, n3, n6):
    """User packets both ways, 64 packets at the UPF's own addresses before each,
    and a BFD packet on N3 and N6 after every tenth."""
    for s in wires.values():
        drain(s)
    sent, got, flooded, to_linux, bfd_sent, bfd_got = {}, {}, 0, 0, 0, 0
    flood4 = udp('192.0.2.2', '192.0.2.1', 9, 3784, MARK)
    flood6 = udp('198.51.100.2', '198.51.100.1', 9, 3784, MARK)
    began = next_round = time.monotonic()

    def receive():
        for w, s in wires.items():
            for f in drain(s):
                if (at := f.find(MARK + b'u')) >= 0:
                    got.setdefault(struct.unpack('!I', f[at + 5:at + 9])[0], []).append((w, f))

    def linux():
        nonlocal to_linux, bfd_got
        for t in taps.values():
            for f in drain(t):
                beat = MARK + b'b' in f
                bfd_got += beat
                to_linux += not beat

    for n in range(3000):
        # The session's MBR is 1,000 kbit/s uplink (internal/n4sim), which the UPF
        # enforces: an uplink packet, every other one, at most each millisecond.
        while time.monotonic() < next_round:
            pass
        next_round = time.monotonic() + 0.0005
        for _ in range(32):
            send('n3', n3, flood4)
            send('n6', n6, flood6)
        flooded += 64
        data = MARK + b'u' + struct.pack('!I', n)
        if n % 2:
            inner = udp(UE, DN, 53, 4000, data)
            send('n3', n3, udp('10.20.30.2', '192.0.2.1', 2152, 2152, gtp(0xff, 0x1000, inner)))
            sent[n] = ('n6', n6 + b'\x08\0' + udp(UE, DN, 53, 4000, data, ttl=63))
        else:
            send('n6', n6, udp(DN, UE, 4000, 53, data))
            sent[n] = ('n3', n3 + b'\x08\0', udp(DN, UE, 4000, 53, data, ttl=63))
        if n % 10 == 0:
            send('n3', n3, udp('192.0.2.2', '192.0.2.1', 9, 3784, MARK + b'b', ttl=255))
            send('n6', n6, udp('198.51.100.2', '198.51.100.1', 9, 3784, MARK + b'b', ttl=255))
            bfd_sent += 2
        # No more in flight than a port's ring holds, and no less than one burst.
        end = time.monotonic() + 5
        while n not in got and time.monotonic() < end:
            select.select(list(wires.values()), [], [], 0.01)
            receive()
        linux()
    took = time.monotonic() - began
    time.sleep(1)
    receive()
    took_all = time.monotonic() - began
    linux()
    if lost := [n for n in sent if n not in got]:
        # PACKET_STATISTICS: what the test's own sockets got and dropped
        stats = {w: struct.unpack('II', s.getsockopt(263, 6, 8)) for w, s in wires.items()}
        fail(f'{len(lost)} of {len(sent)} user packets under the flood left nowhere: {lost[:20]}; '
             f'the sockets that wait for them: {stats}')
    for n, want in sent.items():
        arrived = got.get(n, [])
        if len(arrived) != 1 or arrived[0][0] != want[0] or want[1] not in arrived[0][1] or \
                (len(want) > 2 and want[2] not in arrived[0][1]):
            fail(f'user packet {n} under the flood left as {[(w, f.hex()) for w, f in arrived]}')
    most = RATE * took_all * 1.1 + 2 * QUEUE
    if not QUEUE < to_linux < most or to_linux >= flooded:
        fail(f'{to_linux} of {flooded} flood packets reached Linux in {took_all:.1f} s; at most {most:.0f} may')
    if bfd_got != bfd_sent:
        fail(f'{bfd_got} of {bfd_sent} BFD packets reached Linux beside the flood')
    print(f'ok: {flooded} packets sent at the UPF in {took:.1f} s: {to_linux} reached Linux, all {bfd_sent} BFD '
          f'packets did, and {len(sent)} user packets each left once, unchanged', flush=True)


if __name__ == '__main__':
    if sys.argv[1] == 'render':
        render(*sys.argv[2:])
    elif sys.argv[1] == 'checksums':
        checksums()
        with Inside(int(sys.argv[2])):
            checksums()
    else:
        run(int(sys.argv[2]))
