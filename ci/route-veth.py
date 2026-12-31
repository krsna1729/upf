#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ci/route-veth.sh's graph, packets and comparison.

  route-veth.py graph <out>                    the BESS router on ra, rb and rc
  route-veth.py wait <hosts> <seconds>         until every probed route forwards
  route-veth.py silent <hosts>                 no probe reaches any host, nor is answered
  route-veth.py matrix <hosts> <out>           send every case; write what each host received
  route-veth.py changes <hosts>                route changes under a packet stream
  route-veth.py gateway <hosts>                a route moved to a gateway never resolved
                                               before: no packet is lost
  route-veth.py compare <linux> <bess>         both arms' matrix against the cases, and
                                               each other, byte for byte

<hosts> is the pids of the three host namespaces, "a,b,c". Every packet leaves
host a; frames are captured on all three hosts.
"""

import json
import os
import select
import socket
import struct
import subprocess
import sys
import time

import yaml

# The socket module does not name the last two.
ETH_P_ALL, SOL_PACKET, PACKET_STATISTICS = 3, 263, 6
MAC = {'a': '02:00:00:00:0a:02', 'b': '02:00:00:00:0b:02', 'c': '02:00:00:00:0c:02'}
RMAC = {'a': '02:00:00:00:0a:01', 'b': '02:00:00:00:0b:01', 'c': '02:00:00:00:0c:01'}
ADDRS = {'a': ['192.0.2.1/24', '2001:db8:1::1/64'],
         'b': ['198.51.100.1/24', '2001:db8:2::1/64'],
         'c': ['203.0.113.1/24', '2001:db8:3::1/64']}
SRC = {4: '192.0.2.2', 6: '2001:db8:1::2'}
# One destination per prefix ci/route-veth.sh routes, nested: /16 b, /24 c,
# /25 b, /32 c, and the same with IPv6.
DST = {4: {'10.9.0.5': 'b', '10.9.1.5': 'c', '10.9.1.200': 'b', '10.9.1.129': 'c'},
       6: {'2001:db8:9::5': 'b', '2001:db8:9:1::5': 'c', '2001:db8:9:1:8000::5': 'b',
           '2001:db8:9:1:8000::1': 'c'}}
NOROUTE = {4: '10.200.0.1', 6: '2001:db8:200::1'}
CONNECTED = {4: '198.51.100.2', 6: '2001:db8:2::2'}
LINK_LOCAL = 'fe80::ff:fe00:a02'  # host a's own, from its MAC
MARK = b'\xf0RV\xf0'


def graph(out):
    ports = ['a', 'b', 'c']
    g = {
        'ports': [{'name': 'p' + h, 'driver': 'PMDPort', 'num_rx_queues': 1, 'num_tx_queues': 1,
                   'arg': {'vdev': f'net_af_packet{i},iface=r{h},qpairs=1'}} for i, h in enumerate(ports)],
        'modules': [
            # The Vif admits frames to the router's own MACs only: broadcast,
            # multicast and other hosts' frames are the kernel's here.
            {'name': 'vif', 'mclass': 'Vif', 'arg': {
                'default_gate': 1,
                'interfaces': [{'id': i + 1, 'mac_addr': RMAC[h], 'gate': 0, 'route_domain': 0}
                               for i, h in enumerate(ports)]}},
            {'name': 'other', 'mclass': 'Sink'},
            {'name': 'rt', 'mclass': 'Router', 'arg': {
                'mode': 'ROUTE_MODE_DESTINATION', 'max_ipv4_routes': 64, 'max_ipv6_routes': 64,
                # Late enough that a bridge which moves a route before its
                # gateway resolved loses packets every time.
                'neighbor_first_probe_ms': 300,
                'interfaces': [{'id': i + 1, 'egress_gate': i, 'mac_addr': RMAC[h], 'addresses': ADDRS[h]}
                               for i, h in enumerate(ports)]}}],
        'connections': [{'upstream': 'vif', 'downstream': 'rt'},
                        {'upstream': 'vif', 'ogate': 1, 'downstream': 'other'}],
        'workers': [{'wid': 0, 'core': 0}],
    }
    for i, h in enumerate(ports):
        g['modules'] += [{'name': 'in_' + h, 'mclass': 'PortInc', 'arg': {'port': 'p' + h}},
                         {'name': 'out_' + h, 'mclass': 'PortOut', 'arg': {'port': 'p' + h}}]
        g['connections'] += [{'upstream': 'in_' + h, 'downstream': 'vif'},
                             {'upstream': 'rt', 'ogate': i, 'downstream': 'out_' + h}]
    with open(out, 'w') as f:
        yaml.safe_dump(g, f, sort_keys=False)


# -- packets ---------------------------------------------------------------------

def csum(data):
    if len(data) % 2:
        data += b'\0'
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def eth(ethertype, dst=RMAC['a']):
    return bytes.fromhex((dst + MAC['a']).replace(':', '')) + struct.pack('!H', ethertype)


def fill(ident, n):
    """n bytes of 8-byte blocks that name the packet, so each fragment does."""
    return ((MARK + struct.pack('!I', ident)) * (n // 8 + 1))[:n]


def l4(v, proto, src, dst, payload):
    pack = socket.AF_INET if v == 4 else socket.AF_INET6
    a, b = socket.inet_pton(pack, src), socket.inet_pton(pack, dst)

    def summed(head, at):
        n = len(head) + len(payload)
        pseudo = a + b + (struct.pack('!BBH', 0, proto, n) if v == 4 else struct.pack('!IHBB', n, 0, 0, proto))
        c = csum(pseudo + head + payload) or 0xffff
        return head[:at] + struct.pack('!H', c) + head[at + 2:] + payload
    if proto == 17:
        return summed(struct.pack('!4H', 40000, 40001, 8 + len(payload), 0), 6)
    if proto == 6:
        return summed(struct.pack('!HHIIBBHHH', 40000, 40001, 1, 0, 0x50, 2, 8192, 0, 0), 16)
    if proto == 1:
        head = struct.pack('!BBHHH', 8, 0, 0, 7, 1)
        return head[:2] + struct.pack('!H', csum(head + payload)) + head[4:] + payload
    if proto == 58:
        return summed(struct.pack('!BBHHH', 128, 0, 0, 7, 1), 2)
    return payload


def ip4(ident, dst, ttl=64, proto=17, length=100, src=None, tos=0, ipid=0x1234, frag=0, options=b'', sum_=None,
        raw=False, mac=RMAC['a']):
    src = src or SRC[4]
    head = 20 + len(options)
    over = {17: 8, 6: 20, 1: 8}[proto]
    body = fill(ident, length - head) if raw else l4(4, proto, src, dst, fill(ident, length - head - over))
    h = struct.pack('!BBHHHBBH4s4s', 0x40 | head // 4, tos, length, ipid, frag, ttl, proto, 0,
                    socket.inet_aton(src), socket.inet_aton(dst)) + options
    c = csum(h) if sum_ is None else sum_(csum(h))
    return eth(0x0800, mac) + h[:10] + struct.pack('!H', c) + h[12:] + body


def ip4_with_checksum(ident, dst, want):
    """An IPv4 packet whose header checksum is `want`, through its id field."""
    base = ip4(ident, dst, ipid=0)
    have, = struct.unpack('!H', base[24:26])
    ipid = ((~want & 0xffff) - (~have & 0xffff)) % 0xffff
    frame = ip4(ident, dst, ipid=ipid)
    assert struct.unpack('!H', frame[24:26])[0] == want, hex(want)
    return frame


def ip6(ident, dst, hop=64, proto=17, length=120, src=None, tc=0, flow=0, ext=b'', nxt=None, raw=False,
        mac=RMAC['a']):
    src = src or SRC[6]
    room = length - 40 - len(ext)
    over = {17: 8, 6: 20, 58: 8, 59: 0}[proto]
    body = fill(ident, room) if raw else l4(6, proto, src, dst, fill(ident, room - over))
    return (eth(0x86dd, mac) + struct.pack('!IHBB', 6 << 28 | tc << 20 | flow, length - 40,
                                           proto if nxt is None else nxt, hop)
            + socket.inet_pton(socket.AF_INET6, src) + socket.inet_pton(socket.AF_INET6, dst) + ext + body)


# -- cases -----------------------------------------------------------------------

# What each arm must do with a case:
#   same(h)      both forward it to host h, with identical bytes
#   neither      neither forwards it nor answers
#   icmp(t, c)   Linux returns this ICMP error; from BESS nothing arrives
#   linux(h)     Linux forwards it to host h; from BESS nothing arrives
#   bess(h)      BESS forwards it to host h; Linux drops it
# The last three are the Router's known differences from a Linux router.

def cases():
    out = []

    def add(name, want, make, *args, **kw):
        out.append((name, want, make(len(out), *args, **kw)))

    for v, make in ((4, ip4), (6, ip6)):
        ttl = 'ttl' if v == 4 else 'hop'
        b, c = list(DST[v])[:2]
        full = 1500
        for dst, host in DST[v].items():
            for n in (64, 2, 255):
                add(f'v{v} longest prefix {dst} {ttl} {n}', ('same', host), make, dst, **{ttl: n})
        for proto, what in ((6, 'tcp'), (1 if v == 4 else 58, 'echo request')):
            add(f'v{v} {what}', ('same', 'b'), make, b, proto=proto)
        for size in (60 if v == 4 else 80, 61 if v == 4 else 81, 576, 1280, full):
            add(f'v{v} {size} bytes', ('same', 'b'), make, b, length=size)
        add(f'v{v} fills the 1400-byte link', ('same', 'c'), make, c, length=1400)
        add(f'v{v} another host\'s MAC', ('neither',), make, b, mac='02:00:00:00:0a:99')
        exceeded = (11, 0) if v == 4 else (3, 0)
        for n in (1, 0):
            add(f'v{v} {ttl} {n}', ('icmp', *exceeded), make, b, **{ttl: n})
        add(f'v{v} no route', ('icmp', *((3, 0) if v == 4 else (1, 0))), make, NOROUTE[v])
        add(f'v{v} a connected host no route names', ('linux', 'b'), make, CONNECTED[v])

    b, c = list(DST[4])[:2]
    add('v4 dscp and ecn', ('same', 'b'), ip4, b, tos=0xb9)
    add('v4 don\'t fragment', ('same', 'b'), ip4, b, frag=0x4000)
    add('v4 options', ('same', 'b'), ip4, b, options=b'\x01\x01\x01\x00')
    add('v4 first fragment', ('same', 'b'), ip4, b, frag=0x2000, length=108)
    add('v4 later fragment', ('linux', 'b'), ip4, b, frag=11, length=108, raw=True)
    # The incremental update's one's-complement corners (RFC 1624).
    for want in (0x0000, 0x0001, 0x00ff, 0x0100, 0xfdff, 0xfefe, 0xfeff, 0xff00, 0xfffe):
        add(f'v4 header checksum {want:#06x}', ('same', 'b'), ip4_with_checksum, b, want)
    add('v4 wrong header checksum', ('bess', 'b'), ip4, b, sum_=lambda s: s ^ 0x0101)
    add('v4 loopback source', ('bess', 'b'), ip4, b, src='127.0.0.1')
    add('v4 multicast source', ('bess', 'b'), ip4, b, src='224.0.0.9')
    add('v4 too big, don\'t fragment', ('icmp', 3, 4), ip4, c, length=1450, frag=0x4000)
    add('v4 too big', ('linux', 'c'), ip4, c, length=1450)

    b, c = list(DST[6])[:2]
    add('v6 traffic class and flow label', ('same', 'b'), ip6, b, tc=0xb9, flow=0xabcde)
    add('v6 hop-by-hop options', ('same', 'b'), ip6, b, ext=bytes([17, 0, 1, 4, 0, 0, 0, 0]), nxt=0)
    add('v6 destination options', ('same', 'b'), ip6, b, ext=bytes([17, 0, 1, 4, 0, 0, 0, 0]), nxt=60)
    add('v6 no next header', ('same', 'b'), ip6, b, proto=59)
    add('v6 first fragment', ('same', 'b'), ip6, b, ext=struct.pack('!BBHI', 17, 0, 1, 77), nxt=44, length=128)
    add('v6 later fragment', ('linux', 'b'), ip6, b, ext=struct.pack('!BBHI', 17, 0, 80, 77), nxt=44, length=128,
        raw=True)
    add('v6 link-local source', ('icmp', 1, 2), ip6, b, src=LINK_LOCAL)
    add('v6 loopback source', ('bess', 'b'), ip6, b, src='::1')
    add('v6 multicast source', ('bess', 'b'), ip6, b, src='ff02::9')
    add('v6 too big', ('icmp', 2, 0), ip6, c, length=1450)
    return out


# -- hosts -----------------------------------------------------------------------

class Hosts:
    """A packet socket in each host's namespace: send from a, receive on all."""

    def __init__(self, pids):
        own = os.open('/proc/self/ns/net', os.O_RDONLY)
        self.sock = {}
        for host, pid in zip('abc', pids.split(',')):
            fd = os.open(f'/proc/{pid}/ns/net', os.O_RDONLY)
            os.setns(fd, os.CLONE_NEWNET)
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.bind(('h' + host, 0))
            s.setblocking(False)
            self.sock[host] = s
            os.close(fd)
        os.setns(own, os.CLONE_NEWNET)
        os.close(own)

    def send(self, frame):
        self.sock['a'].send(frame)

    def receive(self, quiet):
        """(packet id, host, frame) of every marked frame, until `quiet` seconds pass without one."""
        until = time.monotonic() + quiet
        while (left := until - time.monotonic()) > 0:
            for s in select.select(list(self.sock.values()), [], [], left)[0]:
                host = next(h for h, x in self.sock.items() if x is s)
                while True:
                    try:
                        frame, addr = s.recvfrom(65535)
                    except BlockingIOError:
                        break
                    at = frame.find(MARK)
                    if addr[2] == socket.PACKET_OUTGOING or at < 0 or len(frame) < at + 8:
                        continue
                    until = time.monotonic() + quiet
                    yield struct.unpack('!I', frame[at + 4:at + 8])[0], host, frame

    def dropped(self):
        """Frames the capture sockets lost: a nonzero count voids the run."""
        n = 0
        for s in self.sock.values():
            n += struct.unpack('II', s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))[1]
        return n


def trim(frame):
    """The frame without Ethernet padding: up to the IP packet's own length."""
    if frame[12:14] == b'\x08\x00':
        return frame[:14 + struct.unpack('!H', frame[16:18])[0]]
    return frame[:54 + struct.unpack('!H', frame[18:20])[0]]


def icmp_error(frame):
    """[type, code] of an ICMP error, else None."""
    if frame[12:14] == b'\x08\x00' and frame[23] == 1:
        t = frame[14 + 4 * (frame[14] & 15):]
        return [t[0], t[1]] if t[0] in (3, 11) else None
    if frame[12:14] == b'\x86\xdd' and frame[20] == 58 and frame[54] < 128:
        return [frame[54], frame[55]]
    return None


def wait(pids, seconds):
    hosts = Hosts(pids)
    probes = [(ip4 if v == 4 else ip6, d, h) for v in (4, 6) for d, h in DST[v].items()]
    deadline = time.monotonic() + float(seconds)
    missing = None
    while time.monotonic() < deadline:
        for i, (make, dst, _) in enumerate(probes):
            hosts.send(make(i, dst))
        got = {(i, h) for i, h, f in hosts.receive(0.2) if not icmp_error(f)}
        missing = [d for i, (_, d, h) in enumerate(probes) if (i, h) not in got]
        if not missing:
            return
    sys.exit(f'route-veth: not forwarded within {seconds} s: {missing}')


def silent(pids):
    hosts = Hosts(pids)
    for v, make in ((4, ip4), (6, ip6)):
        for i, dst in enumerate(DST[v]):
            hosts.send(make(i, dst))
    got = [(h, f.hex()[:120]) for _, h, f in hosts.receive(1.0)]
    if got:
        sys.exit(f'route-veth: the kernel still forwards or answers: {got}')


def matrix(pids, out):
    hosts = Hosts(pids)
    got = {}
    for name, _, frame in cases():
        hosts.send(frame)
        time.sleep(0.001)
    for i, host, frame in hosts.receive(1.0):
        got.setdefault(i, []).append({'host': host, 'icmp': icmp_error(frame), 'frame': trim(frame).hex()})
    if hosts.dropped():
        sys.exit('route-veth: the capture lost frames')
    with open(out, 'w') as f:
        json.dump(got, f)
    print(f'{len(got)} of {len(cases())} cases reached a host')


# -- comparison -------------------------------------------------------------------

def compare(linux_file, bess_file):
    with open(linux_file) as f:
        linux = json.load(f)
    with open(bess_file) as f:
        bess = json.load(f)
    bad, tally, differ = 0, {}, []
    for i, (name, want, sent) in enumerate(cases()):
        lin, bes = linux.get(str(i), []), bess.get(str(i), [])

        def forwarded(got, host, n=1):
            """Exactly n frames, all to the host, none an ICMP error."""
            return len(got) == n and all(g['host'] == host and g['icmp'] is None for g in got)
        kind = want[0]
        if kind == 'same':
            ok = forwarded(lin, want[1]) and forwarded(bes, want[1]) and lin[0]['frame'] == bes[0]['frame']
        elif kind == 'neither':
            ok = not lin and not bes
        elif kind == 'icmp':
            ok = [(g['host'], g['icmp']) for g in lin] == [('a', list(want[1:]))] and not bes
        elif kind == 'linux':
            ok = forwarded(lin, want[1], len(lin) or 1) and not bes
        else:
            ok = forwarded(bes, want[1]) and not lin
        if not ok:
            bad += 1
            show = lambda got: [(g['host'], g['icmp'], g['frame'][:120]) for g in got] or 'nothing'
            print(f'FAIL: {name}: want {want}\n  sent  {sent.hex()[:120]}\n  linux {show(lin)}\n  bess  {show(bes)}',
                  file=sys.stderr)
            continue
        tally[kind] = tally.get(kind, 0) + 1
        if kind not in ('same', 'neither'):
            differ.append((kind, name, want))
    print(f"ok: {tally.get('same', 0)} cases forwarded with the bytes Linux sends; "
          f"{tally.get('neither', 0)} dropped by both")
    for kind, name, want in differ:
        text = {'icmp': 'Linux answers ICMP %s, from BESS nothing arrives' % '/'.join(map(str, want[1:])),
                'linux': 'Linux forwards it, from BESS nothing arrives',
                'bess': 'BESS forwards it, Linux drops it'}[kind]
        print(f'known difference: {name}: {text}')
    if bad:
        sys.exit(f'route-veth: {bad} cases failed')


# -- route changes ----------------------------------------------------------------

WIDE = {4: '10.9.0.0/16', 6: '2001:db8:9::/48'}
NARROW = {4: '10.9.1.128/25', 6: '2001:db8:9:1:8000::/65'}
VIA_B = {4: '198.51.100.2', 6: '2001:db8:2::2'}
VIA_C = {4: '203.0.113.2', 6: '2001:db8:3::2'}
FRESH_C = {4: '203.0.113.3', 6: '2001:db8:3::3'}  # host c too, by an address no route has named


def ip_route(verb, prefix, via):
    """The two commands of a route change, one per address family."""
    return [['ip', f'-{v}', 'route', verb, prefix[v], *(['via', via[v]] if via else [])] for v in (4, 6)]


def stream(pids, dsts, steps, seconds, fast=0.03, until=None):
    """Sends to each (version, address) in turn, over 1,000 packets a second in
    all, and starts each step (time, commands) when it is due. The packets go on
    while they run, and faster for the `fast` seconds after they start:
    a route missing for longer than a destination's packet interval loses some.
    After `seconds` they go on until `until()`, asked every half second, for 30
    seconds at most. Per destination: (sent at, [(host, icmp error)]) of every packet. Also the
    time each step was started."""
    hosts = Hosts(pids)
    got, sent, begun, running, start, limit = {}, [], [], [], time.monotonic(), seconds + 30

    def take(quiet):
        for i, host, frame in hosts.receive(quiet):
            got.setdefault(i, []).append((host, icmp_error(frame)))
    while (now := time.monotonic() - start) < seconds or len(sent) % len(dsts) or until:
        if until and now >= seconds and len(sent) % len(dsts) == 0:
            if until():
                until, seconds = None, now + 0.5
            elif now >= limit:
                sys.exit('route-veth: the routes did not settle')
            else:
                seconds = now + 0.5
        if steps and now >= steps[0][0] and len(sent) % len(dsts) == 0:
            begun.append(time.monotonic() - start)
            running += [subprocess.Popen(c) for c in steps.pop(0)[1]]
        v, dst = dsts[len(sent) % len(dsts)]
        hosts.send((ip4 if v == 4 else ip6)(len(sent), dst))
        sent.append(time.monotonic() - start)
        take(0.0001 if begun and sent[-1] - begun[-1] < fast else 0.0005)
    take(1.0)
    if any(p.wait() for p in running):
        sys.exit('route-veth: a route change failed')
    if hosts.dropped():
        sys.exit('route-veth: the capture lost frames')
    return [[(sent[i], got.get(i, [])) for i in range(k, len(sent), len(dsts))] for k in range(len(dsts))], begun


def path(seen):
    """The hosts a flow visited, in order: "bcb"."""
    hops = [got[0][0] for _, got in seen if got]
    return ''.join(h for i, h in enumerate(hops) if i == 0 or hops[i - 1] != h)


def verdict(ok, text):
    print(('ok: ' if ok else 'FAIL: ') + text, file=sys.stdout if ok else sys.stderr)
    return ok


def judge(flows, seen, begun):
    """Each (version, address, hosts) flow: every packet arrived once, no ICMP
    error came back, and it visited these hosts in order."""
    good = True
    for (_, dst, want), s in zip(flows, seen):
        lost, extra = sum(not g for _, g in s), sum(len(g) > 1 for _, g in s)
        errors = sum(any(e for _, e in g) for _, g in s)
        good &= verdict(not lost and not extra and not errors and path(s) == want,
                        f'{dst}: {len(s)} packets, {lost} lost, {extra} repeated, {errors} ICMP errors, '
                        f'hosts {path(s)} (want {want})')
        for t in (t for t, g in s if not g):
            print(f'  lost at {t:.4f} s; changes begun at {" ".join("%.4f" % b for b in begun)}', file=sys.stderr)
    if not good:
        sys.exit(1)


def changes(pids):
    """Resolved gateways: no packet is lost, repeated or answered with an
    error, and each flow moves exactly as the routes did."""
    flows = []
    for v in (4, 6):
        dst = list(DST[v])
        flows += [(v, dst[0], 'bcb'), (v, dst[1], 'c'), (v, dst[2], 'bcb')]
    seen, begun = stream(pids, [f[:2] for f in flows],
                     [(0.5, ip_route('replace', WIDE, VIA_C)), (1.0, ip_route('del', NARROW, None)),
                      (1.5, ip_route('replace', WIDE, VIA_B)), (2.0, ip_route('add', NARROW, VIA_B))], 2.6)
    judge(flows, seen, begun)


def gateway(pids):
    """A gateway never resolved before: no packet is lost while it answers."""
    seen, begun = stream(pids, [(v, list(DST[v])[0]) for v in (4, 6)],
                        [(0.5, ip_route('replace', WIDE, FRESH_C)), (2.5, ip_route('replace', WIDE, VIA_B))], 3.0)
    good = True
    for v, s in zip((4, 6), seen):
        lost = [t for t, g in s if not g]
        last = f', the last {(max(lost) - begun[0]) * 1000:.0f} ms after the change' if lost else ''
        extra = sum(len(g) > 1 or any(e for _, e in g) for _, g in s)
        good &= verdict(not lost and not extra and path(s) == 'bcb',
                        f'v{v} new gateway: {len(lost)} of {len(s)} packets lost{last}, '
                        f'{extra} repeated or answered, hosts {path(s)} (want bcb)')
    if not good:
        sys.exit(1)


if __name__ == '__main__':
    {'graph': graph, 'wait': wait, 'silent': silent, 'matrix': matrix, 'changes': changes, 'gateway': gateway,
     'compare': compare}[sys.argv[1]](*sys.argv[2:])
