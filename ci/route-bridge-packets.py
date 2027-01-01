#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ci/route-bridge-packets.sh's graph, gateways and packets.

  route-bridge-packets.py render <graph> <side> <marker prefix> <out>
  route-bridge-packets.py run <side> <pid>   <pid> is in the gateways' namespace
"""

import os
import select
import socket
import struct
import subprocess
import sys
import time

import yaml

ETH_P_ALL, SOL_PACKET, PACKET_STATISTICS = 3, 263, 6  # not named by the socket module
MARK = b'\xf0RB\xf0'
N3_MAC, N6_MAC = '02:00:00:00:03:01', '02:00:00:00:06:01'
UE = {4: '10.45.0.0', 6: '10.45.0.1'}  # n4bench's two sessions, by their gNB's family
DN = '203.0.113.9'
# Per side: the link, and per family the routed prefix, the graph's own default
# gateway, and gateways a, b (they answer) and dead (it does not).
SIDES = {
    'transport': ('n3', {4: ('10.20.30.0/24', {'graph': '192.0.2.2', 'a': '192.0.2.11', 'b': '192.0.2.12',
                                               'dead': '192.0.2.13'}),
                         6: ('2001:db8:20::/64', {'graph': '2001:db8:1::2', 'a': '2001:db8:1::11',
                                                  'b': '2001:db8:1::12', 'dead': '2001:db8:1::13'})}),
    'inner': ('n6', {4: ('203.0.113.0/24', {'graph': '192.0.2.1', 'a': '192.0.2.11', 'b': '192.0.2.12',
                                            'dead': '192.0.2.13'})}),
}


def render(graph, side, marker, out):
    with open(graph) as f:
        g = yaml.safe_load(f)
    for p in g['ports']:
        if p['driver'] == 'PMDPort':
            p['arg'] = {'vdev': 'net_af_packet%d,iface=r%s,qpairs=1' % (p['arg']['port_id'], p['name'])}
        else:
            p['arg']['path'] = p['arg']['path'].replace('/tmp/upf-end-marker.sock', marker)
    if side == 'inner':  # as docs/route-bridge.md, "On an appliance"
        (upf,) = [m for m in g['modules'] if m['name'] == 'upf']
        upf['arg']['router'] = {'route_by_destination': True, 'max_ipv4_routes': 1024, 'max_ipv6_routes': 1024}
        g['resources']['upf/routes'] = [
            {'key': {'ipv4': '0.0.0.0', 'prefix_length': 0}, 'value': {'next_hop_id': 1}},
            {'key': {'ipv6': '::', 'prefix_length': 0}, 'value': {'next_hop_id': 1}},
            {'key': {'ipv4': '10.45.0.0', 'prefix_length': 16}, 'value': {'next_hop_id': 2}},
            {'key': {'ipv6': '2001:db8:45::', 'prefix_length': 48}, 'value': {'next_hop_id': 2}}]
    with open(out, 'w') as f:
        yaml.safe_dump(g, f, sort_keys=False)


def mac(text):
    return bytes.fromhex(text.replace(':', ''))


def csum(data):
    data += b'\0' * (len(data) % 2)
    s = sum(struct.unpack('!%dH' % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff


def udp(src, dst, sport, dport, payload):
    """An IPv4 UDP packet; no UDP checksum."""
    body = struct.pack('!4H', sport, dport, 8 + len(payload), 0) + payload
    head = struct.pack('!BBHHHBBH', 0x45, 0, 20 + len(body), 0, 0, 64, 17, 0) + \
        socket.inet_aton(src) + socket.inet_aton(dst)
    return head[:10] + struct.pack('!H', csum(head)) + head[12:] + body


class Gateways:
    """Every gateway of one side, and the hosts behind both links."""

    def __init__(self, side, pid):
        self.link, self.routes = SIDES[side]
        self.side, self.sock = side, {}
        own, there = os.open('/proc/self/ns/net', os.O_RDONLY), os.open(f'/proc/{pid}/ns/net', os.O_RDONLY)
        os.setns(there, os.CLONE_NEWNET)
        for name in ('n3', 'n6'):
            s = self.sock[name] = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 << 20)
            s.bind(('h' + name, 0))
            s.setblocking(False)
        os.setns(own, os.CLONE_NEWNET)
        self.at, self.name = {}, {}  # address -> MAC, MAC -> gateway
        for v, (_, gateways) in self.routes.items():
            for i, (name, addr) in enumerate(gateways.items()):
                m = bytes([2, 0, 0, v, 0, i + 1])
                self.at[addr], self.name[m] = m, name
        self.silent = {g['dead'] for _, g in self.routes.values()}
        self.delay, self.answers = 0, []
        self.sent, self.got, self.next = [], {}, time.monotonic()

    def packet(self, v, n):
        data = MARK + struct.pack('!I', n)
        if self.side == 'transport':  # downlink, from N6
            self.sock['n6'].send(mac(N6_MAC) + mac('02:00:00:00:66:01') + b'\x08\0' + udp(DN, UE[v], 4000, 53, data))
        else:                         # uplink, from the gNB
            inner = udp(UE[v], DN, 53, 4000, data)  # the sessions' filter names the UE's port
            gtp = struct.pack('!BBHI', 0x30, 0xff, len(inner), 0x1000) + inner
            self.sock['n3'].send(mac(N3_MAC) + mac('02:00:00:00:33:01') + b'\x08\0' +
                                 udp('10.20.30.2', '192.0.2.1', 2152, 2152, gtp))

    def ask(self, frame):
        """Schedules the answer to an ARP request or a Neighbor Solicitation for a gateway."""
        if frame[12:14] == b'\x08\x06' and frame[20:22] == b'\0\x01':
            addr = socket.inet_ntoa(frame[38:42])
            if (m := self.at.get(addr)) is None or addr in self.silent:
                return
            reply = frame[6:12] + m + b'\x08\x06\0\x01\x08\0\x06\x04\0\x02' + m + frame[38:42] + frame[22:32]
        elif frame[12:14] == b'\x86\xdd' and frame[20] == 58 and frame[54] == 135:
            addr = socket.inet_ntop(socket.AF_INET6, frame[62:78])
            if (m := self.at.get(addr)) is None or addr in self.silent or not any(frame[22:38]):
                return
            a, b = frame[62:78], frame[22:38]
            na = struct.pack('!BBHI', 136, 0, 0, 0x60000000) + a + b'\x02\x01' + m
            sum_ = csum(a + b + struct.pack('!II', len(na), 58) + na)
            reply = frame[6:12] + m + b'\x86\xdd' + struct.pack('!IHBB', 6 << 28, len(na), 58, 255) + a + b + \
                na[:2] + struct.pack('!H', sum_) + na[4:]
        else:
            return
        self.answers.append((time.monotonic() + self.delay, reply))

    def pump(self, seconds, until=None, send=True):
        """Sends and receives for `seconds`, or until `until()`; whether that came."""
        end = time.monotonic() + seconds
        while (now := time.monotonic()) < end:
            if until and until():
                return True
            while send and now >= self.next:
                for v in self.routes:
                    self.packet(v, len(self.sent))
                    self.sent.append((v, now))
                self.next = max(self.next + 0.001, now - 0.01)
            for due in [a for a in self.answers if a[0] <= now]:
                self.answers.remove(due)
                self.sock[self.link].send(due[1])
            for s in select.select(list(self.sock.values()), [], [], 0.0003)[0]:
                while True:
                    try:
                        frame, addr = s.recvfrom(4096)
                    except BlockingIOError:
                        break
                    if addr[2] == socket.PACKET_OUTGOING or s is not self.sock[self.link]:
                        continue
                    if (at := frame.find(MARK)) >= 0:
                        n, = struct.unpack('!I', frame[at + 4:at + 8])
                        self.got.setdefault(n, []).append((self.name.get(frame[:6], frame[:6].hex()), now))
                    else:
                        self.ask(frame)
        return False

    def last(self, v):
        """The gateway the newest packet of family v that arrived was sent to."""
        for n in range(len(self.sent) - 1, max(-1, len(self.sent) - 2000), -1):
            if self.sent[n][0] == v and n in self.got:
                return self.got[n][0][0]
        return None

    def change(self, verb, gateway=None):
        """Changes the route of each family while packets go on."""
        running = [subprocess.Popen(['ip', f'-{v}', 'route', verb, prefix] +
                                    (['via', gateways[gateway], 'dev', 'r' + self.link] if gateway else []))
                   for v, (prefix, gateways) in self.routes.items()]
        if not self.pump(5, lambda: all(p.poll() is not None for p in running)) or any(p.returncode for p in running):
            sys.exit(f'FAIL: ip route {verb} {gateway or ""}')

    def case(self, what, want, change=(), delay=0.0, settle=6.0):
        """Traffic across one change. `want` is the gateways in order; no packet
        may be lost or repeated. The move may not come before the new gateway
        answers (`delay`), nor a second after."""
        self.pump(0.3)
        first, self.delay = len(self.sent), delay
        self.pump(0.1)
        begun = time.monotonic()
        if change:
            self.change(*change)
        arrived = self.pump(settle, lambda: all(self.last(v) == want[-1] for v in self.routes))
        self.pump(0.5)
        self.pump(0.3, send=False)
        self.next = time.monotonic()
        good = arrived
        for v in self.routes:
            seen = [(t, self.got.get(n, [])) for n, (w, t) in enumerate(self.sent[first:], first) if w == v]
            lost, extra = sum(not g for _, g in seen), sum(len(g) > 1 for _, g in seen)
            path = [g[0][0] for _, g in seen if g]
            hops = [h for i, h in enumerate(path) if i == 0 or path[i - 1] != h]
            moved = next((t - begun for t, g in seen if g and g[0][0] == want[-1]), float('inf')) if change else 0
            ok = len(seen) >= 300 and not lost and not extra and hops == list(want) and (not change or delay <= moved + 0.005 <= delay + 1)
            good &= ok
            text = f'{what}: IPv{v}: {len(seen)} packets, {lost} lost, {extra} repeated, gateways {" ".join(hops)}'
            if change:
                text += f', moved after {moved * 1000:.0f} ms'
            print(('ok: ' if ok else f'FAIL (want {" ".join(want)}): ') + text, flush=True)
        if not good:
            sys.exit(1)

    def unanswered(self):
        """A gateway that does not answer, then one that does."""
        self.pump(0.3)
        first, begun = len(self.sent), time.monotonic()
        self.change('replace', 'dead')
        self.pump(3.5)
        self.delay = 0.0
        again = time.monotonic()
        self.change('replace', 'a')
        back = self.pump(4, lambda: all(self.last(v) == 'a' for v in self.routes))
        self.pump(0.5)
        self.pump(0.3, send=False)
        self.next = time.monotonic()
        for v in self.routes:
            seen = [(t, self.got.get(n, [])) for n, (w, t) in enumerate(self.sent[first:], first) if w == v]
            # Packets before the last one to the old gateway all arrived.
            until = max((t - begun for t, g in seen if g and g[0][0] == 'b'), default=0)
            held = all(g for t, g in seen if t - begun < until)
            after = [g for t, g in seen if begun + 2.6 < t < again]
            silent = len(after) >= 300 and not any(after)
            ok = back and held and silent and 1.8 <= until <= 2.6
            print(('ok: ' if ok else 'FAIL: ') + f'a gateway that does not answer: IPv{v}: the old one is used for '
                  f'{until:.2f} s more, then none until the route names one that answers', flush=True)
            if not ok:
                sys.exit(1)


def run(side, pid):
    g = Gateways(side, pid)
    if not g.pump(10, lambda: all(g.last(v) == 'graph' for v in g.routes)):
        sys.exit(f'FAIL: no packet reached the graph\'s own gateway: {len(g.sent)} sent, {len(g.got)} arrived')
    g.case('no Linux route', ['graph'])
    g.case('a route appears, its gateway answers after 300 ms', ['graph', 'a'], ('add', 'a'), 0.3)
    g.case('it moves to a gateway that answers after 700 ms', ['a', 'b'], ('replace', 'b'), 0.7)
    g.unanswered()
    g.case('the route is withdrawn', ['a', 'graph'], ('del',))
    for s in g.sock.values():
        if struct.unpack('II', s.getsockopt(SOL_PACKET, PACKET_STATISTICS, 8))[1]:
            sys.exit('FAIL: the capture lost frames')


if __name__ == '__main__':
    {'render': render, 'run': run}[sys.argv[1]](*sys.argv[2:])
