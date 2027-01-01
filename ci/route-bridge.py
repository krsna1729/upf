#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ci/route-bridge.sh's graph renderer and router reader.

  route-bridge.py render <target> <fixture> <out>   dual-stack resolver interfaces
                                                    and dual-stack defaults in domain 1
  route-bridge.py manifest <applied> <graph> <out>  the applied graph (its workers placed)
                                                    with only the resources <graph> lists,
                                                    as an operator's manifest has them
  route-bridge.py routes <tables> <first> <last> <domain>
                                                    stdin: `bessctl get -o json`;
                                                    the domain as prefix=gateway@interface,
                                                    joined by + for a group's members
                                                    (prefix=static<id> for the graph's),
                                                    and orphan<id> or orphangroup<id> for
                                                    each binding or group no route names
  route-bridge.py neighbors                         stdin: a get_neighbors answer; its
                                                    neighbors as address=state
  route-bridge.py answer <socket> <address> <mac>   answers for address by ARP toward
                                                    N3's mac, every 10 ms until killed
  route-bridge.py rest <tables> <first> <last>      stdin: the same; a digest of every
                                                    resource but the groups (all are the
                                                    bridge's) and the owned routes and
                                                    bindings (ids first..last)
"""

import hashlib
import json
import socket
import sys
import time

import yaml

N3 = {'id': 1, 'mac_addr': '02:00:00:00:03:01', 'addresses': ['192.0.2.1/24', '2001:db8:1::1/64']}
N9 = {'id': 2, 'mac_addr': '02:00:00:00:09:01', 'addresses': ['192.0.2.3/24', '2001:db8:9::1/64']}


def render(target, fixture, out):
    with open(fixture) as f:
        g = yaml.safe_load(f)
    res = g.setdefault('resources', {})
    if target == 'graph':
        (rt,) = [m for m in g['modules'] if m['name'] == 'rt_transport']
        rt['arg'].update({'max_ipv6_routes': 64, 'max_groups': 4, 'interfaces': [dict(N3, egress_gate=0), dict(N9, egress_gate=1)]})
        tables = 'rt_transport/'
    else:
        (upf,) = [m for m in g['modules'] if m['mclass'] in ('UpfAppliance', 'UpfSessionAppliance')]
        upf['arg'].setdefault('transport_router', {})['max_groups'] = 4
        transport = [i for i in upf['arg']['interfaces'] if not i.get('n6')]
        for iface, six in zip(transport, ('2001:db8:1::1/64', '2001:db8:9::1/64')):
            iface['addresses'] = [a for a in iface['addresses'] if ':' not in a] + [six]
        tables = upf['name'] + '/transport_'
        # An inner binding, so that each router's neighbors can be told apart.
        res.setdefault(upf['name'] + '/neighbors', []).append(
            {'key': {'id': 9}, 'value': {'interface_id': 1, 'ipv4': '192.0.2.77'}})
    routes = res.setdefault(tables + 'routes', [])
    have = {(r['key'].get('ipv4') or r['key'].get('ipv6'), r['key'].get('domain', 0)) for r in routes}
    for family, addr in (('ipv4', '0.0.0.0'), ('ipv6', '::')):
        if (addr, 1) not in have:
            routes.append({'key': {family: addr, 'prefix_length': 0, 'domain': 1}, 'value': {'next_hop_id': 1}})
    # What the bridge writes to must be listed: an apply resets listed tables
    # only, and refuses to remove a binding that an unlisted group names.
    res.setdefault(tables + 'neighbors', [])
    res[tables + 'groups'] = []
    with open(out, 'w') as f:
        yaml.safe_dump(g, f, sort_keys=False)
    print(tables)


def authored(applied, graph, out):
    with open(applied) as f, open(graph) as h:
        g, resources = yaml.safe_load(f), yaml.safe_load(h)['resources']
    with open(out, 'w') as f:
        yaml.safe_dump(dict(g, resources=resources), f, sort_keys=False)


def manifest():
    return json.load(sys.stdin).get('resources', {})


def owned(tables, first, last):
    """The manifest, its owned bindings and its groups by id, and whether a route is owned."""
    r = manifest()
    first, last = int(first), int(last)
    bound = {e['key']['id']: e['value'] for e in r.get(tables + 'neighbors', [])
             if first <= e['key']['id'] <= last}
    groups = {e['key']['id']: e['value']['member_ids'] for e in r.get(tables + 'groups', [])}
    return r, bound, groups, lambda e: (
        e['value'].get('next_hop_id', 0) in bound or e['value'].get('group_id', 0) in groups)


def routes(tables, first, last, domain):
    r, bound, groups, mine = owned(tables, first, last)
    out, named, used = [], set(), set()
    for e in r.get(tables + 'routes', []):
        k, v = e['key'], e['value']
        hop = v.get('next_hop_id', 0)
        prefix = '%s/%d' % (k.get('ipv4') or k.get('ipv6'), k.get('prefix_length', 0))
        if mine(e):
            hops = groups.get(v.get('group_id', 0), [hop])
            text = '+'.join('%s@%d' % (b.get('ipv4') or b.get('ipv6'), b.get('interface_id', 0))
                            for b in (bound[h] for h in hops))
            named.update(hops)
            used.add(v.get('group_id', 0))
        else:
            text = 'static%d' % hop
        if k.get('domain', 0) == int(domain):
            out.append(prefix + '=' + text)
    out += ['orphan%d' % i for i in sorted(set(bound) - named)]
    out += ['orphangroup%d' % i for i in sorted(set(groups) - used)]
    print(' '.join(sorted(out)))


def neighbors():
    print(' '.join(sorted('%s=%s' % (n.get('ipv4') or n.get('ipv6'), n['state'].rsplit('_', 1)[-1].lower())
                          for n in json.load(sys.stdin).get('neighbors', []))))


def answer(path, address, mac):
    peer, us = bytes.fromhex('0200000000aa'), bytes.fromhex(mac.replace(':', ''))
    frame = (us + peer + bytes.fromhex('0806' '0001' '0800' '0604' '0002') + peer + socket.inet_aton(address) +
             us + socket.inet_aton('192.0.2.1')).ljust(60, b'\0')
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.connect(path)
    s.recv(16)  # the port confirms
    while True:
        s.send(frame)
        time.sleep(0.01)


def rest(tables, first, last):
    r, bound, _, mine = owned(tables, first, last)
    kept = dict(r)
    kept[tables + 'routes'] = [e for e in r.get(tables + 'routes', []) if not mine(e)]
    kept[tables + 'neighbors'] = [e for e in r.get(tables + 'neighbors', []) if e['key']['id'] not in bound]
    kept.pop(tables + 'groups', None)
    print(hashlib.sha256(json.dumps(kept, sort_keys=True).encode()).hexdigest())


if __name__ == '__main__':
    {'render': render, 'manifest': authored, 'routes': routes, 'neighbors': neighbors, 'answer': answer,
     'rest': rest}[sys.argv[1]](*sys.argv[2:])
