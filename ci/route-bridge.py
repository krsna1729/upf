#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ci/route-bridge.sh's graph renderer and router reader.

  route-bridge.py render <target> <fixture> <out>   dual-stack resolver interfaces
                                                    and dual-stack defaults in domain 1
  route-bridge.py routes <tables-prefix>            stdin: `bessctl get -o json`;
                                                    prints domain 1 as prefix=gateway
  route-bridge.py rest <tables-prefix>              stdin: the same; a digest of
                                                    everything but that router's tables
"""

import hashlib
import json
import sys

import yaml

N3 = {'id': 1, 'mac_addr': '02:00:00:00:03:01', 'addresses': ['192.0.2.1/24', '2001:db8:1::1/64']}
N9 = {'id': 2, 'mac_addr': '02:00:00:00:09:01', 'addresses': ['192.0.2.3/24', '2001:db8:9::1/64']}


def render(target, fixture, out):
    g = {}
    if target != 'router':
        with open(fixture) as f:
            g = yaml.safe_load(f)
    res = g.setdefault('resources', {})
    if target == 'router':
        g['modules'] = [
            {'name': 'rt', 'mclass': 'Router', 'arg': {
                'mode': 'ROUTE_MODE_DESTINATION', 'max_domains': 3, 'max_ipv4_routes': 64, 'max_ipv6_routes': 64,
                'interfaces': [dict(N3, egress_gate=0), dict(N9, egress_gate=1)]}},
            {'name': 'out', 'mclass': 'Sink'}]
        g['connections'] = [{'upstream': 'rt', 'downstream': 'out'}, {'upstream': 'rt', 'ogate': 1, 'downstream': 'out'}]
        tables = 'rt/'
        res[tables + 'next_hops'] = [{'key': {'id': 1}, 'value': {'egress_gate': 0}}]
        res[tables + 'routes'] = []
    elif target == 'graph':
        (rt,) = [m for m in g['modules'] if m['name'] == 'rt_transport']
        rt['arg'].update({'max_ipv6_routes': 64, 'interfaces': [dict(N3, egress_gate=0), dict(N9, egress_gate=1)]})
        tables = 'rt_transport/'
    else:
        (upf,) = [m for m in g['modules'] if m['mclass'] in ('UpfAppliance', 'UpfSessionAppliance')]
        transport = [i for i in upf['arg']['interfaces'] if not i.get('n6')]
        for iface, six in zip(transport, ('2001:db8:1::1/64', '2001:db8:9::1/64')):
            iface['addresses'] = [a for a in iface['addresses'] if ':' not in a] + [six]
        tables = upf['name'] + '/transport_'
    routes = res.setdefault(tables + 'routes', [])
    have = {(r['key'].get('ipv4') or r['key'].get('ipv6'), r['key'].get('domain', 0)) for r in routes}
    for family, addr in (('ipv4', '0.0.0.0'), ('ipv6', '::')):
        if (addr, 1) not in have:
            routes.append({'key': {family: addr, 'prefix_length': 0, 'domain': 1}, 'value': {'next_hop_id': 1}})
    with open(out, 'w') as f:
        yaml.safe_dump(g, f, sort_keys=False)
    print(tables)


def manifest():
    return json.load(sys.stdin).get('resources', {})


def routes(tables):
    r = manifest()
    via = {e['key']['id']: e['value'].get('ipv4') or e['value'].get('ipv6') for e in r.get(tables + 'neighbors', [])}
    out = []
    for e in r.get(tables + 'routes', []):
        k, v = e['key'], e['value']
        if k.get('domain', 0) != 1:
            continue
        hop = v.get('next_hop_id', 0)
        out.append('%s/%d=%s' % (k.get('ipv4') or k.get('ipv6'), k.get('prefix_length', 0),
                                 via.get(hop, 'static%d' % hop)))
    print(' '.join(sorted(out)))


def rest(tables):
    r = manifest()
    kept = {k: v for k, v in r.items() if k not in (tables + 'routes', tables + 'neighbors')}
    print(hashlib.sha256(json.dumps(kept, sort_keys=True).encode()).hexdigest())


if __name__ == '__main__':
    {'render': lambda: render(*sys.argv[2:5]), 'routes': lambda: routes(sys.argv[2]),
     'rest': lambda: rest(sys.argv[2])}[sys.argv[1]]()
