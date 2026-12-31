#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""ci/route-frr.sh's BGP events under a packet stream.

  route-frr.py events <hosts> <work>     paths and prefixes announced and withdrawn; a
                                         peer crashes and returns
  route-frr.py restart <hosts> <work>    the router's FRR crashes and restarts
  route-frr.py equal <hosts> <arm>       a prefix both peers announce alike

<work> holds the FRR instances r, b and c. Packets and hosts are
ci/route-veth.py's.
"""

import importlib.util
import json
import pathlib
import subprocess
import sys

sys.dont_write_bytecode = True
CI = pathlib.Path(__file__).parent
spec = importlib.util.spec_from_file_location('route_veth', CI / 'route-veth.py')
veth = importlib.util.module_from_spec(spec)
spec.loader.exec_module(veth)
EQUAL = {4: ('10.9.3.0/24', '10.9.3.'), 6: ('2001:db8:9:3::/64', '2001:db8:9:3::')}
AS = {'b': 65002, 'c': 65003}


def flows(wide, narrow):
    """Flows to the /16, the /24 and the /25 of each family, and the hosts they visit."""
    return [(v, dst, want) for v in (4, 6) for dst, want in zip(veth.DST[v], (wide, 'c', narrow))]


def frr(work, verb, instance, *args):
    return [str(CI / 'frr.sh'), verb, f'{work}/{instance}', *args]


def announce(work, peer, networks):
    """One vtysh call for both families; networks maps a family to "[no] network ..."."""
    lines = ['configure terminal', f'router bgp {AS[peer]}']
    for v in (4, 6):
        lines += [f'address-family ipv{v} unicast', networks[v], 'exit-address-family']
    return frr(work, 'vtysh', peer, *(a for line in lines for a in ('-c', line)))


def events(pids, work):
    wide = {n: {v: f'network {veth.WIDE[v]} route-map P{n}' for v in (4, 6)} for n in (0, 2)}
    gone = {v: f'no network {veth.NARROW[v]}' for v in (4, 6)}
    back = {v: f'network {veth.NARROW[v]} route-map P0' for v in (4, 6)}
    steps = [(0.5, [announce(work, 'c', wide[0])]),  # c's path is now the shorter one
             (1.5, [announce(work, 'c', wide[2])]),
             (2.5, [announce(work, 'b', gone)]),     # leaves c's /24
             (3.5, [announce(work, 'b', back)]),
             (4.5, [frr(work, 'crash', 'b', 'zebra', 'bgpd')]),
             (6.5, [frr(work, 'start', 'b', 'zebra', 'bgpd')])]
    before = kernel_routes()
    f = flows('bcbcb', 'bcbcb')
    veth.judge(f, *veth.stream(pids, [x[:2] for x in f], steps, 7.5, fast=1, until=lambda: kernel_routes() == before))


def restart(pids, work):
    daemons = ('mgmtd', 'zebra', 'bgpd')
    before = kernel_routes()
    f = flows('b', 'b')
    # Were c to connect before b, BGP would rightly take c's path until b's comes.
    subprocess.check_call(announce(work, 'c', {v: f'no network {veth.WIDE[v]}' for v in (4, 6)}))
    # 10 s after its start zebra drops the routes BGP did not confirm; the
    # packets go on past that.
    log = pathlib.Path(work, 'r', 'zebra.log')
    swept = lambda: log.read_text().count('Sweeping the RIB')
    sweeps = swept()
    veth.judge(f, *veth.stream(pids, [x[:2] for x in f], [
        (0.5, [frr(work, 'crash', 'r', *daemons)]), (1.5, [frr(work, 'start', 'r', *daemons)])], 11, fast=2,
        until=lambda: swept() > sweeps))
    subprocess.check_call(announce(work, 'c', {v: f'network {veth.WIDE[v]} route-map P2' for v in (4, 6)}))
    if kernel_routes() != before:
        sys.exit(f'route-frr: the restart changed the table: {before} to {kernel_routes()}')
    v6 = [g for p, gs in before.items() if ':' in p for g in gs]
    if not v6 or not all(g.startswith('fe80:') for g in v6):
        sys.exit(f'route-frr: IPv6 gateways {v6}, want link-local ones, as FRR peers announce')
    print(f'ok: FRR restarted and holds the same {len(before)} routes, the IPv6 ones by link-local gateways')


def kernel_routes():
    """prefix -> gateways of BGP's routes in the kernel's main table."""
    out = {}
    for v in (4, 6):
        for r in json.loads(subprocess.check_output(['ip', '-j', f'-{v}', 'route', 'show', 'proto', 'bgp'])):
            out[r['dst']] = sorted(h['gateway'] for h in r.get('nexthops', [r]))
    return out


def equal(pids, arm):
    routes, hosts = kernel_routes(), veth.Hosts(pids)
    good = True
    for v, (prefix, base) in EQUAL.items():
        for i in range(1, 65):
            hosts.send((veth.ip4 if v == 4 else veth.ip6)(i, f'{base}{i}'))
        got = [h for _, h, f in hosts.receive(0.5) if not veth.icmp_error(f)]
        # Linux spreads the destinations; the covering route goes to c.
        ok = {*got} == {'b', 'c'} if arm == 'linux' else {*got} == {'c'}
        good &= veth.verdict(ok and len(got) == 64 and len(routes.get(prefix, [])) == 2,
                             f'{prefix} via {routes.get(prefix)}: of 64 destinations {got.count("b")} reached b, '
                             f'{got.count("c")} c')
    if not good:
        sys.exit(1)


if __name__ == '__main__':
    {'events': events, 'restart': restart, 'equal': equal}[sys.argv[1]](*sys.argv[2:])
