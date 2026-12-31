# Dynamic route bridge

A routing daemon such as FRR or BIRD selects routes into the Linux kernel.
The route bridge mirrors one Linux table into one domain of a BESS router:
each route's gateway becomes a neighbor binding (`<router>/neighbors`) and
the prefix a route to it (`<router>/routes`). The UPF selects no routes.

The bridge is BESS's (`github.com/krsna1729/bess/sdk/go`, D-227):
`router` is the controller that writes the tables, `routebridge` feeds it
from rtnetlink, and `cmd/routebridge` is the standalone program. The UPF adds
two things: `internal/routetarget`, which describes the appliances' routers
to the controller, and `upfd -route-bridge`, which runs the bridge on upfd's
own BESS client.

## Run it in upfd

```sh
upfd -bess unix:/run/bessd/control.sock ... \
  -route-bridge module=rt_transport,domain=1,ids=1024-2047,iface=eth0:1,iface=eth1:2
```

| key | meaning |
|---|---|
| `module` | the graph's module: a `Router` (the graph UPF's `rt_transport`) or the appliance (`upf`) |
| `router` | appliances only: `transport` (N3/N9, resolves on the non-N6 interfaces) or `inner` (N6; an interface id `k` serves only when next-hop class `k-1` outputs on that interface's output gate, since a hop resolved there leaves by that class) |
| `domain` | the router domain the bridge writes; it is the only dynamic writer of it |
| `ids` | next-hop ids, inclusive, that nothing else uses anywhere in that router: no static `next_hops` entry and no graph `neighbors` binding (the shipped graphs bind ids 1 to 4) |
| `iface` | a Linux interface and the router interface id it is (repeatable) |
| `table` | the Linux table (default `254`, main) |
| `resync` | the interval of a full readback that repairs drift (default `30s`; `0` disables it) |

upfd discovers and attaches once before it opens N4, so a wrong module, an
id range over the graph's static hops or an `iface` id the router has no
resolver interface for refuses the start. It writes routes only once the rest
of startup has passed. Afterwards a failed
bridge is logged and started again from fresh discovery; sessions continue.
On shutdown upfd stops the bridge before it closes its client. With
`-metrics`, `upf_route_bridge_{synced,linux_routes,installed,routes,neighbors,collisions,quarantined}`
report it.

The standalone program takes the same choices as flags. It discovers a Router
by name, or takes a target its host exported as JSON:

```sh
go install github.com/krsna1729/bess/sdk/go/cmd/routebridge@<pinned version>
routebridge -bess /run/bessd/control.sock -router rt -domain 1 \
  -first-id 1024 -last-id 2047 -iface eth0=1 -iface eth1=2
```

An appliance's routers are not Router modules, and the program's `-target`
file pins one daemon epoch and graph generation, so it stops at the next
restart or topology change. The UPF exports no target file: run the bridge for
an appliance in upfd, which describes the router from the live graph each time
it attaches.

## What it installs

Per prefix, the route Linux would use: the lowest metric. It installs a route
with one gateway, or an on-link host route (`/32`, `/128`), on a mapped
interface that has an address of the route's family in the router. Otherwise
it withdraws the prefix, so the router falls back to a covering route:

- ECMP and multipath routes (they need a router group);
- blackhole, unreachable and other non-unicast routes;
- connected prefixes without a gateway (the router binds one neighbor per
  route, not a whole subnet);
- interfaces absent from the mapping.

Routes with a nonzero TOS, routes in other tables, rules and VRF policy are not
mirrored.

## Ownership

The router stores no owner, so the deployment promises it: the id range is
nobody else's, and nothing else writes dynamic routes into the domain. The
bridge refuses a static next hop in its range, but a graph `neighbors` binding
in the range looks like one of its own: it is adopted, and unbound when no
Linux route needs it. Keep the graph's bindings below the range. A route
already in the domain that names another id is foreign. A Linux route on the
same key (a Linux default and the graph's default, for example) is withheld
and counted as a collision. A more specific Linux route still wins by
longest-prefix match, and withdrawing it falls back to the graph's route.

A graph apply that adds a static route at a key the bridge holds is seen only
at the bridge's next readback (`resync`); until then the bridge may replace or
erase it. Stop the bridge (or upfd) before such an apply.

On start, the bridge reads the three tables in one snapshot. It adopts the
bindings in its range and withdraws only what Linux no longer has. A graph
reapply that lists the router's tables removes dynamic routes without a
topology change; the next resync puts them back. A topology change makes the
target stale; the bridge discovers it again.

## New gateways

A new gateway is unresolved until the router's ARP or ND answers, and the
router drops packets to it until then. This includes a gateway used before:
when the last route through it moves away the bridge unbinds it, and the router
forgets its MAC. Linux queues packets meanwhile.

On a standalone or graph Router the bridge binds the new gateway first and
moves the route once the router reports it resolved or unreachable, after 2 s
at most (BESS D-228). Only a route with another way waits: one that moves from
another gateway, or one that an installed shorter prefix covers. Other changes
are written at once. When the resolver or the id range has no room for both
gateways, the route moves at once.

The appliances do not report their neighbors, so there a route moves at once
and drops packets until the gateway answers. How long depends on the first
solicitation, `neighbor_first_probe_ms`, 1000 by default. On
`ci/route-veth.sh`'s topology (2026-12-31, a standalone Router and a bridge
that did not wait) the loss lasted 1057 ms with the default (one run), and at
most 4 ms with 0 (five runs). `deploy/upf.yaml`, `upf-steer.yaml`,
`appliance.yaml` and `session-major.yaml` set 0; set it in any other graph
whose routes the bridge moves, with `neighbor_max_probe_interval_ms: 1000` and
`neighbor_max_probes: 8`, so a gateway that comes up within the first 8 s is
found within about a second.

## Tests

- `ci/route-bridge.sh` runs in a user network namespace on all four targets:
  a standalone Router through the BESS command, and the graph UPF and both
  appliances through `upfd -route-bridge`. Checks: IPv4 and IPv6 routes on
  two interfaces, replaced gateways, fallback to the graph's default,
  collisions with Linux defaults, a graph reapply repaired by the next
  resync, a restart that withdraws what Linux deleted
  meanwhile, a range over the graph's own hop refused, upfd's metrics, and
  no change to any other resource.
- `ci/route-veth.sh` sends packets: a standalone Router between three hosts on
  veths, its routes mirrored from Linux, compared frame by frame with the
  Linux forwarder on the same interfaces and routes. Routes replaced,
  withdrawn, restored, and moved to an unresolved gateway lose no packet. Its output
  lists what the Router does unlike Linux: it sends no ICMP errors, drops later
  fragments, does not route to a connected host no route names, and does not
  check the MTU, the IPv4 header checksum, or loopback and multicast sources.
  An oversize packet leaves the Router as sent; the lane's af_packet port loses
  it and counts nothing.
- `ci/route-frr.sh` runs the same comparison with FRR 10.7.1 choosing the
  routes: BGP on the router and on two of the hosts, IPv4 and IPv6, the IPv6
  routes through the peers' link-local addresses. No packet is lost or repeated
  while a better path is announced and withdrawn, a more specific prefix is
  withdrawn and announced, a peer crashes and returns, and the router's FRR
  crashes and restarts, its routes kept until BGP is back and zebra has dropped
  what BGP did not confirm (`zebra -K10`). A prefix with two
  equal paths is balanced by Linux and withheld by the bridge: its packets take
  the covering route.
- `internal/routetarget` pins the appliances' defaults in a unit test, and
  the lane checks them against the next-hop and neighbor capacities each
  running appliance states, for both routers.
- BESS's own tests cover the controller against a fake that enforces the
  engine's rules and against a live daemon.
