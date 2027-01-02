# Dynamic route bridge

A routing daemon such as FRR or BIRD selects routes into the Linux kernel.
The route bridge mirrors one Linux table into one domain of a BESS router:
each route's gateway becomes a neighbor binding (`<router>/neighbors`) and
the prefix a route to it (`<router>/routes`). A multipath route becomes a
next-hop group (`<router>/groups`). The UPF selects no routes.

The routing daemon itself can run on the UPF's addresses: see
[Linux handoff](linux-handoff.md).

The bridge is BESS's (`github.com/krsna1729/bess/sdk/go`, D-227):
`router` is the controller that writes the tables, `routebridge` feeds it
from rtnetlink, and `cmd/routebridge` is the standalone program. BESS's
[routing.md](https://github.com/krsna1729/bess/blob/develop/docs/routing.md)
says which routes it installs, who owns them, and how it treats a new gateway.
The UPF adds two things: `internal/routetarget`, which describes the
appliances' routers to the controller, and `upfd -route-bridge`, which runs the
bridge on upfd's own BESS client.

## Run it in upfd

```sh
upfd -bess unix:/run/bessd/control.sock ... \
  -route-bridge module=rt_transport,domain=1,ids=1024-2047,iface=eth0:1,iface=eth1:2
```

Repeat the flag for more bridges, at most one per router domain: one for each
of N3, N9 and N6. In the environment or a `-config` file separate them with `;`.

| key | meaning |
|---|---|
| `module` | the graph's module: a `Router` (the graph UPF's `rt_transport`) or the appliance (`upf`) |
| `router` | appliances only: `transport` (N3/N9, resolves on the non-N6 interfaces) or `inner` (N6; an interface id `k` serves only when next-hop class `k-1` outputs on that interface's output gate, since a hop resolved there leaves by that class) |
| `domain` | the router domain the bridge writes; it is the only dynamic writer of it |
| `ids` | next-hop ids, inclusive, that nothing else uses anywhere in that router: no static `next_hops` entry and no graph `neighbors` binding (the shipped graphs bind ids 1 to 4) |
| `iface` | a Linux interface and the router interface id it is (repeatable) |
| `groups` | next-hop group ids, inclusive, that nothing else uses in that router, within its `max_groups`; without it new multipath routes are withheld (below) |
| `table` | the Linux table (default `254`, main) |
| `resync` | the interval of a full readback that repairs drift (default `30s`; `0` disables it) |

upfd discovers and attaches once before it opens N4, so a wrong module, an
id range over the graph's static hops or an `iface` id the router has no
resolver interface for refuses the start. It writes routes only once the rest
of startup has passed. Afterwards a failed
bridge is logged and started again from fresh discovery; sessions continue.
On shutdown upfd stops the bridge before it closes its client. Each bridge fails and restarts alone. With
`-metrics`, `upf_route_bridge_{synced,linux_routes,installed,routes,neighbors,groups,collisions,starved,quarantined}`
report each, labelled `module`, `router` and `domain`.

The standalone program is for a Router module. An appliance's routers are not
Router modules, and the program's `-target` file pins one daemon epoch and graph
generation, so it stops at the next restart or topology change. The UPF exports no target file: run the bridge for
an appliance in upfd, which describes the router from the live graph each time
it attaches.

## On an appliance

`deploy/appliance.yaml` and `deploy/session-major.yaml` need no change for the
transport router (N3 and N9):

```sh
upfd -bess ... -route-bridge module=upf,router=transport,domain=1,ids=1024-2047,iface=n3:1
```

Domain 1 and interface 1 are N3 there, domain 2 and interface 2 are N9; `n3` is
the Linux interface that holds the N3 address. For N9 add

```sh
  -route-bridge module=upf,router=transport,domain=2,ids=2048-3071,iface=n9:2
```

N3 and N9 are two domains of one router, so their `ids` (and `groups`) must not
overlap; upfd refuses them if they do. Do not split a range a bridge has used:
its routes stay in the router while upfd is down and hold their ids. Give the new
bridge unused ids, or withdraw the routes from Linux first. The inner router has ids of its own. A
domain without a bridge, and a destination Linux has no route for, use the
graph's own default gateway.

Both bridges may mirror one Linux table: each takes the routes that leave by its
own `iface`. Neither takes a multipath route with a next hop on each, nor a route
that Linux also has with a better metric by the other interface, and no metric
shows it. Where N3 and N9 need different routes to one prefix, give each its
own `table` (a VRF, for example).

The inner router (N6) selects by next-hop id in those graphs, so it has no
routes to write. To use it, set in the module's argument

```yaml
router: {route_by_destination: true, max_ipv4_routes: 1024, max_ipv6_routes: 1024}
```

and give it the graph's own routes, for both families: N6 through hop 1, and
your UE pools to the N3 tunnels through hop 2. A family without its
`max_*_routes` or its routes is dropped (`no_next_hop`, `get_drops`).

```yaml
upf/routes:
  - {key: {ipv4: '0.0.0.0', prefix_length: 0}, value: {next_hop_id: 1}}
  - {key: {ipv6: '::', prefix_length: 0}, value: {next_hop_id: 1}}
  - {key: {ipv4: '10.45.0.0', prefix_length: 16}, value: {next_hop_id: 2}}
  - {key: {ipv6: '2001:db8:45::', prefix_length: 48}, value: {next_hop_id: 2}}
```

Then `router=inner,domain=0,ids=1024-2047,iface=n6:1`. With this setting upfd
refuses a rule that forwards into another network instance.

## Keep the graph out of its way

- Nothing else may use the bridge's id range. The bridge refuses a static next
  hop in it, but adopts a graph `neighbors` binding there as its own and unbinds
  it when no Linux route needs it. The shipped graphs bind ids 1 to 4.
- Stop the bridge (or upfd) before a graph apply that adds static routes to the
  bridge's domain: until the next readback (`resync`) it may replace or erase
  them.

## Multipath routes

The Router has no groups unless the graph sets `max_groups` (the appliance:
`transport_router.max_groups` or `router.max_groups`); the shipped graphs do
not. To use them:

1. Set `max_groups`.
2. List the groups table, empty, in the graph's `resources`:
   `rt_transport/groups: []`, or `upf/transport_groups: []` (`upf/groups: []`
   for `inner`). A graph that lists the router's `neighbors` but not its groups
   cannot be applied again while the bridge has a group: the apply would remove
   bindings the group names, and BESS refuses it as a whole. List the router's
   `routes` too, since a route names the group (the shipped appliance graphs
   have no `upf/routes`).
3. Give the bridge the ids with `groups=1-N`: one more than there are distinct
   sets of next hops, since a changed set is written as a new group before the
   old one goes.

A flow stays on one next hop. A member that is not resolved drops its share of
the flows once the wait below is over. A member that stops answering later keeps its share until
Linux changes the route or `<router>/next_hop_state` marks it down.

A bridge started with a smaller range, or without `groups`, leaves the groups
outside it in place with their routes, and logs a warning. With a smaller range
`upf_route_bridge_collisions` counts the routes that Linux still has; without
`groups` no metric shows them. To go back, withdraw the multipath routes from Linux first.

BESS's routing.md has the rules for weights and for a range that is too small;
`upf_route_bridge_starved` counts the routes that lack an id, resolver room or
room in the route table.

## New gateways

A route that has another way keeps using it until its new gateway is resolved,
for at most 2 s; then it moves and drops packets until the gateway answers. A
route with no other way drops them from the start. The bridge asks the router:
`get_neighbors` on a Router module; on an appliance `get_transport_neighbors`,
or `get_neighbors` for `inner`. If that read fails, for example on a datapath
plugin older than upfd, every route moves at once.
The first solicitation leaves at once and the next ones every second for 8 s, so
a gateway that is up answers within milliseconds.

## Tests

- `ci/route-bridge.sh` runs `upfd -route-bridge` in a user network namespace on
  the graph UPF and both appliances. Checks: IPv4 and IPv6 routes on two
  interfaces, replaced gateways, a route that waits for a gateway that does not
  answer and, on the appliances, moves at once to one that answers ARP,
  multipath routes and their changes, fallback to
  the graph's default, collisions with Linux defaults, a graph reapply repaired
  by the next resync, a restart that withdraws what Linux deleted meanwhile, a
  range over the graph's own hop or beyond its `max_groups` refused, two bridges
  on one router (a route that moves from one's interface to the other's), upfd's
  metrics, and no change to any other resource. Apart from those ARP
  replies it sends no packets.
- `ci/route-bridge-packets.sh` sends user traffic through the two appliance
  graphs above, with their ports on veths, while Linux's routes change. Each
  gateway answers ARP and ND late. Checks, for an IPv4 and an IPv6 gNB and for
  uplink packets through the inner router (IPv4): no packet is lost when a route
  appears, moves and is withdrawn; a gateway that never answers leaves the old
  one in use for about 2 s.
- `internal/routetarget` pins the appliances' defaults in a unit test, and
  the lane checks them against the next-hop, neighbor and group capacities each
  running appliance states, for both routers.
- BESS tests the controller, the bridge and the Router with packets, against the
  Linux forwarder and with FRR's BGP (its `tests/routing`).
