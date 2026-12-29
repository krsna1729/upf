# Dynamic route bridge

`cmd/routebridge` mirrors Linux unicast routes from netlink into a BESS
`Router` module. It keeps route selection outside the UPF: FRR, BIRD or another
routing daemon installs routes in the kernel, and `routebridge` publishes those
routes and their next-hop neighbor bindings into one BESS route domain.

## What it publishes

For each matching Linux route it writes two BESS resources:

- `<router>/neighbors` with key `{id}` and value `{interfaceId, ipv4|ipv6}`.
- `<router>/routes` with key `{ipv4|ipv6, prefixLength, domain}` and value
  `{nextHopId}`.

The selected interface is mapped by name to a Router interface id. The default
Linux table is `254` (main), the default BESS domain is `1`, and the first
allocated neighbor id is `1024`. Reserve `-next-hop-base` through
`-next-hop-last` (inclusive, default last: Router capacity) exclusively for
this domain and bridge. If the range already contains bindings, an explicit
`-next-hop-last` is required to recover them. Do not point it at somebody
else's bindings. Use one writer for the domain's dynamic prefixes. Do not
change the range, domain or interface map until the old owner has drained.
On startup the bridge reads the Router before applying the Linux snapshot:
it retains matching bindings and withdraws stale routes and unused bindings
in its reservation. An exact collision with a foreign route is an error,
including a Linux default route matching a graph default. More-specific
routes can coexist with that default. A gateway bound at two ids by an older
bridge is merged: its routes move to one id and the other is released.

A route update in netlink is applied in bounded Router transactions (at most
256 changes each, in order): installed routes moving to gateways already bound
first, then route deletes and the bindings those two leave unreferenced, then
neighbor upserts and the route upserts naming them, and last the bindings
those leave unreferenced, because Router refuses to unbind a referenced hop.
Moving to bound gateways first keeps traffic off a covering route while a
more-specific route is withdrawn; withdrawing before adding gives a full FIB
or a full reservation room. So a prefix replaced by a new one (a /24 by a
/23) is withdrawn a transaction before the new one lands, and its traffic
follows the covering route between the two; changes in different
transactions are not atomic, so a prefix may take another route between them.
Withdrawals go shortest prefix first, so withdrawing alone never exposes a
more-specific route that is itself being withdrawn. Every new gateway of one update is allocated
before any of it is published: moving prefixes to new gateways needs as many
free ids in the reservation, and as many free Router neighbor bindings
(`max_neighbors`, separate from the id range), as there are new gateways.
A 256-change transaction fits the engine's default
retire budget (2,048); a daemon started with a budget below 256 refuses it.

## Supported routes

- IPv4 and IPv6 unicast routes with an explicit gateway, plus on-link host
  routes (`/32` IPv4 or `/128` IPv6).
- One Linux routing table (`-table`) into one BESS route domain (`-domain`).
- Linux interface names mapped with repeated `-iface name=id` flags.

Not handled by this bridge:

- Connected prefixes without a gateway: Router resolves neighbors per binding,
  so a prefix cannot name all of its hosts.
- ECMP (`RTA_MULTIPATH`) routes. They need a Router group.
- Routes in tables other than the configured one, or interfaces absent from
  `-iface`.
- Linux route metrics. The latest route for the same prefix and table wins.
- Labels, rules, VRF policy and IPv6 source-specific routing.

## Run

```sh
routebridge -bess /run/bessd/control.sock \
  -router rt_transport -domain 1 -table 254 -next-hop-base 1024 -next-hop-last 2047 \
  -iface eth0=1 -iface eth1=2
```

If bessd's control listener uses TLS, add `-bess-tls-ca` and optionally
`-bess-tls-cert`/`-bess-tls-key` for mutual TLS, matching `upfd`.

The bridge needs read access to the control endpoint and `CAP_NET_ADMIN` or
root for the rtnetlink subscription. It logs to stderr and exits on a failed
BESS transaction or netlink error; restart it after a daemon reload. The Router
graph must already contain `rt_transport` with at least the interfaces named in
`-iface`, and its `max_next_hops` must be above the highest allocated id.

## Tests

`go test ./internal/routebridge` covers netlink message parsing and the two
transaction reconciliation (publish, route withdrawal, deferred hop unbind).
