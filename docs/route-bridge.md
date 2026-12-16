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
allocated neighbor id is `1024`. A route update in netlink becomes one Router
transaction: neighbor upserts first, then route upserts and deletes. Hop
bindings no route references are removed in a second transaction after the
route deletes land, because Router refuses to unbind a referenced hop.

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
  -router rt_transport -domain 1 -table 254 \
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
