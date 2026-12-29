// SPDX-License-Identifier: BSD-3-Clause

package routebridge

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"

	"github.com/krsna1729/upf/internal/bess"
)

// Attach reconstructs the previous writer's state before consuming the Linux
// dump. The deployment reserves the ID range across the entire Router and
// designates one writer of dynamic route keys in this domain.
func Attach(ctx context.Context, cfg Config, client *bess.Client) (*Bridge, error) {
	graph, err := client.AppliedGraph(ctx)
	if err != nil {
		return nil, err
	}
	limit := graph.Capacity[cfg.Router+"/next_hops"]
	if limit == 0 || limit > math.MaxUint32 || uint64(cfg.NextHopLast) > limit {
		return nil, fmt.Errorf("routebridge: invalid next-hop limit for %s (capacity %d)", cfg.Router, limit)
	}
	declared := cfg.NextHopLast != 0
	if cfg.NextHopLast == 0 {
		cfg.NextHopLast = uint32(limit)
	}
	b, err := New(cfg, client)
	if err != nil {
		return nil, err
	}
	// scale: one filtered, message-bounded snapshot at startup, never the
	// session tables. Do not infer absence from a partial or paged scan.
	entries, err := client.Contents(ctx, cfg.Router+"/next_hops", cfg.Router+"/neighbors", cfg.Router+"/routes")
	if err != nil {
		return nil, err
	}
	if err := b.restore(entries); err != nil {
		return nil, err
	}
	if !declared && len(b.occupied) != 0 {
		return nil, fmt.Errorf("routebridge: existing bindings in %d..%d; explicitly reserve their range with -next-hop-last before recovery", b.cfg.NextHopBase, b.cfg.NextHopLast)
	}
	return b, nil
}

func number(fields map[string]any, key string) uint32 {
	// Router ID, domain and prefix length are uint32s in the daemon schema;
	// protojson omits zero-valued fields.
	n, _ := fields[key].(json.Number)
	v, _ := n.Int64()
	return uint32(v)
}

func address(fields map[string]any) (netip.Addr, error) {
	v4, _ := fields["ipv4"].(string)
	v6, _ := fields["ipv6"].(string)
	if v4 != "" {
		return netip.ParseAddr(v4)
	}
	return netip.ParseAddr(v6)
}

func (b *Bridge) restore(entries map[string][]bess.Entry) error {
	prefix := b.cfg.Router + "/"
	reserved := func(id uint32) bool { return id >= b.cfg.NextHopBase && id <= b.cfg.NextHopLast }
	for _, entry := range entries[prefix+"next_hops"] {
		if id := number(entry.Key, "id"); reserved(id) {
			return fmt.Errorf("routebridge: static hop %d inside reserved range", id)
		}
	}
	mapped := map[uint32]bool{}
	for _, id := range b.cfg.Interfaces {
		mapped[id] = true
	}
	for _, entry := range entries[prefix+"neighbors"] {
		id := number(entry.Key, "id")
		if !reserved(id) {
			continue
		}
		iface := number(entry.Value, "interfaceId")
		addr, err := address(entry.Value)
		if err != nil || !mapped[iface] {
			return fmt.Errorf("routebridge: incompatible binding at reserved hop %d", id)
		}
		hk := hopKey{family: 6, iface: iface, addr: addr16(addr)}
		binding := NeighborBinding{InterfaceID: iface}
		if addr.Is4() {
			hk.family, binding.IPv4 = 4, addr.String()
		} else {
			binding.IPv6 = addr.String()
		}
		b.occupied[id] = true
		if b.hopIDs[hk] != 0 {
			// The bridge before this fix restarted its allocator at the base
			// and could bind one gateway twice. Keep the first; routes on the
			// other move to it, and it is unbound once nothing names it.
			b.strays[id] = true
			continue
		}
		b.hopIDs[hk] = id
		b.appliedHops[hk] = appliedHop{id, binding}
	}
	for _, entry := range entries[prefix+"routes"] {
		id := number(entry.Value, "nextHopId")
		domain := number(entry.Key, "domain")
		if reserved(id) && (domain != b.cfg.Domain || !b.occupied[id]) {
			return fmt.Errorf("routebridge: conflicting reference to reserved hop %d in domain %d", id, domain)
		}
		if domain != b.cfg.Domain {
			continue
		}
		addr, err := address(entry.Key)
		if err != nil {
			return err
		}
		key := RouteKey{Domain: domain, PrefixLength: number(entry.Key, "prefixLength")}
		r := Route{Family: 6, Prefix: netip.PrefixFrom(addr, int(key.PrefixLength))}
		if addr.Is4() {
			r.Family, key.IPv4 = 4, addr.String()
		} else {
			key.IPv6 = addr.String()
		}
		rk, ok := b.routeKeyOf(r)
		if !ok {
			if reserved(id) {
				return fmt.Errorf("routebridge: invalid route %v", key)
			}
			continue // a foreign prefix Linux routes never map to (::ffff:0:0/96)
		}
		if reserved(id) {
			b.appliedRoutes[rk] = appliedRoute{key, RouteValue{id}}
		} else {
			b.foreign[rk] = true
		}
	}
	return nil
}
