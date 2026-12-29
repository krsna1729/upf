// SPDX-License-Identifier: BSD-3-Clause

// Package routebridge syncs Linux netlink unicast routes into a BESS Router's
// routes and neighbor bindings. It is the FRR/netlink side of dynamic N6/N9
// routing: FRR and the kernel own route selection, and this bridge publishes
// the resulting prefixes into one BESS route domain.
package routebridge

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/krsna1729/upf/internal/bess"
)

// RouteKey is the BESS Router "<router>/routes" key.
type RouteKey struct {
	IPv4         string `json:"ipv4,omitempty"`
	PrefixLength uint32 `json:"prefix_length,omitempty"`
	Domain       uint32 `json:"domain,omitempty"`
	IPv6         string `json:"ipv6,omitempty"`
}

// RouteValue is the BESS Router "<router>/routes" value.
type RouteValue struct {
	NextHopID uint32 `json:"next_hop_id,omitempty"`
}

// NextHopKey is the BESS Router "<router>/neighbors" key.
type NextHopKey struct {
	ID uint32 `json:"id"`
}

// NeighborBinding is the BESS Router "<router>/neighbors" value.
type NeighborBinding struct {
	InterfaceID uint32 `json:"interface_id,omitempty"`
	IPv4        string `json:"ipv4,omitempty"`
	IPv6        string `json:"ipv6,omitempty"`
}

// Applier is the BESS control client operation the bridge needs.
type Applier interface {
	Apply(ctx context.Context, changes ...bess.Change) error
}

// Config names the Router resource and the Linux/BESS namespace mapping.
type Config struct {
	Router        string
	Domain        uint32
	Table         uint32
	Interfaces    map[string]uint32 // Linux interface name -> Router interface id
	NextHopBase   uint32
	NextHopLast   uint32 // inclusive; the CLI reads the Router's capacity
	InterfaceName func(ifindex int) (string, error)
}

type routeKey struct {
	family uint8
	addr   [16]byte
	bits   uint8
	domain uint32
}

type hopKey struct {
	family uint8
	iface  uint32
	addr   [16]byte
}

type appliedRoute struct {
	key   RouteKey
	value RouteValue
}

type appliedHop struct {
	id      uint32
	binding NeighborBinding
}

type desiredRoute struct {
	key   RouteKey
	value RouteValue
	hop   hopKey
}

// Bridge holds the route set last published to BESS and the next-hop ids the
// bridge allocated. It is safe for one netlink reader and concurrent tests;
// calls are serialized by mu.
type Bridge struct {
	mu            sync.Mutex
	cfg           Config
	ap            Applier
	linux         map[routeKey]Route
	appliedRoutes map[routeKey]appliedRoute
	appliedHops   map[hopKey]appliedHop
	hopIDs        map[hopKey]uint32
	nextHopID     uint32
	occupied      map[uint32]bool
	foreign       map[routeKey]bool
	strays        map[uint32]bool // a second restored binding of one gateway
}

// maxChanges bounds one transaction: every change may retire one object,
// within the engine's default retire budget (2,048).
const maxChanges = 256

// New returns a bridge writing to cfg.Router through ap.
func New(cfg Config, ap Applier) (*Bridge, error) {
	if cfg.Router == "" {
		return nil, fmt.Errorf("routebridge: Router is required")
	}
	if ap == nil {
		return nil, fmt.Errorf("routebridge: Applier is required")
	}
	if cfg.NextHopBase == 0 {
		cfg.NextHopBase = 1024
	}
	if cfg.NextHopLast == 0 {
		cfg.NextHopLast = 4096 // RouterArg's default
	}
	if cfg.NextHopBase > cfg.NextHopLast {
		return nil, fmt.Errorf("routebridge: empty next-hop range %d..%d", cfg.NextHopBase, cfg.NextHopLast)
	}
	if cfg.Interfaces == nil {
		cfg.Interfaces = map[string]uint32{}
	}
	if cfg.InterfaceName == nil {
		cfg.InterfaceName = func(ifindex int) (string, error) {
			iface, err := net.InterfaceByIndex(ifindex)
			if err != nil {
				return "", err
			}
			return iface.Name, nil
		}
	}
	return &Bridge{
		cfg:           cfg,
		ap:            ap,
		linux:         map[routeKey]Route{},
		appliedRoutes: map[routeKey]appliedRoute{},
		appliedHops:   map[hopKey]appliedHop{},
		hopIDs:        map[hopKey]uint32{},
		nextHopID:     cfg.NextHopBase,
		occupied:      map[uint32]bool{},
		foreign:       map[routeKey]bool{},
		strays:        map[uint32]bool{},
	}, nil
}

// Replace replaces the Linux route snapshot and reconciles BESS.
func (b *Bridge) Replace(ctx context.Context, routes []Route) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	next := make(map[routeKey]Route, len(routes))
	for _, r := range routes {
		if r.Table != b.cfg.Table {
			continue
		}
		if key, ok := b.routeKeyOf(r); ok {
			next[key] = r
		}
	}
	b.linux = next
	return b.reconcileLocked(ctx)
}

// ApplyEvent applies one netlink route change and reconciles BESS.
func (b *Bridge) ApplyEvent(ctx context.Context, ev Event) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	r := ev.Route
	if r.Table != b.cfg.Table {
		return nil
	}
	key, ok := b.routeKeyOf(r)
	if !ok {
		return nil
	}
	if ev.Delete {
		delete(b.linux, key)
	} else {
		b.linux[key] = r
	}
	return b.reconcileLocked(ctx)
}

func (b *Bridge) routeKeyOf(r Route) (routeKey, bool) {
	if !r.Prefix.IsValid() {
		return routeKey{}, false
	}
	if r.Family == 4 && !r.Prefix.Addr().Is4() {
		return routeKey{}, false
	}
	if r.Family == 6 && (!r.Prefix.Addr().Is6() || r.Prefix.Addr().Is4In6()) {
		return routeKey{}, false
	}
	if r.Family != 4 && r.Family != 6 {
		return routeKey{}, false
	}
	k := routeKey{family: r.Family, bits: uint8(r.Prefix.Bits()), domain: b.cfg.Domain}
	if r.Family == 4 {
		a := r.Prefix.Addr().As4()
		copy(k.addr[:], a[:])
	} else {
		k.addr = r.Prefix.Addr().As16()
	}
	return k, true
}

func addr16(a netip.Addr) [16]byte {
	var out [16]byte
	if a.Is4() {
		v := a.As4()
		copy(out[:], v[:])
		return out
	}
	return a.As16()
}

func (b *Bridge) translate(r Route, name string) (desiredRoute, hopKey, NeighborBinding, bool) {
	ifaceID, ok := b.cfg.Interfaces[name]
	if !ok || ifaceID == 0 {
		return desiredRoute{}, hopKey{}, NeighborBinding{}, false
	}
	gw := r.Gateway
	if !gw.IsValid() {
		if r.Prefix.Bits() != r.Prefix.Addr().BitLen() {
			// A connected prefix has no next-hop address; Router resolves
			// neighbors per binding, so it cannot name the whole prefix.
			return desiredRoute{}, hopKey{}, NeighborBinding{}, false
		}
		gw = r.Prefix.Addr()
	}
	if gw.Zone() != "" || gw.Is4() != (r.Family == 4) || !gw.IsValid() || gw.IsUnspecified() {
		return desiredRoute{}, hopKey{}, NeighborBinding{}, false
	}
	hk := hopKey{family: r.Family, iface: ifaceID, addr: addr16(gw)}
	binding := NeighborBinding{InterfaceID: ifaceID}
	if gw.Is4() {
		binding.IPv4 = gw.String()
	} else {
		binding.IPv6 = gw.String()
	}
	var key RouteKey
	if r.Family == 4 {
		key = RouteKey{IPv4: r.Prefix.Addr().String(), PrefixLength: uint32(r.Prefix.Bits()), Domain: b.cfg.Domain}
	} else {
		key = RouteKey{IPv6: r.Prefix.Addr().String(), PrefixLength: uint32(r.Prefix.Bits()), Domain: b.cfg.Domain}
	}
	return desiredRoute{key: key, hop: hk}, hk, binding, true
}

func routeSortKey(r RouteKey) string {
	return fmt.Sprintf("%d:%s%s:%010d:%010d", r.Domain, r.IPv4, r.IPv6, r.PrefixLength, 0)
}

func hopSortKey(h hopKey) string {
	return fmt.Sprintf("%d:%010d:%x", h.family, h.iface, h.addr)
}

// Cursor order leaves the longest possible grace period before reuse.
// Never rebind a still-live id, including one this update will release.
func (b *Bridge) allocate() (uint32, error) {
	start := b.nextHopID
	for {
		id := b.nextHopID
		if id == b.cfg.NextHopLast {
			b.nextHopID = b.cfg.NextHopBase
		} else {
			b.nextHopID++
		}
		if !b.occupied[id] {
			b.occupied[id] = true
			return id, nil
		}
		if b.nextHopID == start {
			return 0, fmt.Errorf("routebridge: next-hop range %d..%d exhausted", b.cfg.NextHopBase, b.cfg.NextHopLast)
		}
	}
}

// A wrapped cursor may hit an unbound slot before the last reader passed
// through quiescence. Only a definite rejection of that bind is retryable.
func (b *Bridge) publish(ctx context.Context, changes []bess.Change) error {
	for delay := time.Millisecond; ; delay *= 2 {
		err := b.ap.Apply(ctx, changes...)
		var rejected *bess.RejectedError
		if delay > 64*time.Millisecond || !errors.As(err, &rejected) || len(rejected.Failures) != 1 {
			return err
		}
		f := rejected.Failures[0]
		if f.Index < 0 || f.Index >= len(changes) || changes[f.Index].Resource != b.cfg.Router+"/neighbors" || !strings.HasSuffix(f.Error, " is still retiring") {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
	}
}

func (b *Bridge) reconcileLocked(ctx context.Context) error {
	desired := make(map[routeKey]desiredRoute, len(b.linux))
	desiredHops := make(map[hopKey]NeighborBinding)
	for _, r := range b.linux {
		if (r.Type != 0 && r.Type != rtnUnicast) || r.OIF <= 0 {
			continue
		}
		if !r.Gateway.IsValid() && r.Prefix.Bits() != r.Prefix.Addr().BitLen() {
			continue // a connected prefix is never published: skip its lookup
		}
		name, err := b.cfg.InterfaceName(r.OIF)
		if err != nil {
			return fmt.Errorf("routebridge: cannot resolve interface %d: %w", r.OIF, err)
		}
		d, hk, binding, ok := b.translate(r, name)
		if !ok {
			continue
		}
		rk, ok := b.routeKeyOf(r)
		if !ok {
			continue
		}
		if b.foreign[rk] {
			return fmt.Errorf("routebridge: refusing to replace foreign route %s in domain %d", r.Prefix, rk.domain)
		}
		desired[rk] = d
		desiredHops[hk] = binding
	}
	if uint64(len(desiredHops)) > uint64(b.cfg.NextHopLast-b.cfg.NextHopBase)+1 {
		return fmt.Errorf("routebridge: too many gateways for the reserved range")
	}

	// Installed routes whose gateway is already bound move to it first: that
	// needs no id and no room, a restored duplicate's routes join the kept
	// binding, and no traffic falls back to a covering route while a more
	// specific one is withdrawn ahead of the change it relies on.
	var moves []routeKey
	for rk, d := range desired {
		if id := b.hopIDs[d.hop]; id != 0 {
			if old, ok := b.appliedRoutes[rk]; ok && old.value.NextHopID != id {
				moves = append(moves, rk)
			}
		}
	}
	slices.SortFunc(moves, func(x, y routeKey) int {
		return strings.Compare(routeSortKey(desired[x].key), routeSortKey(desired[y].key))
	})
	for batch := range slices.Chunk(moves, maxChanges) {
		changes := make([]bess.Change, 0, len(batch))
		for _, rk := range batch {
			d := desired[rk]
			changes = append(changes, bess.Change{Resource: b.cfg.Router + "/routes", Key: bess.Fields(d.key),
				Value: bess.Fields(RouteValue{NextHopID: b.hopIDs[d.hop]})})
		}
		if err := b.publish(ctx, changes); err != nil {
			return fmt.Errorf("routebridge: applying routes: %w", err)
		}
		for _, rk := range batch {
			d := desired[rk]
			b.appliedRoutes[rk] = appliedRoute{key: d.key, value: RouteValue{NextHopID: b.hopIDs[d.hop]}}
		}
	}
	// Then withdrawals, in their own transactions, and the bindings they and
	// the moves leave unreferenced: a full table or reservation (a restart
	// restores the previous writer's) has room before anything is added.
	var erased []routeKey
	for rk := range b.appliedRoutes {
		if _, ok := desired[rk]; !ok {
			erased = append(erased, rk)
		}
	}
	// Shorter prefixes first: a destination keeps its route until that is
	// withdrawn and then takes the one it ends on, never a more specific
	// route that a later transaction withdraws.
	slices.SortFunc(erased, func(x, y routeKey) int {
		kx, ky := b.appliedRoutes[x].key, b.appliedRoutes[y].key
		return cmp.Or(cmp.Compare(kx.PrefixLength, ky.PrefixLength), strings.Compare(routeSortKey(kx), routeSortKey(ky)))
	})
	for batch := range slices.Chunk(erased, maxChanges) {
		changes := make([]bess.Change, 0, len(batch))
		for _, rk := range batch {
			changes = append(changes, bess.Change{Resource: b.cfg.Router + "/routes", Key: bess.Fields(b.appliedRoutes[rk].key)})
		}
		if err := b.ap.Apply(ctx, changes...); err != nil {
			return fmt.Errorf("routebridge: withdrawing routes: %w", err)
		}
		for _, rk := range batch {
			delete(b.appliedRoutes, rk)
		}
	}
	if err := b.unbindUnused(ctx, desiredHops); err != nil {
		return err
	}

	hopKeys := make([]hopKey, 0, len(desiredHops))
	for hk := range desiredHops {
		hopKeys = append(hopKeys, hk)
	}
	slices.SortFunc(hopKeys, func(a, b hopKey) int { return strings.Compare(hopSortKey(a), hopSortKey(b)) })

	type pending struct {
		change bess.Change
		hop    hopKey   // a bind
		route  routeKey // an upsert
		bind   bool
	}
	var ops []pending
	allocated := map[hopKey]uint32{}
	defer func() {
		// Until its bind lands a reservation is private. The command exits
		// on an unanswered write and re-reads the daemon on restart.
		for _, id := range allocated {
			delete(b.occupied, id)
		}
	}()
	for _, hk := range hopKeys {
		id, ok := b.hopIDs[hk]
		if !ok {
			var err error
			id, err = b.allocate()
			if err != nil {
				return err
			}
			allocated[hk] = id
		}
		if old, ok := b.appliedHops[hk]; ok && old.id == id && old.binding == desiredHops[hk] {
			continue
		}
		ops = append(ops, pending{change: bess.Change{
			Resource: b.cfg.Router + "/neighbors",
			Key:      bess.Fields(NextHopKey{ID: id}),
			Value:    bess.Fields(desiredHops[hk]),
		}, hop: hk, bind: true})
	}
	// Route upserts after the binds they name, in deterministic order.
	routeKeys := make([]routeKey, 0, len(desired))
	for rk := range desired {
		routeKeys = append(routeKeys, rk)
	}
	slices.SortFunc(routeKeys, func(a, b routeKey) int {
		da, db := desired[a], desired[b]
		return strings.Compare(routeSortKey(da.key), routeSortKey(db.key))
	})
	idOf := func(hk hopKey) uint32 {
		if id := b.hopIDs[hk]; id != 0 {
			return id
		}
		return allocated[hk]
	}
	for _, rk := range routeKeys {
		d := desired[rk]
		value := RouteValue{NextHopID: idOf(d.hop)}
		if old, ok := b.appliedRoutes[rk]; ok && old.value == value {
			continue
		}
		ops = append(ops, pending{change: bess.Change{
			Resource: b.cfg.Router + "/routes",
			Key:      bess.Fields(d.key),
			Value:    bess.Fields(value),
		}, route: rk})
	}
	// scale: maxChanges per transaction; binds precede the upserts naming
	// them, so each batch stands alone, and a confirmed batch stays
	// recorded if a later one is refused.
	for batch := range slices.Chunk(ops, maxChanges) {
		changes := make([]bess.Change, 0, len(batch))
		for _, o := range batch {
			changes = append(changes, o.change)
		}
		if err := b.publish(ctx, changes); err != nil {
			return fmt.Errorf("routebridge: applying routes: %w", err)
		}
		for _, o := range batch {
			if o.bind {
				id := idOf(o.hop)
				b.hopIDs[o.hop] = id
				delete(allocated, o.hop)
				b.appliedHops[o.hop] = appliedHop{id: id, binding: desiredHops[o.hop]}
				continue
			}
			d := desired[o.route]
			b.appliedRoutes[o.route] = appliedRoute{key: d.key, value: RouteValue{NextHopID: idOf(d.hop)}}
		}
	}
	return b.unbindUnused(ctx, desiredHops)
}

// unbindUnused releases owned bindings no desired route wants and no
// published route names, and restored duplicates once unreferenced. A crash
// between withdrawal and unbind leaves such a binding behind; a restart
// reclaims it before allocating.
func (b *Bridge) unbindUnused(ctx context.Context, desiredHops map[hopKey]NeighborBinding) error {
	inUse := make(map[uint32]bool, len(b.appliedRoutes))
	for _, r := range b.appliedRoutes {
		inUse[r.value.NextHopID] = true
	}
	type orphan struct {
		id  uint32
		hop hopKey // zero for a stray
	}
	var orphans []orphan
	for hk, h := range b.appliedHops {
		if _, ok := desiredHops[hk]; !ok && !inUse[h.id] {
			orphans = append(orphans, orphan{h.id, hk})
		}
	}
	for id := range b.strays {
		if !inUse[id] {
			orphans = append(orphans, orphan{id: id})
		}
	}
	slices.SortFunc(orphans, func(x, y orphan) int { return cmp.Compare(x.id, y.id) })
	// scale: maxChanges retirements per transaction. Only a confirmed
	// batch releases its ids, so a later refusal is recoverable.
	for batch := range slices.Chunk(orphans, maxChanges) {
		unbind := make([]bess.Change, 0, len(batch))
		for _, o := range batch {
			unbind = append(unbind, bess.Change{Resource: b.cfg.Router + "/neighbors", Key: bess.Fields(NextHopKey{ID: o.id})})
		}
		if err := b.ap.Apply(ctx, unbind...); err != nil {
			return fmt.Errorf("routebridge: unbinding next hops: %w", err)
		}
		for _, o := range batch {
			delete(b.occupied, o.id)
			if b.strays[o.id] {
				delete(b.strays, o.id)
				continue
			}
			delete(b.appliedHops, o.hop)
			delete(b.hopIDs, o.hop)
		}
	}
	return nil
}
