// SPDX-License-Identifier: BSD-3-Clause

// Package routetarget describes the UPF appliances' two routers to the BESS
// router controller (github.com/krsna1729/bess/sdk/go/router), which knows
// only the native Router. It reads the live module argument and applies the
// appliance's own defaults (datapath/upf_appliance_slow.cc, InitSlow).
package routetarget

import (
	"context"
	"fmt"
	"math"
	"net/netip"

	"github.com/krsna1729/bess/sdk/go/bess"
	"github.com/krsna1729/bess/sdk/go/router"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Side is one of an appliance's routers.
type Side string

const (
	// Native is a graph's own Router module, described by BESS.
	Native Side = ""
	// Inner routes decapsulated (N6) traffic; resolves on n6 interfaces.
	Inner Side = "inner"
	// Transport routes encapsulated (N3/N9) traffic; resolves on the others.
	Transport Side = "transport"
)

// Discover describes module's router on side.
func Discover(ctx context.Context, client *bess.Client, module string, side Side) (router.Target, error) {
	switch side {
	case Native:
		return router.Discover(ctx, client, module, nil)
	case Inner, Transport:
		return router.Discover(ctx, client, module, Adapter(side))
	}
	return router.Target{}, fmt.Errorf("routetarget: unknown router %q (inner or transport)", side)
}

// Adapter maps an UpfAppliance or UpfSessionAppliance argument to side's
// router.
func Adapter(side Side) router.Adapter {
	return func(class string, arg protoreflect.Message) (router.Capabilities, error) {
		if class != "UpfAppliance" && class != "UpfSessionAppliance" {
			return router.Capabilities{}, fmt.Errorf("%s is not a UPF appliance", class)
		}
		if arg == nil || arg.Descriptor().FullName() != "upf.pb.UpfApplianceArg" {
			return router.Capabilities{}, fmt.Errorf("expected upf.pb.UpfApplianceArg")
		}
		transport := side == Transport
		name := protoreflect.Name("router")
		if transport {
			name = "transport_router"
		}
		f := arg.Descriptor().Fields().ByName(name)
		if f == nil || f.Message() == nil {
			return router.Capabilities{}, fmt.Errorf("UpfApplianceArg has no %s", name)
		}
		r := arg.Get(f).Message()
		get := func(field protoreflect.Name) (uint32, error) {
			fd := r.Descriptor().Fields().ByName(field)
			if fd == nil || fd.Kind() != protoreflect.Uint32Kind {
				return 0, fmt.Errorf("incompatible UpfApplianceRouterArg.%s", field)
			}
			return uint32(r.Get(fd).Uint()), nil
		}
		var c router.Capabilities
		var v4, v6, neighbors uint32
		var err error
		for field, dst := range map[protoreflect.Name]*uint32{"max_next_hops": &c.MaxNextHops, "max_domains": &c.MaxDomains,
			"max_groups": &c.MaxGroups, "max_ipv4_routes": &v4, "max_ipv6_routes": &v6, "max_neighbors": &neighbors} {
			if *dst, err = get(field); err != nil {
				return c, err
			}
		}
		bd := r.Descriptor().Fields().ByName("route_by_destination")
		if bd == nil || bd.Kind() != protoreflect.BoolKind {
			return c, fmt.Errorf("incompatible UpfApplianceRouterArg.route_by_destination")
		}
		if c.MaxNextHops == 0 {
			c.MaxNextHops = 4096
		}
		switch {
		case transport:
			c.Prefix, c.Mode = "transport_", router.Destination
			c.MaxIPv4Routes, c.MaxIPv6Routes = cmpOr(v4, 64), cmpOr(v6, 64)
			c.MaxDomains = cmpOr(c.MaxDomains, 3)
		case r.Get(bd).Bool():
			c.Mode, c.MaxIPv4Routes, c.MaxIPv6Routes = router.Destination, v4, v6
			c.MaxDomains = cmpOr(c.MaxDomains, 1)
		default:
			c.Mode, c.MaxDomains, c.MaxGroups = router.NextHop, 1, 0
		}
		interfaces, err := resolverInterfaces(arg, transport)
		if err != nil {
			return c, err
		}
		if len(interfaces) != 0 {
			c.Interfaces = interfaces
			c.MaxNeighbors = cmpOr(neighbors, min(1024, c.MaxNextHops))
			c.NeighborAction = "get_neighbors"
			if transport {
				c.NeighborAction = "get_transport_neighbors"
			}
		}
		return c, nil
	}
}

func cmpOr(v, fallback uint32) uint32 {
	if v == 0 {
		return fallback
	}
	return v
}

// The transport resolver solicits on the non-n6 interfaces and the inner
// one on n6, each by the entry's own id: two sides may reuse an id. An inner
// hop resolved on interface k leaves by next-hop class k-1, so an n6
// interface serves only when that class outputs on its own gate; otherwise
// its traffic would drop as bad egress.
func resolverInterfaces(arg protoreflect.Message, transport bool) (map[uint32][]netip.Prefix, error) {
	f := arg.Descriptor().Fields().ByName("interfaces")
	if f == nil || !f.IsList() || f.Message() == nil {
		return nil, fmt.Errorf("incompatible UpfApplianceArg.interfaces")
	}
	md := f.Message().Fields()
	id, n6, addresses, gate := md.ByName("id"), md.ByName("n6"), md.ByName("addresses"), md.ByName("output_gate")
	if id == nil || id.Kind() != protoreflect.Uint32Kind || n6 == nil || n6.Kind() != protoreflect.BoolKind ||
		addresses == nil || !addresses.IsList() || addresses.Kind() != protoreflect.StringKind ||
		gate == nil || gate.Kind() != protoreflect.Uint32Kind {
		return nil, fmt.Errorf("incompatible UpfApplianceInterface")
	}
	outputs := map[uint64]uint64{} // egress gate -> output gate of an OUTPUT class
	if !transport {
		cf := arg.Descriptor().Fields().ByName("next_hop_classes")
		if cf == nil || !cf.IsList() || cf.Message() == nil {
			return nil, fmt.Errorf("incompatible UpfApplianceArg.next_hop_classes")
		}
		cm := cf.Message().Fields()
		egress, action, output := cm.ByName("egress_gate"), cm.ByName("action"), cm.ByName("output_gate")
		if egress == nil || egress.Kind() != protoreflect.Uint32Kind || action == nil || action.Kind() != protoreflect.EnumKind ||
			action.Enum().Values().ByName("OUTPUT") == nil || output == nil || output.Kind() != protoreflect.Uint32Kind {
			return nil, fmt.Errorf("incompatible UpfApplianceNextHopClass")
		}
		want := action.Enum().Values().ByName("OUTPUT").Number()
		classes := arg.Get(cf).List()
		for i := range classes.Len() {
			c := classes.Get(i).Message()
			if c.Get(action).Enum() == want {
				outputs[c.Get(egress).Uint()] = c.Get(output).Uint()
			}
		}
	}
	out := map[uint32][]netip.Prefix{}
	list := arg.Get(f).List()
	for i := range list.Len() {
		e := list.Get(i).Message()
		if e.Get(n6).Bool() == transport {
			continue
		}
		key := e.Get(id).Uint()
		addrs := e.Get(addresses).List()
		if key > math.MaxUint16 || addrs.Len() == 0 {
			continue // not a resolver interface: the appliance refuses it at Init
		}
		if og, ok := outputs[key-1]; !transport && (key == 0 || !ok || og != e.Get(gate).Uint()) {
			continue
		}
		for j := range addrs.Len() {
			p, err := netip.ParsePrefix(addrs.Get(j).String())
			if err != nil {
				return nil, fmt.Errorf("interface %d: %w", key, err)
			}
			out[uint32(key)] = append(out[uint32(key)], p)
		}
	}
	return out, nil
}
