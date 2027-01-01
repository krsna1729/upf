// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/wmnsk/go-pfcp/ie"

	"github.com/krsna1729/upf/internal/routing"
)

// requestedFTEIDFamilies is the whole family set a PDI asks this UP function
// to allocate or admit. A zero family flag means IPv4 under the F-TEID IE.
// It takes ext (c.ext(p)) so that it stays small enough to inline, and the
// slice it returns stays on the caller's stack.
func requestedFTEIDFamilies(p *pdr, ext *pdrExt) []uint8 {
	families := make([]uint8, 0, 2)
	if p.wantIPv4 || ext.fteidIPv4.IsValid() {
		families = append(families, 4)
	}
	if p.wantIPv6 || ext.fteidIPv6.IsValid() {
		families = append(families, 6)
	}
	if len(families) == 0 {
		families = append(families, 4)
	}
	return families
}

// fteidEndpoint chooses one configured ingress endpoint for a request.
// An endpoint that names the instance goes before one that serves every
// instance, as tunnelEndpointOf has it for egress; within each, config order
// defines the CHOOSE preference. One endpoint must satisfy the entire requested
// family set.
func (c *Compiler) fteidEndpoint(p *pdr) (FTEIDEndpoint, error) {
	families := requestedFTEIDFamilies(p, c.ext(p))
	referencePoint, ok := c.pdrReferencePoint(p)
	if !ok {
		return FTEIDEndpoint{}, fmt.Errorf("%w: source interface %d has no supported GTP-U endpoint",
			errNotExpressible, p.srcIfc)
	}
	ext := c.ext(p)
	instance := ext.instance
	if instance == "" && c.cfg.Instances != nil {
		instance = c.cfg.Instances.Default().Instance
	}
	var chosen FTEIDEndpoint
	candidates := 0
	for _, endpoint := range c.cfg.FTEIDEndpoints {
		if endpoint.ReferencePoint != referencePoint ||
			(endpoint.Instance != "" && endpoint.Instance != instance) {
			continue
		}
		if slices.Contains(families, 4) && !endpoint.IPv4.IsValid() ||
			slices.Contains(families, 6) && !endpoint.IPv6.IsValid() {
			continue
		}
		if ext.fteidIPv4.IsValid() && endpoint.IPv4 != ext.fteidIPv4 ||
			ext.fteidIPv6.IsValid() && endpoint.IPv6 != ext.fteidIPv6 {
			continue
		}
		switch {
		case candidates == 0 || (chosen.Instance == "" && endpoint.Instance != ""):
			chosen, candidates = endpoint, 1
		case (chosen.Instance == "") == (endpoint.Instance == ""):
			candidates++
		}
	}
	if candidates == 1 || (candidates > 1 && p.teid == 0) {
		return chosen, nil
	}
	if candidates > 1 {
		return FTEIDEndpoint{}, fmt.Errorf("%w: the pinned F-TEID has no address and matches multiple endpoints",
			errNotExpressible)
	}
	return FTEIDEndpoint{}, fmt.Errorf("%w: no configured %s endpoint matches source interface, instance and requested address families",
		errNotExpressible, referencePoint)
}

// interfaceTypeReference is the GTP-U endpoint a 3GPP Interface Type value
// (TS 29.244 8.2.118, Table 8.2.118-1) names: the N3 values are the access
// network's, and N9 -- with its roaming and data-forwarding variants -- and N19
// are tunnels between UPFs, which an n9 endpoint terminates (TS 23.501
// 5.29.4: N19 is a user plane tunnel between PSA UPFs). Every other value
// names no GTP-U endpoint of this UP and leaves the default.
func interfaceTypeReference(v uint8) string {
	switch v {
	case ie.TGPPInterfaceTypeN33GPPAccess, ie.TGPPInterfaceTypeN3TrustedNon3GPPAccess,
		ie.TGPPInterfaceTypeN3UnTrustedNon3GPPAccess, ie.TGPPInterfaceTypeN3ForDataForwarding:
		return "n3"
	case ie.TGPPInterfaceTypeN9, ie.TGPPInterfaceTypeN19, tgppInterfaceTypeN9Roaming,
		tgppInterfaceTypeN9ForDataForwarding:
		return "n9"
	}
	return ""
}

// The Table 8.2.118-1 values the library names no constant for.
const (
	tgppInterfaceTypeN9Roaming           uint8 = 21
	tgppInterfaceTypeN9ForDataForwarding uint8 = 23
)

func dataForwardingInterface(v uint8) bool {
	return v == ie.TGPPInterfaceTypeN3ForDataForwarding || v == tgppInterfaceTypeN9ForDataForwarding
}

// pdrReferencePoint is the endpoint a PDR's local F-TEID belongs on: the one
// its Source Interface Type names, else its Source Interface's own. An Access
// PDR may name either (an uplink over N3, or one from an upstream UPF over
// N9); a Core PDR's arrival is always from another UPF.
func (c *Compiler) pdrReferencePoint(p *pdr) (string, bool) {
	reference := c.ext(p).reference
	def, ok := fteidReferencePoint(p.srcIfc)
	switch {
	case !ok:
		return "", false
	case reference == "":
		return def, true
	case p.srcIfc == ie.SrcInterfaceCore && reference != "n9":
		return "", false
	}
	return reference, true
}

func fteidReferencePoint(sourceInterface uint8) (string, bool) {
	switch sourceInterface {
	case ie.SrcInterfaceAccess:
		return "n3", true
	case ie.SrcInterfaceCore:
		return "n9", true
	default:
		return "", false
	}
}

func tunnelReferencePoint(destinationInterface uint8) (string, bool) {
	switch destinationInterface {
	case ie.DstInterfaceAccess:
		return "n3", true
	case ie.DstInterfaceCore:
		return "n9", true
	default:
		return "", false
	}
}

// tunnelEndpoint selects the local source address and route domain for one
// outer GTP-U tunnel. The peer's family is mandatory; a local address from the
// other family cannot form the same tunnel. A forwarding-instance-specific
// endpoint takes precedence over an unscoped endpoint.
func (c *Compiler) tunnelEndpoint(far *far, ifc routing.Interface) (FTEIDEndpoint, netip.Addr, error) {
	return c.tunnelEndpointOf(far, c.farExt(far), ifc)
}

// tunnelEndpointOf is tunnelEndpoint for a FAR whose strings are ext.
func (c *Compiler) tunnelEndpointOf(far *far, ext *farExt, ifc routing.Interface) (FTEIDEndpoint, netip.Addr, error) {
	referencePoint, ok := tunnelReferencePoint(far.destIfc)
	if ok && ext.reference != "" {
		// The Destination Interface Type names the reference point: a
		// downlink (Access) toward an upstream UPF leaves over N9, and a
		// Core-side tunnel is always to another UPF.
		ok = far.destIfc == ie.DstInterfaceAccess || ext.reference == "n9"
		referencePoint = ext.reference
	}
	if !ok {
		return FTEIDEndpoint{}, netip.Addr{}, fmt.Errorf(
			"%w: Destination Interface %d has no configured GTP-U reference point",
			errNotExpressible, far.destIfc)
	}
	if peer := far.peer(); !peer.IsValid() || (!peer.Is4() && !peer.Is6()) {
		return FTEIDEndpoint{}, netip.Addr{}, fmt.Errorf("%w: the outer GTP-U peer address is invalid",
			errNotExpressible)
	}
	egress, err := c.instanceEgress(ext.instance, ifc)
	if err != nil {
		return FTEIDEndpoint{}, netip.Addr{}, err
	}
	var exact, fallback *FTEIDEndpoint
	var exactAddr, fallbackAddr netip.Addr
	for i := range c.cfg.FTEIDEndpoints {
		endpoint := &c.cfg.FTEIDEndpoints[i]
		endpointReference, supportedSource := fteidReferencePoint(endpoint.SourceInterface)
		if !supportedSource || endpoint.ReferencePoint != referencePoint ||
			endpointReference != endpoint.ReferencePoint || endpoint.TransportRouteDomain == 0 {
			continue
		}
		var address netip.Addr
		if far.peer().Is4() {
			address = endpoint.IPv4
		} else {
			address = endpoint.IPv6
		}
		if !address.IsValid() {
			continue
		}
		if endpoint.Instance == egress.Instance && endpoint.Instance != "" {
			if exact == nil {
				exact, exactAddr = endpoint, address
			}
			continue
		}
		if endpoint.Instance == "" && fallback == nil {
			fallback, fallbackAddr = endpoint, address
		}
	}
	if exact != nil {
		return *exact, exactAddr, nil
	}
	if fallback != nil {
		return *fallback, fallbackAddr, nil
	}
	return FTEIDEndpoint{}, netip.Addr{}, fmt.Errorf(
		"%w: no configured %s endpoint matches forwarding instance %q and peer address family",
		errNotExpressible, referencePoint, egress.Instance)
}

func (c *Compiler) fteidAddr(p *pdr) netip.Addr {
	for _, endpoint := range c.cfg.FTEIDEndpoints {
		if endpoint.ID != p.endpointID {
			continue
		}
		if p.endpointFamily == 4 {
			return endpoint.IPv4
		}
		if p.endpointFamily == 6 {
			return endpoint.IPv6
		}
	}
	return netip.Addr{}
}

func (c *Compiler) endMarkersConfigured() bool {
	return c.cfg.EndMarker != ""
}
