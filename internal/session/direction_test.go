// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/wmnsk/go-pfcp/ie"
)

func TestPDRDirectionFollowsUEAddressSide(t *testing.T) {
	for _, tc := range []struct {
		name      string
		source    uint8
		hasUEIP   bool
		ueIPDst   bool
		sdfs      []sdfFilter
		wantDown  bool
		wantError bool
	}{
		{name: "Access remains uplink with destination address", source: ie.SrcInterfaceAccess, hasUEIP: true, ueIPDst: true},
		{name: "Core source address is uplink", source: ie.SrcInterfaceCore, hasUEIP: true},
		{name: "Core destination address is downlink", source: ie.SrcInterfaceCore, hasUEIP: true, ueIPDst: true, wantDown: true},
		{name: "5G-VN source address is uplink", source: ie.SrcInterface5GVNInternal, hasUEIP: true},
		{name: "5G-VN destination address is downlink", source: ie.SrcInterface5GVNInternal, hasUEIP: true, ueIPDst: true, wantDown: true},
		{name: "assigned source implies uplink", source: ie.SrcInterfaceCore, sdfs: []sdfFilter{{srcAssigned: true}}},
		{name: "assigned destination implies downlink", source: ie.SrcInterfaceCore, sdfs: []sdfFilter{{dstAssigned: true}}, wantDown: true},
		{name: "conflicting assigned sides are refused", source: ie.SrcInterfaceCore, sdfs: []sdfFilter{{srcAssigned: true}, {dstAssigned: true}}, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var st store
			p := withPDI(&st, &pdr{}, pdrExt{}, tc.sdfs...)
			got, err := pdrDownlink(&st, tc.source, tc.hasUEIP, tc.ueIPDst, &p.sdfs)
			if (err != nil) != tc.wantError {
				t.Fatalf("pdrDownlink() error = %v, wantError %v", err, tc.wantError)
			}
			if err == nil && got != tc.wantDown {
				t.Errorf("pdrDownlink() = %v, want %v", got, tc.wantDown)
			}
		})
	}
}

func TestCoreUplinkPDRMatchesUEAsSourceAndSelectsUplinkChain(t *testing.T) {
	p := &pdr{
		srcIfc:  ie.SrcInterfaceCore,
		down:    false,
		hasUEIP: true,
		ue:      ipOf(netip.MustParseAddr("10.45.0.2")),
	}
	for _, tc := range []struct {
		field Field
		want  []byte
		match bool
	}{
		{field: SrcIP, want: []byte{10, 45, 0, 2}, match: true},
		{field: DstIP, match: false},
	} {
		var value, mask [4]byte
		_, matches, err := p.matchValue(tc.field, ruleVariant{}, p.oriented(nil), value[:], mask[:])
		if err != nil {
			t.Fatalf("matchValue(%s): %v", tc.field, err)
		}
		if matches != tc.match {
			t.Errorf("matchValue(%s) constrained = %v, want %v", tc.field, matches, tc.match)
		}
		if tc.match && string(value[:]) != string(tc.want) {
			t.Errorf("matchValue(%s) value = %v, want %v", tc.field, value, tc.want)
		}
	}
	c := &Compiler{cfg: Config{Up: Direction{PDRTable: "pdr_ul"}, Down: Direction{PDRTable: "pdr_dl"}}}
	if got := c.direction(p).PDRTable; got != "pdr_ul" {
		t.Errorf("Core-source uplink selected table %q, want pdr_ul", got)
	}
}

// TestPDRResultCarriesResolvedRouteDomain: the result writes the route domain
// resolve chose for it -- the PDI's own, or, for a forward back into
// classification over 5G VN Internal, the 5G VN group's -- and not the domain
// the rule's key was built from.
func TestPDRResultCarriesSteeringOwner(t *testing.T) {
	for _, tc := range []struct {
		name   string
		down   bool
		offset int
		size   int
	}{
		{name: "uplink", down: false, offset: 24, size: 28},
		{name: "downlink", down: true, offset: 28, size: 32},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &pdr{down: tc.down}
			got := pdrResult(p, 77, true)
			if len(got) != tc.size {
				t.Fatalf("result size = %d, want %d", len(got), tc.size)
			}
			if owner := binary.BigEndian.Uint32(got[tc.offset:]); owner != 77 {
				t.Errorf("result steer_owner = %d, want 77", owner)
			}
		})
	}
}

func TestPDRResultCarriesResolvedRouteDomain(t *testing.T) {
	for _, tc := range []struct {
		name string
		p    *pdr
		size int
	}{
		{name: "uplink", p: &pdr{domain: 7, resultDomain: 7}, size: 24},
		{name: "downlink", p: &pdr{down: true, domain: 9, resultDomain: 9}, size: 28},
		{name: "5G VN forward", p: &pdr{domain: 3, resultDomain: 11}, size: 24},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := pdrResult(tc.p, 0, false)
			if len(got) != tc.size {
				t.Fatalf("result size = %d, want %d", len(got), tc.size)
			}
			if domain := binary.BigEndian.Uint32(got[resultRouteDomain:]); domain != tc.p.resultDomain {
				t.Errorf("result route_domain = %d, want %d", domain, tc.p.resultDomain)
			}
		})
	}
}
