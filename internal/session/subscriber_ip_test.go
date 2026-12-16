// SPDX-License-Identifier: BSD-3-Clause

package session

import (
	"bytes"
	"fmt"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/krsna1729/upf/internal/routing"
	"github.com/wmnsk/go-pfcp/ie"
	"github.com/wmnsk/go-pfcp/message"
)

func TestSubscriberIPv6PrefixForms(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		flags, delegation, pl uint8
		want                  string
	}{
		{"default", 0x01, 0, 0, "2001:db8:3:4::/64"},
		{"delegated", 0x09, 4, 0, "2001:db8:3::/60"},
		{"explicit-short", 0x41, 0, 56, "2001:db8:3::/56"},
		{"explicit-long", 0x41, 0, 73, "2001:db8:3:4:ab80::/73"},
		{"individual-address", 0x41, 0, 128, "2001:db8:3:4:abcd::9/128"},
		{"contradictory", 0x49, 4, 60, ""},
		{"unknown-local-choice", 0x41, 0, 0, ""},
		{"too-wide", 0x41, 0, 129, ""},
		{"delegation-too-large", 0x09, 65, 0, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p pdrReq
			err := p.parseUEAddress(ie.NewUEIPAddress(tc.flags, "", "2001:db8:3:4:abcd::9", tc.delegation, tc.pl))
			if tc.want == "" {
				if err == nil {
					t.Fatal("accepted a UE IP IE without a usable SMF-provisioned prefix")
				}
				return
			}
			if err != nil || len(p.ue6) != 1 || p.ue6[0] != netip.MustParsePrefix(tc.want) {
				t.Fatalf("prefixes %v, error %v; want %s", p.ue6, err, tc.want)
			}
		})
	}
}

func subscriberIPConfig() Config {
	cfg := testConfig()
	cfg.Up.PDRFields, cfg.Down.PDRFields = normalizedFields(false), normalizedFields(true)
	return cfg
}

func ipv6TestPDI(addr4, addr6 string, extra ...*ie.IE) *ie.IE {
	flags := uint8(0x05) // V6 and destination
	if addr4 != "" {
		flags |= 0x02
	}
	fields := []*ie.IE{ie.NewSourceInterface(ie.SrcInterfaceCore), ie.NewUEIPAddress(flags, addr4, addr6, 0, 0)}
	return ie.NewPDI(append(fields, extra...)...)
}

func subscriberIPRequest(seid uint64, pdi *ie.IE, more ...*ie.IE) *message.SessionEstablishmentRequest {
	ies := []*ie.IE{ie.NewFSEID(seid, nil, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100), pdi, ie.NewFARID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceAccess))),
	}
	return message.NewSessionEstablishmentRequest(0, 0, seid, 1, 0, append(ies, more...)...)
}

func upAllocRequest(seid uint64, ue *ie.IE) *message.SessionEstablishmentRequest {
	return message.NewSessionEstablishmentRequest(0, 0, seid, 1, 0,
		ie.NewFSEID(seid, nil, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"),
				testFTEID(0), ue),
			ie.NewFARID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore),
				ie.NewNetworkInstance("internet"))))
}

func createdUEIPs(t *testing.T, resp *message.SessionEstablishmentResponse) (netip.Addr, []netip.Prefix) {
	t.Helper()
	if len(resp.CreatedPDR) != 1 {
		t.Fatalf("Created PDRs = %d, want 1", len(resp.CreatedPDR))
	}
	children, err := resp.CreatedPDR[0].CreatedPDR()
	if err != nil {
		t.Fatal(err)
	}
	var v4 netip.Addr
	var v6 []netip.Prefix
	for _, child := range children {
		if child.Type != ie.UEIPAddress {
			continue
		}
		f, err := child.UEIPAddress()
		if err != nil {
			t.Fatal(err)
		}
		if len(f.IPv4Address) != 0 {
			v4, _ = netip.AddrFromSlice(f.IPv4Address)
		}
		if len(f.IPv6Address) != 0 {
			a, _ := netip.AddrFromSlice(f.IPv6Address)
			bits := 64
			if f.Flags&0x08 != 0 { // IPv6D
				bits -= int(f.IPv6PrefixDelegationBits)
			}
			v6 = append(v6, netip.PrefixFrom(a, bits).Masked())
		}
	}
	return v4, v6
}

func TestUPAllocatesUEAddressesFromTheNetworkInstancePool(t *testing.T) {
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{
			netip.MustParsePrefix("10.45.0.0/24"),
			netip.MustParsePrefix("2001:db8:100::/56"),
		},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	rec := &recorder{}
	c := New(cfg, rec, quietLogger())
	req1 := upAllocRequest(0x8123, ie.NewUEIPAddress(0x30, "", "", 0, 0))
	resp1, ok := c.Establish(req1).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, resp1) != ie.CauseRequestAccepted {
		t.Fatalf("establishment was not accepted: %v", resp1)
	}
	v4a, v6a := createdUEIPs(t, resp1)
	if !v4a.IsValid() || !netip.MustParsePrefix("10.45.0.0/24").Contains(v4a) {
		t.Fatalf("allocated IPv4 = %v, want inside 10.45.0.0/24", v4a)
	}
	if len(v6a) != 1 || !netip.MustParsePrefix("2001:db8:100::/56").Contains(v6a[0].Addr()) || v6a[0].Bits() != 64 {
		t.Fatalf("allocated IPv6 = %v, want a /64 inside 2001:db8:100::/56", v6a)
	}

	// A retransmission returns the address the session already holds.
	again, ok := c.Establish(req1).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, again) != ie.CauseRequestAccepted {
		t.Fatalf("retransmission was not accepted: %v", again)
	}
	v4aAgain, v6aAgain := createdUEIPs(t, again)
	if v4aAgain != v4a || len(v6aAgain) != 1 || v6aAgain[0] != v6a[0] {
		t.Fatalf("retransmission changed addresses %v/%v to %v/%v", v4a, v6a, v4aAgain, v6aAgain)
	}

	// Another session receives a different address and prefix from the pool.
	req2 := upAllocRequest(0x8124, ie.NewUEIPAddress(0x30, "", "", 0, 0))
	resp2, ok := c.Establish(req2).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, resp2) != ie.CauseRequestAccepted {
		t.Fatalf("second establishment was not accepted: %v", resp2)
	}
	v4b, v6b := createdUEIPs(t, resp2)
	if !v4b.IsValid() || !netip.MustParsePrefix("10.45.0.0/24").Contains(v4b) || v4b == v4a {
		t.Fatalf("second allocated IPv4 = %v, want a different address inside 10.45.0.0/24", v4b)
	}
	if len(v6b) != 1 || !netip.MustParsePrefix("2001:db8:100::/56").Contains(v6b[0].Addr()) || v6b[0].Bits() != 64 || v6b[0] == v6a[0] {
		t.Fatalf("second allocated IPv6 = %v, want a different /64 inside 2001:db8:100::/56", v6b)
	}

	// A modification asking for the same allocation reports the UE address in
	// the Created PDR as TS 29.244 5.21.3.1 requires.
	mod := message.NewSessionModificationRequest(0, 0, upFSEID(t, resp1), 2, 0,
		ie.NewUpdatePDR(ie.NewPDRID(1),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"),
				testFTEID(0), ie.NewUEIPAddress(0x10, "", "", 0, 0))))
	mresp, ok := c.Modify(mod).(*message.SessionModificationResponse)
	if !ok || cause(t, mresp) != ie.CauseRequestAccepted {
		t.Fatalf("modification was not accepted: %v", mresp)
	}
	if len(mresp.CreatedPDR) != 1 {
		t.Fatalf("modification Created PDRs = %d, want 1", len(mresp.CreatedPDR))
	}
	children, err := mresp.CreatedPDR[0].CreatedPDR()
	if err != nil {
		t.Fatal(err)
	}
	var modV4 netip.Addr
	for _, child := range children {
		if child.Type != ie.UEIPAddress {
			continue
		}
		f, err := child.UEIPAddress()
		if err != nil {
			t.Fatal(err)
		}
		if len(f.IPv4Address) != 0 {
			modV4, _ = netip.AddrFromSlice(f.IPv4Address)
		}
	}
	if modV4 != v4a {
		t.Fatalf("modification UE address = %v, want the session's allocated %v", modV4, v4a)
	}
}

func TestUPAllocationHonoursIPv6DelegationLength(t *testing.T) {
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/48")},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	rec := &recorder{}
	c := New(cfg, rec, quietLogger())
	// CHV6 with IPv6D: 8 delegation bits means a /56 prefix.
	req := upAllocRequest(0x8125, ie.NewUEIPAddress(0x28, "", "", 8, 0))
	resp, ok := c.Establish(req).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, resp) != ie.CauseRequestAccepted {
		t.Fatalf("establishment was not accepted: %v", resp)
	}
	children, err := resp.CreatedPDR[0].CreatedPDR()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, child := range children {
		if child.Type != ie.UEIPAddress {
			continue
		}
		f, err := child.UEIPAddress()
		if err != nil {
			t.Fatal(err)
		}
		if f.Flags&0x08 == 0 || f.IPv6PrefixDelegationBits != 8 || len(f.IPv6Address) == 0 {
			t.Fatalf("Created PDR UE IP address = flags %#x delegation %d address %v, want IPv6D 8-bit delegation",
				f.Flags, f.IPv6PrefixDelegationBits, f.IPv6Address)
		}
		a, _ := netip.AddrFromSlice(f.IPv6Address)
		prefix := netip.PrefixFrom(a, 56).Masked()
		if !netip.MustParsePrefix("2001:db8:100::/48").Contains(prefix.Addr()) {
			t.Fatalf("allocated prefix %v is outside the /48 pool", prefix)
		}
		found = true
	}
	if !found {
		t.Fatal("Created PDR has no UE IP address")
	}
}

func TestUPIPv6AllocationsDoNotOverlapAcrossPrefixLengths(t *testing.T) {
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.MustParsePrefix("2001:db8:100::/56")},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	c := New(cfg, &recorder{}, quietLogger())
	// /60 request (CHV6 + IPv6D with 4 delegation bits) at local SEID 1.
	reqA := upAllocRequest(0x8151, ie.NewUEIPAddress(0x28, "", "", 4, 0))
	respA, ok := c.Establish(reqA).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respA) != ie.CauseRequestAccepted {
		t.Fatalf("establishment for /60 was not accepted: %v", respA)
	}
	_, v6a := createdUEIPs(t, respA)
	if len(v6a) != 1 || v6a[0].Bits() != 60 {
		t.Fatalf("allocated IPv6 prefixes = %v, want one /60", v6a)
	}
	// A /64 starting at local SEID 18 lands inside that /60: the allocator
	// must skip the whole /60 block and return a disjoint /64.
	c.nextSEID = 18
	reqB := upAllocRequest(0x8152, ie.NewUEIPAddress(0x20, "", "", 0, 0))
	respB, ok := c.Establish(reqB).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, respB) != ie.CauseRequestAccepted {
		t.Fatalf("establishment for /64 was not accepted: %v", respB)
	}
	_, v6b := createdUEIPs(t, respB)
	if len(v6b) != 1 || v6b[0].Bits() != 64 {
		t.Fatalf("allocated IPv6 prefixes = %v, want one /64", v6b)
	}
	if v6a[0].Contains(v6b[0].Addr()) || v6b[0].Contains(v6a[0].Addr()) {
		t.Fatalf("allocated /60 %v and /64 %v overlap", v6a[0], v6b[0])
	}
}

func TestUPAllocationReleasesOnDeletion(t *testing.T) {
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.MustParsePrefix("10.45.0.0/30")},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	rec := &recorder{}
	c := New(cfg, rec, quietLogger())
	est := func(seid uint64) *message.SessionEstablishmentResponse {
		resp, ok := c.Establish(upAllocRequest(seid, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
		if !ok {
			t.Fatalf("establishment %#x had no session response", seid)
		}
		return resp
	}
	resp1 := est(0x8131)
	if got := cause(t, resp1); got != ie.CauseRequestAccepted {
		t.Fatalf("first establishment cause = %d", got)
	}
	v4a, _ := createdUEIPs(t, resp1)
	resp2 := est(0x8132)
	if got := cause(t, resp2); got != ie.CauseRequestAccepted {
		t.Fatalf("second establishment cause = %d", got)
	}
	v4b, _ := createdUEIPs(t, resp2)
	if !v4a.IsValid() || !v4b.IsValid() || v4a == v4b {
		t.Fatalf("allocated addresses %v and %v, want two different /30 hosts", v4a, v4b)
	}
	resp3 := est(0x8133)
	if got := cause(t, resp3); got != ie.CauseNoResourcesAvailable {
		t.Fatalf("establishment with the pool exhausted cause = %d, want no resources", got)
	}
	del := c.Delete(message.NewSessionDeletionRequest(0, 0, upFSEID(t, resp1), 1, 0))
	if got := cause(t, del); got != ie.CauseRequestAccepted {
		t.Fatalf("deletion cause = %d", got)
	}
	resp4 := est(0x8134)
	if got := cause(t, resp4); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment after release cause = %d", got)
	}
	v4c, _ := createdUEIPs(t, resp4)
	if !v4c.IsValid() || v4c == v4b {
		t.Fatalf("address after release = %v, want the freed host distinct from %v", v4c, v4b)
	}
}

func TestUPAllocationStaysWhileInheritedPDRUsesIt(t *testing.T) {
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.MustParsePrefix("10.45.0.0/30")},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	c := New(cfg, &recorder{}, quietLogger())
	// PDR 2 carries no UE IP Address IE and inherits the address PDR 1 asked
	// the UPF to allocate.
	req1 := message.NewSessionEstablishmentRequest(0, 0, 0x8141, 1, 0,
		ie.NewFSEID(0x8141, nil, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"),
				testFTEID(0), ie.NewUEIPAddress(0x10, "", "", 0, 0)),
			ie.NewFARID(1)),
		ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(200),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				ie.NewNetworkInstance("internet"), testFTEID(0)),
			ie.NewFARID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore),
				ie.NewNetworkInstance("internet"))))
	resp1, ok := c.Establish(req1).(*message.SessionEstablishmentResponse)
	if !ok {
		t.Fatalf("establishment with inherited PDR had no session response: %v", resp1)
	}
	if got := cause(t, resp1); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause = %d", got)
	}
	resp2, ok := c.Establish(upAllocRequest(0x8142, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, resp2) != ie.CauseRequestAccepted {
		t.Fatalf("second establishment was not accepted: %v", resp2)
	}

	// Removing the PDR that requested allocation leaves PDR 2 using the same
	// address, so the pool must not hand it to another session.
	mod := message.NewSessionModificationRequest(0, 0, upFSEID(t, resp1), 2, 0,
		ie.NewRemovePDR(ie.NewPDRID(1)))
	if mresp, ok := c.Modify(mod).(*message.SessionModificationResponse); !ok || cause(t, mresp) != ie.CauseRequestAccepted {
		t.Fatalf("modification removing PDR 1 was not accepted: %v", mresp)
	}
	third, ok := c.Establish(upAllocRequest(0x8143, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, third) != ie.CauseNoResourcesAvailable {
		t.Fatalf("establishment with both /30 hosts in use response = %v", third)
	}
}

func TestUPAllocationsSurviveCheckpointReplay(t *testing.T) {
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.MustParsePrefix("10.45.0.0/30")},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	j, _ := checkpointJournal(t, filepath.Join(t.TempDir(), "checkpoint"))
	c := New(cfg, &recorder{}, quietLogger())
	c.Checkpoint(j)
	est := func(c *Compiler, seid uint64) *message.SessionEstablishmentResponse {
		resp, ok := c.Establish(upAllocRequest(seid, ie.NewUEIPAddress(0x10, "", "", 0, 0))).(*message.SessionEstablishmentResponse)
		if !ok || cause(t, resp) != ie.CauseRequestAccepted {
			t.Fatalf("establishment %#x was not accepted: %v", seid, resp)
		}
		return resp
	}
	respA := est(c, 0x8161) // local SEID 1: .2
	respB := est(c, 0x8162) // local SEID 2: .1
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, upFSEID(t, respB), 3, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("deleting B answered cause %d", got)
	}
	respC := est(c, 0x8163) // local SEID 3 starts at .2, probes to .1
	v4c, _ := createdUEIPs(t, respC)
	if !v4c.IsValid() {
		t.Fatal("C has no allocated IPv4 address")
	}
	if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, upFSEID(t, respA), 4, 0))); got != ie.CauseRequestAccepted {
		t.Fatalf("deleting A answered cause %d", got)
	}
	// Let the compaction write the folded establishment with C's allocation.
	j.compactions.Wait()

	c2 := New(cfg, &recorder{}, quietLogger())
	c2.Checkpoint(j)
	if err := c2.Restore(j); err != nil {
		t.Fatalf("replaying the checkpoint: %v", err)
	}
	var restored netip.Addr
	c2.mu.Lock()
	if s := c2.sessions[3]; s != nil {
		for _, p := range s.PDRs().all() {
			if p.ueIP().IsValid() {
				restored = p.ueIP()
				break
			}
		}
	}
	c2.mu.Unlock()
	if restored != v4c {
		t.Fatalf("restored C address = %v, want the checkpoint's %v", restored, v4c)
	}
	respD := est(c2, 0x8164)
	v4d, _ := createdUEIPs(t, respD)
	if !v4d.IsValid() || v4d == v4c {
		t.Fatalf("D address = %v, want the other /30 host distinct from restored C %v", v4d, v4c)
	}
}

func TestUPAllocationNeedsNetworkInstance(t *testing.T) {
	pools, err := routing.New([]routing.Interface{{
		Instance: "internet", Domain: 0, NextHop: 1,
		Pool: []netip.Prefix{netip.MustParsePrefix("10.45.0.0/24")},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	cfg := subscriberIPConfig()
	cfg.Instances = pools
	c := New(cfg, &recorder{}, quietLogger())
	req := message.NewSessionEstablishmentRequest(0, 0, 0x8135, 1, 0,
		ie.NewFSEID(0x8135, nil, nil),
		ie.NewCreatePDR(ie.NewPDRID(1), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess),
				testFTEID(0), ie.NewUEIPAddress(0x10, "", "", 0, 0)),
			ie.NewFARID(1)),
		ie.NewCreateFAR(ie.NewFARID(1), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore),
				ie.NewNetworkInstance("internet"))))
	resp, ok := c.Establish(req).(*message.SessionEstablishmentResponse)
	if !ok || cause(t, resp) != ie.CauseMandatoryIEMissing {
		t.Fatalf("allocation without Network Instance response = %v", resp)
	}
}

func TestUEIPChooseRejectsInconsistentFlags(t *testing.T) {
	for _, tc := range []struct {
		name string
		ies  []*ie.IE
	}{
		{"CHV4 with V4", []*ie.IE{ie.NewUEIPAddress(0x12, "10.45.0.2", "", 0, 0)}},
		{"CHV6 with V6", []*ie.IE{ie.NewUEIPAddress(0x21, "", "2001:db8::1", 0, 0)}},
		{"CHV6 with IP6PL", []*ie.IE{ie.NewUEIPAddress(0x60, "", "", 0, 0)}},
		{"spare flag", []*ie.IE{ie.NewUEIPAddress(0x90, "", "", 0, 0)}},
		{"trailing octet", []*ie.IE{ie.New(ie.UEIPAddress, []byte{0x10, 0})}},
		{"CHV4 then explicit V4", []*ie.IE{
			ie.NewUEIPAddress(0x10, "", "", 0, 0),
			ie.NewUEIPAddress(0x02, "10.45.0.2", "", 0, 0),
		}},
		{"CHV6 then explicit V6", []*ie.IE{
			ie.NewUEIPAddress(0x20, "", "", 0, 0),
			ie.NewUEIPAddress(0x01, "", "2001:db8::1", 0, 0),
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p pdrReq
			for i, ue := range tc.ies {
				err := p.parseUEAddress(ue)
				if i == len(tc.ies)-1 {
					if err == nil {
						t.Fatal("accepted inconsistent UE IP CHOOSE flags")
					}
				} else if err != nil {
					t.Fatalf("first IE rejected: %v", err)
				}
			}
		})
	}
}

func TestSubscriberIPv6SDFNarrowsOnlyItsFamilyAndKeepsPrecedence(t *testing.T) {
	rec := &recorder{}
	c := New(subscriberIPConfig(), rec, quietLogger())
	const addr = "2001:db8:3:4::1"
	const v4 = "10.45.0.2"
	extra := ie.NewUEIPAddress(0x45, "", "2001:db8:3:5::beef", 0, 128)
	narrow := ipv6TestPDI(v4, addr, ie.NewSDFFilter(
		"permit out udp from 2001:db8:8::/48 1024-2048 to 2001:db8:3:4:abcd::9/73 53", "", "", "", 0))
	msg := subscriberIPRequest(11, ipv6TestPDI(v4, addr, extra),
		ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(10), narrow, ie.NewFARID(1)))
	if got := cause(t, c.Establish(msg)); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", got)
	}
	rules := rules(rec.last())
	if len(rules) != 4 {
		t.Fatalf("got %d classifiers, want IPv4, /64, /128 and /73", len(rules))
	}
	seen := map[string]bool{}
	for _, rule := range rules {
		flow := rule.value(6)
		switch {
		case flow[0] == 4:
			seen["IPv4"] = true
			if !bytes.Equal(rule.value(2), []byte{10, 45, 0, 2, 0, 0, 0, 0}) ||
				!bytes.Equal(rule.mask(2), []byte{255, 255, 255, 255, 0, 0, 0, 0}) {
				t.Fatalf("IPv4 host was not matched exactly: %x/%x", rule.value(2), rule.mask(2))
			}
		case flow[0] == 6 && flow[1] == 17:
			seen["/73"] = true
			key := payload[RuleKey](rule.change.Key)
			if flow[2] != 1 || !bytes.Equal(rule.value(3), []byte{0xab, 0x80, 0, 0, 0, 0, 0, 0}) ||
				!bytes.Equal(rule.mask(3), []byte{255, 128, 0, 0, 0, 0, 0, 0}) ||
				len(key.Ranges) != 1 || key.Ranges[0] != (RuleRange{Field: 4, Low: 1024, High: 2048}) ||
				!bytes.Equal(rule.value(5), []byte{0, 53}) || rule.priority() != rulePriority(10) {
				t.Fatalf("IPv6 SDF lost its prefix, ports or precedence: %+v flow=%x", key, flow)
			}
		case flow[0] == 6 && rule.mask(3)[7] == 255:
			seen["/128"] = true
			if rule.value(3)[6] != 0xbe || rule.value(3)[7] != 0xef {
				t.Fatalf("/128 lost its instance identifier: %x", rule.value(3))
			}
		case flow[0] == 6:
			seen["/64"] = true
			if !bytes.Equal(rule.mask(3), make([]byte, 8)) || rule.priority() != rulePriority(100) {
				t.Fatalf("default prefix lost its mask or precedence: %x, %d", rule.mask(3), rule.priority())
			}
		default:
			t.Fatalf("no IP family discriminator in %x", flow)
		}
	}
	if len(seen) != 4 {
		t.Fatalf("missing selectors: %v", seen)
	}
	assertNoRepeat(t, rec.last())
}

func TestSubscriberIPv6UpdateDeleteCostFollowsChangedSession(t *testing.T) {
	for _, n := range []int{1, 64} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			rec := &recorder{}
			c := New(subscriberIPConfig(), rec, quietLogger())
			var seid uint64
			for i := 1; i <= n; i++ {
				pdi := ipv6TestPDI(fmt.Sprintf("10.45.0.%d", i), fmt.Sprintf("2001:db8:3:%x::9", i))
				resp := c.Establish(subscriberIPRequest(uint64(i), pdi)).(*message.SessionEstablishmentResponse)
				if got := cause(t, resp); got != ie.CauseRequestAccepted {
					t.Fatalf("establishment %d cause %d", i, got)
				}
				if i == 1 {
					seid = upFSEID(t, resp)
				}
			}
			before := len(rec.txns)
			mod := message.NewSessionModificationRequest(0, 0, seid, 2, 0,
				ie.NewUpdatePDR(ie.NewPDRID(1), ipv6TestPDI("10.45.0.1", "2001:db8:3:100::7")))
			if got := cause(t, c.Modify(mod)); got != ie.CauseRequestAccepted {
				t.Fatalf("modification cause %d", got)
			}
			if n := len(rec.txns) - before; n != 1 {
				t.Fatalf("modification used %d transactions, want 1", n)
			}
			var old, changed bool
			for _, r := range rules(rec.last()) {
				if r.value(6)[0] == 4 && r.change.Value != nil && r.value(2)[3] == 1 {
					continue
				}
				if r.value(6)[0] != 6 {
					t.Fatalf("unexpected rule: %+v", r)
				}
				switch {
				case r.value(2)[6] == 0 && r.value(2)[7] == 1 && r.change.Value == nil:
					old = true
				case r.value(2)[6] == 1 && r.value(2)[7] == 0 && r.change.Value != nil:
					changed = true
					if r.priority() != rulePriority(100) {
						t.Fatal("omitting precedence changed the IPv6 rule's priority")
					}
				default:
					t.Fatalf("prefix update touched an unrelated key: %x", r.value(2))
				}
			}
			if !old || !changed || len(rules(rec.last())) > 3 {
				t.Fatalf("modify did not replace just the selected session's prefix: %+v", rules(rec.last()))
			}
			assertNoRepeat(t, rec.last())
			if got := cause(t, c.Delete(message.NewSessionDeletionRequest(0, 0, seid, 3, 0))); got != ie.CauseRequestAccepted {
				t.Fatalf("deletion cause %d", got)
			}
			removed := rules(rec.last())
			if len(rec.txns)-before != 2 || len(removed) != 2 {
				t.Fatalf("deletion did not erase both families in one transaction: %+v", removed)
			}
			for _, r := range removed {
				if r.change.Value != nil || (r.value(6)[0] == 6 && r.value(2)[6] != 1) {
					t.Fatalf("wrong deletion key: %+v", r)
				}
			}
		})
	}
}

func TestSubscriberIPv6InheritedUplinkFollowsTheNewPrefix(t *testing.T) {
	rec := &recorder{}
	c := New(subscriberIPConfig(), rec, quietLogger())
	req := subscriberIPRequest(11, ipv6TestPDI("10.45.0.1", "2001:db8:3:1::9"),
		ie.NewCreatePDR(ie.NewPDRID(2), ie.NewPrecedence(100),
			ie.NewPDI(ie.NewSourceInterface(ie.SrcInterfaceAccess), testFTEID(0)), ie.NewFARID(2)),
		ie.NewCreateFAR(ie.NewFARID(2), ie.NewApplyAction(applyForw),
			ie.NewForwardingParameters(ie.NewDestinationInterface(ie.DstInterfaceCore))))
	resp := c.Establish(req).(*message.SessionEstablishmentResponse)
	if got := cause(t, resp); got != ie.CauseRequestAccepted {
		t.Fatalf("establishment cause %d", got)
	}
	mod := message.NewSessionModificationRequest(0, 0, upFSEID(t, resp), 2, 0,
		ie.NewUpdatePDR(ie.NewPDRID(1), ipv6TestPDI("", "2001:db8:3:2::9")))
	if got := cause(t, c.Modify(mod)); got != ie.CauseRequestAccepted {
		t.Fatalf("modification cause %d", got)
	}
	var erased, installed, removedIPv4 bool
	for _, r := range rules(rec.last()) {
		if r.change.Resource != rulesRes(c.cfg.Up) {
			continue
		}
		if r.value(6)[0] == 4 {
			removedIPv4 = r.change.Value == nil
			continue
		}
		if r.value(6)[0] != 6 || bytes.Equal(r.value(6)[4:], make([]byte, 4)) {
			t.Fatalf("inherited UL rule lost IPv6 family or F-TEID context: %x", r.value(6))
		}
		switch r.value(0)[7] {
		case 1:
			erased = r.change.Value == nil
		case 2:
			installed = r.change.Value != nil
		default:
			t.Fatalf("changed an unrelated source prefix %x", r.value(0))
		}
	}
	if !erased || !installed || !removedIPv4 {
		t.Fatalf("inherited source prefix did not follow the PDI replacement: %+v", rules(rec.last()))
	}
}

func TestSubscriberIPv6RefusesLegacyLayoutAndUnservedPrefix(t *testing.T) {
	domains, err := routing.New([]routing.Interface{{Instance: "internet", Domain: 3, NextHop: 1,
		Pool: []netip.Prefix{netip.MustParsePrefix("2001:db8:3:4::/73"), netip.MustParsePrefix("10.45.0.0/16")},
	}}, 4)
	if err != nil {
		t.Fatal(err)
	}
	legacy, routed := testConfig(), subscriberIPConfig()
	routed.Instances = domains
	for _, cfg := range []Config{legacy, routed} {
		rec := &recorder{}
		c := New(cfg, rec, quietLogger())
		if got := cause(t, c.Establish(subscriberIPRequest(11, ipv6TestPDI("10.45.0.2", "2001:db8:3:4::7")))); got != ie.CauseRuleCreationModificationFailure || len(rec.txns) != 0 {
			t.Fatalf("accepted a dual-stack PDR with an unexpressible or unserved /64: cause %d, writes %d", got, len(rec.txns))
		}
	}
}

func TestSubscriberIPv6BoundsPrefixFilterQFIExpansion(t *testing.T) {
	var extra []*ie.IE
	for i := 2; i <= 8; i++ {
		extra = append(extra, ie.NewUEIPAddress(0x05, "", fmt.Sprintf("2001:db8:3:%x::1", i), 0, 0))
	}
	for i := 1; i <= 8; i++ {
		extra = append(extra, ie.NewQFI(uint8(i)))
	}
	cfg := subscriberIPConfig()
	rec := &recorder{}
	c := New(cfg, rec, quietLogger())
	makeReq := func(extra []*ie.IE) *message.SessionEstablishmentRequest {
		return subscriberIPRequest(11, ipv6TestPDI("", "2001:db8:3:1::1", extra...))
	}
	if got := cause(t, c.Establish(makeReq(extra))); got != ie.CauseRequestAccepted || len(rules(rec.last())) != 64 {
		t.Fatalf("8 prefixes times 8 QFIs: cause %d, want 64 rules", got)
	}
	assertNoRepeat(t, rec.last())
	rec = &recorder{}
	c = New(cfg, rec, quietLogger())
	if got := cause(t, c.Establish(makeReq(append(extra, ie.NewQFI(9))))); got != ie.CauseRuleCreationModificationFailure || len(rec.txns) != 0 {
		t.Fatalf("8 prefixes times 9 QFIs: cause %d, writes %d", got, len(rec.txns))
	}
}
